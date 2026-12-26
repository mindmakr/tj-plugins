#!/usr/bin/env python3
"""Stdio MCP server for the tinyjump `tj:vector` plugin.

Pure Python 3 standard library (zero required pip dependencies).
Backends:
- `local` (`VECTOR_LOCAL_DIR`): SQLite WAL store with exact cosine/dot/euclid search,
  structured metadata filters, and BM25/RRF hybrid fusion.
- `qdrant` (`QDRANT_URL`, optional `QDRANT_API_KEY`): Qdrant REST API.
- `pinecone` (`PINECONE_HOST`, `PINECONE_API_KEY`): Pinecone data plane REST API.
- `chroma` (`CHROMA_URL`, optional `CHROMA_API_KEY`): Chroma v2 REST API.

Optional embeddings endpoint (`VECTOR_EMBED_URL`, `VECTOR_EMBED_MODEL`,
optional `VECTOR_EMBED_API_KEY`) compatible with OpenAI, Ollama, and Gemini.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import sqlite3
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Mapping

COLLECTION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
FIELD_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\Z")
WORD_RE = re.compile(r"[a-z0-9]+")

VALID_DISTANCES = frozenset({"cosine", "dot", "euclid"})
VALID_FILTER_OPS = frozenset({"$eq", "$ne", "$in", "$gt", "$gte", "$lt", "$lte"})
RESERVED_META_KEYS = frozenset({"_tj", "_tj_id", "_tj_text"})

DEFAULT_TIMEOUT_SECS = 15.0
MAX_TIMEOUT_SECS = 120.0
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_VECTOR_DIMS = 8192
MAX_BATCH_SIZE = 256
MAX_ID_LEN = 256
MAX_LIMIT = 200
MAX_FILTER_DEPTH = 8
MAX_TEXT_LEN = 100_000
MAX_METADATA_BYTES = 64 * 1024
MAX_SQLITE_DELETE_CHUNK = 500


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


def _to_finite_float(value: Any, label: str = "number") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a finite number")
    try:
        f = float(value)
    except (OverflowError, ValueError) as exc:
        raise ValueError(f"{label} must be a finite number") from exc
    if not math.isfinite(f):
        raise ValueError(f"{label} must be finite (no NaN or Infinity)")
    return f


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses all HTTP 3xx redirects so API keys cannot leak or downgrade."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise RuntimeError(f"HTTP redirect ({code}) refused for vector request")


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def validate_endpoint_url(url: str, label: str, *, allow_insecure: bool = False) -> str:
    if not isinstance(url, str):
        raise ValueError(f"{label} must be a string")
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        raise ValueError(f"{label} is required")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise ValueError(f"{label} must not contain whitespace or control characters")
    if "?" in cleaned or "#" in cleaned:
        raise ValueError(f"{label} must not contain query strings or fragments")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("https", "http"):
        raise ValueError(f"{label} must start with https:// (or http:// for loopback)")
    if not parsed.hostname:
        raise ValueError(f"{label} must include a hostname")
    if parsed.username or parsed.password:
        raise ValueError(f"{label} must not embed credentials in URL")
    if parsed.scheme == "http" and not is_loopback_host(parsed.hostname) and not allow_insecure:
        raise ValueError(f"non-loopback {label} requires https:// (or set VECTOR_ALLOW_INSECURE=1)")
    return cleaned


def parse_timeout_secs(raw: str | None) -> float:
    if not raw or not raw.strip():
        return DEFAULT_TIMEOUT_SECS
    ms = float(raw.strip())
    if not math.isfinite(ms) or ms <= 0:
        raise ValueError("VECTOR_TIMEOUT_MS must be a positive finite number")
    return min(MAX_TIMEOUT_SECS, max(0.5, ms / 1000.0))


def validate_collection(name: Any) -> str:
    if not isinstance(name, str) or not COLLECTION_RE.match(name) or ".." in name:
        raise ValueError(f"invalid collection name: {name!r}")
    return name


def validate_distance(distance: Any) -> str:
    if not isinstance(distance, str):
        raise ValueError("distance must be a string")
    d = distance.strip().lower()
    if d == "euclidean":
        d = "euclid"
    if d not in VALID_DISTANCES:
        raise ValueError(f"invalid distance metric {distance!r}; expected one of {sorted(VALID_DISTANCES)}")
    return d


def validate_dimensions(dims: Any) -> int:
    if isinstance(dims, bool) or not isinstance(dims, int) or not (1 <= dims <= MAX_VECTOR_DIMS):
        raise ValueError(f"dimensions must be an integer between 1 and {MAX_VECTOR_DIMS}")
    return dims


def validate_point_id(point_id: Any) -> str:
    if not isinstance(point_id, str):
        raise ValueError("point id must be a string")
    if not point_id or len(point_id) > MAX_ID_LEN:
        raise ValueError(f"point id must be 1..={MAX_ID_LEN} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in point_id):
        raise ValueError("point id must not contain control characters")
    return point_id


def validate_vector(vec: Any, expected_dims: int | None = None) -> list[float]:
    if not isinstance(vec, list) or not vec:
        raise ValueError("vector must be a non-empty array of finite numbers")
    if len(vec) > MAX_VECTOR_DIMS:
        raise ValueError(f"vector exceeds max dimensions ({MAX_VECTOR_DIMS})")
    out: list[float] = []
    for item in vec:
        out.append(_to_finite_float(item, "vector element"))
    if expected_dims is not None and len(out) != expected_dims:
        raise ValueError(f"vector dimension mismatch: got {len(out)}, expected {expected_dims}")
    return out


def validate_limit(limit: Any) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_LIMIT):
        raise ValueError(f"limit must be an integer between 1 and {MAX_LIMIT}")
    return limit


def validate_min_score(min_score: Any) -> float | None:
    if min_score is None:
        return None
    val = _to_finite_float(min_score, "minScore")
    # Default sentinel -1 means no threshold; values below -1 work for unbounded dot products.
    if val == -1.0:
        return None
    return val


def _check_json_safe(value: Any, depth: int, *, reject_reserved: bool = False) -> None:
    if depth > MAX_FILTER_DEPTH:
        raise ValueError(f"object nesting exceeds max depth ({MAX_FILTER_DEPTH})")
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, (int, float)):
        _to_finite_float(value, "metadata/filter number")
        return
    if isinstance(value, list):
        for item in value:
            _check_json_safe(item, depth + 1, reject_reserved=reject_reserved)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or any(ord(c) < 32 or ord(c) == 127 for c in k):
                raise ValueError(f"invalid metadata key: {k!r}")
            if reject_reserved and (k in RESERVED_META_KEYS or k.startswith("_tj")):
                raise ValueError(f"reserved metadata key not allowed: {k!r}")
            _check_json_safe(v, depth + 1, reject_reserved=reject_reserved)
        return
    raise ValueError(f"unsupported metadata value type: {type(value).__name__}")


def validate_metadata(meta: Any) -> dict[str, Any]:
    if meta is None:
        return {}
    if not isinstance(meta, dict):
        raise ValueError("metadata must be a JSON object")
    _check_json_safe(meta, depth=0, reject_reserved=True)
    encoded = json.dumps(meta, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(encoded) > MAX_METADATA_BYTES:
        raise ValueError(f"metadata exceeds max size ({MAX_METADATA_BYTES} bytes)")
    return dict(meta)


def validate_filter(flt: Any, *, require_non_empty: bool = False) -> dict[str, Any] | None:
    """Validates a safe flat metadata filter dict:
    `{ "tenant": "acme", "age": { "$gte": 18, "$lt": 65 }, "tag": { "$in": ["a", "b"] } }`.
    """
    if flt is None or flt == {}:
        if require_non_empty:
            raise ValueError("filter must be a non-empty object")
        return None
    if not isinstance(flt, dict):
        raise ValueError("filter must be a JSON object")
    out: dict[str, Any] = {}
    for k, v in flt.items():
        if (
            not isinstance(k, str)
            or len(k) > 64
            or not FIELD_KEY_RE.match(k)
            or k.startswith("$")
            or k in RESERVED_META_KEYS
            or k.startswith("_tj")
        ):
            raise ValueError(f"invalid filter field key: {k!r}")
        if isinstance(v, dict):
            if not v:
                raise ValueError(f"empty operator object for filter field {k!r}")
            ops: dict[str, Any] = {}
            for op, operand in v.items():
                if op not in VALID_FILTER_OPS:
                    raise ValueError(f"unsupported filter operator {op!r}; allowed: {sorted(VALID_FILTER_OPS)}")
                if op == "$in":
                    if not isinstance(operand, list) or not operand or len(operand) > 256:
                        raise ValueError(f"$in for {k!r} must be a non-empty array (<= 256 items)")
                    for item in operand:
                        if isinstance(item, (str, bool)):
                            continue
                        _to_finite_float(item, f"$in item for {k!r}")
                    ops[op] = list(operand)
                elif op in ("$gt", "$gte", "$lt", "$lte"):
                    _to_finite_float(operand, f"{op} operand for {k!r}")
                    ops[op] = operand
                else:
                    if operand is not None and not isinstance(operand, (str, bool)):
                        _to_finite_float(operand, f"{op} operand for {k!r}")
                    ops[op] = operand
            out[k] = ops
        else:
            if v is not None and not isinstance(v, (str, bool)):
                _to_finite_float(v, f"filter value for {k!r}")
            out[k] = {"$eq": v}
    return out


def _lookup_dotted(metadata: Mapping[str, Any], field: str) -> Any:
    if field in metadata:
        return metadata[field]
    if "." not in field:
        return None
    cur: Any = metadata
    for part in field.split("."):
        if isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def match_filter(metadata: Mapping[str, Any], flt: Mapping[str, Any] | None) -> bool:
    if not flt:
        return True
    for field, ops in flt.items():
        actual = _lookup_dotted(metadata, field)
        for op, expected in ops.items():
            if op == "$eq":
                if type(actual) is bool or type(expected) is bool:
                    if actual is not expected:
                        return False
                elif actual != expected:
                    return False
            elif op == "$ne":
                if type(actual) is bool or type(expected) is bool:
                    if actual is expected:
                        return False
                elif actual == expected:
                    return False
            elif op == "$in":
                matched = False
                for item in expected:
                    if type(actual) is bool or type(item) is bool:
                        if actual is item:
                            matched = True
                            break
                    elif actual == item:
                        matched = True
                        break
                if not matched:
                    return False
            elif op in ("$gt", "$gte", "$lt", "$lte"):
                if isinstance(actual, bool) or not isinstance(actual, (int, float)) or not math.isfinite(float(actual)):
                    return False
                if op == "$gt" and not (actual > expected):
                    return False
                if op == "$gte" and not (actual >= expected):
                    return False
                if op == "$lt" and not (actual < expected):
                    return False
                if op == "$lte" and not (actual <= expected):
                    return False
    return True


def score_vector(a: list[float], b: list[float], distance: str) -> float:
    if len(a) != len(b):
        raise ValueError(f"vector dimension mismatch: {len(a)} != {len(b)}")
    if distance == "dot":
        return float(sum(x * y for x, y in zip(a, b)))
    if distance == "euclid":
        dist_sq = sum((x - y) * (x - y) for x, y in zip(a, b))
        return float(1.0 / (1.0 + math.sqrt(dist_sq)))
    # cosine similarity
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return float(dot / (na * nb))


def _tokenize(text: str) -> list[str]:
    return WORD_RE.findall(text.lower())


def bm25_scores(query_text: str, docs: list[str], *, k1: float = 1.5, b: float = 0.75) -> list[float]:
    q_tokens = _tokenize(query_text)
    if not q_tokens or not docs:
        return [0.0] * len(docs)
    tokenized = [_tokenize(d) for d in docs]
    n_docs = len(tokenized)
    avgdl = (sum(len(t) for t in tokenized) / n_docs) or 1.0
    df: Counter[str] = Counter()
    for t in tokenized:
        for term in set(t):
            df[term] += 1
    out: list[float] = []
    q_set = set(q_tokens)
    for t in tokenized:
        if not t:
            out.append(0.0)
            continue
        tf = Counter(t)
        dl = len(t)
        s = 0.0
        for term in q_set:
            f = tf.get(term, 0)
            if f == 0:
                continue
            idf = math.log(1.0 + (n_docs - df[term] + 0.5) / (df[term] + 0.5))
            denom = f + k1 * (1.0 - b + b * dl / avgdl)
            s += idf * (f * (k1 + 1.0)) / denom
        out.append(s)
    return out


def rrf_fuse(matches: list[dict[str, Any]], query_text: str, limit: int, *, k: int = 60) -> list[dict[str, Any]]:
    """Applies Reciprocal Rank Fusion between vector rank and BM25 rank of `text`."""
    if not query_text.strip() or not matches:
        return matches[:limit]
    bm_scores = bm25_scores(query_text, [str(m.get("text", "")) for m in matches])
    if max(bm_scores, default=0.0) <= 0.0:
        return matches[:limit]
    vec_order = sorted(range(len(matches)), key=lambda i: matches[i]["score"], reverse=True)
    bm_order = sorted(range(len(matches)), key=lambda i: bm_scores[i], reverse=True)
    vec_rank = {idx: r + 1 for r, idx in enumerate(vec_order)}
    bm_rank = {idx: r + 1 for r, idx in enumerate(bm_order)}
    fused: list[tuple[float, int]] = []
    for i in range(len(matches)):
        score = 1.0 / (k + vec_rank[i])
        if bm_scores[i] > 0.0:
            score += 1.0 / (k + bm_rank[i])
        fused.append((score, i))
    fused.sort(key=lambda x: x[0], reverse=True)
    result: list[dict[str, Any]] = []
    for rrf_score, i in fused[:limit]:
        item = dict(matches[i])
        item["score"] = float(rrf_score)
        result.append(item)
    return result


def _redact_text(text: str, secrets: tuple[str, ...]) -> str:
    out = text
    for secret in secrets:
        if secret:
            out = out.replace(secret, "[REDACTED]")
    return out


def _http_json(
    opener: Any,
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    body: Any = None,
    timeout: float = DEFAULT_TIMEOUT_SECS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    redact_secrets: tuple[str, ...] = (),
) -> Any:
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            cl = resp.headers.get("Content-Length")
            if cl is not None:
                try:
                    if int(cl) > max_bytes:
                        raise ValueError(f"response exceeds max size ({max_bytes} bytes)")
                except ValueError as ve:
                    if "response exceeds max size" in str(ve):
                        raise
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise ValueError(f"response exceeds max size ({max_bytes} bytes)")
            if not raw:
                return {}
            return json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except urllib.error.HTTPError as exc:
        try:
            # Redact across the full bounded buffer BEFORE slicing to prevent prefix leaks.
            detail = _redact_text(exc.read(4096).decode("utf-8", errors="replace"), redact_secrets)[:400]
        finally:
            try:
                exc.close()
            except Exception:  # noqa: BLE001
                pass
        raise RuntimeError(f"vector HTTP {method} failed (HTTP {exc.code}): {detail}") from None
    except urllib.error.URLError as exc:
        msg = _redact_text(str(exc.reason), redact_secrets)[:400]
        raise RuntimeError(f"vector HTTP {method} network error: {msg}") from None
    except (TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        msg = _redact_text(str(exc), redact_secrets)[:400]
        raise RuntimeError(f"vector HTTP {method} error: {msg}") from None


def _ensure_safe_dir(raw_dir: str) -> Path:
    if not raw_dir or not raw_dir.strip():
        raise ValueError("VECTOR_LOCAL_DIR is required for local backend")
    p = Path(raw_dir.strip())
    if p.is_symlink():
        raise ValueError("VECTOR_LOCAL_DIR must not be a symlink")
    p.mkdir(parents=True, exist_ok=True)
    if p.is_symlink():
        raise ValueError("VECTOR_LOCAL_DIR must not be a symlink")
    return p.resolve(strict=True)


def _check_safe_child_file(root: Path, filename: str) -> Path:
    if "/" in filename or "\\" in filename or filename in ("", ".", ".."):
        raise ValueError(f"invalid local store filename: {filename!r}")
    candidate = root / filename
    for suffix in ("", "-wal", "-shm"):
        side = root / f"{filename}{suffix}"
        if side.is_symlink():
            raise ValueError(f"refusing symlinked local store file: {side.name!r}")
    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError("local store path escapes VECTOR_LOCAL_DIR") from exc
    return candidate


_TJ_QDRANT_NS = uuid.UUID("6f8d2b6c-9b5a-4d3e-8f1c-2e7a9c1b5d4e")


def _qdrant_point_id(point_id: str) -> str:
    """Qdrant accepts canonical lowercase UUIDs; deterministically map all other IDs via UUIDv5."""
    try:
        parsed = uuid.UUID(point_id)
        if str(parsed) == point_id:
            return point_id
    except ValueError:
        pass
    return str(uuid.uuid5(_TJ_QDRANT_NS, point_id))


def translate_qdrant_filter(flt: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not flt:
        return None
    must: list[dict[str, Any]] = []
    must_not: list[dict[str, Any]] = []
    for field, ops in flt.items():
        for op, val in ops.items():
            if op == "$eq":
                if val is None:
                    must.append({"is_null": {"key": field}})
                else:
                    must.append({"key": field, "match": {"value": val}})
            elif op == "$ne":
                if val is None:
                    must_not.append({"is_null": {"key": field}})
                else:
                    must_not.append({"key": field, "match": {"value": val}})
            elif op == "$in":
                must.append({"key": field, "match": {"any": val}})
            elif op == "$gt":
                must.append({"key": field, "range": {"gt": val}})
            elif op == "$gte":
                must.append({"key": field, "range": {"gte": val}})
            elif op == "$lt":
                must.append({"key": field, "range": {"lt": val}})
            elif op == "$lte":
                must.append({"key": field, "range": {"lte": val}})
    out: dict[str, Any] = {}
    if must:
        out["must"] = must
    if must_not:
        out["must_not"] = must_not
    return out or None


def translate_mongo_filter(flt: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Translates safe filter dict into Pinecone / Chroma `$eq`/`$ne`/`$in`/`$gt`/`$gte`/`$lt`/`$lte` syntax."""
    if not flt:
        return None
    clauses: list[dict[str, Any]] = []
    for field, ops in flt.items():
        for op, val in ops.items():
            clauses.append({field: {op: val}})
    if len(clauses) == 1:
        return clauses[0]
    return {"$and": clauses}


class EmbeddingClient:
    """OpenAI / Ollama / Gemini-compatible embeddings HTTP client (pure stdlib)."""

    def __init__(self, env: Mapping[str, str], opener: Any = _NO_REDIRECT_OPENER) -> None:
        allow_insecure = env.get("VECTOR_ALLOW_INSECURE", "") == "1"
        raw_url = env.get("VECTOR_EMBED_URL", "")
        self.url = validate_endpoint_url(raw_url, "VECTOR_EMBED_URL", allow_insecure=allow_insecure)
        self.model = env.get("VECTOR_EMBED_MODEL", "").strip()
        if not self.model:
            raise ValueError("VECTOR_EMBED_MODEL is required when using upsertText or searchText")
        self.api_key = env.get("VECTOR_EMBED_API_KEY", "").strip()
        self.timeout = parse_timeout_secs(env.get("VECTOR_TIMEOUT_MS"))
        self._opener = opener

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        if len(texts) > MAX_BATCH_SIZE:
            raise ValueError(f"cannot embed more than {MAX_BATCH_SIZE} texts per call")
        for t in texts:
            if not isinstance(t, str) or len(t) > MAX_TEXT_LEN:
                raise ValueError(f"each text must be a string <= {MAX_TEXT_LEN} characters")
        headers: dict[str, str] = {}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        resp = _http_json(
            self._opener,
            "POST",
            self.url,
            headers=headers,
            body={"model": self.model, "input": texts},
            timeout=self.timeout,
            redact_secrets=(self.api_key,) if self.api_key else (),
        )
        if not isinstance(resp, dict):
            raise RuntimeError("embeddings endpoint returned non-object payload")
        items = resp.get("data")
        if not isinstance(items, list) or len(items) != len(texts):
            raise RuntimeError("embeddings endpoint returned unexpected payload shape")
        by_index: dict[int, list[float]] = {}
        expected_dims: int | None = None
        for item in items:
            if not isinstance(item, dict):
                raise RuntimeError("embeddings endpoint item must be an object")
            idx = item.get("index")
            if isinstance(idx, bool) or not isinstance(idx, int) or not (0 <= idx < len(texts)):
                raise RuntimeError("embeddings endpoint returned invalid index")
            if idx in by_index:
                raise RuntimeError("embeddings endpoint returned duplicate index")
            vec = validate_vector(item.get("embedding"), expected_dims=expected_dims)
            expected_dims = len(vec)
            by_index[idx] = vec
        if len(by_index) != len(texts):
            raise RuntimeError("embeddings endpoint indices do not cover all inputs")
        return [by_index[i] for i in range(len(texts))]


def _chmod_private_sqlite(path: Path) -> None:
    if os.name != "posix":
        return
    for suffix in ("", "-wal", "-shm"):
        target = Path(f"{path}{suffix}")
        try:
            if target.exists() and not target.is_symlink():
                os.chmod(target, 0o600)
        except OSError:
            pass


class LocalVectorBackend:
    """Zero-dependency SQLite-backed vector + BM25 hybrid dev store."""

    def __init__(self, local_dir: str) -> None:
        self.root = _ensure_safe_dir(local_dir)
        self.db_path = _check_safe_child_file(self.root, "vectors.db")
        self.lock = threading.Lock()
        self.con = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.con.execute("PRAGMA busy_timeout=5000")
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA synchronous=FULL")
        self.con.execute("PRAGMA secure_delete=ON")
        _chmod_private_sqlite(self.db_path)
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS collections (
              name TEXT PRIMARY KEY,
              dimensions INTEGER NOT NULL,
              distance TEXT NOT NULL
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS points (
              collection TEXT NOT NULL,
              id TEXT NOT NULL,
              vector_json TEXT NOT NULL,
              text TEXT NOT NULL,
              metadata_json TEXT NOT NULL,
              PRIMARY KEY (collection, id),
              FOREIGN KEY (collection) REFERENCES collections(name) ON DELETE CASCADE
            )
            """
        )
        self.con.execute("PRAGMA foreign_keys=ON")
        self.con.commit()

    def close(self) -> None:
        with self.lock:
            self.con.close()

    def collections(self) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.con.execute(
                """
                SELECT c.name, c.dimensions, c.distance, COUNT(p.id)
                FROM collections c
                LEFT JOIN points p ON p.collection = c.name
                GROUP BY c.name, c.dimensions, c.distance
                ORDER BY c.name
                """
            ).fetchall()
        return [
            {"name": r[0], "dimensions": int(r[1]), "distance": r[2], "count": int(r[3])}
            for r in rows
        ]

    def create_collection(self, name: str, dimensions: int, distance: str) -> dict[str, Any]:
        with self.lock:
            self.con.execute(
                "INSERT INTO collections (name, dimensions, distance) VALUES (?, ?, ?) "
                "ON CONFLICT(name) DO NOTHING",
                (name, dimensions, distance),
            )
            row = self.con.execute(
                "SELECT dimensions, distance FROM collections WHERE name = ?",
                (name,),
            ).fetchone()
            if row is None:
                raise RuntimeError("failed to create collection")
            if int(row[0]) != dimensions or row[1] != distance:
                raise ValueError(
                    f"collection {name!r} already exists with dimensions={row[0]}, distance={row[1]!r}"
                )
            count = self.con.execute(
                "SELECT COUNT(*) FROM points WHERE collection = ?",
                (name,),
            ).fetchone()[0]
            self.con.commit()
        return {"name": name, "dimensions": int(row[0]), "distance": row[1], "count": int(count)}

    def _get_collection(self, name: str) -> tuple[int, str]:
        row = self.con.execute(
            "SELECT dimensions, distance FROM collections WHERE name = ?",
            (name,),
        ).fetchone()
        if row is None:
            raise ValueError(f"collection {name!r} does not exist")
        return int(row[0]), str(row[1])

    def upsert(self, collection: str, points: list[dict[str, Any]]) -> dict[str, Any]:
        with self.lock:
            try:
                dims, _ = self._get_collection(collection)
                rows = []
                for p in points:
                    pid = validate_point_id(p["id"])
                    text = p["text"]
                    if not isinstance(text, str) or len(text) > MAX_TEXT_LEN:
                        raise ValueError(f"point text must be a string <= {MAX_TEXT_LEN} characters")
                    meta = validate_metadata(p["metadata"])
                    vec = validate_vector(p["vector"], expected_dims=dims)
                    rows.append(
                        (
                            collection,
                            pid,
                            json.dumps(vec, separators=(",", ":"), allow_nan=False),
                            text,
                            json.dumps(meta, separators=(",", ":"), sort_keys=True, allow_nan=False),
                        )
                    )
                self.con.executemany(
                    """
                    INSERT INTO points (collection, id, vector_json, text, metadata_json)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(collection, id) DO UPDATE SET
                      vector_json = excluded.vector_json,
                      text = excluded.text,
                      metadata_json = excluded.metadata_json
                    """,
                    rows,
                )
                self.con.commit()
            except Exception:
                try:
                    self.con.rollback()
                except Exception:  # noqa: BLE001
                    pass
                raise
        return {"ok": True, "count": len(rows)}

    def search(
        self,
        collection: str,
        vector: list[float],
        limit: int,
        flt: dict[str, Any] | None,
        query_text: str,
        min_score: float | None,
    ) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        with self.lock:
            dims, distance = self._get_collection(collection)
            q_vec = validate_vector(vector, expected_dims=dims)
            cur = self.con.execute(
                "SELECT id, vector_json, text, metadata_json FROM points WHERE collection = ?",
                (collection,),
            )
            for pid, vec_json, text, meta_json in cur:
                meta = json.loads(meta_json)
                if not match_filter(meta, flt):
                    continue
                sc = score_vector(q_vec, json.loads(vec_json), distance)
                if min_score is not None and sc < min_score:
                    continue
                candidates.append({"id": pid, "score": sc, "text": text, "metadata": meta})
        candidates.sort(key=lambda m: m["score"], reverse=True)
        if query_text.strip():
            pool = candidates[: max(limit * 4, 50)]
            return rrf_fuse(pool, query_text, limit)
        return candidates[:limit]

    def get(self, collection: str, ids: list[str]) -> list[dict[str, Any]]:
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        with self.lock:
            self._get_collection(collection)
            rows = self.con.execute(
                f"SELECT id, vector_json, text, metadata_json FROM points "
                f"WHERE collection = ? AND id IN ({placeholders})",
                [collection, *ids],
            ).fetchall()
        by_id = {
            r[0]: {
                "id": r[0],
                "vector": json.loads(r[1]),
                "text": r[2],
                "metadata": json.loads(r[3]),
            }
            for r in rows
        }
        return [by_id[i] for i in ids if i in by_id]

    def delete_by_ids(self, collection: str, ids: list[str]) -> dict[str, Any]:
        if not ids:
            return {"ok": True, "count": 0}
        placeholders = ",".join("?" for _ in ids)
        with self.lock:
            self._get_collection(collection)
            cur = self.con.execute(
                f"DELETE FROM points WHERE collection = ? AND id IN ({placeholders})",
                [collection, *ids],
            )
            self.con.commit()
            affected = int(cur.rowcount or 0)
        return {"ok": True, "count": affected}

    def delete_by_filter(self, collection: str, flt: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            try:
                self._get_collection(collection)
                cur = self.con.execute(
                    "SELECT id, metadata_json FROM points WHERE collection = ?",
                    (collection,),
                )
                to_delete = [pid for pid, meta_json in cur if match_filter(json.loads(meta_json), flt)]
                for start in range(0, len(to_delete), MAX_SQLITE_DELETE_CHUNK):
                    chunk = to_delete[start : start + MAX_SQLITE_DELETE_CHUNK]
                    placeholders = ",".join("?" for _ in chunk)
                    self.con.execute(
                        f"DELETE FROM points WHERE collection = ? AND id IN ({placeholders})",
                        [collection, *chunk],
                    )
                self.con.commit()
            except Exception:
                try:
                    self.con.rollback()
                except Exception:  # noqa: BLE001
                    pass
                raise
        return {"ok": True, "count": len(to_delete)}


class QdrantBackend:
    """Pure-stdlib Qdrant REST API backend."""

    _DIST_TO_QDRANT = {"cosine": "Cosine", "dot": "Dot", "euclid": "Euclid"}
    _QDRANT_TO_DIST = {"cosine": "cosine", "dot": "dot", "euclid": "euclid"}

    def __init__(self, env: Mapping[str, str], opener: Any = _NO_REDIRECT_OPENER) -> None:
        allow_insecure = env.get("VECTOR_ALLOW_INSECURE", "") == "1"
        self.base_url = validate_endpoint_url(env.get("QDRANT_URL", ""), "QDRANT_URL", allow_insecure=allow_insecure)
        self.api_key = env.get("QDRANT_API_KEY", "").strip()
        self.timeout = parse_timeout_secs(env.get("VECTOR_TIMEOUT_MS"))
        self._opener = opener

    def _headers(self) -> dict[str, str]:
        return {"api-key": self.api_key} if self.api_key else {}

    def _req(self, method: str, path: str, body: Any = None) -> Any:
        return _http_json(
            self._opener,
            method,
            f"{self.base_url}{path}",
            headers=self._headers(),
            body=body,
            timeout=self.timeout,
            redact_secrets=(self.api_key,) if self.api_key else (),
        )

    def collections(self) -> list[dict[str, Any]]:
        data = self._req("GET", "/collections")
        items = (data.get("result") or {}).get("collections") or []
        out: list[dict[str, Any]] = []
        for item in items:
            cname = str(item.get("name", ""))
            if not cname:
                continue
            info = (self._req("GET", f"/collections/{urllib.parse.quote(cname, safe='')}").get("result") or {})
            vectors_cfg = ((info.get("config") or {}).get("params") or {}).get("vectors") or {}
            dims = int(vectors_cfg.get("size", 0)) if isinstance(vectors_cfg, dict) else 0
            dist_raw = str(vectors_cfg.get("distance", "Cosine")).lower() if isinstance(vectors_cfg, dict) else "cosine"
            out.append(
                {
                    "name": cname,
                    "dimensions": dims,
                    "distance": self._QDRANT_TO_DIST.get(dist_raw, dist_raw),
                    "count": int(info.get("points_count") or 0),
                }
            )
        return out

    def create_collection(self, name: str, dimensions: int, distance: str) -> dict[str, Any]:
        try:
            self._req(
                "PUT",
                f"/collections/{urllib.parse.quote(name, safe='')}",
                body={"vectors": {"size": dimensions, "distance": self._DIST_TO_QDRANT[distance]}},
            )
            return {"name": name, "dimensions": dimensions, "distance": distance, "count": 0}
        except RuntimeError as exc:
            if "HTTP 409" not in str(exc) and "already exists" not in str(exc).lower():
                raise
            info = (self._req("GET", f"/collections/{urllib.parse.quote(name, safe='')}").get("result") or {})
            vcfg = ((info.get("config") or {}).get("params") or {}).get("vectors") or {}
            ex_dims = int(vcfg.get("size", 0)) if isinstance(vcfg, dict) else 0
            ex_dist = self._QDRANT_TO_DIST.get(str(vcfg.get("distance", "")).lower(), "")
            if ex_dims and ex_dims != dimensions or (ex_dist and ex_dist != distance):
                raise ValueError(
                    f"collection {name!r} already exists with dimensions={ex_dims}, distance={ex_dist!r}"
                ) from None
            return {"name": name, "dimensions": ex_dims or dimensions, "distance": ex_dist or distance, "count": int(info.get("points_count") or 0)}

    def upsert(self, collection: str, points: list[dict[str, Any]]) -> dict[str, Any]:
        q_points = []
        for p in points:
            payload = dict(p["metadata"])
            payload["_tj_id"] = p["id"]
            payload["_tj_text"] = p["text"]
            q_points.append({"id": _qdrant_point_id(p["id"]), "vector": p["vector"], "payload": payload})
        self._req(
            "PUT",
            f"/collections/{urllib.parse.quote(collection, safe='')}/points?wait=true",
            body={"points": q_points},
        )
        return {"ok": True, "count": len(q_points)}

    def search(
        self,
        collection: str,
        vector: list[float],
        limit: int,
        flt: dict[str, Any] | None,
        query_text: str,
        min_score: float | None,
    ) -> list[dict[str, Any]]:
        body: dict[str, Any] = {
            "vector": vector,
            "limit": min(MAX_LIMIT, max(limit * 4, 50)) if query_text.strip() else limit,
            "with_payload": True,
        }
        qf = translate_qdrant_filter(flt)
        if qf is not None:
            body["filter"] = qf
        if min_score is not None:
            body["score_threshold"] = min_score
        data = self._req("POST", f"/collections/{urllib.parse.quote(collection, safe='')}/points/search", body=body)
        matches: list[dict[str, Any]] = []
        for hit in data.get("result") or []:
            payload = dict(hit.get("payload") or {})
            pid = str(payload.pop("_tj_id", hit.get("id", "")))
            text = str(payload.pop("_tj_text", ""))
            matches.append({"id": pid, "score": float(hit.get("score", 0.0)), "text": text, "metadata": payload})
        if query_text.strip():
            return rrf_fuse(matches, query_text, limit)
        return matches[:limit]

    def get(self, collection: str, ids: list[str]) -> list[dict[str, Any]]:
        if not ids:
            return []
        q_ids = [_qdrant_point_id(i) for i in ids]
        data = self._req(
            "POST",
            f"/collections/{urllib.parse.quote(collection, safe='')}/points",
            body={"ids": q_ids, "with_payload": True, "with_vector": True},
        )
        out: list[dict[str, Any]] = []
        for p in data.get("result") or []:
            payload = dict(p.get("payload") or {})
            pid = str(payload.pop("_tj_id", p.get("id", "")))
            text = str(payload.pop("_tj_text", ""))
            vec = p.get("vector")
            out.append({"id": pid, "vector": vec if isinstance(vec, list) else [], "text": text, "metadata": payload})
        return out

    def delete_by_ids(self, collection: str, ids: list[str]) -> dict[str, Any]:
        if not ids:
            return {"ok": True, "count": 0}
        self._req(
            "POST",
            f"/collections/{urllib.parse.quote(collection, safe='')}/points/delete?wait=true",
            body={"points": [_qdrant_point_id(i) for i in ids]},
        )
        return {"ok": True, "count": len(ids)}

    def delete_by_filter(self, collection: str, flt: dict[str, Any]) -> dict[str, Any]:
        qf = translate_qdrant_filter(flt)
        if not qf:
            raise ValueError("filter must be a non-empty object")
        self._req(
            "POST",
            f"/collections/{urllib.parse.quote(collection, safe='')}/points/delete?wait=true",
            body={"filter": qf},
        )
        return {"ok": True, "count": 0}


class PineconeBackend:
    """Pure-stdlib Pinecone data plane REST API backend (maps collections to namespaces)."""

    def __init__(self, env: Mapping[str, str], opener: Any = _NO_REDIRECT_OPENER) -> None:
        allow_insecure = env.get("VECTOR_ALLOW_INSECURE", "") == "1"
        self.base_url = validate_endpoint_url(
            env.get("PINECONE_HOST", ""), "PINECONE_HOST", allow_insecure=allow_insecure
        )
        self.api_key = env.get("PINECONE_API_KEY", "").strip()
        if not self.api_key:
            raise ValueError("PINECONE_API_KEY is required for pinecone backend")
        self.timeout = parse_timeout_secs(env.get("VECTOR_TIMEOUT_MS"))
        self._opener = opener

    def _req(self, method: str, path: str, body: Any = None) -> Any:
        return _http_json(
            self._opener,
            method,
            f"{self.base_url}{path}",
            headers={"Api-Key": self.api_key},
            body=body,
            timeout=self.timeout,
            redact_secrets=(self.api_key,),
        )

    def collections(self) -> list[dict[str, Any]]:
        data = self._req("POST", "/describe_index_stats", body={})
        dims = int(data.get("dimension") or 0)
        namespaces = data.get("namespaces") or {}
        return [
            {"name": str(ns), "dimensions": dims, "distance": "cosine", "count": int((info or {}).get("vectorCount") or 0)}
            for ns, info in sorted(namespaces.items())
        ]

    def create_collection(self, name: str, dimensions: int, distance: str) -> dict[str, Any]:
        # Pinecone namespaces are created lazily on first upsert.
        return {"name": name, "dimensions": dimensions, "distance": distance, "count": 0}

    def upsert(self, collection: str, points: list[dict[str, Any]]) -> dict[str, Any]:
        vectors = []
        for p in points:
            meta = dict(p["metadata"])
            meta["_tj_text"] = p["text"]
            vectors.append({"id": p["id"], "values": p["vector"], "metadata": meta})
        resp = self._req("POST", "/vectors/upsert", body={"namespace": collection, "vectors": vectors})
        return {"ok": True, "count": int(resp.get("upsertedCount", len(vectors)))}

    def search(
        self,
        collection: str,
        vector: list[float],
        limit: int,
        flt: dict[str, Any] | None,
        query_text: str,
        min_score: float | None,
    ) -> list[dict[str, Any]]:
        body: dict[str, Any] = {
            "namespace": collection,
            "vector": vector,
            "topK": min(MAX_LIMIT, max(limit * 4, 50)) if query_text.strip() else limit,
            "includeMetadata": True,
        }
        mf = translate_mongo_filter(flt)
        if mf is not None:
            body["filter"] = mf
        data = self._req("POST", "/query", body=body)
        matches: list[dict[str, Any]] = []
        for hit in data.get("matches") or []:
            score = float(hit.get("score", 0.0))
            if min_score is not None and score < min_score:
                continue
            meta = dict(hit.get("metadata") or {})
            text = str(meta.pop("_tj_text", ""))
            matches.append({"id": str(hit.get("id", "")), "score": score, "text": text, "metadata": meta})
        if query_text.strip():
            return rrf_fuse(matches, query_text, limit)
        return matches[:limit]

    def get(self, collection: str, ids: list[str]) -> list[dict[str, Any]]:
        if not ids:
            return []
        out: list[dict[str, Any]] = []
        # Chunk GET /vectors/fetch by encoded query-string byte budget (<= 4096 bytes) for proxy safety.
        max_qs_bytes = 4096
        base_qs = urllib.parse.urlencode([("namespace", collection)])
        chunk: list[str] = []
        chunk_bytes = len(base_qs)
        chunks: list[list[str]] = []
        for pid in ids:
            part_bytes = 1 + len(urllib.parse.urlencode([("ids", pid)]))
            if chunk and chunk_bytes + part_bytes > max_qs_bytes:
                chunks.append(chunk)
                chunk = []
                chunk_bytes = len(base_qs)
            chunk.append(pid)
            chunk_bytes += part_bytes
        if chunk:
            chunks.append(chunk)
        for batch in chunks:
            qs = urllib.parse.urlencode([("namespace", collection), *[("ids", i) for i in batch]])
            data = self._req("GET", f"/vectors/fetch?{qs}")
            vectors = data.get("vectors") or {}
            for pid in batch:
                item = vectors.get(pid)
                if not item:
                    continue
                meta = dict(item.get("metadata") or {})
                text = str(meta.pop("_tj_text", ""))
                out.append({"id": pid, "vector": list(item.get("values") or []), "text": text, "metadata": meta})
        return out

    def delete_by_ids(self, collection: str, ids: list[str]) -> dict[str, Any]:
        if not ids:
            return {"ok": True, "count": 0}
        self._req("POST", "/vectors/delete", body={"namespace": collection, "ids": ids})
        return {"ok": True, "count": len(ids)}

    def delete_by_filter(self, collection: str, flt: dict[str, Any]) -> dict[str, Any]:
        mf = translate_mongo_filter(flt)
        if not mf:
            raise ValueError("filter must be a non-empty object")
        self._req("POST", "/vectors/delete", body={"namespace": collection, "filter": mf})
        return {"ok": True, "count": 0}


class ChromaBackend:
    """Pure-stdlib Chroma v2 REST API backend."""

    _DIST_SPACE = {"cosine": "cosine", "dot": "ip", "euclid": "l2"}

    def __init__(self, env: Mapping[str, str], opener: Any = _NO_REDIRECT_OPENER) -> None:
        allow_insecure = env.get("VECTOR_ALLOW_INSECURE", "") == "1"
        self.base_url = validate_endpoint_url(env.get("CHROMA_URL", ""), "CHROMA_URL", allow_insecure=allow_insecure)
        self.api_key = env.get("CHROMA_API_KEY", "").strip()
        self.tenant = validate_collection(env.get("CHROMA_TENANT", "default_tenant").strip() or "default_tenant")
        self.database = validate_collection(env.get("CHROMA_DATABASE", "default_database").strip() or "default_database")
        self.timeout = parse_timeout_secs(env.get("VECTOR_TIMEOUT_MS"))
        self._opener = opener
        self._space_cache: dict[str, str] = {}
        self._prefix = (
            f"/api/v2/tenants/{urllib.parse.quote(self.tenant, safe='')}"
            f"/databases/{urllib.parse.quote(self.database, safe='')}/collections"
        )

    def _headers(self) -> dict[str, str]:
        return {"X-Chroma-Token": self.api_key} if self.api_key else {}

    def _req(self, method: str, path: str, body: Any = None) -> Any:
        return _http_json(
            self._opener,
            method,
            f"{self.base_url}{path}",
            headers=self._headers(),
            body=body,
            timeout=self.timeout,
            redact_secrets=(self.api_key,) if self.api_key else (),
        )

    def _resolve_info(self, name: str) -> tuple[str, str]:
        info = self._req("GET", f"{self._prefix}/{urllib.parse.quote(name, safe='')}")
        cid = info.get("id")
        if not cid:
            raise ValueError(f"collection {name!r} not found in Chroma")
        meta = info.get("metadata") or {}
        space = str(meta.get("hnsw:space") or self._space_cache.get(name, "cosine")).lower()
        self._space_cache[name] = space
        return str(cid), space

    def _resolve_id(self, name: str) -> str:
        cid, _ = self._resolve_info(name)
        return cid

    def collections(self) -> list[dict[str, Any]]:
        data = self._req("GET", self._prefix)
        items = data if isinstance(data, list) else []
        out: list[dict[str, Any]] = []
        for item in items:
            meta = item.get("metadata") or {}
            space = str(meta.get("hnsw:space", "cosine")).lower()
            dist = "dot" if space == "ip" else ("euclid" if space == "l2" else "cosine")
            out.append({"name": str(item.get("name", "")), "dimensions": 0, "distance": dist, "count": 0})
        return out

    def create_collection(self, name: str, dimensions: int, distance: str) -> dict[str, Any]:
        self._req(
            "POST",
            self._prefix,
            body={"name": name, "get_or_create": True, "metadata": {"hnsw:space": self._DIST_SPACE[distance]}},
        )
        return {"name": name, "dimensions": dimensions, "distance": distance, "count": 0}

    def upsert(self, collection: str, points: list[dict[str, Any]]) -> dict[str, Any]:
        cid = self._resolve_id(collection)
        self._req(
            "POST",
            f"{self._prefix}/{urllib.parse.quote(cid, safe='')}/upsert",
            body={
                "ids": [p["id"] for p in points],
                "embeddings": [p["vector"] for p in points],
                "documents": [p["text"] for p in points],
                "metadatas": [p["metadata"] or {"_tj": 1} for p in points],
            },
        )
        return {"ok": True, "count": len(points)}

    def search(
        self,
        collection: str,
        vector: list[float],
        limit: int,
        flt: dict[str, Any] | None,
        query_text: str,
        min_score: float | None,
    ) -> list[dict[str, Any]]:
        cid, space = self._resolve_info(collection)
        body: dict[str, Any] = {
            "query_embeddings": [vector],
            "n_results": min(MAX_LIMIT, max(limit * 4, 50)) if query_text.strip() else limit,
            "include": ["documents", "metadatas", "distances"],
        }
        mf = translate_mongo_filter(flt)
        if mf is not None:
            body["where"] = mf
        data = self._req("POST", f"{self._prefix}/{urllib.parse.quote(cid, safe='')}/query", body=body)
        ids = (data.get("ids") or [[]])[0]
        docs = (data.get("documents") or [[]])[0]
        metas = (data.get("metadatas") or [[]])[0]
        dists = (data.get("distances") or [[]])[0]
        matches: list[dict[str, Any]] = []
        for i, pid in enumerate(ids):
            dist = float(dists[i]) if i < len(dists) and dists[i] is not None else 0.0
            if space == "l2":
                score = 1.0 / (1.0 + math.sqrt(max(0.0, dist)))
            else:
                score = 1.0 - dist
            if min_score is not None and score < min_score:
                continue
            meta = dict(metas[i] or {}) if i < len(metas) else {}
            meta.pop("_tj", None)
            text = str(docs[i] or "") if i < len(docs) else ""
            matches.append({"id": str(pid), "score": score, "text": text, "metadata": meta})
        if query_text.strip():
            return rrf_fuse(matches, query_text, limit)
        return matches[:limit]

    def get(self, collection: str, ids: list[str]) -> list[dict[str, Any]]:
        if not ids:
            return []
        cid = self._resolve_id(collection)
        data = self._req(
            "POST",
            f"{self._prefix}/{urllib.parse.quote(cid, safe='')}/get",
            body={"ids": ids, "include": ["documents", "metadatas", "embeddings"]},
        )
        r_ids = data.get("ids") or []
        docs = data.get("documents") or []
        metas = data.get("metadatas") or []
        embs = data.get("embeddings") or []
        out: list[dict[str, Any]] = []
        for i, pid in enumerate(r_ids):
            meta = dict(metas[i] or {}) if i < len(metas) else {}
            meta.pop("_tj", None)
            out.append(
                {
                    "id": str(pid),
                    "vector": list(embs[i] or []) if i < len(embs) else [],
                    "text": str(docs[i] or "") if i < len(docs) else "",
                    "metadata": meta,
                }
            )
        return out

    def delete_by_ids(self, collection: str, ids: list[str]) -> dict[str, Any]:
        if not ids:
            return {"ok": True, "count": 0}
        cid = self._resolve_id(collection)
        self._req("POST", f"{self._prefix}/{urllib.parse.quote(cid, safe='')}/delete", body={"ids": ids})
        return {"ok": True, "count": len(ids)}

    def delete_by_filter(self, collection: str, flt: dict[str, Any]) -> dict[str, Any]:
        mf = translate_mongo_filter(flt)
        if not mf:
            raise ValueError("filter must be a non-empty object")
        cid = self._resolve_id(collection)
        self._req("POST", f"{self._prefix}/{urllib.parse.quote(cid, safe='')}/delete", body={"where": mf})
        return {"ok": True, "count": 0}


def build_backend(env: Mapping[str, str], opener: Any = _NO_REDIRECT_OPENER) -> Any:
    chosen = env.get("VECTOR_BACKEND", "").strip().lower()
    if not chosen:
        if env.get("VECTOR_LOCAL_DIR", "").strip():
            chosen = "local"
        elif env.get("QDRANT_URL", "").strip():
            chosen = "qdrant"
        elif env.get("PINECONE_HOST", "").strip():
            chosen = "pinecone"
        elif env.get("CHROMA_URL", "").strip():
            chosen = "chroma"
        else:
            raise ValueError(
                "configure VECTOR_BACKEND (local|qdrant|pinecone|chroma) or one of "
                "VECTOR_LOCAL_DIR, QDRANT_URL, PINECONE_HOST, CHROMA_URL"
            )
    if chosen == "local":
        return LocalVectorBackend(env.get("VECTOR_LOCAL_DIR", ""))
    if chosen == "qdrant":
        return QdrantBackend(env, opener=opener)
    if chosen == "pinecone":
        return PineconeBackend(env, opener=opener)
    if chosen == "chroma":
        return ChromaBackend(env, opener=opener)
    raise ValueError(f"unsupported VECTOR_BACKEND: {chosen!r}")


def tool_definitions() -> list[dict[str, Any]]:
    return [
        {
            "name": "collections",
            "description": "List vector collections or namespaces.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "createCollection",
            "description": "Create a vector collection (requires VECTOR_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "dimensions": {"type": "integer"},
                    "distance": {"type": "string"},
                },
                "required": ["name", "dimensions"],
            },
        },
        {
            "name": "upsert",
            "description": "Upsert vectors with optional text and metadata (requires VECTOR_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "collection": {"type": "string"},
                    "points": {"type": "array"},
                },
                "required": ["collection", "points"],
            },
        },
        {
            "name": "search",
            "description": "Search by vector similarity with optional metadata filter and hybrid queryText.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "collection": {"type": "string"},
                    "vector": {"type": "array"},
                    "limit": {"type": "integer"},
                    "filter": {"type": ["object", "null"]},
                    "queryText": {"type": "string"},
                    "minScore": {"type": "number"},
                },
                "required": ["collection", "vector"],
            },
        },
        {
            "name": "get",
            "description": "Fetch stored points by ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "collection": {"type": "string"},
                    "ids": {"type": "array"},
                },
                "required": ["collection", "ids"],
            },
        },
        {
            "name": "deleteByIds",
            "description": "Delete points by ID (requires VECTOR_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "collection": {"type": "string"},
                    "ids": {"type": "array"},
                },
                "required": ["collection", "ids"],
            },
        },
        {
            "name": "deleteByFilter",
            "description": "Delete points matching a non-empty metadata filter (requires VECTOR_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "collection": {"type": "string"},
                    "filter": {"type": "object"},
                },
                "required": ["collection", "filter"],
            },
        },
        {
            "name": "upsertText",
            "description": "Embed text documents via VECTOR_EMBED_URL and upsert (requires VECTOR_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "collection": {"type": "string"},
                    "docs": {"type": "array"},
                },
                "required": ["collection", "docs"],
            },
        },
        {
            "name": "searchText",
            "description": "Embed a query via VECTOR_EMBED_URL and run vector or hybrid search.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "collection": {"type": "string"},
                    "query": {"type": "string"},
                    "limit": {"type": "integer"},
                    "filter": {"type": ["object", "null"]},
                    "hybrid": {"type": "boolean"},
                    "minScore": {"type": "number"},
                },
                "required": ["collection", "query"],
            },
        },
    ]


class VectorMcpServer:
    def __init__(
        self,
        env: Mapping[str, str] | None = None,
        *,
        backend: Any = None,
        embedder: Any = None,
        opener: Any = _NO_REDIRECT_OPENER,
    ) -> None:
        self.env = dict(os.environ if env is None else env)
        self.allow_write = self.env.get("VECTOR_ALLOW_WRITE", "") == "1"
        self._backend = backend
        self._embedder = embedder
        self._opener = opener

    def _get_backend(self) -> Any:
        if self._backend is None:
            self._backend = build_backend(self.env, opener=self._opener)
        return self._backend

    def _get_embedder(self) -> Any:
        if self._embedder is None:
            self._embedder = EmbeddingClient(self.env, opener=self._opener)
        return self._embedder

    def _require_write(self, tool: str) -> None:
        if not self.allow_write:
            raise ValueError(f"{tool} is disabled by default; set VECTOR_ALLOW_WRITE=1 to enable writes")

    def call_tool(self, name: str, raw_args: Any) -> Any:
        args = raw_args if isinstance(raw_args, dict) else {}
        if name == "collections":
            return self._get_backend().collections()

        if name == "createCollection":
            self._require_write(name)
            cname = validate_collection(args.get("name"))
            dims = validate_dimensions(args.get("dimensions"))
            distance = validate_distance(args.get("distance", "cosine"))
            return self._get_backend().create_collection(cname, dims, distance)

        if name == "upsert":
            self._require_write(name)
            cname = validate_collection(args.get("collection"))
            raw_points = args.get("points")
            if not isinstance(raw_points, list) or not raw_points:
                raise ValueError("points must be a non-empty array")
            if len(raw_points) > MAX_BATCH_SIZE:
                raise ValueError(f"points batch exceeds max size ({MAX_BATCH_SIZE})")
            cleaned = []
            for item in raw_points:
                if not isinstance(item, dict):
                    raise ValueError("each point must be an object")
                text = item.get("text", "")
                if not isinstance(text, str) or len(text) > MAX_TEXT_LEN:
                    raise ValueError(f"point text must be a string <= {MAX_TEXT_LEN} characters")
                cleaned.append(
                    {
                        "id": validate_point_id(item.get("id")),
                        "vector": validate_vector(item.get("vector")),
                        "text": text,
                        "metadata": validate_metadata(item.get("metadata")),
                    }
                )
            return self._get_backend().upsert(cname, cleaned)

        if name == "search":
            cname = validate_collection(args.get("collection"))
            vec = validate_vector(args.get("vector"))
            limit = validate_limit(args.get("limit", 10))
            flt = validate_filter(args.get("filter"))
            qtext = args.get("queryText", "")
            if not isinstance(qtext, str) or len(qtext) > MAX_TEXT_LEN:
                raise ValueError("queryText must be a string")
            min_score = validate_min_score(args.get("minScore", -1))
            return self._get_backend().search(cname, vec, limit, flt, qtext, min_score)

        if name == "get":
            cname = validate_collection(args.get("collection"))
            raw_ids = args.get("ids")
            if not isinstance(raw_ids, list) or len(raw_ids) > MAX_BATCH_SIZE:
                raise ValueError(f"ids must be an array of at most {MAX_BATCH_SIZE} strings")
            ids = [validate_point_id(i) for i in raw_ids]
            return self._get_backend().get(cname, ids)

        if name == "deleteByIds":
            self._require_write(name)
            cname = validate_collection(args.get("collection"))
            raw_ids = args.get("ids")
            if not isinstance(raw_ids, list) or not raw_ids or len(raw_ids) > MAX_BATCH_SIZE:
                raise ValueError(f"ids must be a non-empty array of at most {MAX_BATCH_SIZE} strings")
            ids = [validate_point_id(i) for i in raw_ids]
            return self._get_backend().delete_by_ids(cname, ids)

        if name == "deleteByFilter":
            self._require_write(name)
            cname = validate_collection(args.get("collection"))
            flt = validate_filter(args.get("filter"), require_non_empty=True)
            assert flt is not None
            return self._get_backend().delete_by_filter(cname, flt)

        if name == "upsertText":
            self._require_write(name)
            cname = validate_collection(args.get("collection"))
            raw_docs = args.get("docs")
            if not isinstance(raw_docs, list) or not raw_docs:
                raise ValueError("docs must be a non-empty array")
            if len(raw_docs) > MAX_BATCH_SIZE:
                raise ValueError(f"docs batch exceeds max size ({MAX_BATCH_SIZE})")
            ids: list[str] = []
            texts: list[str] = []
            metas: list[dict[str, Any]] = []
            for doc in raw_docs:
                if not isinstance(doc, dict):
                    raise ValueError("each doc must be an object")
                t = doc.get("text")
                if not isinstance(t, str) or not t.strip() or len(t) > MAX_TEXT_LEN:
                    raise ValueError(f"doc text must be a non-empty string <= {MAX_TEXT_LEN} characters")
                ids.append(validate_point_id(doc.get("id")))
                texts.append(t)
                metas.append(validate_metadata(doc.get("metadata")))
            vectors = self._get_embedder().embed(texts)
            points = [
                {"id": pid, "vector": vec, "text": txt, "metadata": meta}
                for pid, vec, txt, meta in zip(ids, vectors, texts, metas)
            ]
            return self._get_backend().upsert(cname, points)

        if name == "searchText":
            cname = validate_collection(args.get("collection"))
            query = args.get("query")
            if not isinstance(query, str) or not query.strip() or len(query) > MAX_TEXT_LEN:
                raise ValueError("query must be a non-empty string")
            limit = validate_limit(args.get("limit", 10))
            flt = validate_filter(args.get("filter"))
            hybrid = args.get("hybrid", True)
            if not isinstance(hybrid, bool):
                raise ValueError("hybrid must be a boolean")
            min_score = validate_min_score(args.get("minScore", -1))
            vec = self._get_embedder().embed([query])[0]
            return self._get_backend().search(cname, vec, limit, flt, query if hybrid else "", min_score)

        raise ValueError(f"the vector plugin has no tool {name!r}")

    def handle_message(self, msg: Mapping[str, Any]) -> dict[str, Any] | None:
        if "id" not in msg or msg["id"] is None:
            return None
        req_id = msg["id"]
        method = msg.get("method", "")
        raw_params = msg.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}

        if method == "initialize":
            proto = params.get("protocolVersion") or "2025-06-18"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "tinyjump-vector", "version": "1.0.2"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tool_definitions()}}

        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments")
            try:
                value = self.call_tool(tool_name, tool_args)
            except Exception as exc:  # noqa: BLE001 - report tool failures cleanly over MCP
                secrets = tuple(
                    s
                    for k in ("QDRANT_API_KEY", "PINECONE_API_KEY", "CHROMA_API_KEY", "VECTOR_EMBED_API_KEY")
                    for s in (self.env.get(k, ""), self.env.get(k, "").strip())
                    if s
                )
                err_msg = _redact_text(str(exc), secrets)[:400]
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": err_msg}],
                        "isError": True,
                    },
                }
            text = json.dumps(value, separators=(",", ":"))
            result: dict[str, Any] = {"content": [{"type": "text", "text": text}]}
            if isinstance(value, dict):
                result["structuredContent"] = value
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"method not found: {method}"},
        }


def main() -> int:
    server = VectorMcpServer()
    try:
        while True:
            raw_line = sys.stdin.readline(MAX_RESPONSE_BYTES + 1)
            if not raw_line:
                break
            if len(raw_line) > MAX_RESPONSE_BYTES and not raw_line.endswith("\n"):
                while True:
                    chunk = sys.stdin.readline(MAX_RESPONSE_BYTES)
                    if not chunk or chunk.endswith("\n"):
                        break
                continue
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line, parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError, RecursionError):
                continue
            if not isinstance(msg, dict):
                continue
            response = server.handle_message(msg)
            if response is not None:
                sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
                sys.stdout.flush()
    finally:
        close = getattr(server._backend, "close", None)
        if callable(close):
            close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
