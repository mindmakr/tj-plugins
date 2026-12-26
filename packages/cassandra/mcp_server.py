#!/usr/bin/env python3
"""Stdio MCP server for the tinyjump `tj:cassandra` plugin.

Dual backend:
1. Native CQL (`cassandra-driver` / `scylla-driver`) for Apache Cassandra, ScyllaDB,
   and DataStax Astra DB Secure Connect Bundles.
2. Pure-stdlib HTTPS Data API for DataStax Astra DB (free & paid) collections.

Enforces fail-closed read-only, TLS, redirect-refusal, placeholder-count, and
`ALLOW FILTERING` guards. Pure unit tests run with zero external dependencies.
"""

from __future__ import annotations

import base64
import datetime as dt
import decimal
import ipaddress
import json
import math
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import OrderedDict
from typing import Any, Mapping

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,47}\Z")

VALID_CONSISTENCY = frozenset(
    {
        "LOCAL_ONE",
        "LOCAL_QUORUM",
        "QUORUM",
        "ONE",
        "TWO",
        "THREE",
        "ALL",
        "LOCAL_SERIAL",
        "SERIAL",
        "EACH_QUORUM",
    }
)

VALID_BATCH_TYPES = frozenset({"logged", "unlogged", "counter"})

FORBIDDEN_READ_TOKENS = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "BATCH",
        "APPLY",
        "CREATE",
        "DROP",
        "ALTER",
        "TRUNCATE",
        "GRANT",
        "REVOKE",
        "USE",
    }
)

FORBIDDEN_SHELL_STARTERS = frozenset(
    {
        "COPY",
        "CAPTURE",
        "SOURCE",
        "CONSISTENCY",
        "TRACING",
        "EXPAND",
        "PAGING",
        "LIST",
        "DESCRIBE",
        "DESC",
    }
)

FORBIDDEN_DELETE_OPS = frozenset({"$ne", "$or", "$nor", "$not", "$exists", "$nin"})

DDL_TOKENS = frozenset({"CREATE", "ALTER", "DROP", "TRUNCATE", "GRANT", "REVOKE", "USE"})
DML_STARTERS = frozenset({"INSERT", "UPDATE", "DELETE"})

DEFAULT_MAX_ROWS = 1000
MAX_ROWS_CEILING = 10000
DEFAULT_TIMEOUT_MS = 15000
MAX_TIMEOUT_MS = 120000
MAX_BATCH_SIZE = 50
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_ASTRA_LIMIT = 1000
MAX_VECTOR_DIMS = 8192
MAX_JSON_BYTES = 64 * 1024
MAX_PREPARED_CACHE = 128
MAX_DELETE_PAGES = 500
MAX_FIND_PAGES = 100


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


def _redact_text(text: str, secrets: tuple[str, ...]) -> str:
    out = text
    for secret in secrets:
        if secret:
            out = out.replace(secret, "[REDACTED]")
    return out


def is_duplicate_error(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return "already exists" in msg or "duplicate" in msg or "document_already_exists" in msg


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses all HTTP 3xx redirects so Astra tokens cannot leak or downgrade."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise RuntimeError(f"HTTP redirect ({code}) refused for cassandra/astra request")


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


def validate_ident(name: Any, label: str = "identifier") -> str:
    if not isinstance(name, str) or not IDENT_RE.match(name):
        raise ValueError(f"invalid {label}: {name!r}")
    return name


def validate_consistency(raw: Any) -> str | None:
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str):
        raise ValueError("consistency must be a string")
    c = raw.strip().upper()
    if c not in VALID_CONSISTENCY:
        raise ValueError(f"invalid consistency level {raw!r}; allowed: {sorted(VALID_CONSISTENCY)}")
    return c


def parse_max_rows(raw: str | None) -> int:
    if not raw or not raw.strip():
        return DEFAULT_MAX_ROWS
    n = int(raw.strip())
    return max(1, min(n, MAX_ROWS_CEILING))


def parse_timeout_ms(raw: str | None) -> int:
    if not raw or not raw.strip():
        return DEFAULT_TIMEOUT_MS
    n = int(raw.strip())
    return max(500, min(n, MAX_TIMEOUT_MS))


def scan_cql(cql: str) -> tuple[str, list[str], int, bool]:
    """CQL-aware lexer supporting:
    - `'...'` strings with `''` escaping
    - `$$...$$` CQL dollar-quoted strings
    - `"..."` double-quoted identifiers with `""` escaping
    - `--` and `//` line comments terminated by `\n` or `\r`
    - `/* ... */` block comments

    Returns `(cleaned_sql_without_trailing_semi, uppercase_tokens, placeholder_count, has_multi_statement)`.
    """
    if not isinstance(cql, str):
        raise ValueError("cql must be a string")
    if "\x00" in cql:
        raise ValueError("cql must not contain NUL bytes")
    n = len(cql)
    i = 0
    tokens: list[str] = []
    placeholders = 0
    seen_semi = False
    semi_pos: int | None = None
    has_multi = False
    seen_token_in_stmt = False

    while i < n:
        ch = cql[i]
        # Whitespace
        if ch.isspace():
            i += 1
            continue
        # Line comment: -- or // (both LF and CR terminate)
        if (ch == "-" and i + 1 < n and cql[i + 1] == "-") or (ch == "/" and i + 1 < n and cql[i + 1] == "/"):
            i += 2
            while i < n and cql[i] not in ("\n", "\r"):
                i += 1
            continue
        # Block comment: /* ... */
        if ch == "/" and i + 1 < n and cql[i + 1] == "*":
            end = cql.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated block comment in CQL")
            i = end + 2
            continue
        # Single-quoted string ('...')
        if ch == "'":
            if seen_semi:
                has_multi = True
            seen_token_in_stmt = True
            i += 1
            closed = False
            while i < n:
                if cql[i] == "'":
                    if i + 1 < n and cql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise ValueError("unterminated single-quoted string in CQL")
            continue
        # Dollar-quoted string ($$...$$)
        if ch == "$" and i + 1 < n and cql[i + 1] == "$":
            if seen_semi:
                has_multi = True
            seen_token_in_stmt = True
            end = cql.find("$$", i + 2)
            if end == -1:
                raise ValueError("unterminated $$ string literal in CQL")
            i = end + 2
            continue
        # Double-quoted identifier ("...")
        if ch == '"':
            if seen_semi:
                has_multi = True
            seen_token_in_stmt = True
            i += 1
            closed = False
            while i < n:
                if cql[i] == '"':
                    if i + 1 < n and cql[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise ValueError("unterminated quoted identifier in CQL")
            continue
        # Semicolon
        if ch == ";":
            if seen_semi:
                has_multi = True
            elif not seen_token_in_stmt:
                raise ValueError("empty CQL statement")
            else:
                semi_pos = i
            seen_semi = True
            i += 1
            continue
        # Positional placeholder
        if ch == "?":
            if seen_semi:
                has_multi = True
            seen_token_in_stmt = True
            placeholders += 1
            i += 1
            continue
        # Word / keyword / identifier
        if ch.isalpha() or ch == "_":
            if seen_semi:
                has_multi = True
            seen_token_in_stmt = True
            start = i
            i += 1
            while i < n and (cql[i].isalnum() or cql[i] == "_"):
                i += 1
            tokens.append(cql[start:i].upper())
            continue
        # Any other punctuation / digit
        if seen_semi:
            has_multi = True
        seen_token_in_stmt = True
        i += 1

    if not tokens:
        raise ValueError("empty CQL statement")
    cleaned = cql[:semi_pos].strip() if (semi_pos is not None and not has_multi) else cql.strip()
    return cleaned, tokens, placeholders, has_multi


def _has_allow_filtering(tokens: list[str]) -> bool:
    for idx in range(len(tokens) - 1):
        if tokens[idx] == "ALLOW" and tokens[idx + 1] == "FILTERING":
            return True
    return False


def validate_read_only_cql(cql: str, params: Any = None, *, allow_filtering: bool = False) -> tuple[str, list[Any]]:
    cleaned, tokens, placeholders, has_multi = scan_cql(cql)
    if has_multi:
        raise ValueError("multiple CQL statements are not allowed")
    if tokens[0] in FORBIDDEN_SHELL_STARTERS:
        raise ValueError(f"forbidden CQL shell command {tokens[0]!r}")
    if tokens[0] != "SELECT":
        raise ValueError("query/queryObjects only permits SELECT statements")
    for tok in tokens:
        if tok in FORBIDDEN_READ_TOKENS:
            raise ValueError(f"forbidden CQL keyword {tok!r} in read-only query")
    if not allow_filtering and _has_allow_filtering(tokens):
        raise ValueError("ALLOW FILTERING is blocked by default; set CASSANDRA_ALLOW_FILTERING=1 to allow")
    bound = list(params) if isinstance(params, list) else ([] if params is None else None)
    if bound is None:
        raise ValueError("params must be an array")
    if len(bound) != placeholders:
        raise ValueError(f"CQL placeholder mismatch: found {placeholders} '?', got {len(bound)} params (use '?' not ':name')")
    return cleaned, bound


def validate_write_cql(
    cql: str,
    params: Any = None,
    *,
    allow_write: bool = False,
    allow_ddl: bool = False,
    dml_only: bool = False,
) -> tuple[str, list[Any]]:
    if not allow_write:
        raise ValueError("writes are disabled by default; set CASSANDRA_ALLOW_WRITE=1 to enable")
    cleaned, tokens, placeholders, has_multi = scan_cql(cql)
    if has_multi:
        raise ValueError("multiple CQL statements are not allowed")
    if tokens[0] in FORBIDDEN_SHELL_STARTERS:
        raise ValueError(f"forbidden CQL shell command {tokens[0]!r}")
    if dml_only:
        if tokens[0] not in DML_STARTERS:
            raise ValueError("batch statements must be INSERT, UPDATE, or DELETE")
        if any(t in DDL_TOKENS or t in ("BATCH", "APPLY") for t in tokens):
            raise ValueError("batch statements may only contain plain DML")
    elif tokens[0] in DDL_TOKENS:
        if not allow_ddl:
            raise ValueError("DDL/admin statements are blocked by default; set CASSANDRA_ALLOW_DDL=1 to allow")
    elif tokens[0] in ("BEGIN", "BATCH"):
        raise ValueError("use the batch() tool instead of raw BEGIN BATCH statements")
    elif tokens[0] not in DML_STARTERS:
        raise ValueError(f"unsupported write statement starter: {tokens[0]!r}")
    bound = list(params) if isinstance(params, list) else ([] if params is None else None)
    if bound is None:
        raise ValueError("params must be an array")
    if len(bound) != placeholders:
        raise ValueError(f"CQL placeholder mismatch: found {placeholders} '?', got {len(bound)} params (use '?' not ':name')")
    return cleaned, bound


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
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise ValueError(f"{label} must not embed credentials in URL")
    if parsed.scheme == "http" and not is_loopback_host(parsed.hostname) and not allow_insecure:
        raise ValueError(f"non-loopback {label} requires https:// (or set CASSANDRA_ALLOW_INSECURE=1)")
    return cleaned


def validate_vector(vec: Any) -> list[float]:
    if vec is None or vec == []:
        return []
    if not isinstance(vec, list):
        raise ValueError("vector must be an array of finite numbers")
    if len(vec) > MAX_VECTOR_DIMS:
        raise ValueError(f"vector exceeds max dimensions ({MAX_VECTOR_DIMS})")
    out: list[float] = []
    for item in vec:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise ValueError("vector elements must be finite numbers")
        f = float(item)
        if not math.isfinite(f):
            raise ValueError("vector elements must be finite numbers")
        out.append(f)
    return out


def _check_no_broad_delete_ops(obj: Any) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in FORBIDDEN_DELETE_OPS:
                raise ValueError(f"operator {k!r} is not allowed in astraDelete filter")
            if k == "$and" and (not isinstance(v, list) or not v):
                raise ValueError("$and in astraDelete filter must be a non-empty array")
            if k == "$in" and (not isinstance(v, list) or not v):
                raise ValueError("$in in astraDelete filter must be a non-empty array")
            _check_no_broad_delete_ops(v)
    elif isinstance(obj, list):
        for item in obj:
            _check_no_broad_delete_ops(item)


def _has_concrete_equality(flt: Mapping[str, Any]) -> bool:
    for k, v in flt.items():
        if k.startswith("$"):
            continue
        if v is not None and isinstance(v, (str, int, float, bool)):
            return True
        if isinstance(v, dict) and "$eq" in v and v["$eq"] is not None and isinstance(v["$eq"], (str, int, float, bool)):
            return True
    return False


def validate_astra_filter(flt: Any, *, require_non_empty: bool = False) -> dict[str, Any]:
    if flt is None or flt == {}:
        if require_non_empty:
            raise ValueError("filter must be a non-empty object with a concrete equality predicate for astraDelete")
        return {}
    if not isinstance(flt, dict):
        raise ValueError("filter must be a JSON object")
    _check_json_depth(flt, 0)
    if len(json.dumps(flt, separators=(",", ":"), allow_nan=False).encode("utf-8")) > MAX_JSON_BYTES:
        raise ValueError(f"filter exceeds max size ({MAX_JSON_BYTES} bytes)")
    if require_non_empty:
        _check_no_broad_delete_ops(flt)
        if not _has_concrete_equality(flt):
            raise ValueError(
                "astraDelete filter must include at least one concrete positive equality predicate (e.g. {'_id': 'x'})"
            )
    return dict(flt)


def _check_json_depth(val: Any, depth: int) -> None:
    if depth > 8:
        raise ValueError("filter/document nesting exceeds max depth (8)")
    if val is None or isinstance(val, (bool, str)):
        return
    if isinstance(val, (int, float)):
        if isinstance(val, float) and not math.isfinite(val):
            raise ValueError("numbers must be finite")
        return
    if isinstance(val, list):
        for item in val:
            _check_json_depth(item, depth + 1)
        return
    if isinstance(val, dict):
        for k, v in val.items():
            if not isinstance(k, str) or any(ord(c) < 32 or ord(c) == 127 for c in k):
                raise ValueError(f"invalid object key: {k!r}")
            _check_json_depth(v, depth + 1)
        return
    raise ValueError(f"unsupported JSON value type: {type(val).__name__}")


def json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, decimal.Decimal):
        return str(value)
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, (list, tuple, set, frozenset)):
        return [json_safe(v) for v in value]
    if isinstance(value, Mapping):
        return {str(k): json_safe(v) for k, v in value.items()}
    return str(value)


def build_tls_options(env: Mapping[str, str], hosts: list[str]) -> dict[str, Any]:
    """Validates TLS requirements for native CQL contact points and returns cluster kwargs."""
    allow_insecure = env.get("CASSANDRA_ALLOW_INSECURE", "") == "1"
    bundle = env.get("CASSANDRA_SECURE_CONNECT_BUNDLE", "").strip()
    ca_cert = env.get("CASSANDRA_CA_CERT", "").strip()

    if bundle:
        if not os.path.isfile(bundle):
            raise ValueError("CASSANDRA_SECURE_CONNECT_BUNDLE file does not exist")
        return {"cloud": {"secure_connect_bundle": bundle}}

    all_loopback = all(is_loopback_host(h) for h in hosts)
    kwargs: dict[str, Any] = {"contact_points": hosts}
    if ca_cert:
        ctx = ssl.create_default_context(cafile=ca_cert)
        kwargs["ssl_context"] = ctx
    elif not all_loopback:
        if not allow_insecure:
            # Fail closed: require TLS for remote clusters by default.
            kwargs["ssl_context"] = ssl.create_default_context()
    return kwargs


def connect_cassandra(env: Mapping[str, str]) -> Any:
    """Connects to Apache Cassandra / ScyllaDB / Astra CQL using `cassandra-driver`."""
    raw_hosts = env.get("CASSANDRA_CONTACT_POINTS", "").strip()
    bundle = env.get("CASSANDRA_SECURE_CONNECT_BUNDLE", "").strip()
    hosts = [h.strip() for h in raw_hosts.split(",") if h.strip()]
    if not bundle and not hosts:
        raise ValueError("set CASSANDRA_CONTACT_POINTS or CASSANDRA_SECURE_CONNECT_BUNDLE")

    from cassandra.auth import PlainTextAuthProvider  # type: ignore[import-not-found]
    from cassandra.cluster import Cluster  # type: ignore[import-not-found]

    kwargs = build_tls_options(env, hosts)
    if not bundle:
        port_raw = env.get("CASSANDRA_PORT", "9042").strip() or "9042"
        port = int(port_raw)
        if not (1 <= port <= 65535):
            raise ValueError("CASSANDRA_PORT must be between 1 and 65535")
        kwargs["port"] = port
    ks = env.get("CASSANDRA_KEYSPACE", "").strip()
    if ks:
        validate_ident(ks, "CASSANDRA_KEYSPACE")
    user = env.get("CASSANDRA_USERNAME", "").strip()
    password = env.get("CASSANDRA_PASSWORD", "")
    if user or password:
        kwargs["auth_provider"] = PlainTextAuthProvider(username=user, password=password)
    timeout_secs = parse_timeout_ms(env.get("CASSANDRA_TIMEOUT_MS")) / 1000.0
    kwargs["connect_timeout"] = timeout_secs
    cluster = Cluster(**kwargs)
    try:
        return cluster.connect(ks) if ks else cluster.connect()
    except Exception:
        try:
            cluster.shutdown()
        except Exception:  # noqa: BLE001
            pass
        raise


class AstraDataClient:
    """Zero-dependency HTTPS client for DataStax Astra DB Data API v1."""

    def __init__(self, env: Mapping[str, str], opener: Any = _NO_REDIRECT_OPENER) -> None:
        allow_insecure = env.get("CASSANDRA_ALLOW_INSECURE", "") == "1"
        self.endpoint = validate_endpoint_url(
            env.get("ASTRA_DB_API_ENDPOINT", ""), "ASTRA_DB_API_ENDPOINT", allow_insecure=allow_insecure
        )
        self.token = env.get("ASTRA_DB_APPLICATION_TOKEN", "").strip()
        if not self.token:
            raise ValueError("ASTRA_DB_APPLICATION_TOKEN is required for Astra Data API")
        self.keyspace = validate_ident(env.get("ASTRA_DB_KEYSPACE", "default_keyspace").strip() or "default_keyspace", "ASTRA_DB_KEYSPACE")
        self.timeout = parse_timeout_ms(env.get("CASSANDRA_TIMEOUT_MS")) / 1000.0
        self._opener = opener

    def _post(self, collection: str, body: Mapping[str, Any]) -> dict[str, Any]:
        validate_ident(collection, "collection")
        url = f"{self.endpoint}/api/json/v1/{urllib.parse.quote(self.keyspace, safe='')}/{urllib.parse.quote(collection, safe='')}"
        data = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Token": self.token,
            },
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise RuntimeError(f"Astra response exceeds max size ({MAX_RESPONSE_BYTES} bytes)")
                parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant) if raw else {}
        except urllib.error.HTTPError as exc:
            try:
                # Redact across the full bounded buffer BEFORE slicing to avoid prefix leaks.
                detail = _redact_text(exc.read(4096).decode("utf-8", errors="replace"), (self.token,))[:400]
            finally:
                try:
                    exc.close()
                except Exception:  # noqa: BLE001
                    pass
            raise RuntimeError(f"Astra Data API failed (HTTP {exc.code}): {detail}") from None
        except urllib.error.URLError as exc:
            msg = _redact_text(str(exc.reason), (self.token,))[:400]
            raise RuntimeError(f"Astra Data API network error: {msg}") from None
        if isinstance(parsed, dict) and parsed.get("errors"):
            err_text = _redact_text(json.dumps(parsed["errors"]), (self.token,))[:400]
            raise RuntimeError(f"Astra Data API error: {err_text}")
        return parsed if isinstance(parsed, dict) else {}

    def find(
        self,
        collection: str,
        flt: Mapping[str, Any],
        limit: int,
        vector: list[float],
    ) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_ASTRA_LIMIT):
            raise ValueError(f"limit must be an integer between 1 and {MAX_ASTRA_LIMIT}")
        out: list[dict[str, Any]] = []
        page_state: str | None = None
        for _ in range(MAX_FIND_PAGES):
            remaining = limit - len(out)
            if remaining <= 0:
                break
            opts: dict[str, Any] = {"limit": remaining}
            if vector:
                opts["includeSimilarity"] = True
            if page_state:
                opts["pageState"] = page_state
            payload: dict[str, Any] = {
                "find": {
                    "filter": dict(flt),
                    "options": opts,
                }
            }
            if vector:
                payload["find"]["sort"] = {"$vector": vector}
            resp = self._post(collection, payload)
            data = resp.get("data") or {}
            docs = data.get("documents") or []
            for doc in docs:
                d = dict(doc) if isinstance(doc, dict) else {}
                raw_id = d.pop("_id", "")
                doc_id = "" if raw_id is None else str(raw_id)
                raw_sim = d.pop("$similarity", None)
                sim = 0.0 if raw_sim is None else float(raw_sim)
                out.append({"id": doc_id, "data": d, "similarity": sim})
                if len(out) >= limit:
                    break
            next_ps = data.get("nextPageState")
            if not next_ps or not docs or vector:
                break
            page_state = str(next_ps)
        return out

    def replace_one_if_newer(
        self,
        collection: str,
        doc_id: str,
        seq: int,
        replacement: Mapping[str, Any],
    ) -> bool:
        """Atomically upserts/replaces `doc_id` only if absent or stored `seq < seq`."""
        _check_json_depth(replacement, 0)
        if len(json.dumps(replacement, separators=(",", ":"), allow_nan=False).encode("utf-8")) > MAX_JSON_BYTES:
            raise ValueError(f"document exceeds max size ({MAX_JSON_BYTES} bytes)")
        flt = {
            "_id": doc_id,
            "$or": [{"seq": {"$lt": seq}}, {"seq": {"$exists": False}}],
        }
        try:
            resp = self._post(
                collection,
                {
                    "findOneAndReplace": {
                        "filter": flt,
                        "replacement": dict(replacement),
                        "options": {"upsert": True, "returnDocument": "after"},
                    }
                },
            )
        except RuntimeError as exc:
            # Astra returns a duplicate _id error when an existing doc fails the seq < incoming filter on upsert.
            if is_duplicate_error(exc):
                return False
            raise
        status = resp.get("status") or {}
        if status.get("matchedCount", 0) > 0 or status.get("modifiedCount", 0) > 0 or status.get("upsertedId"):
            return True
        return (resp.get("data") or {}).get("document") is not None

    def insert_many(self, collection: str, documents: list[dict[str, Any]]) -> dict[str, Any]:
        if not documents:
            raise ValueError("documents must be a non-empty array")
        if len(documents) > 100:
            raise ValueError("astraInsert supports at most 100 documents per call")
        for doc in documents:
            if not isinstance(doc, dict):
                raise ValueError("each document must be an object")
            _check_json_depth(doc, 0)
            if len(json.dumps(doc, separators=(",", ":"), allow_nan=False).encode("utf-8")) > MAX_JSON_BYTES:
                raise ValueError(f"document exceeds max size ({MAX_JSON_BYTES} bytes)")
        resp = self._post(collection, {"insertMany": {"documents": documents}})
        inserted = ((resp.get("status") or {}).get("insertedIds")) or []
        return {"ok": True, "applied": True, "affected": len(inserted)}

    def delete_many(self, collection: str, flt: Mapping[str, Any]) -> dict[str, Any]:
        total = 0
        for _ in range(MAX_DELETE_PAGES):
            resp = self._post(collection, {"deleteMany": {"filter": dict(flt)}})
            status = resp.get("status") or {}
            deleted = int(status.get("deletedCount") or 0)
            if deleted > 0:
                total += deleted
            if not status.get("moreData"):
                return {"ok": True, "applied": True, "affected": total}
        raise RuntimeError(f"astraDelete exceeded max pagination ({MAX_DELETE_PAGES} pages); deletion may be incomplete")


def tool_definitions() -> list[dict[str, Any]]:
    return [
        {
            "name": "query",
            "description": "Run a read-only parameterized CQL SELECT query (? placeholders).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cql": {"type": "string"},
                    "params": {"type": "array"},
                    "consistency": {"type": "string"},
                },
                "required": ["cql"],
            },
        },
        {
            "name": "queryObjects",
            "description": "Run a read-only parameterized CQL SELECT query returning row objects.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cql": {"type": "string"},
                    "params": {"type": "array"},
                    "consistency": {"type": "string"},
                },
                "required": ["cql"],
            },
        },
        {
            "name": "exec",
            "description": "Execute a parameterized CQL write statement (requires CASSANDRA_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cql": {"type": "string"},
                    "params": {"type": "array"},
                    "consistency": {"type": "string"},
                },
                "required": ["cql"],
            },
        },
        {
            "name": "batch",
            "description": "Execute up to 50 parameterized DML statements in a CQL batch (requires CASSANDRA_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "statements": {"type": "array"},
                    "batchType": {"type": "string"},
                    "consistency": {"type": "string"},
                },
                "required": ["statements"],
            },
        },
        {
            "name": "keyspaces",
            "description": "List non-system keyspaces.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "tables",
            "description": "List tables and columns in a keyspace.",
            "inputSchema": {
                "type": "object",
                "properties": {"keyspace": {"type": "string"}},
            },
        },
        {
            "name": "describeTable",
            "description": "Describe columns and key layout for a table.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "table": {"type": "string"},
                    "keyspace": {"type": "string"},
                },
                "required": ["table"],
            },
        },
        {
            "name": "astraFind",
            "description": "Find documents in a DataStax Astra DB Data API collection.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "collection": {"type": "string"},
                    "filter": {"type": ["object", "null"]},
                    "limit": {"type": "integer"},
                    "vector": {"type": "array"},
                },
                "required": ["collection"],
            },
        },
        {
            "name": "astraInsert",
            "description": "Insert documents into an Astra DB Data API collection (requires CASSANDRA_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "collection": {"type": "string"},
                    "documents": {"type": "array"},
                },
                "required": ["collection", "documents"],
            },
        },
        {
            "name": "astraDelete",
            "description": "Delete matching documents from an Astra DB Data API collection (requires CASSANDRA_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "collection": {"type": "string"},
                    "filter": {"type": "object"},
                },
                "required": ["collection", "filter"],
            },
        },
    ]


class CassandraMcpServer:
    def __init__(
        self,
        env: Mapping[str, str] | None = None,
        *,
        session: Any = None,
        astra: Any = None,
        opener: Any = _NO_REDIRECT_OPENER,
    ) -> None:
        self.env = dict(os.environ if env is None else env)
        self.allow_write = self.env.get("CASSANDRA_ALLOW_WRITE", "") == "1"
        self.allow_ddl = self.env.get("CASSANDRA_ALLOW_DDL", "") == "1"
        self.allow_filtering = self.env.get("CASSANDRA_ALLOW_FILTERING", "") == "1"
        self.max_rows = parse_max_rows(self.env.get("CASSANDRA_MAX_ROWS"))
        self.timeout_secs = parse_timeout_ms(self.env.get("CASSANDRA_TIMEOUT_MS")) / 1000.0
        self.default_keyspace = self.env.get("CASSANDRA_KEYSPACE", "").strip()
        self._session = session
        self._astra = astra
        self._opener = opener
        self._prepared: OrderedDict[str, Any] = OrderedDict()

    def _get_session(self) -> Any:
        if self._session is None:
            self._session = connect_cassandra(self.env)
        return self._session

    def _get_astra(self) -> Any:
        if self._astra is None:
            self._astra = AstraDataClient(self.env, opener=self._opener)
        return self._astra

    def _prepare(self, session: Any, cql: str) -> Any:
        cached = self._prepared.get(cql)
        if cached is not None:
            self._prepared.move_to_end(cql)
            return cached
        stmt = session.prepare(cql)
        self._prepared[cql] = stmt
        if len(self._prepared) > MAX_PREPARED_CACHE:
            self._prepared.popitem(last=False)
        return stmt

    def _execute_cql(self, cql: str, params: list[Any], consistency: str | None) -> Any:
        session = self._get_session()
        if hasattr(session, "prepare"):
            # cassandra-driver/scylla-driver only support `?` placeholders on PreparedStatement!
            prepared = self._prepare(session, cql)
            bound = prepared.bind(params) if params else prepared.bind()
            if consistency:
                try:
                    from cassandra import ConsistencyLevel  # type: ignore[import-not-found]

                    bound.consistency_level = getattr(ConsistencyLevel, consistency)
                except ImportError:
                    pass
            if hasattr(bound, "fetch_size"):
                bound.fetch_size = min(self.max_rows + 1, 1000)
            return session.execute(bound, timeout=self.timeout_secs)
        return session.execute(cql, params, timeout=self.timeout_secs)

    def _rows_from_result(self, result: Any) -> tuple[list[str], list[list[Any]], bool]:
        raw_cols = list(getattr(result, "column_names", None) or [])
        cols = _dedup_col_names(raw_cols)
        rows: list[list[Any]] = []
        truncated = False
        for idx, row in enumerate(result):
            if idx >= self.max_rows:
                truncated = True
                break
            if isinstance(row, Mapping):
                if not cols:
                    raw_cols = list(row.keys())
                    cols = _dedup_col_names(raw_cols)
                rows.append([json_safe(row.get(k)) for k in raw_cols])
            elif hasattr(row, "_fields"):
                if not cols:
                    cols = _dedup_col_names(list(row._fields))
                rows.append([json_safe(v) for v in row])
            else:
                vals = [json_safe(v) for v in row]
                if not cols:
                    cols = [f"col_{i}" for i in range(len(vals))]
                rows.append(vals)
        return cols, rows, truncated

    def call_tool(self, name: str, raw_args: Any) -> Any:
        args = raw_args if isinstance(raw_args, dict) else {}

        if name in ("query", "queryObjects"):
            cleaned, bound = validate_read_only_cql(
                args.get("cql", ""), args.get("params"), allow_filtering=self.allow_filtering
            )
            cl = validate_consistency(args.get("consistency"))
            res = self._execute_cql(cleaned, bound, cl)
            cols, rows, truncated = self._rows_from_result(res)
            if name == "queryObjects":
                obj_rows = [dict(zip(cols, r)) for r in rows]
                return {"columns": cols, "rows": obj_rows, "truncated": truncated}
            return {"columns": cols, "rows": rows, "truncated": truncated}

        if name == "exec":
            cleaned, bound = validate_write_cql(
                args.get("cql", ""),
                args.get("params"),
                allow_write=self.allow_write,
                allow_ddl=self.allow_ddl,
            )
            cl = validate_consistency(args.get("consistency"))
            res = self._execute_cql(cleaned, bound, cl)
            applied = True
            was_applied = getattr(res, "was_applied", None)
            if isinstance(was_applied, bool):
                applied = was_applied
            return {"ok": True, "applied": applied, "affected": 1 if applied else 0}

        if name == "batch":
            if not self.allow_write:
                raise ValueError("batch is disabled by default; set CASSANDRA_ALLOW_WRITE=1 to enable")
            stmts = args.get("statements")
            if not isinstance(stmts, list) or not stmts:
                raise ValueError("statements must be a non-empty array")
            if len(stmts) > MAX_BATCH_SIZE:
                raise ValueError(f"batch exceeds max size ({MAX_BATCH_SIZE})")
            batch_type = str(args.get("batchType", "logged")).strip().lower()
            if batch_type not in VALID_BATCH_TYPES:
                raise ValueError(f"invalid batchType {batch_type!r}; allowed: {sorted(VALID_BATCH_TYPES)}")
            cl = validate_consistency(args.get("consistency"))
            validated = []
            for item in stmts:
                if not isinstance(item, dict):
                    raise ValueError("each batch statement must be an object with 'cql' and optional 'params'")
                c_sql, c_params = validate_write_cql(
                    item.get("cql", ""),
                    item.get("params"),
                    allow_write=True,
                    allow_ddl=False,
                    dml_only=True,
                )
                validated.append((c_sql, c_params))
            session = self._get_session()
            try:
                from cassandra import ConsistencyLevel  # type: ignore[import-not-found]
                from cassandra.query import BatchStatement, BatchType  # type: ignore[import-not-found]
            except ImportError as exc:
                if hasattr(session, "prepare"):
                    raise RuntimeError("cassandra-driver is required for atomic CQL batches") from exc
                for c_sql, c_params in validated:
                    session.execute(c_sql, c_params, timeout=self.timeout_secs)
                return {"ok": True, "applied": True, "affected": len(validated)}

            bt = getattr(BatchType, batch_type.upper())
            level = getattr(ConsistencyLevel, cl) if cl else None
            bs = BatchStatement(batch_type=bt, consistency_level=level)
            for c_sql, c_params in validated:
                if hasattr(session, "prepare"):
                    prepared = self._prepare(session, c_sql)
                    bs.add(prepared, c_params)
                else:
                    bs.add(c_sql, c_params)
            res = session.execute(bs, timeout=self.timeout_secs)
            was_applied = getattr(res, "was_applied", None)
            applied = was_applied if isinstance(was_applied, bool) else True
            return {"ok": True, "applied": applied, "affected": len(validated) if applied else 0}

        if name == "keyspaces":
            res = self._execute_cql("SELECT keyspace_name FROM system_schema.keyspaces", [], None)
            _, rows, _ = self._rows_from_result(res)
            system_ks = {"system", "system_auth", "system_distributed", "system_schema", "system_traces"}
            return sorted(str(r[0]) for r in rows if r and str(r[0]) not in system_ks)

        if name == "tables":
            raw_ks = args.get("keyspace")
            if raw_ks is not None and not isinstance(raw_ks, str):
                raise ValueError("keyspace must be a string")
            ks = (raw_ks or self.default_keyspace).strip()
            validate_ident(ks, "keyspace")
            res = self._execute_cql(
                "SELECT table_name, column_name, type, kind FROM system_schema.columns WHERE keyspace_name = ?",
                [ks],
                None,
            )
            _, rows, _ = self._rows_from_result(res)
            grouped: dict[str, list[dict[str, str]]] = {}
            for row in rows:
                tname, cname, ctype, ckind = str(row[0]), str(row[1]), str(row[2]), str(row[3])
                grouped.setdefault(tname, []).append({"name": cname, "type": ctype, "kind": ckind})
            return [{"keyspace": ks, "name": t, "columns": cols} for t, cols in sorted(grouped.items())]

        if name == "describeTable":
            raw_ks = args.get("keyspace")
            if raw_ks is not None and not isinstance(raw_ks, str):
                raise ValueError("keyspace must be a string")
            ks = (raw_ks or self.default_keyspace).strip()
            validate_ident(ks, "keyspace")
            table = validate_ident(args.get("table"), "table")
            res = self._execute_cql(
                "SELECT column_name, type, kind FROM system_schema.columns WHERE keyspace_name = ? AND table_name = ?",
                [ks, table],
                None,
            )
            _, rows, _ = self._rows_from_result(res)
            cols = [{"name": str(r[0]), "type": str(r[1]), "kind": str(r[2])} for r in rows]
            return {"keyspace": ks, "name": table, "columns": cols}

        if name == "astraFind":
            coll = validate_ident(args.get("collection"), "collection")
            flt = validate_astra_filter(args.get("filter"))
            limit = args.get("limit", 20)
            vec = validate_vector(args.get("vector"))
            return self._get_astra().find(coll, flt, limit, vec)

        if name == "astraInsert":
            if not self.allow_write:
                raise ValueError("astraInsert is disabled by default; set CASSANDRA_ALLOW_WRITE=1 to enable")
            coll = validate_ident(args.get("collection"), "collection")
            docs = args.get("documents")
            if not isinstance(docs, list):
                raise ValueError("documents must be an array")
            return self._get_astra().insert_many(coll, docs)

        if name == "astraDelete":
            if not self.allow_write:
                raise ValueError("astraDelete is disabled by default; set CASSANDRA_ALLOW_WRITE=1 to enable")
            coll = validate_ident(args.get("collection"), "collection")
            flt = validate_astra_filter(args.get("filter"), require_non_empty=True)
            return self._get_astra().delete_many(coll, flt)

        raise ValueError(f"the cassandra plugin has no tool {name!r}")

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
                    "serverInfo": {"name": "tinyjump-cassandra", "version": "1.0.2"},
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
            except Exception as exc:  # noqa: BLE001
                secrets = tuple(
                    s
                    for k in ("CASSANDRA_PASSWORD", "ASTRA_DB_APPLICATION_TOKEN")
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


def _dedup_col_names(cols: list[Any]) -> list[str]:
    seen: dict[str, int] = {}
    out: list[str] = []
    for c in cols:
        name = str(c)
        count = seen.get(name, 0) + 1
        seen[name] = count
        out.append(name if count == 1 else f"{name}_{count}")
    return out


def main() -> int:
    server = CassandraMcpServer()
    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line, parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError):
                continue
            if not isinstance(msg, dict):
                continue
            response = server.handle_message(msg)
            if response is not None:
                sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
                sys.stdout.flush()
    finally:
        session = server._session
        cluster = getattr(session, "cluster", None)
        if cluster is not None and callable(getattr(cluster, "shutdown", None)):
            cluster.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
