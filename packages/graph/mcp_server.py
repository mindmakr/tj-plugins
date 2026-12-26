#!/usr/bin/env python3
"""Stdio MCP server for the tinyjump `tj:graph` plugin.

Backends:
1. `http`: Neo4j Query API v2 over pure Python 3 stdlib HTTPS (Neo4j Aura Free/Paid & Neo4j 5+).
2. `bolt`: Optional `neo4j` Python driver (Neo4j Community, AuraDB, and Memgraph).
3. `local`: Pure-stdlib atomic JSON dev store implementing all typed graph helpers.

Enforces fail-closed read-only, TLS, redirect-refusal, strict Cypher lexer, and
identifier/property validation defaults.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import math
import os
import re
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any, Mapping

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
ENCRYPTED_BOLT_SCHEMES = frozenset({"bolt+s", "bolt+ssc", "neo4j+s", "neo4j+ssc"})
PLAIN_BOLT_SCHEMES = frozenset({"bolt", "neo4j"})

READ_STARTERS = frozenset({"MATCH", "OPTIONAL", "WITH", "UNWIND", "RETURN", "EXPLAIN", "PROFILE"})

FORBIDDEN_READ_TOKENS = frozenset(
    {
        "CREATE",
        "INSERT",
        "MERGE",
        "DELETE",
        "DETACH",
        "SET",
        "REMOVE",
        "DROP",
        "FOREACH",
        "LOAD",
        "CSV",
        "PERIODIC",
        "COMMIT",
        "CALL",
        "USE",
        "ALTER",
        "GRANT",
        "REVOKE",
        "DENY",
        "SHOW",
        "TERMINATE",
        "STOP",
        "START",
        "RENAME",
        "COPY",
        "REALLOCATE",
        "DEALLOCATE",
    }
)

ADMIN_TOKENS = frozenset(
    {
        "CALL",
        "DROP",
        "ALTER",
        "RENAME",
        "COPY",
        "REALLOCATE",
        "DEALLOCATE",
        "SHOW",
        "ENABLE",
        "DISABLE",
        "LOAD",
        "CSV",
        "PERIODIC",
        "GRANT",
        "REVOKE",
        "DENY",
        "TERMINATE",
        "STOP",
        "START",
        "USE",
    }
)

ADMIN_CREATE_TARGETS = frozenset(
    {"USER", "ROLE", "DATABASE", "ALIAS", "INDEX", "CONSTRAINT", "PRIVILEGE", "PRIVILEGES", "SERVER", "TRIGGER", "STREAM"}
)
ADMIN_CREATE_MODIFIERS = frozenset(
    {
        "OR",
        "REPLACE",
        "RANGE",
        "TEXT",
        "POINT",
        "FULLTEXT",
        "VECTOR",
        "LOOKUP",
        "COMPOSITE",
        "IMMUTABLE",
        "UNIQUE",
        "BTREE",
        "NODE",
        "RELATIONSHIP",
        "EDGE",
        "KAFKA",
        "PULSAR",
    }
)
DB_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,62}\Z")

VALID_DIRECTIONS = frozenset({"out", "in", "both"})

DEFAULT_MAX_ROWS = 1000
MAX_ROWS_CEILING = 10000
DEFAULT_TIMEOUT_MS = 15000
MAX_TIMEOUT_MS = 120000
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_STDIN_LINE_BYTES = 4 * 1024 * 1024
MAX_PARAM_ITEMS = 2048
MAX_DEPTH = 4
MAX_HOPS = 10
MAX_LIMIT = 500
MAX_REL_TYPES = 16
MAX_PROPS = 128


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


def redact_secrets(text: str, env: Mapping[str, str] | None = None, extra: tuple[str, ...] = ()) -> str:
    out = text
    candidates: list[str] = list(extra)
    if env is not None:
        user = env.get("GRAPH_USER", "").strip()
        pw = env.get("GRAPH_PASSWORD", "")
        bearer = env.get("GRAPH_BEARER_TOKEN", "")
        candidates.extend([pw, pw.strip(), bearer, bearer.strip()])
        if user and pw:
            candidates.append(base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii"))
    for s in candidates:
        if s:
            out = out.replace(s, "[REDACTED]")
    return out


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses all HTTP 3xx redirects so Neo4j credentials cannot leak or downgrade."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise RuntimeError(f"HTTP redirect ({code}) refused for graph request")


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


def validate_rel_types(rel_types: Any) -> list[str]:
    if rel_types is None or rel_types == []:
        return []
    if not isinstance(rel_types, list) or len(rel_types) > MAX_REL_TYPES:
        raise ValueError(f"relTypes must be an array of at most {MAX_REL_TYPES} identifiers")
    return [validate_ident(rt, "relationship type") for rt in rel_types]


def validate_direction(direction: Any) -> str:
    if not isinstance(direction, str):
        raise ValueError("direction must be 'out', 'in', or 'both'")
    d = direction.strip().lower()
    if d not in VALID_DIRECTIONS:
        raise ValueError(f"invalid direction {direction!r}; expected 'out', 'in', or 'both'")
    return d


def validate_primitive(value: Any, label: str = "value", *, allow_null: bool = True) -> Any:
    if value is None:
        if allow_null:
            return None
        raise ValueError(f"{label} must not be null")
    if isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{label} must be finite")
        return value
    raise ValueError(f"{label} must be a JSON primitive (string, number, boolean, or null)")


def validate_props(props: Any) -> dict[str, Any]:
    if props is None:
        return {}
    if not isinstance(props, dict):
        raise ValueError("props must be a JSON object")
    if len(props) > MAX_PROPS:
        raise ValueError(f"props exceeds max keys ({MAX_PROPS})")
    out: dict[str, Any] = {}
    for k, v in props.items():
        validate_ident(k, "property key")
        if isinstance(v, list):
            items = [validate_primitive(item, f"props.{k}[]", allow_null=False) for item in v]
            if items:
                first_kind = bool if isinstance(items[0], bool) else ((int, float) if isinstance(items[0], (int, float)) else str)
                for item in items[1:]:
                    cur_kind = bool if isinstance(item, bool) else ((int, float) if isinstance(item, (int, float)) else str)
                    if cur_kind != first_kind:
                        raise ValueError(f"props.{k} array elements must have a homogeneous primitive type")
            out[k] = items
        else:
            out[k] = validate_primitive(v, f"props.{k}")
    return out


def validate_params(params: Any) -> dict[str, Any]:
    if params is None:
        return {}
    if not isinstance(params, dict):
        raise ValueError("params must be a JSON object")
    _check_json_safe(params, 0, [0])
    out: dict[str, Any] = {}
    for k, v in params.items():
        validate_ident(k, "parameter key")
        out[k] = v
    return out


def _check_json_safe(val: Any, depth: int, count: list[int]) -> None:
    if depth > 8:
        raise ValueError("params nesting exceeds max depth (8)")
    count[0] += 1
    if count[0] > MAX_PARAM_ITEMS:
        raise ValueError(f"params exceeds max element count ({MAX_PARAM_ITEMS})")
    if val is None or isinstance(val, (bool, str, int)):
        return
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("param numbers must be finite")
        return
    if isinstance(val, list):
        for item in val:
            _check_json_safe(item, depth + 1, count)
        return
    if isinstance(val, dict):
        for k, v in val.items():
            if not isinstance(k, str) or any(ord(c) < 32 or ord(c) == 127 for c in k):
                raise ValueError(f"invalid param key: {k!r}")
            _check_json_safe(v, depth + 1, count)
        return
    raise ValueError(f"unsupported param type: {type(val).__name__}")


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


def validate_http_url(url: str, *, allow_insecure: bool = False) -> str:
    if not isinstance(url, str):
        raise ValueError("GRAPH_URL must be a string")
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        raise ValueError("GRAPH_URL is required")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise ValueError("GRAPH_URL must not contain whitespace or control characters")
    if "?" in cleaned or "#" in cleaned:
        raise ValueError("GRAPH_URL must not contain query strings or fragments")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("https", "http"):
        raise ValueError("GRAPH_URL must start with https:// (or http:// for loopback)")
    if not parsed.hostname:
        raise ValueError("GRAPH_URL must include a hostname")
    if parsed.username or parsed.password:
        raise ValueError("GRAPH_URL must not embed credentials")
    if parsed.scheme == "http" and not is_loopback_host(parsed.hostname) and not allow_insecure:
        raise ValueError("non-loopback GRAPH_URL requires https:// (or set GRAPH_ALLOW_INSECURE=1)")
    return cleaned


def validate_bolt_url(url: str, *, allow_insecure: bool = False) -> str:
    if not isinstance(url, str):
        raise ValueError("GRAPH_URL must be a string")
    cleaned = url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise ValueError("GRAPH_URL must not contain whitespace or control characters")
    parsed = urllib.parse.urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ENCRYPTED_BOLT_SCHEMES and scheme not in PLAIN_BOLT_SCHEMES:
        raise ValueError(f"unsupported Bolt scheme {scheme!r}")
    if not parsed.hostname:
        raise ValueError("GRAPH_URL must include a hostname")
    if parsed.username or parsed.password:
        raise ValueError("GRAPH_URL must not embed credentials")
    if scheme in PLAIN_BOLT_SCHEMES and not is_loopback_host(parsed.hostname) and not allow_insecure:
        raise ValueError(
            "non-loopback Bolt URL requires encrypted scheme (neo4j+s:// or bolt+s://) "
            "or GRAPH_ALLOW_INSECURE=1"
        )
    return cleaned


def scan_cypher(cypher: str) -> tuple[str, list[str], bool]:
    """Cypher-aware lexer supporting:
    - `'...'` and `"..."` strings with backslash escapes
    - `` `...` `` backtick-quoted identifiers with `` `` `` escaping
    - `//` line comments terminated by `\n` or `\r`
    - `/* ... */` block comments

    Returns `(cleaned_cypher_without_trailing_semi, uppercase_tokens, has_multi_statement)`.
    """
    if not isinstance(cypher, str):
        raise ValueError("cypher must be a string")
    if "\x00" in cypher:
        raise ValueError("cypher must not contain NUL bytes")
    n = len(cypher)
    i = 0
    tokens: list[str] = []
    seen_semi = False
    semi_pos: int | None = None
    has_multi = False
    seen_token = False
    prev_sig_ch = ""

    while i < n:
        ch = cypher[i]
        if ch.isspace():
            i += 1
            continue
        # Line comment: // (CR or LF terminates)
        if ch == "/" and i + 1 < n and cypher[i + 1] == "/":
            i += 2
            while i < n and cypher[i] not in ("\n", "\r"):
                i += 1
            continue
        # Block comment: /* ... */
        if ch == "/" and i + 1 < n and cypher[i + 1] == "*":
            end = cypher.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated block comment in Cypher")
            i = end + 2
            continue
        # Quoted string ('...' or "...")
        if ch in ("'", '"'):
            if seen_semi:
                has_multi = True
            seen_token = True
            quote = ch
            i += 1
            closed = False
            while i < n:
                if cypher[i] == "\\":
                    i += 2
                    continue
                if cypher[i] == quote:
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise ValueError(f"unterminated {quote}-quoted string in Cypher")
            prev_sig_ch = quote
            continue
        # Backtick-quoted identifier (`...`)
        if ch == "`":
            if seen_semi:
                has_multi = True
            seen_token = True
            i += 1
            closed = False
            while i < n:
                if cypher[i] == "`":
                    if i + 1 < n and cypher[i + 1] == "`":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                raise ValueError("unterminated backtick identifier in Cypher")
            prev_sig_ch = "`"
            continue
        # Semicolon
        if ch == ";":
            if seen_semi:
                has_multi = True
            elif not seen_token:
                raise ValueError("empty Cypher statement")
            else:
                semi_pos = i
            seen_semi = True
            prev_sig_ch = ";"
            i += 1
            continue
        # Identifier / keyword
        if ch.isalpha() or ch == "_":
            if seen_semi:
                has_multi = True
            seen_token = True
            start = i
            i += 1
            while i < n and (cypher[i].isalnum() or cypher[i] == "_"):
                i += 1
            # Skip property names (`.prop`), parameter names (`$param`), and labels (`:Label`) from keyword scans.
            if prev_sig_ch not in (".", "$", ":"):
                tokens.append(cypher[start:i].upper())
            prev_sig_ch = cypher[i - 1]
            continue
        if seen_semi:
            has_multi = True
        seen_token = True
        if ch in ("(", ")"):
            tokens.append(ch)
        prev_sig_ch = ch
        i += 1

    if not tokens:
        raise ValueError("empty Cypher statement")
    cleaned = cypher[:semi_pos].strip() if (semi_pos is not None and not has_multi) else cypher.strip()
    return cleaned, tokens, has_multi


def validate_read_only_cypher(cypher: str, params: Any = None) -> tuple[str, dict[str, Any]]:
    cleaned, tokens, has_multi = scan_cypher(cypher)
    if has_multi:
        raise ValueError("multiple Cypher statements are not allowed")
    if tokens[0] not in READ_STARTERS:
        raise ValueError(f"read-only query must start with one of {sorted(READ_STARTERS)}")
    for tok in tokens:
        if tok in FORBIDDEN_READ_TOKENS:
            raise ValueError(f"forbidden Cypher keyword {tok!r} in read-only query")
    return cleaned, validate_params(params)


def validate_write_cypher(
    cypher: str,
    params: Any = None,
    *,
    allow_write: bool = False,
    allow_admin: bool = False,
) -> tuple[str, dict[str, Any]]:
    if not allow_write:
        raise ValueError("writes are disabled by default; set GRAPH_ALLOW_WRITE=1 to enable")
    cleaned, tokens, has_multi = scan_cypher(cypher)
    if has_multi:
        raise ValueError("multiple Cypher statements are not allowed")
    if not allow_admin:
        for idx, tok in enumerate(tokens):
            if tok in ADMIN_TOKENS:
                raise ValueError(f"admin/file Cypher keyword {tok!r} blocked; set GRAPH_ALLOW_ADMIN=1 to allow")
            if tok == "CREATE":
                j = idx + 1
                while j < len(tokens) and tokens[j] in ADMIN_CREATE_MODIFIERS:
                    j += 1
                if j < len(tokens) and tokens[j] in ADMIN_CREATE_TARGETS:
                    raise ValueError(f"CREATE {tokens[j]} blocked; set GRAPH_ALLOW_ADMIN=1 to allow DDL/RBAC")
    return cleaned, validate_params(params)


def _rel_clause(rel_types: list[str]) -> str:
    if not rel_types:
        return ""
    return ":" + "|".join(rel_types)


def _zero_summary() -> dict[str, Any]:
    return {
        "ok": True,
        "nodesCreated": 0,
        "nodesDeleted": 0,
        "relationshipsCreated": 0,
        "relationshipsDeleted": 0,
        "propertiesSet": 0,
    }


def _normalize_query_api_value(val: Any) -> Any:
    if isinstance(val, dict):
        return {str(k): _normalize_query_api_value(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_normalize_query_api_value(v) for v in val]
    return val


class Neo4jHttpBackend:
    """Pure-stdlib Neo4j Query API v2 backend (Aura Free/Paid & Neo4j 5+)."""

    def __init__(self, env: Mapping[str, str], opener: Any = _NO_REDIRECT_OPENER) -> None:
        allow_insecure = env.get("GRAPH_ALLOW_INSECURE", "") == "1"
        self.base_url = validate_http_url(env.get("GRAPH_URL", ""), allow_insecure=allow_insecure)
        db = env.get("GRAPH_DATABASE", "neo4j").strip() or "neo4j"
        if not DB_NAME_RE.match(db) or ".." in db:
            raise ValueError(f"invalid GRAPH_DATABASE: {db!r}")
        self.database = db
        self.bearer = env.get("GRAPH_BEARER_TOKEN", "").strip()
        self.user = env.get("GRAPH_USER", "").strip()
        self.password = env.get("GRAPH_PASSWORD", "")
        if not self.bearer and not (self.user and self.password):
            raise ValueError("set GRAPH_BEARER_TOKEN or GRAPH_USER + GRAPH_PASSWORD for Neo4j Query API v2")
        self.max_rows = parse_max_rows(env.get("GRAPH_MAX_ROWS"))
        self.timeout = parse_timeout_ms(env.get("GRAPH_TIMEOUT_MS")) / 1000.0
        self._opener = opener
        basic_b64 = base64.b64encode(f"{self.user}:{self.password}".encode("utf-8")).decode("ascii") if self.user else ""
        self._secrets = tuple(s for s in (self.bearer, self.password, basic_b64) if s)

    def _auth_header(self) -> str:
        if self.bearer:
            return f"Bearer {self.bearer}"
        raw = f"{self.user}:{self.password}".encode("utf-8")
        return "Basic " + base64.b64encode(raw).decode("ascii")

    def _exec_v2(self, statement: str, parameters: Mapping[str, Any], access_mode: str) -> dict[str, Any]:
        url = f"{self.base_url}/db/{urllib.parse.quote(self.database, safe='')}/query/v2"
        body = {
            "statement": statement,
            "parameters": dict(parameters),
            "accessMode": access_mode,
            "includeCounters": access_mode == "Write",
        }
        data = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": self._auth_header(),
            },
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                cl = resp.headers.get("Content-Length") if hasattr(resp, "headers") and resp.headers else None
                if cl is not None:
                    try:
                        if int(cl) > MAX_RESPONSE_BYTES:
                            raise ValueError(f"graph response exceeds max size ({MAX_RESPONSE_BYTES} bytes)")
                    except ValueError as ve:
                        if "graph response exceeds max size" in str(ve):
                            raise
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise ValueError(f"graph response exceeds max size ({MAX_RESPONSE_BYTES} bytes)")
                parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant) if raw else {}
        except urllib.error.HTTPError as exc:
            try:
                # Redact across the full bounded buffer BEFORE slicing to prevent prefix leaks.
                detail = redact_secrets(exc.read(4096).decode("utf-8", errors="replace"), extra=self._secrets)[:400]
            finally:
                try:
                    exc.close()
                except Exception:  # noqa: BLE001
                    pass
            raise RuntimeError(f"Neo4j Query API failed (HTTP {exc.code}): {detail}") from None
        except urllib.error.URLError as exc:
            msg = redact_secrets(str(exc.reason), extra=self._secrets)[:400]
            raise RuntimeError(f"Neo4j Query API network error: {msg}") from None
        except (TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            msg = redact_secrets(str(exc), extra=self._secrets)[:400]
            raise RuntimeError(f"Neo4j Query API error: {msg}") from None
        if isinstance(parsed, dict) and parsed.get("errors"):
            err = redact_secrets(json.dumps(parsed["errors"]), extra=self._secrets)[:400]
            raise RuntimeError(f"Neo4j Query API error: {err}")
        return parsed if isinstance(parsed, dict) else {}

    def write_rows(self, cypher: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        resp = self._exec_v2(cypher, params, "Write")
        data = resp.get("data") or {}
        cols = [str(c) for c in (data.get("fields") or [])]
        values = data.get("values") or []
        return [
            {cols[i]: _normalize_query_api_value(v) for i, v in enumerate(row)}
            if cols and isinstance(row, list)
            else {}
            for row in values[: self.max_rows]
        ]

    def query(self, cypher: str, params: dict[str, Any]) -> dict[str, Any]:
        resp = self._exec_v2(cypher, params, "Read")
        data = resp.get("data") or {}
        cols = [str(c) for c in (data.get("fields") or [])]
        values = data.get("values") or []
        truncated = len(values) > self.max_rows
        rows = [
            {cols[i]: _normalize_query_api_value(v) for i, v in enumerate(row)}
            if cols and isinstance(row, list)
            else _normalize_query_api_value(row)
            for row in values[: self.max_rows]
        ]
        return {"columns": cols, "rows": rows, "truncated": truncated}

    def write(self, cypher: str, params: dict[str, Any]) -> dict[str, Any]:
        resp = self._exec_v2(cypher, params, "Write")
        counters = resp.get("counters") or {}
        return {
            "ok": True,
            "nodesCreated": int(counters.get("nodesCreated", 0)),
            "nodesDeleted": int(counters.get("nodesDeleted", 0)),
            "relationshipsCreated": int(counters.get("relationshipsCreated", 0)),
            "relationshipsDeleted": int(counters.get("relationshipsDeleted", 0)),
            "propertiesSet": int(counters.get("propertiesSet", 0)),
        }

    def schema(self) -> dict[str, Any]:
        lr = self._exec_v2("CALL db.labels() YIELD label RETURN label ORDER BY label", {}, "Read")
        rr = self._exec_v2(
            "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType ORDER BY relationshipType",
            {},
            "Read",
        )
        pr = self._exec_v2(
            "CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey ORDER BY propertyKey",
            {},
            "Read",
        )
        return {
            "labels": [str(r[0]) for r in ((lr.get("data") or {}).get("values") or []) if r],
            "relationshipTypes": [str(r[0]) for r in ((rr.get("data") or {}).get("values") or []) if r],
            "propertyKeys": [str(r[0]) for r in ((pr.get("data") or {}).get("values") or []) if r],
        }

    def upsert_node(self, label: str, key_field: str, key_value: Any, props: dict[str, Any]) -> dict[str, Any]:
        cypher = (
            f"MERGE (n:{label} {{{key_field}: $keyValue}}) "
            f"SET n += $props "
            f"RETURN labels(n) AS labels, properties(n) AS props"
        )
        res = self._exec_v2(cypher, {"keyValue": key_value, "props": props}, "Write")
        vals = (res.get("data") or {}).get("values") or []
        if not vals:
            return {"labels": [label], "props": {**props, key_field: key_value}}
        return {"labels": list(vals[0][0] or [label]), "props": dict(vals[0][1] or {})}

    def upsert_edge(
        self,
        from_label: str,
        from_key: str,
        from_value: Any,
        rel_type: str,
        to_label: str,
        to_key: str,
        to_value: Any,
        props: dict[str, Any],
    ) -> dict[str, Any]:
        cypher = (
            f"MERGE (a:{from_label} {{{from_key}: $fromValue}}) "
            f"MERGE (b:{to_label} {{{to_key}: $toValue}}) "
            f"MERGE (a)-[r:{rel_type}]->(b) "
            f"SET r += $props "
            f"RETURN type(r) AS relType, properties(r) AS props"
        )
        res = self._exec_v2(cypher, {"fromValue": from_value, "toValue": to_value, "props": props}, "Write")
        vals = (res.get("data") or {}).get("values") or []
        out_props = dict(vals[0][1] or {}) if vals else dict(props)
        return {"type": rel_type, "fromId": str(from_value), "toId": str(to_value), "props": out_props}

    def neighbors(
        self,
        label: str,
        key_field: str,
        key_value: Any,
        rel_types: list[str],
        direction: str,
        depth: int,
        limit: int,
    ) -> list[dict[str, Any]]:
        rel_part = _rel_clause(rel_types)
        if direction == "out":
            pattern = f"(a:{label} {{{key_field}: $keyValue}})-[{rel_part}*1..{depth}]->(b)"
        elif direction == "in":
            pattern = f"(a:{label} {{{key_field}: $keyValue}})<-[{rel_part}*1..{depth}]-(b)"
        else:
            pattern = f"(a:{label} {{{key_field}: $keyValue}})-[{rel_part}*1..{depth}]-(b)"
        cypher = (
            f"MATCH path = {pattern} "
            f"WHERE b <> a "
            f"WITH b, relationships(path)[-1] AS lastRel, length(path) AS depth, "
            f"CASE WHEN startNode(relationships(path)[-1]) = b THEN 'in' ELSE 'out' END AS dir "
            f"ORDER BY depth ASC "
            f"WITH b, head(collect({{rel: lastRel, depth: depth, dir: dir}})) AS best "
            f"RETURN labels(b) AS labels, properties(b) AS props, type(best.rel) AS relType, "
            f"best.dir AS direction, best.depth AS depth, properties(best.rel) AS edgeProps "
            f"ORDER BY depth ASC "
            f"LIMIT $limit"
        )
        res = self._exec_v2(cypher, {"keyValue": key_value, "limit": limit}, "Read")
        vals = (res.get("data") or {}).get("values") or []
        return [
            {
                "node": {"labels": list(r[0] or []), "props": dict(r[1] or {})},
                "relType": str(r[2] or ""),
                "direction": str(r[3] or direction),
                "depth": int(r[4] or 1),
                "edgeProps": dict(r[5] or {}),
            }
            for r in vals
        ]

    def shortest_path(
        self,
        from_label: str,
        from_key: str,
        from_value: Any,
        to_label: str,
        to_key: str,
        to_value: Any,
        rel_types: list[str],
        max_hops: int,
    ) -> dict[str, Any]:
        if from_label == to_label and from_key == to_key and from_value == to_value:
            res0 = self._exec_v2(
                f"MATCH (a:{from_label} {{{from_key}: $v}}) RETURN labels(a) AS labels, properties(a) AS props LIMIT 1",
                {"v": from_value},
                "Read",
            )
            v0 = (res0.get("data") or {}).get("values") or []
            if not v0:
                return {"found": False, "length": 0, "nodes": [], "edges": []}
            return {"found": True, "length": 0, "nodes": [{"labels": list(v0[0][0] or []), "props": dict(v0[0][1] or {})}], "edges": []}
        rel_part = _rel_clause(rel_types)
        cypher = (
            f"MATCH (a:{from_label} {{{from_key}: $fromValue}}), (b:{to_label} {{{to_key}: $toValue}}) "
            f"MATCH p = shortestPath((a)-[{rel_part}*1..{max_hops}]-(b)) "
            f"RETURN length(p) AS len, "
            f"[n IN nodes(p) | {{labels: labels(n), props: properties(n)}}] AS nodes, "
            f"[r IN relationships(p) | {{type: type(r), fromId: elementId(startNode(r)), toId: elementId(endNode(r)), props: properties(r)}}] AS edges "
            f"LIMIT 1"
        )
        res = self._exec_v2(cypher, {"fromValue": from_value, "toValue": to_value}, "Read")
        vals = (res.get("data") or {}).get("values") or []
        if not vals:
            return {"found": False, "length": 0, "nodes": [], "edges": []}
        return {
            "found": True,
            "length": int(vals[0][0] or 0),
            "nodes": list(vals[0][1] or []),
            "edges": list(vals[0][2] or []),
        }

    def delete_node(self, label: str, key_field: str, key_value: Any, detach: bool) -> dict[str, Any]:
        kw = "DETACH DELETE n" if detach else "DELETE n"
        cypher = f"MATCH (n:{label} {{{key_field}: $keyValue}}) {kw}"
        return self.write(cypher, {"keyValue": key_value})

    def delete_edge(
        self,
        from_label: str,
        from_key: str,
        from_value: Any,
        rel_type: str,
        to_label: str,
        to_key: str,
        to_value: Any,
    ) -> dict[str, Any]:
        cypher = (
            f"MATCH (a:{from_label} {{{from_key}: $fromValue}})-[r:{rel_type}]->(b:{to_label} {{{to_key}: $toValue}}) "
            f"DELETE r"
        )
        return self.write(cypher, {"fromValue": from_value, "toValue": to_value})


class BoltGraphBackend:
    """Optional Bolt backend supporting Neo4j Community, Aura Free/Paid, and Memgraph."""

    def __init__(self, env: Mapping[str, str]) -> None:
        allow_insecure = env.get("GRAPH_ALLOW_INSECURE", "") == "1"
        self.url = validate_bolt_url(env.get("GRAPH_URL", ""), allow_insecure=allow_insecure)
        db = env.get("GRAPH_DATABASE", "neo4j").strip() or "neo4j"
        if not DB_NAME_RE.match(db) or ".." in db:
            raise ValueError(f"invalid GRAPH_DATABASE: {db!r}")
        self.database = db
        user = env.get("GRAPH_USER", "").strip()
        password = env.get("GRAPH_PASSWORD", "")
        bearer = env.get("GRAPH_BEARER_TOKEN", "").strip()
        self.max_rows = parse_max_rows(env.get("GRAPH_MAX_ROWS"))
        self.timeout = parse_timeout_ms(env.get("GRAPH_TIMEOUT_MS")) / 1000.0

        from neo4j import GraphDatabase, basic_auth, bearer_auth  # type: ignore[import-not-found]

        if bearer:
            auth = bearer_auth(bearer)
        elif user:
            if not password:
                raise ValueError("GRAPH_PASSWORD is required when GRAPH_USER is set")
            auth = basic_auth(user, password)
        else:
            auth = None
        self.driver = GraphDatabase.driver(self.url, auth=auth, connection_timeout=self.timeout)

    def close(self) -> None:
        self.driver.close()

    def _wrap_query(self, cypher: str) -> Any:
        try:
            from neo4j import Query  # type: ignore[import-not-found]

            return Query(cypher, timeout=self.timeout)
        except ImportError:
            return cypher

    def _run_read(self, cypher: str, params: dict[str, Any]) -> tuple[list[str], list[dict[str, Any]], bool]:
        q = self._wrap_query(cypher)
        with self.driver.session(database=self.database) as session:
            def _work(tx: Any) -> tuple[list[str], list[dict[str, Any]], bool]:
                res = tx.run(q, params)
                cols = list(res.keys())
                rows: list[dict[str, Any]] = []
                truncated = False
                for idx, rec in enumerate(res):
                    if idx >= self.max_rows:
                        truncated = True
                        break
                    rows.append({k: _bolt_safe(rec[k]) for k in cols})
                return cols, rows, truncated

            return session.execute_read(_work)

    def _run_write(self, cypher: str, params: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        q = self._wrap_query(cypher)
        with self.driver.session(database=self.database) as session:
            def _work(tx: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
                res = tx.run(q, params)
                cols = list(res.keys())
                rows: list[dict[str, Any]] = []
                for idx, rec in enumerate(res):
                    if idx >= self.max_rows:
                        break
                    rows.append({k: _bolt_safe(rec[k]) for k in cols})
                summary = res.consume()
                c = summary.counters
                return rows, {
                    "ok": True,
                    "nodesCreated": int(c.nodes_created),
                    "nodesDeleted": int(c.nodes_deleted),
                    "relationshipsCreated": int(c.relationships_created),
                    "relationshipsDeleted": int(c.relationships_deleted),
                    "propertiesSet": int(c.properties_set),
                }

            return session.execute_write(_work)

    def query(self, cypher: str, params: dict[str, Any]) -> dict[str, Any]:
        cols, rows, truncated = self._run_read(cypher, params)
        return {"columns": cols, "rows": rows, "truncated": truncated}

    def write(self, cypher: str, params: dict[str, Any]) -> dict[str, Any]:
        _, counters = self._run_write(cypher, params)
        return counters

    def write_rows(self, cypher: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        rows, _ = self._run_write(cypher, params)
        return rows

    def schema(self) -> dict[str, Any]:
        try:
            _, lr, _ = self._run_read("CALL db.labels() YIELD label RETURN label ORDER BY label", {})
            _, rr, _ = self._run_read(
                "CALL db.relationshipTypes() YIELD relationshipType RETURN relationshipType ORDER BY relationshipType",
                {},
            )
            _, pr, _ = self._run_read(
                "CALL db.propertyKeys() YIELD propertyKey RETURN propertyKey ORDER BY propertyKey",
                {},
            )
            return {
                "labels": [str(r["label"]) for r in lr],
                "relationshipTypes": [str(r["relationshipType"]) for r in rr],
                "propertyKeys": [str(r["propertyKey"]) for r in pr],
            }
        except Exception as exc:  # noqa: BLE001 - narrow fallback for Memgraph lacking db.labels()
            msg = str(exc).lower()
            if "procedure" not in msg and "unknown" not in msg and "not found" not in msg:
                raise
            _, lr, _ = self._run_read("MATCH (n) UNWIND labels(n) AS l RETURN DISTINCT l ORDER BY l", {})
            _, rr, _ = self._run_read("MATCH ()-[r]->() RETURN DISTINCT type(r) AS t ORDER BY t", {})
            _, pr, _ = self._run_read("MATCH (n) UNWIND keys(n) AS k RETURN DISTINCT k ORDER BY k", {})
            return {
                "labels": [str(r["l"]) for r in lr],
                "relationshipTypes": [str(r["t"]) for r in rr],
                "propertyKeys": [str(r["k"]) for r in pr],
            }

    def upsert_node(self, label: str, key_field: str, key_value: Any, props: dict[str, Any]) -> dict[str, Any]:
        rows, _ = self._run_write(
            f"MERGE (n:{label} {{{key_field}: $keyValue}}) SET n += $props RETURN labels(n) AS labels, properties(n) AS props",
            {"keyValue": key_value, "props": props},
        )
        if not rows:
            return {"labels": [label], "props": {**props, key_field: key_value}}
        return {"labels": list(rows[0]["labels"]), "props": dict(rows[0]["props"])}

    def upsert_edge(
        self,
        from_label: str,
        from_key: str,
        from_value: Any,
        rel_type: str,
        to_label: str,
        to_key: str,
        to_value: Any,
        props: dict[str, Any],
    ) -> dict[str, Any]:
        rows, _ = self._run_write(
            f"MERGE (a:{from_label} {{{from_key}: $fromValue}}) "
            f"MERGE (b:{to_label} {{{to_key}: $toValue}}) "
            f"MERGE (a)-[r:{rel_type}]->(b) SET r += $props "
            f"RETURN type(r) AS relType, properties(r) AS props",
            {"fromValue": from_value, "toValue": to_value, "props": props},
        )
        return {
            "type": rel_type,
            "fromId": str(from_value),
            "toId": str(to_value),
            "props": dict(rows[0]["props"]) if rows else dict(props),
        }

    def neighbors(
        self,
        label: str,
        key_field: str,
        key_value: Any,
        rel_types: list[str],
        direction: str,
        depth: int,
        limit: int,
    ) -> list[dict[str, Any]]:
        rel_part = _rel_clause(rel_types)
        if direction == "out":
            pattern = f"(a:{label} {{{key_field}: $keyValue}})-[{rel_part}*1..{depth}]->(b)"
        elif direction == "in":
            pattern = f"(a:{label} {{{key_field}: $keyValue}})<-[{rel_part}*1..{depth}]-(b)"
        else:
            pattern = f"(a:{label} {{{key_field}: $keyValue}})-[{rel_part}*1..{depth}]-(b)"
        _, rows, _ = self._run_read(
            f"MATCH path = {pattern} WHERE b <> a "
            f"WITH b, relationships(path)[-1] AS lastRel, length(path) AS depth, "
            f"CASE WHEN startNode(relationships(path)[-1]) = b THEN 'in' ELSE 'out' END AS dir "
            f"ORDER BY depth ASC "
            f"WITH b, head(collect({{rel: lastRel, depth: depth, dir: dir}})) AS best "
            f"RETURN labels(b) AS labels, properties(b) AS props, type(best.rel) AS relType, "
            f"best.dir AS direction, best.depth AS depth, properties(best.rel) AS edgeProps "
            f"ORDER BY depth ASC LIMIT $limit",
            {"keyValue": key_value, "limit": limit},
        )
        return [
            {
                "node": {"labels": list(r["labels"]), "props": dict(r["props"])},
                "relType": str(r["relType"]),
                "direction": str(r["direction"]),
                "depth": int(r["depth"]),
                "edgeProps": dict(r["edgeProps"]),
            }
            for r in rows
        ]

    def shortest_path(
        self,
        from_label: str,
        from_key: str,
        from_value: Any,
        to_label: str,
        to_key: str,
        to_value: Any,
        rel_types: list[str],
        max_hops: int,
    ) -> dict[str, Any]:
        if from_label == to_label and from_key == to_key and from_value == to_value:
            _, r0, _ = self._run_read(
                f"MATCH (a:{from_label} {{{from_key}: $v}}) RETURN labels(a) AS labels, properties(a) AS props LIMIT 1",
                {"v": from_value},
            )
            if not r0:
                return {"found": False, "length": 0, "nodes": [], "edges": []}
            return {"found": True, "length": 0, "nodes": [{"labels": list(r0[0]["labels"]), "props": dict(r0[0]["props"])}], "edges": []}
        rel_part = _rel_clause(rel_types)
        neo4j_cypher = (
            f"MATCH (a:{from_label} {{{from_key}: $fromValue}}), (b:{to_label} {{{to_key}: $toValue}}) "
            f"MATCH p = shortestPath((a)-[{rel_part}*1..{max_hops}]-(b)) "
            f"RETURN length(p) AS len, "
            f"[n IN nodes(p) | {{labels: labels(n), props: properties(n)}}] AS nodes, "
            f"[r IN relationships(p) | {{type: type(r), fromId: elementId(startNode(r)), toId: elementId(endNode(r)), props: properties(r)}}] AS edges LIMIT 1"
        )
        memgraph_cypher = (
            f"MATCH (a:{from_label} {{{from_key}: $fromValue}}), (b:{to_label} {{{to_key}: $toValue}}) "
            f"MATCH p = (a)-[{rel_part}*BFS ..{max_hops}]-(b) "
            f"RETURN length(p) AS len, "
            f"[n IN nodes(p) | {{labels: labels(n), props: properties(n)}}] AS nodes, "
            f"[r IN relationships(p) | {{type: type(r), fromId: elementId(startNode(r)), toId: elementId(endNode(r)), props: properties(r)}}] AS edges LIMIT 1"
        )
        try:
            _, rows, _ = self._run_read(neo4j_cypher, {"fromValue": from_value, "toValue": to_value})
        except Exception as exc:  # noqa: BLE001 - Memgraph uses *BFS syntax instead of shortestPath()
            msg = str(exc).lower()
            if "shortestpath" not in msg and "syntax" not in msg and "unknown" not in msg:
                raise
            _, rows, _ = self._run_read(memgraph_cypher, {"fromValue": from_value, "toValue": to_value})
        if not rows:
            return {"found": False, "length": 0, "nodes": [], "edges": []}
        return {
            "found": True,
            "length": int(rows[0]["len"]),
            "nodes": list(rows[0]["nodes"]),
            "edges": list(rows[0]["edges"]),
        }

    def delete_node(self, label: str, key_field: str, key_value: Any, detach: bool) -> dict[str, Any]:
        kw = "DETACH DELETE n" if detach else "DELETE n"
        return self.write(f"MATCH (n:{label} {{{key_field}: $keyValue}}) {kw}", {"keyValue": key_value})

    def delete_edge(
        self,
        from_label: str,
        from_key: str,
        from_value: Any,
        rel_type: str,
        to_label: str,
        to_key: str,
        to_value: Any,
    ) -> dict[str, Any]:
        return self.write(
            f"MATCH (a:{from_label} {{{from_key}: $fromValue}})-[r:{rel_type}]->(b:{to_label} {{{to_key}: $toValue}}) DELETE r",
            {"fromValue": from_value, "toValue": to_value},
        )


def _bolt_safe(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    if isinstance(val, list):
        return [_bolt_safe(v) for v in val]
    if isinstance(val, dict):
        return {str(k): _bolt_safe(v) for k, v in val.items()}
    if hasattr(val, "labels") and hasattr(val, "items"):
        return {"labels": sorted(val.labels), "props": {k: _bolt_safe(v) for k, v in val.items()}}
    if hasattr(val, "type") and hasattr(val, "items"):
        return {"type": str(val.type), "props": {k: _bolt_safe(v) for k, v in val.items()}}
    return str(val)


def _node_key(label: str, key_field: str, key_value: Any) -> str:
    return json.dumps([label, key_field, key_value], separators=(",", ":"))


class LocalGraphBackend:
    """Zero-dependency atomic JSON file store implementing all typed graph helpers."""

    def __init__(self, file_path: str) -> None:
        if not file_path or not file_path.strip():
            raise ValueError("GRAPH_LOCAL_FILE is required for local backend")
        p = Path(file_path.strip())
        if p.is_symlink():
            raise ValueError("GRAPH_LOCAL_FILE must not be a symlink")
        if p.parent.is_symlink():
            raise ValueError("GRAPH_LOCAL_FILE parent directory must not be a symlink")
        p.parent.mkdir(parents=True, exist_ok=True)
        resolved_parent = p.parent.resolve(strict=True)
        candidate = resolved_parent / p.name
        if candidate.is_symlink():
            raise ValueError("GRAPH_LOCAL_FILE must not be a symlink")
        self.path = candidate
        self.lock = threading.Lock()
        self.data = self._load()

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"nodes": {}, "edges": [], "deliveries": {}, "events": []}
        raw = self.path.read_text(encoding="utf-8")
        parsed = json.loads(raw, parse_constant=_reject_json_constant) if raw.strip() else {}
        return {
            "nodes": dict(parsed.get("nodes") or {}),
            "edges": list(parsed.get("edges") or []),
            "deliveries": dict(parsed.get("deliveries") or {}),
            "events": list(parsed.get("events") or []),
        }

    def _save(self) -> None:
        if self.path.is_symlink():
            raise ValueError("refusing to write symlinked GRAPH_LOCAL_FILE")
        fd, tmp_name = tempfile.mkstemp(prefix=".tj-graph-", suffix=".tmp", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                json.dump(self.data, f, separators=(",", ":"), sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, self.path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def query(self, cypher: str, params: dict[str, Any]) -> dict[str, Any]:
        raise ValueError("raw Cypher query() requires Neo4j Query API v2 or Bolt; use typed helpers on local backend")

    def write(self, cypher: str, params: dict[str, Any]) -> dict[str, Any]:
        raise ValueError("raw Cypher write() requires Neo4j Query API v2 or Bolt; use typed helpers on local backend")

    def schema(self) -> dict[str, Any]:
        with self.lock:
            labels: set[str] = set()
            prop_keys: set[str] = set()
            rel_types: set[str] = set()
            for node in self.data["nodes"].values():
                labels.update(node.get("labels") or [])
                prop_keys.update((node.get("props") or {}).keys())
            for edge in self.data["edges"]:
                rel_types.add(edge["type"])
                prop_keys.update((edge.get("props") or {}).keys())
        return {
            "labels": sorted(labels),
            "relationshipTypes": sorted(rel_types),
            "propertyKeys": sorted(prop_keys),
        }

    def upsert_node(self, label: str, key_field: str, key_value: Any, props: dict[str, Any]) -> dict[str, Any]:
        nid = _node_key(label, key_field, key_value)
        cleaned = {k: v for k, v in props.items() if v is not None}
        with self.lock:
            existing = self.data["nodes"].get(nid)
            if existing is None:
                node = {"labels": [label], "props": {**cleaned, key_field: key_value}}
            else:
                merged_props = dict(existing.get("props") or {})
                for k, v in props.items():
                    if v is None:
                        merged_props.pop(k, None)
                    else:
                        merged_props[k] = v
                merged_props[key_field] = key_value
                lbls = list(existing.get("labels") or [])
                if label not in lbls:
                    lbls.append(label)
                node = {"labels": lbls, "props": merged_props}
            self.data["nodes"][nid] = node
            self._save()
            return {"labels": list(node["labels"]), "props": dict(node["props"])}

    def upsert_edge(
        self,
        from_label: str,
        from_key: str,
        from_value: Any,
        rel_type: str,
        to_label: str,
        to_key: str,
        to_value: Any,
        props: dict[str, Any],
    ) -> dict[str, Any]:
        src = _node_key(from_label, from_key, from_value)
        dst = _node_key(to_label, to_key, to_value)
        cleaned = {k: v for k, v in props.items() if v is not None}
        with self.lock:
            if src not in self.data["nodes"]:
                self.data["nodes"][src] = {"labels": [from_label], "props": {from_key: from_value}}
            if dst not in self.data["nodes"]:
                self.data["nodes"][dst] = {"labels": [to_label], "props": {to_key: to_value}}
            for edge in self.data["edges"]:
                if edge["from"] == src and edge["to"] == dst and edge["type"] == rel_type:
                    for k, v in props.items():
                        if v is None:
                            edge["props"].pop(k, None)
                        else:
                            edge["props"][k] = v
                    self._save()
                    return {
                        "type": rel_type,
                        "fromId": str(from_value),
                        "toId": str(to_value),
                        "props": dict(edge["props"]),
                    }
            new_edge = {"type": rel_type, "from": src, "to": dst, "props": dict(cleaned)}
            self.data["edges"].append(new_edge)
            self._save()
            return {"type": rel_type, "fromId": str(from_value), "toId": str(to_value), "props": dict(cleaned)}

    def _adjacent(self, nid: str, rel_set: set[str], direction: str) -> list[tuple[str, str, str, dict[str, Any]]]:
        out: list[tuple[str, str, str, dict[str, Any]]] = []
        for edge in self.data["edges"]:
            if rel_set and edge["type"] not in rel_set:
                continue
            if direction in ("out", "both") and edge["from"] == nid:
                out.append((edge["to"], edge["type"], "out", dict(edge.get("props") or {})))
            if direction in ("in", "both") and edge["to"] == nid:
                out.append((edge["from"], edge["type"], "in", dict(edge.get("props") or {})))
        return out

    def neighbors(
        self,
        label: str,
        key_field: str,
        key_value: Any,
        rel_types: list[str],
        direction: str,
        depth: int,
        limit: int,
    ) -> list[dict[str, Any]]:
        start = _node_key(label, key_field, key_value)
        rel_set = set(rel_types)
        results: list[dict[str, Any]] = []
        with self.lock:
            if start not in self.data["nodes"]:
                return []
            visited = {start}
            q: deque[tuple[str, int]] = deque([(start, 0)])
            while q and len(results) < limit:
                cur, d = q.popleft()
                if d >= depth:
                    continue
                for nxt, rtype, rdir, eprops in self._adjacent(cur, rel_set, direction):
                    if nxt in visited or nxt not in self.data["nodes"]:
                        continue
                    visited.add(nxt)
                    node = self.data["nodes"][nxt]
                    results.append(
                        {
                            "node": {"labels": list(node["labels"]), "props": dict(node["props"])},
                            "relType": rtype,
                            "direction": rdir,
                            "depth": d + 1,
                            "edgeProps": eprops,
                        }
                    )
                    if len(results) >= limit:
                        break
                    q.append((nxt, d + 1))
        return results

    def shortest_path(
        self,
        from_label: str,
        from_key: str,
        from_value: Any,
        to_label: str,
        to_key: str,
        to_value: Any,
        rel_types: list[str],
        max_hops: int,
    ) -> dict[str, Any]:
        start = _node_key(from_label, from_key, from_value)
        goal = _node_key(to_label, to_key, to_value)
        rel_set = set(rel_types)
        with self.lock:
            if start not in self.data["nodes"] or goal not in self.data["nodes"]:
                return {"found": False, "length": 0, "nodes": [], "edges": []}
            if start == goal:
                n = self.data["nodes"][start]
                return {"found": True, "length": 0, "nodes": [{"labels": list(n["labels"]), "props": dict(n["props"])}], "edges": []}
            visited = {start}
            q: deque[tuple[str, list[str], list[dict[str, Any]]]] = deque([(start, [start], [])])
            while q:
                cur, node_ids, edges = q.popleft()
                if len(edges) >= max_hops:
                    continue
                for nxt, rtype, rdir, eprops in self._adjacent(cur, rel_set, "both"):
                    if nxt in visited or nxt not in self.data["nodes"]:
                        continue
                    edge_obj = {
                        "type": rtype,
                        "fromId": cur if rdir == "out" else nxt,
                        "toId": nxt if rdir == "out" else cur,
                        "props": eprops,
                    }
                    new_nodes = node_ids + [nxt]
                    new_edges = edges + [edge_obj]
                    if nxt == goal:
                        return {
                            "found": True,
                            "length": len(new_edges),
                            "nodes": [
                                {"labels": list(self.data["nodes"][nid]["labels"]), "props": dict(self.data["nodes"][nid]["props"])}
                                for nid in new_nodes
                            ],
                            "edges": new_edges,
                        }
                    visited.add(nxt)
                    q.append((nxt, new_nodes, new_edges))
        return {"found": False, "length": 0, "nodes": [], "edges": []}

    def delete_node(self, label: str, key_field: str, key_value: Any, detach: bool) -> dict[str, Any]:
        nid = _node_key(label, key_field, key_value)
        summary = _zero_summary()
        with self.lock:
            if nid not in self.data["nodes"]:
                return summary
            incident = [e for e in self.data["edges"] if e["from"] == nid or e["to"] == nid]
            if incident and not detach:
                raise ValueError("cannot delete node with existing relationships when detach=false")
            self.data["edges"] = [e for e in self.data["edges"] if e["from"] != nid and e["to"] != nid]
            del self.data["nodes"][nid]
            self._save()
            summary["nodesDeleted"] = 1
            summary["relationshipsDeleted"] = len(incident)
        return summary

    def delete_edge(
        self,
        from_label: str,
        from_key: str,
        from_value: Any,
        rel_type: str,
        to_label: str,
        to_key: str,
        to_value: Any,
    ) -> dict[str, Any]:
        src = _node_key(from_label, from_key, from_value)
        dst = _node_key(to_label, to_key, to_value)
        summary = _zero_summary()
        with self.lock:
            before = len(self.data["edges"])
            self.data["edges"] = [
                e for e in self.data["edges"] if not (e["from"] == src and e["to"] == dst and e["type"] == rel_type)
            ]
            deleted = before - len(self.data["edges"])
            if deleted:
                self._save()
            summary["relationshipsDeleted"] = deleted
        return summary


def build_backend(env: Mapping[str, str], opener: Any = _NO_REDIRECT_OPENER) -> Any:
    chosen = env.get("GRAPH_BACKEND", "").strip().lower()
    if not chosen:
        if env.get("GRAPH_LOCAL_FILE", "").strip():
            chosen = "local"
        else:
            url = env.get("GRAPH_URL", "").strip().lower()
            if url.startswith(("bolt://", "bolt+s://", "bolt+ssc://", "neo4j://", "neo4j+s://", "neo4j+ssc://")):
                chosen = "bolt"
            elif url.startswith(("https://", "http://")):
                chosen = "http"
            else:
                raise ValueError(
                    "configure GRAPH_BACKEND (http|bolt|local) or set GRAPH_URL / GRAPH_LOCAL_FILE"
                )
    if chosen == "http":
        return Neo4jHttpBackend(env, opener=opener)
    if chosen == "bolt":
        return BoltGraphBackend(env)
    if chosen == "local":
        return LocalGraphBackend(env.get("GRAPH_LOCAL_FILE", ""))
    raise ValueError(f"unsupported GRAPH_BACKEND: {chosen!r}")


def tool_definitions() -> list[dict[str, Any]]:
    return [
        {
            "name": "query",
            "description": "Run a read-only parameterized Cypher query ($param map).",
            "inputSchema": {
                "type": "object",
                "properties": {"cypher": {"type": "string"}, "params": {"type": "object"}},
                "required": ["cypher"],
            },
        },
        {
            "name": "write",
            "description": "Run a parameterized mutating Cypher statement (requires GRAPH_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {"cypher": {"type": "string"}, "params": {"type": "object"}},
                "required": ["cypher"],
            },
        },
        {
            "name": "schema",
            "description": "List node labels, relationship types, and property keys.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "upsertNode",
            "description": "Merge a node by (label, keyField, keyValue) and set props (requires GRAPH_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "label": {"type": "string"},
                    "keyField": {"type": "string"},
                    "keyValue": {},
                    "props": {"type": "object"},
                },
                "required": ["label", "keyField", "keyValue"],
            },
        },
        {
            "name": "upsertEdge",
            "description": "Merge a directed edge between two nodes (requires GRAPH_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "fromLabel": {"type": "string"},
                    "fromKey": {"type": "string"},
                    "fromValue": {},
                    "relType": {"type": "string"},
                    "toLabel": {"type": "string"},
                    "toKey": {"type": "string"},
                    "toValue": {},
                    "props": {"type": "object"},
                },
                "required": ["fromLabel", "fromKey", "fromValue", "relType", "toLabel", "toKey", "toValue"],
            },
        },
        {
            "name": "neighbors",
            "description": "Traverse neighboring nodes around a starting node (depth 1..=4, limit 1..=500).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "label": {"type": "string"},
                    "keyField": {"type": "string"},
                    "keyValue": {},
                    "relTypes": {"type": "array"},
                    "direction": {"type": "string"},
                    "depth": {"type": "integer"},
                    "limit": {"type": "integer"},
                },
                "required": ["label", "keyField", "keyValue"],
            },
        },
        {
            "name": "shortestPath",
            "description": "Find a shortest path between two nodes (maxHops 1..=10).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "fromLabel": {"type": "string"},
                    "fromKey": {"type": "string"},
                    "fromValue": {},
                    "toLabel": {"type": "string"},
                    "toKey": {"type": "string"},
                    "toValue": {},
                    "relTypes": {"type": "array"},
                    "maxHops": {"type": "integer"},
                },
                "required": ["fromLabel", "fromKey", "fromValue", "toLabel", "toKey", "toValue"],
            },
        },
        {
            "name": "deleteNode",
            "description": "Delete a node by (label, keyField, keyValue) (requires GRAPH_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "label": {"type": "string"},
                    "keyField": {"type": "string"},
                    "keyValue": {},
                    "detach": {"type": "boolean"},
                },
                "required": ["label", "keyField", "keyValue"],
            },
        },
        {
            "name": "deleteEdge",
            "description": "Delete a directed relationship (requires GRAPH_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "fromLabel": {"type": "string"},
                    "fromKey": {"type": "string"},
                    "fromValue": {},
                    "relType": {"type": "string"},
                    "toLabel": {"type": "string"},
                    "toKey": {"type": "string"},
                    "toValue": {},
                },
                "required": ["fromLabel", "fromKey", "fromValue", "relType", "toLabel", "toKey", "toValue"],
            },
        },
    ]


class GraphMcpServer:
    def __init__(
        self,
        env: Mapping[str, str] | None = None,
        *,
        backend: Any = None,
        opener: Any = _NO_REDIRECT_OPENER,
    ) -> None:
        self.env = dict(os.environ if env is None else env)
        self.allow_write = self.env.get("GRAPH_ALLOW_WRITE", "") == "1"
        self.allow_admin = self.env.get("GRAPH_ALLOW_ADMIN", "") == "1"
        self._backend = backend
        self._opener = opener

    def _get_backend(self) -> Any:
        if self._backend is None:
            self._backend = build_backend(self.env, opener=self._opener)
        return self._backend

    def _require_write(self, tool: str) -> None:
        if not self.allow_write:
            raise ValueError(f"{tool} is disabled by default; set GRAPH_ALLOW_WRITE=1 to enable writes")

    def call_tool(self, name: str, raw_args: Any) -> Any:
        args = raw_args if isinstance(raw_args, dict) else {}

        if name == "query":
            cypher, params = validate_read_only_cypher(args.get("cypher", ""), args.get("params"))
            return self._get_backend().query(cypher, params)

        if name == "write":
            cypher, params = validate_write_cypher(
                args.get("cypher", ""),
                args.get("params"),
                allow_write=self.allow_write,
                allow_admin=self.allow_admin,
            )
            return self._get_backend().write(cypher, params)

        if name == "schema":
            return self._get_backend().schema()

        if name == "upsertNode":
            self._require_write(name)
            key_field = validate_ident(args.get("keyField"), "keyField")
            key_value = validate_primitive(args.get("keyValue"), "keyValue", allow_null=False)
            props = validate_props(args.get("props"))
            if key_field in props and props[key_field] != key_value:
                raise ValueError(f"props must not overwrite keyField {key_field!r} with a different value")
            props.pop(key_field, None)
            return self._get_backend().upsert_node(
                validate_ident(args.get("label"), "label"),
                key_field,
                key_value,
                props,
            )

        if name == "upsertEdge":
            self._require_write(name)
            return self._get_backend().upsert_edge(
                validate_ident(args.get("fromLabel"), "fromLabel"),
                validate_ident(args.get("fromKey"), "fromKey"),
                validate_primitive(args.get("fromValue"), "fromValue", allow_null=False),
                validate_ident(args.get("relType"), "relType"),
                validate_ident(args.get("toLabel"), "toLabel"),
                validate_ident(args.get("toKey"), "toKey"),
                validate_primitive(args.get("toValue"), "toValue", allow_null=False),
                validate_props(args.get("props")),
            )

        if name == "neighbors":
            depth = args.get("depth", 1)
            limit = args.get("limit", 50)
            if isinstance(depth, bool) or not isinstance(depth, int) or not (1 <= depth <= MAX_DEPTH):
                raise ValueError(f"depth must be an integer between 1 and {MAX_DEPTH}")
            if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_LIMIT):
                raise ValueError(f"limit must be an integer between 1 and {MAX_LIMIT}")
            return self._get_backend().neighbors(
                validate_ident(args.get("label"), "label"),
                validate_ident(args.get("keyField"), "keyField"),
                validate_primitive(args.get("keyValue"), "keyValue", allow_null=False),
                validate_rel_types(args.get("relTypes")),
                validate_direction(args.get("direction", "both")),
                depth,
                limit,
            )

        if name == "shortestPath":
            max_hops = args.get("maxHops", 6)
            if isinstance(max_hops, bool) or not isinstance(max_hops, int) or not (1 <= max_hops <= MAX_HOPS):
                raise ValueError(f"maxHops must be an integer between 1 and {MAX_HOPS}")
            return self._get_backend().shortest_path(
                validate_ident(args.get("fromLabel"), "fromLabel"),
                validate_ident(args.get("fromKey"), "fromKey"),
                validate_primitive(args.get("fromValue"), "fromValue", allow_null=False),
                validate_ident(args.get("toLabel"), "toLabel"),
                validate_ident(args.get("toKey"), "toKey"),
                validate_primitive(args.get("toValue"), "toValue", allow_null=False),
                validate_rel_types(args.get("relTypes")),
                max_hops,
            )

        if name == "deleteNode":
            self._require_write(name)
            detach = args.get("detach", True)
            if not isinstance(detach, bool):
                raise ValueError("detach must be a boolean")
            return self._get_backend().delete_node(
                validate_ident(args.get("label"), "label"),
                validate_ident(args.get("keyField"), "keyField"),
                validate_primitive(args.get("keyValue"), "keyValue", allow_null=False),
                detach,
            )

        if name == "deleteEdge":
            self._require_write(name)
            return self._get_backend().delete_edge(
                validate_ident(args.get("fromLabel"), "fromLabel"),
                validate_ident(args.get("fromKey"), "fromKey"),
                validate_primitive(args.get("fromValue"), "fromValue", allow_null=False),
                validate_ident(args.get("relType"), "relType"),
                validate_ident(args.get("toLabel"), "toLabel"),
                validate_ident(args.get("toKey"), "toKey"),
                validate_primitive(args.get("toValue"), "toValue", allow_null=False),
            )

        raise ValueError(f"the graph plugin has no tool {name!r}")

    def handle_message(self, msg: Mapping[str, Any]) -> dict[str, Any] | None:
        if "id" not in msg or msg["id"] is None:
            return None
        req_id = msg["id"]
        method = msg.get("method", "")
        raw_params = msg.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}

        if method == "initialize":
            raw_proto = params.get("protocolVersion")
            proto = raw_proto if isinstance(raw_proto, str) and raw_proto.strip() else "2025-06-18"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "tinyjump-graph", "version": "1.0.2"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tool_definitions()}}

        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments")
            if tool_args is not None and not isinstance(tool_args, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": "tool arguments must be an object"}],
                        "isError": True,
                    },
                }
            try:
                value = self.call_tool(tool_name, tool_args)
            except Exception as exc:  # noqa: BLE001
                err_msg = redact_secrets(str(exc), self.env)[:400]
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
    server = GraphMcpServer()
    try:
        while True:
            raw_line = sys.stdin.readline(MAX_STDIN_LINE_BYTES + 1)
            if not raw_line:
                break
            if len(raw_line) > MAX_STDIN_LINE_BYTES and not raw_line.endswith("\n"):
                while True:
                    chunk = sys.stdin.readline(MAX_STDIN_LINE_BYTES)
                    if not chunk or chunk.endswith("\n"):
                        break
                sys.stdout.write(
                    json.dumps(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "request too large"}},
                        separators=(",", ":"),
                    )
                    + "\n"
                )
                sys.stdout.flush()
                continue
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line, parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError, RecursionError):
                sys.stdout.write(
                    json.dumps(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}},
                        separators=(",", ":"),
                    )
                    + "\n"
                )
                sys.stdout.flush()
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
