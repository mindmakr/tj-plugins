#!/usr/bin/env python3
"""Stdio MCP server for the tinyjump `tj:postgres` server plugin.

Provides fail-closed, parameterized PostgreSQL queries and pgvector cosine
similarity search out-of-process (0 bytes added to tj-core, WASM, Android, or iOS).

Supports `psycopg` (v3) or `psycopg2` dynamically at connection time so pure
unit tests run with zero external dependencies.
"""

from __future__ import annotations

import base64
import datetime as dt
import decimal
import json
import math
import os
import re
import sys
import uuid
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, unquote, urlparse

ALLOWED_READ_KEYWORDS = frozenset(
    {
        "SELECT",
        "WITH",
        "SHOW",
        "EXPLAIN",
        "VALUES",
        "TABLE",
    }
)

FORBIDDEN_READ_TOKENS = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "MERGE",
        "CREATE",
        "DROP",
        "ALTER",
        "TRUNCATE",
        "COPY",
        "GRANT",
        "REVOKE",
        "VACUUM",
        "CALL",
        "DO",
        "SET_CONFIG",
        "LO_IMPORT",
        "LO_EXPORT",
        "PG_TERMINATE_BACKEND",
        "PG_CANCEL_BACKEND",
        "PG_READ_FILE",
        "PG_READ_BINARY_FILE",
        "PG_LS_DIR",
        "PG_STAT_FILE",
        "PG_LS_WALDIR",
        "PG_LS_LOGDIR",
        "PG_LS_TMPDIR",
        "PG_RELOAD_CONF",
        "QUERY_TO_XML",
        "QUERY_TO_XMLSCHEMA",
        "QUERY_TO_XML_AND_XMLSCHEMA",
        "TABLE_TO_XML",
        "TABLE_TO_XMLSCHEMA",
        "TABLE_TO_XML_AND_XMLSCHEMA",
        "SCHEMA_TO_XML",
        "SCHEMA_TO_XMLSCHEMA",
        "SCHEMA_TO_XML_AND_XMLSCHEMA",
        "DATABASE_TO_XML",
        "DATABASE_TO_XMLSCHEMA",
        "DATABASE_TO_XML_AND_XMLSCHEMA",
        "INTO",
        "PG_SLEEP",
        "PG_SLEEP_FOR",
        "PG_SLEEP_UNTIL",
        "LO_GET",
        "LO_PUT",
        "LO_CREATE",
        "LO_UNLINK",
        "PG_ADVISORY_LOCK",
        "PG_ADVISORY_LOCK_SHARED",
        "PG_TRY_ADVISORY_LOCK",
        "PG_TRY_ADVISORY_LOCK_SHARED",
        "PG_ADVISORY_XACT_LOCK",
        "PG_ADVISORY_XACT_LOCK_SHARED",
        "PG_TRY_ADVISORY_XACT_LOCK",
        "PG_TRY_ADVISORY_XACT_LOCK_SHARED",
        "DBLINK",
        "DBLINK_EXEC",
        "DBLINK_CONNECT",
    }
)

FORBIDDEN_WHERE_TOKENS = FORBIDDEN_READ_TOKENS | frozenset(
    {
        "UNION",
        "INTERSECT",
        "EXCEPT",
        "SELECT",
        "WITH",
    }
)

VALID_SSLMODES = frozenset({"require", "verify-ca", "verify-full"})
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
DOLLAR_TAG_RE = re.compile(r"\$(?:[A-Za-z_\u0080-\U0010ffff][A-Za-z0-9_\u0080-\U0010ffff]*)?\$")
PLACEHOLDER_RE = re.compile(r"\$([1-9][0-9]*)")

DEFAULT_MAX_ROWS = 1000
MAX_ROWS_CEILING = 10000
DEFAULT_TIMEOUT_MS = 15000
MAX_TIMEOUT_MS = 120000
DEFAULT_VECTOR_LIMIT = 10
MAX_VECTOR_LIMIT = 200


def _is_ident_start(ch: str) -> bool:
    return ("A" <= ch <= "Z") or ("a" <= ch <= "z") or ch == "_" or ord(ch) >= 0x80


def _is_ident_cont(ch: str) -> bool:
    return _is_ident_start(ch) or ("0" <= ch <= "9") or ch == "$"


def _match_dollar_tag(sql: str, pos: int) -> str | None:
    m = DOLLAR_TAG_RE.match(sql, pos)
    return m.group(0) if m else None


def _scan_postgres_sql(
    sql: str,
    *,
    translate_params: bool = False,
    params: list[Any] | None = None,
) -> tuple[str, list[Any], list[int], list[str], int, bool]:
    """PostgreSQL-aware lexer supporting:
    - standard `'...'` strings (`''` escaping)
    - `E'...'` / `e'...'` C-style escape strings (`\\` and `\'`)
    - `$tag$...$tag$` dollar-quoted strings
    - `"..."` double-quoted identifiers
    - `--` line comments and nested `/* /* ... */ */` block comments
    - `%` -> `%%` escaping across ALL lexer states when `translate_params=True`
    - identifier-boundary-safe `$N` -> `%s` rewriting when `translate_params=True`

    Returns `(output_sql, expanded_params, semicolon_positions, bare_upper_words, paren_depth, saw_dollar_quote)`.
    """
    out: list[str] = []
    expanded: list[Any] = []
    semi_positions: list[int] = []
    words: list[str] = []
    paren_depth = 0

    i = 0
    n = len(sql)
    in_single = False
    single_escape = False
    in_double = False
    in_line_comment = False
    block_depth = 0
    dollar_tag: str | None = None
    double_buf: list[str] = []
    saw_dollar_quote = False
    min_paren_depth = 0

    def emit(text: str) -> None:
        if translate_params:
            out.append(text.replace("%", "%%"))
        else:
            out.append(text)

    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""

        if in_line_comment:
            emit(ch)
            if ch in ("\n", "\r"):
                in_line_comment = False
            i += 1
            continue

        if block_depth > 0:
            if ch == "/" and nxt == "*":
                emit("/*")
                block_depth += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                emit("*/")
                block_depth -= 1
                i += 2
                continue
            emit(ch)
            i += 1
            continue

        if dollar_tag is not None:
            if sql.startswith(dollar_tag, i):
                emit(dollar_tag)
                i += len(dollar_tag)
                dollar_tag = None
                continue
            emit(ch)
            i += 1
            continue

        if in_single:
            if single_escape and ch == "\\":
                # C-style escape inside E'...' string consumes the next character.
                if i + 1 < n:
                    emit(ch + nxt)
                    i += 2
                else:
                    raise ValueError("unterminated escape sequence in E'...' string literal")
                continue
            if ch == "'":
                if nxt == "'":
                    emit("''")
                    i += 2
                    continue
                emit("'")
                in_single = False
                single_escape = False
                i += 1
                continue
            emit(ch)
            i += 1
            continue

        if in_double:
            if ch == '"':
                if nxt == '"':
                    emit('""')
                    double_buf.append('"')
                    i += 2
                    continue
                emit('"')
                words.append("".join(double_buf).upper())
                double_buf.clear()
                in_double = False
                i += 1
                continue
            emit(ch)
            double_buf.append(ch)
            i += 1
            continue

        # Normal SQL code state
        if ch == "-" and nxt == "-":
            emit("--")
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            emit("/*")
            block_depth = 1
            i += 2
            continue
        if ch in ("U", "u") and nxt == "&" and i + 2 < n and sql[i + 2] == '"':
            raise ValueError('Unicode-escaped identifiers (U&"...") are not allowed')
        if ch in ("E", "e") and nxt == "'":
            emit(ch + "'")
            in_single = True
            single_escape = True
            i += 2
            continue
        if ch == "'":
            emit("'")
            in_single = True
            single_escape = False
            i += 1
            continue
        if ch == '"':
            emit('"')
            double_buf.clear()
            in_double = True
            i += 1
            continue
        if _is_ident_start(ch):
            j = i + 1
            while j < n and _is_ident_cont(sql[j]):
                j += 1
            ident = sql[i:j]
            words.append(ident.upper())
            emit(ident)
            i = j
            continue
        if ch == "$":
            tag = _match_dollar_tag(sql, i)
            if tag is not None:
                emit(tag)
                dollar_tag = tag
                saw_dollar_quote = True
                i += len(tag)
                continue
            if translate_params:
                m = PLACEHOLDER_RE.match(sql, i)
                if m and (m.end() == n or not _is_ident_cont(sql[m.end()])):
                    idx = int(m.group(1))
                    plist = params or []
                    if idx > len(plist):
                        raise ValueError(
                            f"SQL references placeholder ${idx} but only {len(plist)} param(s) were supplied"
                        )
                    out.append("%s")
                    expanded.append(plist[idx - 1])
                    i = m.end()
                    continue
            emit("$")
            i += 1
            continue
        if ch == ";":
            semi_positions.append(i)
            emit(";")
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            emit("(")
            i += 1
            continue
        if ch == ")":
            paren_depth -= 1
            if paren_depth < min_paren_depth:
                min_paren_depth = paren_depth
            emit(")")
            i += 1
            continue
        emit(ch)
        i += 1

    if in_single:
        raise ValueError("unterminated string literal in SQL")
    if in_double:
        raise ValueError("unterminated quoted identifier in SQL")
    if block_depth > 0:
        raise ValueError("unterminated block comment in SQL")
    if dollar_tag is not None:
        raise ValueError("unterminated dollar-quoted string in SQL")

    final_depth = min_paren_depth if min_paren_depth < 0 else paren_depth
    return "".join(out), expanded, semi_positions, words, final_depth, saw_dollar_quote


def _split_single_statement(sql: str) -> tuple[str, list[str]]:
    """Rejects multi-statement SQL while permitting an optional single trailing `;`."""
    if not isinstance(sql, str):
        raise ValueError("sql must be a string")
    if "\x00" in sql:
        raise ValueError("sql must not contain NUL bytes")
    trimmed = sql.strip()
    if not trimmed:
        raise ValueError("sql must not be empty")

    _, _, semi_positions, words, _, _ = _scan_postgres_sql(trimmed)
    if len(semi_positions) > 1:
        raise ValueError("multi-statement SQL is not allowed")
    if semi_positions:
        pos = semi_positions[0]
        if trimmed[pos + 1 :].strip():
            raise ValueError("multi-statement SQL is not allowed")
        trimmed = trimmed[:pos].strip()
        if not trimmed:
            raise ValueError("sql must not be empty")
    return trimmed, words


def validate_read_only_sql(sql: str) -> str:
    """Validates that `sql` is a single read-only query statement with no mutating keywords."""
    stmt, words = _split_single_statement(sql)
    if not words:
        raise ValueError("sql must start with a read-only keyword")
    keyword = words[0]
    if keyword not in ALLOWED_READ_KEYWORDS:
        raise ValueError(
            f"query only permits read-only SQL ({keyword} is not allowed; use exec with POSTGRES_ALLOW_WRITE=1)"
        )
    for w in words:
        if w in FORBIDDEN_READ_TOKENS:
            raise ValueError(
                f"query only permits read-only SQL ({w} is not allowed inside read queries)"
            )
    return stmt


def validate_write_sql(sql: str) -> str:
    """Validates that `sql` is a single SQL statement."""
    stmt, _ = _split_single_statement(sql)
    return stmt


def translate_dollar_params(sql: str, params: list[Any]) -> tuple[str, list[Any]]:
    """Translates `$1, $2, ...` positional placeholders outside strings/comments to `%s`.

    Handles `E'...'` escape strings, `$tag$...$tag$` dollar-quoting, nested block comments,
    identifier boundaries (preserving `foo$1`), and escapes `%` -> `%%` in all lexer states.
    """
    pg_sql, expanded, _, _, _, _ = _scan_postgres_sql(sql, translate_params=True, params=params)
    return pg_sql, expanded


def validate_postgres_url(url: str | None, allow_insecure: bool = False) -> str:
    """Validates `POSTGRES_URL`, rejecting libpq host overrides and requiring TLS off-loopback."""
    if not url or not url.strip():
        raise ValueError("POSTGRES_URL is required")
    cleaned = url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("POSTGRES_URL contains control characters")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("postgres", "postgresql"):
        raise ValueError("POSTGRES_URL must start with postgres:// or postgresql://")
    authority = parsed.netloc.rsplit("@", 1)[-1]
    if "," in unquote(authority):
        raise ValueError("multi-host POSTGRES_URL authorities are not allowed")
    qs = parse_qs(parsed.query, keep_blank_values=True)
    if any(k.lower() in ("host", "hostaddr", "service", "servicefile", "passfile") for k in qs):
        raise ValueError("POSTGRES_URL must not override host/service via query parameters")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("POSTGRES_URL must include a hostname")
    if host not in LOOPBACK_HOSTS and not allow_insecure:
        modes = [m.lower() for m in qs.get("sslmode", [])]
        if not modes or any(m not in VALID_SSLMODES for m in modes):
            raise ValueError(
                "non-loopback POSTGRES_URL requires sslmode=require|verify-ca|verify-full "
                "(or set POSTGRES_ALLOW_INSECURE=1)"
            )
    return cleaned


def validate_table_name(name: Any) -> str:
    if not isinstance(name, str) or not TABLE_RE.match(name):
        raise ValueError(f"invalid table name {name!r}")
    return name


def validate_identifier(name: Any, label: str) -> str:
    if not isinstance(name, str) or not IDENT_RE.match(name):
        raise ValueError(f"invalid {label} identifier {name!r}")
    return name


def quote_table(name: str) -> str:
    parts = name.split(".")
    return ".".join(f'"{p}"' for p in parts)


def quote_ident(name: str) -> str:
    return f'"{name}"'


def validate_embedding(raw: Any) -> str:
    if not isinstance(raw, list) or not raw:
        raise ValueError("embedding must be a non-empty array of finite numbers")
    nums: list[str] = []
    for item in raw:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise ValueError("embedding must contain only finite numbers")
        val = float(item)
        if not math.isfinite(val):
            raise ValueError("embedding must contain only finite numbers")
        nums.append(repr(val))
    return "[" + ",".join(nums) + "]"


def validate_where_expr(where_sql: Any) -> str:
    if where_sql is None or where_sql == "":
        return ""
    if not isinstance(where_sql, str):
        raise ValueError("whereSql must be a string")
    if "\x00" in where_sql:
        raise ValueError("whereSql must not contain NUL bytes")
    if "--" in where_sql or "/*" in where_sql or "*/" in where_sql:
        raise ValueError("whereSql must not contain SQL comments")
    cleaned = where_sql.strip()
    if not cleaned:
        return ""
    _, _, semi_positions, words, paren_depth, saw_dollar_quote = _scan_postgres_sql(cleaned)
    if saw_dollar_quote:
        raise ValueError("whereSql must not contain dollar-quoted strings")
    if semi_positions:
        raise ValueError("whereSql must be a single boolean expression without ';'")
    if paren_depth != 0:
        raise ValueError("whereSql must have balanced parentheses")
    for w in words:
        if w in FORBIDDEN_WHERE_TOKENS:
            raise ValueError(f"whereSql does not permit {w}")
    return cleaned


def build_vector_search_sql(
    table: Any,
    column: Any,
    embedding: Any,
    limit: Any = DEFAULT_VECTOR_LIMIT,
    id_column: Any = "id",
    meta_column: Any = "metadata",
    where_sql: Any = "",
    params: Any = None,
) -> tuple[str, list[Any]]:
    """Builds a safe parameterized pgvector cosine-similarity query."""
    tbl = validate_table_name(table)
    col = validate_identifier(column, "column")
    id_col = validate_identifier(id_column, "idColumn")
    meta_col = validate_identifier(meta_column, "metaColumn")
    vec_literal = validate_embedding(embedding)
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_VECTOR_LIMIT):
        raise ValueError(f"limit must be an integer between 1 and {MAX_VECTOR_LIMIT}")
    where_expr = validate_where_expr(where_sql)
    bound_in = [] if params is None else params
    if not isinstance(bound_in, list):
        raise ValueError("params must be an array")

    where_clause = ""
    where_params: list[Any] = []
    if where_expr:
        translated, where_params = translate_dollar_params(where_expr, bound_in)
        where_clause = f" WHERE ({translated})"
    elif bound_in:
        raise ValueError("params were provided without a whereSql filter")

    q_tbl = quote_table(tbl)
    q_col = quote_ident(col)
    q_id = quote_ident(id_col)
    q_meta = quote_ident(meta_col)
    sql = (
        f"SELECT {q_id} AS id, (1 - ({q_col} <=> %s::vector)) AS score, {q_meta} AS metadata "
        f"FROM {q_tbl}{where_clause} "
        f"ORDER BY {q_col} <=> %s::vector ASC LIMIT %s"
    )
    all_params: list[Any] = [vec_literal, *where_params, vec_literal, limit]
    return sql, all_params


def normalize_json_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, decimal.Decimal):
        if not value.is_finite():
            return None
        as_float = float(value)
        return as_float if math.isfinite(as_float) else str(value)
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, dt.timedelta):
        return value.total_seconds()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (list, tuple)):
        return [normalize_json_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): normalize_json_value(v) for k, v in value.items()}
    return str(value)


def parse_max_rows(raw: str | None) -> int:
    if not raw or not raw.strip():
        return DEFAULT_MAX_ROWS
    n = int(raw.strip())
    return max(1, min(n, MAX_ROWS_CEILING))


def parse_timeout_ms(raw: str | None) -> int:
    if not raw or not raw.strip():
        return DEFAULT_TIMEOUT_MS
    n = int(raw.strip())
    if n < 100 or n > MAX_TIMEOUT_MS:
        raise ValueError(f"POSTGRES_STATEMENT_TIMEOUT_MS must be between 100 and {MAX_TIMEOUT_MS}")
    return n


def connect_postgres(env: Mapping[str, str], *, autocommit: bool = True) -> Any:
    """Connects to PostgreSQL via `psycopg` (v3) or `psycopg2` with fail-closed defaults."""
    allow_insecure = env.get("POSTGRES_ALLOW_INSECURE", "") == "1"
    allow_write = env.get("POSTGRES_ALLOW_WRITE", "") == "1"
    url = validate_postgres_url(env.get("POSTGRES_URL"), allow_insecure=allow_insecure)
    timeout_ms = parse_timeout_ms(env.get("POSTGRES_STATEMENT_TIMEOUT_MS"))

    con: Any
    try:
        import psycopg  # type: ignore[import-not-found]

        con = psycopg.connect(url, autocommit=autocommit)
    except ImportError:
        import psycopg2  # type: ignore[import-not-found]

        con = psycopg2.connect(url)
        con.autocommit = autocommit

    with con.cursor() as cur:
        cur.execute(f"SET statement_timeout = {timeout_ms}")
        if not allow_write:
            cur.execute("SET default_transaction_read_only = on")
    if not autocommit:
        con.commit()
    return con


def _is_conn_closed(con: Any) -> bool:
    if con is None:
        return True
    closed = getattr(con, "closed", 0)
    return bool(closed)


def _is_conn_error(exc: Exception) -> bool:
    name = type(exc).__name__
    return name in ("OperationalError", "InterfaceError", "BrokenPipeError", "ConnectionResetError")


def tool_definitions() -> list[dict[str, Any]]:
    return [
        {
            "name": "query",
            "description": "Run a read-only parameterized SQL query ($1, $2, ...) and return positional rows.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": {"type": "string"},
                    "params": {"type": "array"},
                },
                "required": ["sql"],
            },
        },
        {
            "name": "queryObjects",
            "description": "Run a read-only parameterized SQL query ($1, $2, ...) and return object rows keyed by column name.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": {"type": "string"},
                    "params": {"type": "array"},
                },
                "required": ["sql"],
            },
        },
        {
            "name": "exec",
            "description": "Run a parameterized write SQL statement ($1, $2, ...) (requires POSTGRES_ALLOW_WRITE=1).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": {"type": "string"},
                    "params": {"type": "array"},
                },
                "required": ["sql"],
            },
        },
        {
            "name": "tables",
            "description": "List tables and columns in a PostgreSQL schema.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "schema": {"type": "string"},
                },
            },
        },
        {
            "name": "vectorSearch",
            "description": "Search a pgvector column by cosine similarity.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "table": {"type": "string"},
                    "column": {"type": "string"},
                    "embedding": {"type": "array", "items": {"type": "number"}},
                    "limit": {"type": "integer"},
                    "idColumn": {"type": "string"},
                    "metaColumn": {"type": "string"},
                    "whereSql": {"type": "string"},
                    "params": {"type": "array"},
                },
                "required": ["table", "column", "embedding"],
            },
        },
    ]


class PostgresMcpServer:
    """MCP JSON-RPC 2.0 request handler backed by PostgreSQL + optional pgvector."""

    def __init__(
        self,
        env: Mapping[str, str] | None = None,
        connection: Any = None,
        connect_fn: Callable[[Mapping[str, str]], Any] = connect_postgres,
    ) -> None:
        self.env = dict(os.environ if env is None else env)
        self.allow_write = self.env.get("POSTGRES_ALLOW_WRITE", "") == "1"
        self.max_rows = parse_max_rows(self.env.get("POSTGRES_MAX_ROWS"))
        self.timeout_ms = parse_timeout_ms(self.env.get("POSTGRES_STATEMENT_TIMEOUT_MS"))
        self._connect_fn = connect_fn
        self._con = connection

    def _conn(self) -> Any:
        if _is_conn_closed(self._con):
            self._con = self._connect_fn(self.env)
        return self._con

    def _reset_conn(self) -> None:
        con = self._con
        self._con = None
        if con is not None:
            close = getattr(con, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001
                    pass

    def _fetch_read_only(self, sql: str, params: list[Any]) -> tuple[list[str], list[list[Any]], bool]:
        """Executes a read query inside an explicit `BEGIN TRANSACTION READ ONLY` ... `ROLLBACK`."""
        last_err: Exception | None = None
        for attempt in range(2):
            con = self._conn()
            try:
                with con.cursor() as cur:
                    cur.execute("BEGIN TRANSACTION READ ONLY")
                    try:
                        cur.execute(f"SET LOCAL statement_timeout = {self.timeout_ms}")
                        cur.execute(sql, params)
                        desc = cur.description or []
                        columns = [str(col[0]) for col in desc]
                        fetched = cur.fetchmany(self.max_rows + 1)
                        truncated = len(fetched) > self.max_rows
                        rows = [
                            [normalize_json_value(cell) for cell in row]
                            for row in fetched[: self.max_rows]
                        ]
                        return columns, rows, truncated
                    finally:
                        try:
                            cur.execute("ROLLBACK")
                        except Exception:  # noqa: BLE001
                            pass
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                if attempt == 0 and _is_conn_error(exc):
                    self._reset_conn()
                    continue
                raise
        assert last_err is not None
        raise last_err

    def _fetch_query(self, sql: str, params: Any) -> tuple[list[str], list[list[Any]], bool]:
        stmt = validate_read_only_sql(sql)
        bound = [] if params is None else params
        if not isinstance(bound, list):
            raise ValueError("params must be an array")
        pg_sql, pg_params = translate_dollar_params(stmt, bound)
        return self._fetch_read_only(pg_sql, pg_params)

    def call_tool(self, name: str, arguments: Mapping[str, Any] | None) -> Any:
        args = {} if arguments is None else dict(arguments)
        if name == "query":
            columns, rows, truncated = self._fetch_query(args.get("sql", ""), args.get("params"))
            return {"columns": columns, "rows": rows, "truncated": truncated}

        if name == "queryObjects":
            columns, rows, truncated = self._fetch_query(args.get("sql", ""), args.get("params"))
            objs = [dict(zip(columns, row)) for row in rows]
            return {"columns": columns, "rows": objs, "truncated": truncated}

        if name == "exec":
            if not self.allow_write:
                raise PermissionError("writes disabled: set POSTGRES_ALLOW_WRITE=1")
            stmt = validate_write_sql(args.get("sql", ""))
            bound = [] if args.get("params") is None else args.get("params")
            if not isinstance(bound, list):
                raise ValueError("params must be an array")
            pg_sql, pg_params = translate_dollar_params(stmt, bound)
            con = self._conn()
            try:
                with con.cursor() as cur:
                    cur.execute(pg_sql, pg_params)
                    rowcount = getattr(cur, "rowcount", 0)
                    affected = int(rowcount) if isinstance(rowcount, int) and rowcount >= 0 else 0
                return {"ok": True, "affected": affected}
            except Exception as exc:  # noqa: BLE001
                # Never retry non-idempotent writes automatically; reset dead connection and re-raise.
                if _is_conn_error(exc):
                    self._reset_conn()
                raise

        if name == "tables":
            schema = validate_identifier(args.get("schema", "public"), "schema")
            _, rows, _ = self._fetch_read_only(
                "SELECT table_name, column_name, data_type "
                "FROM information_schema.columns "
                "WHERE table_schema = %s "
                "ORDER BY table_name, ordinal_position",
                [schema],
            )
            grouped: dict[str, list[dict[str, str]]] = {}
            for table_name, col_name, data_type in rows:
                grouped.setdefault(str(table_name), []).append(
                    {"name": str(col_name), "type": str(data_type)}
                )
            return [{"name": t, "columns": cols} for t, cols in grouped.items()]

        if name == "vectorSearch":
            sql, pg_params = build_vector_search_sql(
                table=args.get("table"),
                column=args.get("column"),
                embedding=args.get("embedding"),
                limit=args.get("limit", DEFAULT_VECTOR_LIMIT),
                id_column=args.get("idColumn", "id"),
                meta_column=args.get("metaColumn", "metadata"),
                where_sql=args.get("whereSql", ""),
                params=args.get("params"),
            )
            _, rows, _ = self._fetch_read_only(sql, pg_params)
            return [
                {
                    "id": str(row[0]),
                    "score": float(row[1]) if row[1] is not None else 0.0,
                    "metadata": row[2],
                }
                for row in rows
            ]

        raise ValueError(f"the postgres plugin has no tool {name!r}")

    def handle_message(self, msg: Mapping[str, Any]) -> dict[str, Any] | None:
        if "id" not in msg or msg["id"] is None:
            return None
        req_id = msg["id"]
        method = msg.get("method", "")
        params = msg.get("params") or {}

        if method == "initialize":
            proto = params.get("protocolVersion") or "2025-06-18"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "tinyjump-postgres", "version": "1.0.5"},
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
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": str(exc)}],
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
    server = PostgresMcpServer()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        response = server.handle_message(msg)
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
