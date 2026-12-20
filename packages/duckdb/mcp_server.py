#!/usr/bin/env python3
"""Stdio MCP server for the tinyjump `tj:duckdb` server plugin.

Supports both local `.duckdb` files (defaulting to read-only unless
`DUCKDB_ALLOW_WRITE=1`) and DuckDB 2.0's HTTP-based Quack protocol via
`DUCKDB_QUACK_URL` (plus optional `DUCKDB_QUACK_TOKEN`).

Zero external dependencies beyond Python 3 stdlib and `duckdb` at runtime.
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
from pathlib import Path
from typing import Any, Callable, Mapping

ALLOWED_READ_KEYWORDS = frozenset(
    {
        "SELECT",
        "WITH",
        "SHOW",
        "DESCRIBE",
        "DESC",
        "SUMMARIZE",
        "EXPLAIN",
        "VALUES",
        "FROM",
        "TABLE",
    }
)

DEFAULT_MAX_ROWS = 1000
MAX_ROWS_CEILING = 10000
VALID_QUACK_PREFIXES = ("quack:", "quack+http://", "quack+https://")


def sql_string_literal(value: str) -> str:
    """Safely quotes a string as a SQL single-quoted literal."""
    if "\x00" in value:
        raise ValueError("SQL literal must not contain NUL bytes")
    return "'" + value.replace("'", "''") + "'"


def _strip_leading_ws_and_comments(sql: str) -> str:
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise ValueError("unterminated block comment in SQL")
            i = end + 2
            continue
        break
    return sql[i:]


def _split_single_statement(sql: str) -> str:
    """Rejects multi-statement SQL while permitting an optional single trailing `;`."""
    if not isinstance(sql, str):
        raise ValueError("sql must be a string")
    if "\x00" in sql:
        raise ValueError("sql must not contain NUL bytes")
    trimmed = sql.strip()
    if not trimmed:
        raise ValueError("sql must not be empty")

    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = False
    i = 0
    n = len(trimmed)
    semi_positions: list[int] = []

    while i < n:
        ch = trimmed[i]
        nxt = trimmed[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue

        if in_single:
            if ch == "'":
                if nxt == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        if in_double:
            if ch == '"':
                if nxt == '"':
                    i += 2
                    continue
                in_double = False
            i += 1
            continue

        if ch == "-" and nxt == "-":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == ";":
            semi_positions.append(i)
        i += 1

    if in_single:
        raise ValueError("unterminated string literal in SQL")
    if in_double:
        raise ValueError("unterminated quoted identifier in SQL")
    if in_block_comment:
        raise ValueError("unterminated block comment in SQL")

    if len(semi_positions) > 1:
        raise ValueError("multi-statement SQL is not allowed")
    if semi_positions:
        pos = semi_positions[0]
        if trimmed[pos + 1 :].strip():
            raise ValueError("multi-statement SQL is not allowed")
        trimmed = trimmed[:pos].strip()
        if not trimmed:
            raise ValueError("sql must not be empty")
    return trimmed


def validate_read_only_sql(sql: str) -> str:
    """Validates that `sql` is a single read-only query statement."""
    stmt = _split_single_statement(sql)
    body = _strip_leading_ws_and_comments(stmt)
    match = re.match(r"^([A-Za-z_]+)", body)
    if not match:
        raise ValueError("sql must start with a read-only keyword")
    keyword = match.group(1).upper()
    if keyword not in ALLOWED_READ_KEYWORDS:
        raise ValueError(
            f"query only permits read-only SQL ({keyword} is not allowed; use exec with DUCKDB_ALLOW_WRITE=1)"
        )
    return stmt


def validate_write_sql(sql: str) -> str:
    """Validates that `sql` is a single SQL statement."""
    return _split_single_statement(sql)


def validate_quack_url(url: str) -> str:
    """Validates a DuckDB 2.0 Quack endpoint URL before constructing ATTACH SQL."""
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("DUCKDB_QUACK_URL must not be empty")
    if any(ch in cleaned for ch in ("'", ";", "\r", "\n", "\x00")):
        raise ValueError("DUCKDB_QUACK_URL contains forbidden characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("DUCKDB_QUACK_URL contains control characters")
    lower = cleaned.lower()
    if not lower.startswith(VALID_QUACK_PREFIXES):
        raise ValueError(
            "DUCKDB_QUACK_URL must start with quack:, quack+https://, or quack+http://"
        )
    return cleaned


def build_quack_setup_sql(url: str, token: str | None = None, alias: str = "tj_remote") -> list[str]:
    """Builds the SQL statements to connect a DuckDB 2.0 client to a Quack HTTP server."""
    safe_url = validate_quack_url(url)
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", alias):
        raise ValueError(f"invalid Quack alias: {alias!r}")
    stmts = ["INSTALL quack;", "LOAD quack;"]
    if token is not None and token != "":
        if any(ch in token for ch in ("\r", "\n", "\x00")):
            raise ValueError("DUCKDB_QUACK_TOKEN contains control characters")
        stmts.append(f"CREATE SECRET (TYPE quack, TOKEN {sql_string_literal(token)});")
    stmts.append(f"ATTACH {sql_string_literal(safe_url)} AS {alias};")
    stmts.append(f"USE {alias};")
    return stmts


def resolve_export_path(export_dir: str | None, rel_path: str) -> Path:
    """Resolves a relative `.parquet` export path safely inside `export_dir`."""
    if not export_dir or not export_dir.strip():
        raise ValueError("exportParquet is disabled: set DUCKDB_EXPORT_DIR")
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ValueError("path must be a non-empty relative .parquet path")
    if "\x00" in rel_path:
        raise ValueError("path must not contain NUL bytes")
    if "\\" in rel_path:
        raise ValueError("path must use forward slashes")
    raw = Path(rel_path)
    if raw.is_absolute() or rel_path.startswith("/") or re.match(r"^[A-Za-z]:", rel_path):
        raise ValueError("exportParquet path must be relative to DUCKDB_EXPORT_DIR")
    if ".." in raw.parts:
        raise ValueError("exportParquet path must not traverse outside DUCKDB_EXPORT_DIR")
    if raw.suffix.lower() != ".parquet":
        raise ValueError("exportParquet path must end with .parquet")

    root = Path(export_dir).resolve()
    target = (root / raw).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise ValueError("exportParquet path escapes DUCKDB_EXPORT_DIR") from exc
    if target == root:
        raise ValueError("exportParquet path must name a file inside DUCKDB_EXPORT_DIR")
    return target


def normalize_json_value(value: Any) -> Any:
    """Converts DuckDB Python values into strictly valid JSON values."""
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
    try:
        n = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"DUCKDB_MAX_ROWS must be an integer, got {raw!r}") from exc
    if n < 1:
        return 1
    return min(n, MAX_ROWS_CEILING)


def connect_duckdb(env: Mapping[str, str]) -> Any:
    """Opens a local DuckDB connection or attaches a DuckDB 2.0 Quack HTTP server."""
    import duckdb  # type: ignore[import-not-found]

    quack_url = env.get("DUCKDB_QUACK_URL", "").strip()
    allow_write = env.get("DUCKDB_ALLOW_WRITE", "") == "1"
    if quack_url:
        con = duckdb.connect(":memory:")
        token = env.get("DUCKDB_QUACK_TOKEN")
        for stmt in build_quack_setup_sql(quack_url, token):
            con.execute(stmt)
        return con

    db_path = env.get("DUCKDB_PATH", ":memory:").strip() or ":memory:"
    if db_path == ":memory:":
        return duckdb.connect(":memory:")
    return duckdb.connect(db_path, read_only=not allow_write)


def tool_definitions() -> list[dict[str, Any]]:
    return [
        {
            "name": "query",
            "description": "Run a read-only parameterized SQL query and return positional rows.",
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
            "description": "Run a read-only parameterized SQL query and return object rows keyed by column name.",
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
            "description": "Run a parameterized write SQL statement (requires DUCKDB_ALLOW_WRITE=1).",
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
            "name": "exportParquet",
            "description": "Export a read-only parameterized SQL query result to a .parquet file under DUCKDB_EXPORT_DIR.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sql": {"type": "string"},
                    "path": {"type": "string"},
                    "params": {"type": "array"},
                },
                "required": ["sql", "path"],
            },
        },
        {
            "name": "tables",
            "description": "List tables and columns in the active DuckDB schema.",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]


class DuckDbMcpServer:
    """MCP JSON-RPC 2.0 request handler backed by DuckDB (local or Quack)."""

    def __init__(
        self,
        env: Mapping[str, str] | None = None,
        connection: Any = None,
        connect_fn: Callable[[Mapping[str, str]], Any] = connect_duckdb,
    ) -> None:
        self.env = dict(os.environ if env is None else env)
        self.allow_write = self.env.get("DUCKDB_ALLOW_WRITE", "") == "1"
        self.export_dir = self.env.get("DUCKDB_EXPORT_DIR")
        self.max_rows = parse_max_rows(self.env.get("DUCKDB_MAX_ROWS"))
        self._connect_fn = connect_fn
        self._con = connection

    def _conn(self) -> Any:
        if self._con is None:
            self._con = self._connect_fn(self.env)
        return self._con

    def _fetch_query(self, sql: str, params: Any) -> tuple[list[str], list[list[Any]], bool]:
        stmt = validate_read_only_sql(sql)
        bound = [] if params is None else params
        if not isinstance(bound, list):
            raise ValueError("params must be an array")
        cur = self._conn().execute(stmt, bound)
        desc = cur.description or []
        columns = [str(col[0]) for col in desc]
        fetched = cur.fetchmany(self.max_rows + 1)
        truncated = len(fetched) > self.max_rows
        rows = [
            [normalize_json_value(cell) for cell in row]
            for row in fetched[: self.max_rows]
        ]
        return columns, rows, truncated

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
                raise PermissionError("writes disabled: set DUCKDB_ALLOW_WRITE=1")
            stmt = validate_write_sql(args.get("sql", ""))
            bound = [] if args.get("params") is None else args.get("params")
            if not isinstance(bound, list):
                raise ValueError("params must be an array")
            cur = self._conn().execute(stmt, bound)
            rowcount = getattr(cur, "rowcount", 0)
            affected = int(rowcount) if isinstance(rowcount, int) and rowcount >= 0 else 0
            return {"ok": True, "affected": affected}

        if name == "exportParquet":
            target = resolve_export_path(self.export_dir, args.get("path", ""))
            stmt = validate_read_only_sql(args.get("sql", ""))
            bound = [] if args.get("params") is None else args.get("params")
            if not isinstance(bound, list):
                raise ValueError("params must be an array")
            target.parent.mkdir(parents=True, exist_ok=True)
            copy_sql = f"COPY ({stmt}) TO {sql_string_literal(target.as_posix())} (FORMAT PARQUET)"
            self._conn().execute(copy_sql, bound)
            return {"ok": True, "affected": 0}

        if name == "tables":
            cur = self._conn().execute(
                "SELECT table_name, column_name, data_type "
                "FROM information_schema.columns "
                "WHERE table_schema = current_schema() "
                "ORDER BY table_name, ordinal_position"
            )
            grouped: dict[str, list[dict[str, str]]] = {}
            for table_name, col_name, data_type in cur.fetchall():
                grouped.setdefault(str(table_name), []).append(
                    {"name": str(col_name), "type": str(data_type)}
                )
            return [{"name": t, "columns": cols} for t, cols in grouped.items()]

        raise ValueError(f"the duckdb plugin has no tool {name!r}")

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
                    "serverInfo": {"name": "tinyjump-duckdb", "version": "1.0.0"},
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
    server = DuckDbMcpServer()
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
