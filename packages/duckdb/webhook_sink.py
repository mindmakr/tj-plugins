#!/usr/bin/env python3
"""HMAC-verified webhook sink that ingests tinyjump outgoing webhooks into DuckDB.

Compatible with tinyjump's `webhooks.json` outgoing format (`docs/host-protocol.md`):
- Verifies `X-TinyJump-Timestamp` and `X-TinyJump-Signature: v1=<hex(HMAC-SHA256)>`
  in constant time over `"{timestamp}.{raw_body}"`.
- Deduplicates retries via `X-TinyJump-Delivery`.
- Enforces monotone `seq` ordering on `tj_objects` and handles `state: null` deletions.
- Optionally exports atomic Parquet snapshots (`PARQUET_ARCHIVE_DIR`) and serves
  DuckDB 2.0 Quack HTTP (`QUACK_LISTEN`) for concurrent read queries.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping

MIN_SECRET_LEN = 16
DEFAULT_MAX_AGE_SECS = 300
MAX_ALLOWED_AGE_SECS = 3600
MAX_BODY_BYTES = 2 * 1024 * 1024
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SCHEMA_SQL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS tj_deliveries (
      delivery_id VARCHAR PRIMARY KEY,
      received_at BIGINT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tj_objects (
      object_key VARCHAR PRIMARY KEY,
      class_name VARCHAR NOT NULL,
      object_id VARCHAR NOT NULL,
      seq BIGINT NOT NULL,
      state_json VARCHAR,
      updated_at BIGINT NOT NULL,
      deleted BOOLEAN NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tj_events (
      delivery_id VARCHAR NOT NULL,
      received_at BIGINT NOT NULL,
      event_type VARCHAR NOT NULL,
      class_name VARCHAR NOT NULL,
      object_id VARCHAR NOT NULL,
      object_key VARCHAR NOT NULL,
      seq BIGINT,
      event_name VARCHAR,
      payload_json VARCHAR NOT NULL
    )
    """,
)


def sql_string_literal(value: str) -> str:
    if "\x00" in value:
        raise ValueError("SQL literal must not contain NUL bytes")
    return "'" + value.replace("'", "''") + "'"


def sign_payload(secret: bytes, timestamp: int, raw_body: bytes) -> str:
    """Computes tinyjump's `v1=<hex(HMAC-SHA256(secret, "{timestamp}.{body}"))>` signature."""
    msg = f"{timestamp}.".encode("ascii") + raw_body
    digest = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return f"v1={digest}"


def verify_signature(
    secret: bytes,
    timestamp_hdr: str | None,
    signature_hdr: str | None,
    raw_body: bytes,
    now_secs: int | None = None,
    max_age_secs: int = DEFAULT_MAX_AGE_SECS,
) -> None:
    """Verifies tinyjump webhook headers and HMAC-SHA256 signature in constant time."""
    if len(secret) < MIN_SECRET_LEN:
        raise ValueError(f"webhook secret must be at least {MIN_SECRET_LEN} bytes")
    ts_str = (timestamp_hdr or "").strip()
    if not ts_str or not ts_str.isascii() or not ts_str.isdigit():
        raise ValueError("missing or invalid X-TinyJump-Timestamp header")
    ts = int(ts_str)
    current = int(time.time()) if now_secs is None else now_secs
    if ts <= 0 or abs(current - ts) > max_age_secs:
        raise ValueError("webhook timestamp outside allowed replay window")

    sig_str = (signature_hdr or "").strip()
    if not sig_str.startswith("v1="):
        raise ValueError('X-TinyJump-Signature must use the "v1=<hex>" scheme')
    provided = sig_str[3:]
    if not HEX64_RE.match(provided):
        raise ValueError("malformed X-TinyJump-Signature")

    expected = sign_payload(secret, ts, raw_body)[3:]
    if not hmac.compare_digest(provided, expected):
        raise ValueError("invalid webhook signature")


def split_object_key(object_key: str) -> tuple[str, str]:
    if not isinstance(object_key, str) or "/" not in object_key:
        raise ValueError(f"invalid object key: {object_key!r}")
    class_name, object_id = object_key.split("/", 1)
    if not class_name or not object_id:
        raise ValueError(f"invalid object key: {object_key!r}")
    return class_name, object_id


def parse_max_age(raw: str | None) -> int:
    if not raw or not raw.strip():
        return DEFAULT_MAX_AGE_SECS
    n = int(raw.strip())
    if not (1 <= n <= MAX_ALLOWED_AGE_SECS):
        raise ValueError(f"WEBHOOK_MAX_AGE_SECS must be between 1 and {MAX_ALLOWED_AGE_SECS}")
    return n


class WebhookSink:
    """Thread-safe DuckDB sink for tinyjump outgoing webhook events."""

    def __init__(
        self,
        connection: Any,
        *,
        parquet_archive_dir: str | None = None,
        parquet_flush_every: int | None = None,
        purge_on_delete: bool = False,
        clock: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        self.con = connection
        self.lock = threading.Lock()
        self.parquet_archive_dir = parquet_archive_dir
        self.parquet_flush_every = parquet_flush_every
        self.purge_on_delete = purge_on_delete
        self.clock = clock
        self.ingested_since_flush = 0
        self.init_schema()

    def init_schema(self) -> None:
        with self.lock:
            for ddl in SCHEMA_SQL:
                self.con.execute(ddl)

    def ingest(self, delivery_id: str | None, payload: Mapping[str, Any]) -> dict[str, Any]:
        event_type = payload.get("event")
        if event_type not in ("changed", "emit"):
            raise ValueError(f"unsupported webhook event type: {event_type!r}")
        object_key = payload.get("object", "")
        class_name, object_id = split_object_key(object_key)
        received_at = int(self.clock())
        did = (delivery_id or "").strip() or f"auto_{received_at}_{object_key}"
        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)

        with self.lock:
            existing_delivery = self.con.execute(
                "SELECT 1 FROM tj_deliveries WHERE delivery_id = ?",
                [did],
            ).fetchone()
            if existing_delivery is not None:
                return {"ok": True, "duplicate": True, "deliveryId": did}

            if event_type == "changed":
                seq = payload.get("seq")
                if not isinstance(seq, int) or isinstance(seq, bool):
                    raise ValueError("changed webhook payload requires integer 'seq'")
                state = payload.get("state")

                row = self.con.execute(
                    "SELECT seq FROM tj_objects WHERE object_key = ?",
                    [object_key],
                ).fetchone()
                current_seq = row[0] if row is not None else None
                if current_seq is not None and seq <= current_seq:
                    self.con.execute(
                        "INSERT INTO tj_deliveries (delivery_id, received_at) VALUES (?, ?)",
                        [did, received_at],
                    )
                    return {"ok": True, "stale": True, "deliveryId": did, "seq": seq}

                if state is None:
                    self._upsert_object(
                        object_key=object_key,
                        class_name=class_name,
                        object_id=object_id,
                        seq=seq,
                        state_json=None,
                        updated_at=received_at,
                        deleted=True,
                    )
                    if self.purge_on_delete:
                        self.con.execute(
                            "DELETE FROM tj_events WHERE object_key = ?",
                            [object_key],
                        )
                    else:
                        self.con.execute(
                            "INSERT INTO tj_events "
                            "(delivery_id, received_at, event_type, class_name, object_id, object_key, seq, event_name, payload_json) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            [did, received_at, "changed", class_name, object_id, object_key, seq, None, payload_json],
                        )
                else:
                    state_json = json.dumps(state, separators=(",", ":"), sort_keys=True)
                    self._upsert_object(
                        object_key=object_key,
                        class_name=class_name,
                        object_id=object_id,
                        seq=seq,
                        state_json=state_json,
                        updated_at=received_at,
                        deleted=False,
                    )
                    self.con.execute(
                        "INSERT INTO tj_events "
                        "(delivery_id, received_at, event_type, class_name, object_id, object_key, seq, event_name, payload_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        [did, received_at, "changed", class_name, object_id, object_key, seq, None, payload_json],
                    )
            else:
                event_name = payload.get("name")
                event_name_str = str(event_name) if event_name is not None else None
                self.con.execute(
                    "INSERT INTO tj_events "
                    "(delivery_id, received_at, event_type, class_name, object_id, object_key, seq, event_name, payload_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [did, received_at, "emit", class_name, object_id, object_key, None, event_name_str, payload_json],
                )

            self.con.execute(
                "INSERT INTO tj_deliveries (delivery_id, received_at) VALUES (?, ?)",
                [did, received_at],
            )
            self.ingested_since_flush += 1
            should_flush = (
                self.parquet_archive_dir is not None
                and self.parquet_flush_every is not None
                and self.parquet_flush_every > 0
                and self.ingested_since_flush >= self.parquet_flush_every
            )
            if should_flush:
                self._export_parquet_locked()
                self.ingested_since_flush = 0

        return {"ok": True, "duplicate": False, "deliveryId": did}

    def _upsert_object(
        self,
        *,
        object_key: str,
        class_name: str,
        object_id: str,
        seq: int,
        state_json: str | None,
        updated_at: int,
        deleted: bool,
    ) -> None:
        self.con.execute(
            """
            INSERT INTO tj_objects (object_key, class_name, object_id, seq, state_json, updated_at, deleted)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (object_key) DO UPDATE SET
              class_name = excluded.class_name,
              object_id = excluded.object_id,
              seq = excluded.seq,
              state_json = excluded.state_json,
              updated_at = excluded.updated_at,
              deleted = excluded.deleted
            """,
            [object_key, class_name, object_id, seq, state_json, updated_at, deleted],
        )

    def export_parquet_snapshot(self) -> list[str]:
        with self.lock:
            return self._export_parquet_locked()

    def _export_parquet_locked(self) -> list[str]:
        if not self.parquet_archive_dir:
            raise ValueError("PARQUET_ARCHIVE_DIR is not configured")
        root = Path(self.parquet_archive_dir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        written: list[str] = []
        for table in ("tj_objects", "tj_events"):
            dest = root / f"{table}.parquet"
            tmp = root / f".{table}.{os.getpid()}.tmp.parquet"
            self.con.execute(
                f"COPY (SELECT * FROM {table}) TO {sql_string_literal(tmp.as_posix())} (FORMAT PARQUET)"
            )
            os.replace(tmp, dest)
            written.append(dest.as_posix())
        return written


def make_handler(sink: WebhookSink, secret: bytes, max_age_secs: int) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, body: Mapping[str, Any]) -> None:
            raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            sys.stderr.write(f"[tj-duckdb-sink] {format % args}\n")

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(200, {"ok": True})
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path not in ("/webhooks/tinyjump", "/"):
                self._send_json(404, {"error": "not found"})
                return
            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len) if raw_len is not None else -1
            except ValueError:
                self._send_json(400, {"error": "invalid Content-Length"})
                return
            if length < 0:
                self._send_json(411, {"error": "Content-Length required"})
                return
            if length > MAX_BODY_BYTES:
                self._send_json(413, {"error": "request body too large"})
                return
            raw_body = self.rfile.read(length)
            try:
                verify_signature(
                    secret,
                    self.headers.get("X-TinyJump-Timestamp"),
                    self.headers.get("X-TinyJump-Signature"),
                    raw_body,
                    max_age_secs=max_age_secs,
                )
            except ValueError as exc:
                self._send_json(401, {"error": str(exc)})
                return
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(400, {"error": "body must be valid JSON"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"error": "body must be a JSON object"})
                return
            try:
                result = sink.ingest(self.headers.get("X-TinyJump-Delivery"), payload)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, result)

    return Handler


def start_quack_server(con: Any, listen_addr: str, token: str | None) -> None:
    """Starts DuckDB 2.0's `quack_serve` HTTP listener for concurrent read queries."""
    addr = listen_addr.strip()
    if any(ch in addr for ch in ("'", ";", "\r", "\n", "\x00")):
        raise ValueError("QUACK_LISTEN contains forbidden characters")
    if not addr.lower().startswith("quack:"):
        raise ValueError("QUACK_LISTEN must start with 'quack:' (e.g. quack:127.0.0.1:9494)")
    con.execute("INSTALL quack;")
    con.execute("LOAD quack;")
    if token:
        con.execute(f"CALL quack_serve({sql_string_literal(addr)}, token = {sql_string_literal(token)});")
    else:
        con.execute(f"CALL quack_serve({sql_string_literal(addr)});")


def main() -> int:
    import duckdb  # type: ignore[import-not-found]

    raw_secret = os.environ.get("DUCKDB_WEBHOOK_SECRET", "")
    secret = raw_secret.encode("utf-8")
    if len(secret) < MIN_SECRET_LEN:
        raise SystemExit(f"DUCKDB_WEBHOOK_SECRET must be set and at least {MIN_SECRET_LEN} bytes")

    host = os.environ.get("WEBHOOK_HOST", "127.0.0.1").strip() or "127.0.0.1"
    port = int(os.environ.get("WEBHOOK_PORT", "8787"))
    max_age_secs = parse_max_age(os.environ.get("WEBHOOK_MAX_AGE_SECS"))
    db_path = os.environ.get("DUCKDB_PATH", "analytics.duckdb").strip() or "analytics.duckdb"
    parquet_dir = os.environ.get("PARQUET_ARCHIVE_DIR") or None
    flush_raw = os.environ.get("PARQUET_FLUSH_EVERY", "").strip()
    flush_every = int(flush_raw) if flush_raw else None
    purge_on_delete = os.environ.get("PURGE_ON_DELETE", "") == "1"
    quack_listen = os.environ.get("QUACK_LISTEN", "").strip()
    quack_token = os.environ.get("DUCKDB_QUACK_TOKEN") or None

    con = duckdb.connect(db_path)
    sink = WebhookSink(
        con,
        parquet_archive_dir=parquet_dir,
        parquet_flush_every=flush_every,
        purge_on_delete=purge_on_delete,
    )
    if quack_listen:
        start_quack_server(con, quack_listen, quack_token)

    server = ThreadingHTTPServer((host, port), make_handler(sink, secret, max_age_secs))
    print(f"[tj-duckdb-sink] listening on http://{host}:{port}/webhooks/tinyjump (db={db_path})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        con.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
