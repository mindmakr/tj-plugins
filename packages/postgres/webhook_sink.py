#!/usr/bin/env python3
"""HMAC-verified webhook sink that ingests tinyjump outgoing webhooks into PostgreSQL.

Compatible with tinyjump's `webhooks.json` outgoing format (`docs/host-protocol.md`):
- Verifies `X-TinyJump-Timestamp` and `X-TinyJump-Signature: v1=<hex(HMAC-SHA256)>`
  in constant time over `"{timestamp}.{raw_body}"`.
- Runs every ingestion inside a single atomic database transaction (`autocommit=False`)
  with `ON CONFLICT ... DO NOTHING` delivery deduplication and monotone `seq` guarding
  (`WHERE tj_objects.seq < EXCLUDED.seq`) so crashes and concurrent replicas cannot lose
  events, skip GDPR `PURGE_ON_DELETE=1` purges, or overwrite newer state.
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
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping

MIN_SECRET_LEN = 16
DEFAULT_MAX_AGE_SECS = 300
MAX_ALLOWED_AGE_SECS = 3600
MAX_BODY_BYTES = 2 * 1024 * 1024
HANDLER_TIMEOUT_SECS = 30
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

SCHEMA_SQL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS tj_deliveries (
      delivery_id TEXT PRIMARY KEY,
      received_at BIGINT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tj_objects (
      object_key TEXT PRIMARY KEY,
      class_name TEXT NOT NULL,
      object_id TEXT NOT NULL,
      seq BIGINT NOT NULL,
      state_json JSONB,
      deleted BOOLEAN NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS tj_objects_state_gin_idx
      ON tj_objects USING GIN (state_json)
    """,
    """
    CREATE TABLE IF NOT EXISTS tj_events (
      delivery_id TEXT PRIMARY KEY,
      received_at BIGINT NOT NULL,
      event_type TEXT NOT NULL,
      class_name TEXT NOT NULL,
      object_id TEXT NOT NULL,
      object_key TEXT NOT NULL,
      seq BIGINT,
      event_name TEXT,
      payload_json JSONB NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS tj_events_object_key_idx
      ON tj_events (object_key)
    """,
)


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
    if not ts_str or len(ts_str) > 12 or not ts_str.isascii() or not ts_str.isdigit():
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


class PostgresWebhookSink:
    """Thread-safe, transactional PostgreSQL sink for tinyjump outgoing webhook events."""

    def __init__(
        self,
        connection: Any,
        *,
        purge_on_delete: bool = False,
        clock: Callable[[], int] = lambda: int(time.time()),
        reconnect_fn: Callable[[], Any] | None = None,
    ) -> None:
        self.con = connection
        self.lock = threading.Lock()
        self.purge_on_delete = purge_on_delete
        self.clock = clock
        self._reconnect_fn = reconnect_fn
        self.init_schema()

    def _ensure_conn(self) -> Any:
        if (self.con is None or getattr(self.con, "closed", 0)) and self._reconnect_fn is not None:
            self.con = self._reconnect_fn()
        return self.con

    def init_schema(self) -> None:
        with self.lock:
            con = self._ensure_conn()
            try:
                with con.cursor() as cur:
                    for ddl in SCHEMA_SQL:
                        cur.execute(ddl)
                con.commit()
            except Exception:
                try:
                    con.rollback()
                except Exception:  # noqa: BLE001
                    pass
                raise

    def ingest(self, delivery_id: str | None, payload: Mapping[str, Any]) -> dict[str, Any]:
        event_type = payload.get("event")
        if event_type not in ("changed", "emit"):
            raise ValueError(f"unsupported webhook event type: {event_type!r}")
        object_key = payload.get("object", "")
        class_name, object_id = split_object_key(object_key)
        received_at = int(self.clock())
        did = (delivery_id or "").strip() or f"auto_{uuid.uuid4().hex}"
        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)

        with self.lock:
            con = self._ensure_conn()
            try:
                with con.cursor() as cur:
                    # Atomic delivery deduplication across concurrent replicas.
                    cur.execute(
                        "INSERT INTO tj_deliveries (delivery_id, received_at) "
                        "VALUES (%s, %s) "
                        "ON CONFLICT (delivery_id) DO NOTHING "
                        "RETURNING delivery_id",
                        [did, received_at],
                    )
                    if cur.fetchone() is None:
                        con.commit()
                        return {"ok": True, "duplicate": True, "deliveryId": did}

                    if event_type == "changed":
                        seq = payload.get("seq")
                        if not isinstance(seq, int) or isinstance(seq, bool):
                            raise ValueError("changed webhook payload requires integer 'seq'")
                        state = payload.get("state")
                        deleted = state is None
                        state_json = None if deleted else json.dumps(state, separators=(",", ":"), sort_keys=True)

                        # Atomic monotone upsert: stale events never overwrite newer state.
                        updated_seq = self._upsert_object(
                            cur,
                            object_key=object_key,
                            class_name=class_name,
                            object_id=object_id,
                            seq=seq,
                            state_json=state_json,
                            deleted=deleted,
                        )
                        if updated_seq is None:
                            con.commit()
                            return {"ok": True, "stale": True, "deliveryId": did, "seq": seq}

                        if deleted and self.purge_on_delete:
                            cur.execute(
                                "DELETE FROM tj_events WHERE object_key = %s",
                                [object_key],
                            )
                        else:
                            cur.execute(
                                "INSERT INTO tj_events "
                                "(delivery_id, received_at, event_type, class_name, object_id, object_key, seq, event_name, payload_json) "
                                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)",
                                [did, received_at, "changed", class_name, object_id, object_key, seq, None, payload_json],
                            )
                    else:
                        if self.purge_on_delete:
                            cur.execute(
                                "SELECT deleted FROM tj_objects WHERE object_key = %s",
                                [object_key],
                            )
                            obj_row = cur.fetchone()
                            if obj_row is not None and bool(obj_row[0]):
                                con.commit()
                                return {"ok": True, "purged": True, "deliveryId": did}
                        event_name = payload.get("name")
                        event_name_str = str(event_name) if event_name is not None else None
                        cur.execute(
                            "INSERT INTO tj_events "
                            "(delivery_id, received_at, event_type, class_name, object_id, object_key, seq, event_name, payload_json) "
                            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)",
                            [did, received_at, "emit", class_name, object_id, object_key, None, event_name_str, payload_json],
                        )
                con.commit()
                return {"ok": True, "duplicate": False, "deliveryId": did}
            except Exception as exc:
                try:
                    con.rollback()
                except Exception:  # noqa: BLE001
                    pass
                if type(exc).__name__ in ("OperationalError", "InterfaceError", "BrokenPipeError", "ConnectionResetError"):
                    self.con = None
                    close = getattr(con, "close", None)
                    if callable(close):
                        try:
                            close()
                        except Exception:  # noqa: BLE001
                            pass
                raise

    def _upsert_object(
        self,
        cur: Any,
        *,
        object_key: str,
        class_name: str,
        object_id: str,
        seq: int,
        state_json: str | None,
        deleted: bool,
    ) -> int | None:
        cur.execute(
            """
            INSERT INTO tj_objects (object_key, class_name, object_id, seq, state_json, deleted, updated_at)
            VALUES (%s, %s, %s, %s, %s::jsonb, %s, NOW())
            ON CONFLICT (object_key) DO UPDATE SET
              class_name = EXCLUDED.class_name,
              object_id = EXCLUDED.object_id,
              seq = EXCLUDED.seq,
              state_json = EXCLUDED.state_json,
              deleted = EXCLUDED.deleted,
              updated_at = NOW()
            WHERE tj_objects.seq < EXCLUDED.seq
            RETURNING seq
            """,
            [object_key, class_name, object_id, seq, state_json, deleted],
        )
        row = cur.fetchone()
        return int(row[0]) if row is not None else None


def make_handler(sink: PostgresWebhookSink, secret: bytes, max_age_secs: int) -> type[BaseHTTPRequestHandler]:
    slots = threading.BoundedSemaphore(64)

    class Handler(BaseHTTPRequestHandler):
        timeout = HANDLER_TIMEOUT_SECS

        def _send(self, status: int, body: Mapping[str, Any]) -> None:
            raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send(200, {"ok": True})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/webhooks/tinyjump":
                self._send(404, {"error": "not found"})
                return
            if not slots.acquire(blocking=False):
                self._send(503, {"error": "busy"})
                return
            try:
                # Pre-validate timestamp replay window and signature format before allocating the body.
                ts_hdr = (self.headers.get("X-TinyJump-Timestamp") or "").strip()
                sig_hdr = (self.headers.get("X-TinyJump-Signature") or "").strip()
                if (
                    not ts_hdr
                    or len(ts_hdr) > 12
                    or not ts_hdr.isascii()
                    or not ts_hdr.isdigit()
                    or abs(int(time.time()) - int(ts_hdr)) > max_age_secs
                    or not sig_hdr.startswith("v1=")
                    or not HEX64_RE.match(sig_hdr[3:])
                ):
                    self._send(401, {"error": "missing or invalid webhook authentication headers"})
                    return
                length_hdr = self.headers.get("Content-Length", "0")
                try:
                    length = int(length_hdr)
                except ValueError:
                    self._send(400, {"error": "invalid Content-Length"})
                    return
                if length < 0 or length > MAX_BODY_BYTES:
                    self._send(413, {"error": "body too large"})
                    return
                raw_body = self.rfile.read(length)
                try:
                    verify_signature(secret, ts_hdr, sig_hdr, raw_body, max_age_secs=max_age_secs)
                except ValueError as exc:
                    self._send(401, {"error": str(exc)})
                    return
                try:
                    payload = json.loads(raw_body.decode("utf-8"))
                    if not isinstance(payload, dict):
                        raise ValueError("webhook body must be a JSON object")
                    result = sink.ingest(self.headers.get("X-TinyJump-Delivery"), payload)
                except ValueError as exc:
                    self._send(400, {"error": str(exc)})
                    return
                except Exception as exc:  # noqa: BLE001
                    sys.stderr.write(f"[tj-postgres-sink] ingest error: {exc}\n")
                    self._send(500, {"error": "internal database error"})
                    return
                self._send(200, result)
            finally:
                slots.release()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            sys.stderr.write(f"[tj-postgres-sink] {format % args}\n")

    return Handler


def main() -> int:
    from mcp_server import connect_postgres

    secret_raw = os.environ.get("POSTGRES_WEBHOOK_SECRET", "")
    secret = secret_raw.encode("utf-8")
    if len(secret) < MIN_SECRET_LEN:
        sys.stderr.write(f"POSTGRES_WEBHOOK_SECRET must be at least {MIN_SECRET_LEN} bytes\n")
        return 1
    listen = os.environ.get("POSTGRES_WEBHOOK_LISTEN", "127.0.0.1:9595")
    host, port_s = listen.rsplit(":", 1)
    env = dict(os.environ)
    env["POSTGRES_ALLOW_WRITE"] = "1"
    connect = lambda: connect_postgres(env, autocommit=False)  # noqa: E731
    con = connect()
    sink = PostgresWebhookSink(
        con,
        purge_on_delete=os.environ.get("PURGE_ON_DELETE", "") == "1",
        reconnect_fn=connect,
    )
    max_age = parse_max_age(os.environ.get("WEBHOOK_MAX_AGE_SECS"))
    httpd = ThreadingHTTPServer((host, int(port_s)), make_handler(sink, secret, max_age))
    sys.stderr.write(f"[tj-postgres-sink] listening on http://{host}:{port_s}/webhooks/tinyjump\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
