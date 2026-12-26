#!/usr/bin/env python3
"""HMAC-verified webhook sink that ingests tinyjump outgoing webhooks into Cassandra / Astra DB.

Supports:
- Native CQL (`tj_deliveries`, `tj_objects`, `tj_events` tables with `session.prepare()` `?` binding,
  LWT monotone `seq` guard, and `LOCAL_SERIAL` tombstone reads).
- DataStax Astra DB Data API collections (atomic conditional `findOneAndReplace` + `moreData` purge loop).
- `state: null` deletions and `PURGE_ON_DELETE=1` history purge (keeping only dedup markers in
  `tj_deliveries` and minimal tombstones in `tj_objects`).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping

MIN_SECRET_LEN = 16
DEFAULT_MAX_AGE_SECS = 300
MAX_ALLOWED_AGE_SECS = 3600
MAX_BODY_BYTES = 2 * 1024 * 1024
HANDLER_TIMEOUT_SECS = 30
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
DIGITS_RE = re.compile(r"^[0-9]+\Z")

SCHEMA_CQL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS tj_deliveries (
      delivery_id text PRIMARY KEY,
      received_at bigint
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tj_objects (
      object_key text PRIMARY KEY,
      class_name text,
      object_id text,
      seq bigint,
      state_json text,
      deleted boolean,
      updated_at bigint
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tj_events (
      object_key text,
      seq bigint,
      delivery_id text,
      received_at bigint,
      event_type text,
      event_name text,
      payload_json text,
      PRIMARY KEY (object_key, delivery_id)
    )
    """,
)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


def _is_duplicate_error(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return "already exists" in msg or "duplicate" in msg or "document_already_exists" in msg


def _validate_delivery_id(raw: str | None) -> str:
    did = (raw or "").strip() or f"auto_{uuid.uuid4().hex}"
    if len(did) > 256 or any(ord(ch) < 32 or ord(ch) > 126 for ch in did):
        raise ValueError("invalid X-TinyJump-Delivery header")
    return did


def sign_payload(secret: bytes, timestamp: int, raw_body: bytes) -> str:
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


def parse_listen_addr(listen: str) -> tuple[str, int, bool]:
    parsed = urllib.parse.urlsplit(f"//{listen.strip()}")
    if not parsed.hostname or parsed.port is None:
        raise ValueError(f"invalid listen address: {listen!r}")
    host = parsed.hostname
    is_ipv6 = False
    try:
        is_ipv6 = ipaddress.ip_address(host).version == 6
    except ValueError:
        is_ipv6 = False
    return host, parsed.port, is_ipv6


def _was_applied(result: Any) -> bool:
    if hasattr(result, "was_applied"):
        return bool(result.was_applied)
    rows = list(result) if result is not None else []
    if rows:
        first = rows[0]
        if isinstance(first, Mapping) and "[applied]" in first:
            return bool(first["[applied]"])
        if isinstance(first, (list, tuple)) and first:
            return bool(first[0])
    return False


class _StripedLocks:
    """Fixed-size lock striping by object_key to avoid global head-of-line blocking."""

    def __init__(self, count: int = 64) -> None:
        self._locks = [threading.Lock() for _ in range(count)]

    def for_key(self, key: str) -> threading.Lock:
        idx = int.from_bytes(hashlib.blake2b(key.encode("utf-8"), digest_size=2).digest(), "big") % len(self._locks)
        return self._locks[idx]


class CassandraWebhookSink:
    """Thread-safe native CQL webhook sink using PreparedStatement + LWT monotone `seq` guards.

    Writes `tj_deliveries` LAST so transient failures during object/event mutations can be
    retried cleanly by tinyjump's outgoing webhook outbox without silently dropping events.
    """

    def __init__(
        self,
        session: Any,
        *,
        purge_on_delete: bool = False,
        timeout_secs: float = 15.0,
        clock: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        self.session = session
        self.purge_on_delete = purge_on_delete
        self.timeout_secs = timeout_secs
        self.clock = clock
        self._prep_lock = threading.Lock()
        self._key_locks = _StripedLocks()
        self._prepared: dict[str, Any] = {}
        self.init_schema()

    def _exec(
        self,
        cql: str,
        params: list[Any] | None = None,
        *,
        serial_read: bool = False,
        quorum: bool = False,
    ) -> Any:
        p = list(params or [])
        if hasattr(self.session, "prepare"):
            with self._prep_lock:
                stmt = self._prepared.get(cql)
                if stmt is None:
                    stmt = self.session.prepare(cql)
                    self._prepared[cql] = stmt
            bound = stmt.bind(p) if p else stmt.bind()
            if serial_read or quorum:
                try:
                    from cassandra import ConsistencyLevel  # type: ignore[import-not-found]

                    bound.consistency_level = (
                        ConsistencyLevel.LOCAL_SERIAL if serial_read else ConsistencyLevel.LOCAL_QUORUM
                    )
                except ImportError:
                    pass
            return self.session.execute(bound, timeout=self.timeout_secs)
        return self.session.execute(cql, p, timeout=self.timeout_secs)

    def init_schema(self) -> None:
        with self._prep_lock:
            for ddl in SCHEMA_CQL:
                self.session.execute(ddl, timeout=self.timeout_secs)

    def _upsert_object(
        self,
        *,
        object_key: str,
        class_name: str,
        object_id: str,
        seq: int,
        state_json: str | None,
        deleted: bool,
        updated_at: int,
    ) -> bool:
        ins = self._exec(
            "INSERT INTO tj_objects (object_key, class_name, object_id, seq, state_json, deleted, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) IF NOT EXISTS",
            [object_key, class_name, object_id, seq, state_json, deleted, updated_at],
        )
        if _was_applied(ins):
            return True
        upd = self._exec(
            "UPDATE tj_objects SET class_name = ?, object_id = ?, seq = ?, state_json = ?, deleted = ?, updated_at = ? "
            "WHERE object_key = ? IF seq < ?",
            [class_name, object_id, seq, state_json, deleted, updated_at, object_key, seq],
        )
        return _was_applied(upd)

    def ingest(self, delivery_id: str | None, payload: Mapping[str, Any]) -> dict[str, Any]:
        event_type = payload.get("event")
        if event_type not in ("changed", "emit"):
            raise ValueError(f"unsupported webhook event type: {event_type!r}")
        object_key = payload.get("object", "")
        class_name, object_id = split_object_key(object_key)
        received_at = int(self.clock())
        did = _validate_delivery_id(delivery_id)
        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False)

        # Validate event-specific payload BEFORE touching any database table.
        if event_type == "changed":
            seq = payload.get("seq")
            if not isinstance(seq, int) or isinstance(seq, bool):
                raise ValueError("changed webhook payload requires integer 'seq'")
            if not (-(2**63) <= seq <= 2**63 - 1):
                raise ValueError("seq exceeds signed 64-bit bigint range")
            state = payload.get("state")
            if state is not None and not isinstance(state, Mapping):
                raise ValueError("changed webhook 'state' must be an object or null")
            deleted = state is None
            state_json = None if deleted else json.dumps(state, separators=(",", ":"), sort_keys=True, allow_nan=False)

        with self._key_locks.for_key(object_key):
            existing = list(
                self._exec(
                    "SELECT delivery_id FROM tj_deliveries WHERE delivery_id = ?",
                    [did],
                    quorum=True,
                )
            )
            if existing:
                return {"ok": True, "duplicate": True, "deliveryId": did}

            if event_type == "changed":
                applied = self._upsert_object(
                    object_key=object_key,
                    class_name=class_name,
                    object_id=object_id,
                    seq=seq,
                    state_json=state_json,
                    deleted=deleted,
                    updated_at=received_at,
                )
                if not applied:
                    cur_rows = list(
                        self._exec(
                            "SELECT seq FROM tj_objects WHERE object_key = ?",
                            [object_key],
                            serial_read=True,
                        )
                    )
                    stored_seq = None
                    if cur_rows:
                        r0 = cur_rows[0]
                        raw_seq = r0["seq"] if isinstance(r0, Mapping) else r0[0]
                        stored_seq = int(raw_seq) if raw_seq is not None else None
                    # Only skip step 2 when a strictly newer seq is already stored.
                    # If stored_seq == seq, this is a retry after a transient step-2 failure.
                    if stored_seq is None or stored_seq < seq:
                        raise RuntimeError(f"object {object_key!r} seq mismatch (stored={stored_seq}, incoming={seq}); retrying")
                    if stored_seq > seq:
                        self._exec(
                            "INSERT INTO tj_deliveries (delivery_id, received_at) VALUES (?, ?) IF NOT EXISTS",
                            [did, received_at],
                        )
                        return {"ok": True, "stale": True, "deliveryId": did, "seq": seq}

                if deleted and self.purge_on_delete:
                    self._exec("DELETE FROM tj_events WHERE object_key = ?", [object_key], quorum=True)
                else:
                    self._exec(
                        "INSERT INTO tj_events "
                        "(object_key, seq, delivery_id, received_at, event_type, event_name, payload_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        [object_key, seq, did, received_at, "changed", None, payload_json],
                        quorum=True,
                    )
                self._exec(
                    "INSERT INTO tj_deliveries (delivery_id, received_at) VALUES (?, ?) IF NOT EXISTS",
                    [did, received_at],
                )
                return {"ok": True, "duplicate": False, "deliveryId": did}

            # emit event: read tombstone at LOCAL_SERIAL so post-delete emits never resurrect history.
            if self.purge_on_delete:
                rows = list(
                    self._exec(
                        "SELECT deleted FROM tj_objects WHERE object_key = ?",
                        [object_key],
                        serial_read=True,
                    )
                )
                if rows:
                    r0 = rows[0]
                    is_del = bool(r0["deleted"]) if isinstance(r0, Mapping) else bool(r0[0])
                    if is_del:
                        self._exec(
                            "INSERT INTO tj_deliveries (delivery_id, received_at) VALUES (?, ?) IF NOT EXISTS",
                            [did, received_at],
                        )
                        return {"ok": True, "purged": True, "deliveryId": did}
            event_name = payload.get("name")
            self._exec(
                "INSERT INTO tj_events "
                "(object_key, seq, delivery_id, received_at, event_type, event_name, payload_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                [object_key, None, did, received_at, "emit", str(event_name) if event_name is not None else None, payload_json],
                quorum=True,
            )
            # Post-write tombstone re-check closes the multi-replica emit-vs-delete race window.
            if self.purge_on_delete:
                rows_after = list(
                    self._exec(
                        "SELECT deleted FROM tj_objects WHERE object_key = ?",
                        [object_key],
                        serial_read=True,
                    )
                )
                if rows_after:
                    r0 = rows_after[0]
                    if bool(r0["deleted"]) if isinstance(r0, Mapping) else bool(r0[0]):
                        self._exec("DELETE FROM tj_events WHERE object_key = ?", [object_key], quorum=True)
                        self._exec(
                            "INSERT INTO tj_deliveries (delivery_id, received_at) VALUES (?, ?) IF NOT EXISTS",
                            [did, received_at],
                        )
                        return {"ok": True, "purged": True, "deliveryId": did}
            self._exec(
                "INSERT INTO tj_deliveries (delivery_id, received_at) VALUES (?, ?) IF NOT EXISTS",
                [did, received_at],
            )
            return {"ok": True, "duplicate": False, "deliveryId": did}


class AstraWebhookSink:
    """Pure-stdlib DataStax Astra DB Data API webhook sink.

    Uses atomic conditional `findOneAndReplace` for `tj_objects`, loops `deleteMany`
    across `moreData` pages on `PURGE_ON_DELETE=1`, never deletes `tj_deliveries`
    dedup markers, and records `tj_deliveries` LAST so failures retry cleanly.
    """

    def __init__(
        self,
        astra_client: Any,
        *,
        purge_on_delete: bool = False,
        clock: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        self.client = astra_client
        self.purge_on_delete = purge_on_delete
        self.clock = clock
        self._key_locks = _StripedLocks()

    def _record_delivery(self, did: str, received_at: int) -> None:
        try:
            self.client.insert_many("tj_deliveries", [{"_id": did, "received_at": received_at}])
        except RuntimeError as exc:
            if not _is_duplicate_error(exc):
                raise

    def ingest(self, delivery_id: str | None, payload: Mapping[str, Any]) -> dict[str, Any]:
        event_type = payload.get("event")
        if event_type not in ("changed", "emit"):
            raise ValueError(f"unsupported webhook event type: {event_type!r}")
        object_key = payload.get("object", "")
        class_name, object_id = split_object_key(object_key)
        received_at = int(self.clock())
        did = _validate_delivery_id(delivery_id)

        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False)
        if event_type == "changed":
            seq = payload.get("seq")
            if not isinstance(seq, int) or isinstance(seq, bool):
                raise ValueError("changed webhook payload requires integer 'seq'")
            state = payload.get("state")
            if state is not None and not isinstance(state, Mapping):
                raise ValueError("changed webhook 'state' must be an object or null")
            deleted = state is None
            state_json = None if deleted else json.dumps(state, separators=(",", ":"), sort_keys=True, allow_nan=False)

        with self._key_locks.for_key(object_key):
            existing_did = self.client.find("tj_deliveries", {"_id": did}, 1, [])
            if existing_did:
                return {"ok": True, "duplicate": True, "deliveryId": did}

            if event_type == "changed":
                replacement = {
                    "_id": object_key,
                    "class_name": class_name,
                    "object_id": object_id,
                    "seq": seq,
                    "state_json": state_json,
                    "deleted": deleted,
                    "updated_at": received_at,
                }
                applied = self.client.replace_one_if_newer("tj_objects", object_key, seq, replacement)
                if not applied:
                    current = self.client.find("tj_objects", {"_id": object_key}, 1, [])
                    stored_seq = int(current[0]["data"]["seq"]) if (current and current[0]["data"].get("seq") is not None) else None
                    if stored_seq is None or stored_seq < seq:
                        raise RuntimeError(f"object {object_key!r} seq mismatch (stored={stored_seq}, incoming={seq}); retrying")
                    if stored_seq > seq:
                        self._record_delivery(did, received_at)
                        return {"ok": True, "stale": True, "deliveryId": did, "seq": seq}
                if deleted and self.purge_on_delete:
                    self.client.delete_many("tj_events", {"object_key": object_key})
                else:
                    try:
                        self.client.insert_many(
                            "tj_events",
                            [
                                {
                                    "_id": did,
                                    "object_key": object_key,
                                    "seq": seq,
                                    "event_type": "changed",
                                    "received_at": received_at,
                                    "payload_json": payload_json,
                                }
                            ],
                        )
                    except RuntimeError as exc:
                        if not _is_duplicate_error(exc):
                            raise
                self._record_delivery(did, received_at)
                return {"ok": True, "duplicate": False, "deliveryId": did}

            if self.purge_on_delete:
                current = self.client.find("tj_objects", {"_id": object_key}, 1, [])
                if current and bool(current[0]["data"].get("deleted")):
                    self._record_delivery(did, received_at)
                    return {"ok": True, "purged": True, "deliveryId": did}
            try:
                self.client.insert_many(
                    "tj_events",
                    [
                        {
                            "_id": did,
                            "object_key": object_key,
                            "event_type": "emit",
                            "event_name": payload.get("name"),
                            "received_at": received_at,
                            "payload_json": payload_json,
                        }
                    ],
                )
            except RuntimeError as exc:
                if not _is_duplicate_error(exc):
                    raise
            if self.purge_on_delete:
                after = self.client.find("tj_objects", {"_id": object_key}, 1, [])
                if after and bool(after[0]["data"].get("deleted")):
                    self.client.delete_many("tj_events", {"object_key": object_key})
                    self._record_delivery(did, received_at)
                    return {"ok": True, "purged": True, "deliveryId": did}
            self._record_delivery(did, received_at)
            return {"ok": True, "duplicate": False, "deliveryId": did}


def make_handler(sink: Any, secret: bytes, max_age_secs: int) -> type[BaseHTTPRequestHandler]:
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
                if self.headers.get("Transfer-Encoding"):
                    self._send(400, {"error": "Transfer-Encoding is not supported; send Content-Length"})
                    return
                ts_all = self.headers.get_all("X-TinyJump-Timestamp") or []
                sig_all = self.headers.get_all("X-TinyJump-Signature") or []
                if len(ts_all) != 1 or len(sig_all) != 1:
                    self._send(401, {"error": "missing or duplicate webhook authentication headers"})
                    return
                ts_hdr = ts_all[0].strip()
                sig_hdr = sig_all[0].strip()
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
                cl_all = self.headers.get_all("Content-Length") or []
                if len(cl_all) != 1:
                    self._send(400, {"error": "missing or duplicate Content-Length"})
                    return
                length_raw = cl_all[0].strip()
                if not DIGITS_RE.match(length_raw) or len(length_raw) > 10:
                    self._send(400, {"error": "missing or invalid Content-Length"})
                    return
                length = int(length_raw)
                if length < 0 or length > MAX_BODY_BYTES:
                    self._send(413, {"error": "body too large"})
                    return
                raw_body = self.rfile.read(length)
                if len(raw_body) != length:
                    self._send(400, {"error": "incomplete request body"})
                    return
                try:
                    verify_signature(secret, ts_hdr, sig_hdr, raw_body, max_age_secs=max_age_secs)
                except ValueError as exc:
                    self._send(401, {"error": str(exc)})
                    return
                try:
                    did_all = self.headers.get_all("X-TinyJump-Delivery") or []
                    if len(did_all) > 1:
                        raise ValueError("duplicate X-TinyJump-Delivery header")
                    did_hdr = did_all[0] if did_all else None
                    payload = json.loads(raw_body.decode("utf-8"), parse_constant=_reject_json_constant)
                    if not isinstance(payload, dict):
                        raise ValueError("webhook body must be a JSON object")
                    result = sink.ingest(did_hdr, payload)
                except (ValueError, RecursionError) as exc:
                    self._send(400, {"error": str(exc)})
                    return
                except Exception as exc:  # noqa: BLE001
                    sys.stderr.write(f"[tj-cassandra-sink] ingest error: {type(exc).__name__}\n")
                    self._send(500, {"error": "internal database error"})
                    return
                self._send(200, result)
            finally:
                slots.release()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            cmd = getattr(self, "command", "-") or "-"
            path_only = str(getattr(self, "path", "-") or "-").split("?", 1)[0]
            sys.stderr.write(f"[tj-cassandra-sink] {cmd} {path_only}\n")

    return Handler


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def main() -> int:
    from mcp_server import AstraDataClient, connect_cassandra, is_loopback_host, parse_timeout_ms

    secret = os.environ.get("CASSANDRA_WEBHOOK_SECRET", "").encode("utf-8")
    if len(secret) < MIN_SECRET_LEN:
        sys.stderr.write(f"CASSANDRA_WEBHOOK_SECRET must be at least {MIN_SECRET_LEN} bytes\n")
        return 1
    listen = os.environ.get("CASSANDRA_WEBHOOK_LISTEN", "127.0.0.1:9597")
    host, port, is_ipv6 = parse_listen_addr(listen)
    env = dict(os.environ)
    if (
        not is_loopback_host(host)
        and env.get("TJ_TLS_TERMINATED", "") != "1"
        and env.get("CASSANDRA_ALLOW_INSECURE", "") != "1"
    ):
        sys.stderr.write(
            "refusing non-loopback plain HTTP listener (set TJ_TLS_TERMINATED=1 behind TLS or CASSANDRA_ALLOW_INSECURE=1)\n"
        )
        return 1
    purge = env.get("PURGE_ON_DELETE", "") == "1"
    timeout_secs = parse_timeout_ms(env.get("CASSANDRA_TIMEOUT_MS")) / 1000.0
    session = None
    httpd = None
    try:
        if env.get("ASTRA_DB_API_ENDPOINT", "").strip():
            sink: Any = AstraWebhookSink(AstraDataClient(env), purge_on_delete=purge)
        else:
            session = connect_cassandra(env)
            sink = CassandraWebhookSink(session, purge_on_delete=purge, timeout_secs=timeout_secs)
        max_age = parse_max_age(env.get("WEBHOOK_MAX_AGE_SECS"))
        server_cls = _IPv6ThreadingHTTPServer if is_ipv6 else ThreadingHTTPServer
        httpd = server_cls((host, port), make_handler(sink, secret, max_age))
        sys.stderr.write(f"[tj-cassandra-sink] listening on http://{listen}/webhooks/tinyjump\n")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
    finally:
        if httpd is not None:
            httpd.server_close()
        cluster = getattr(session, "cluster", None)
        if cluster is not None and callable(getattr(cluster, "shutdown", None)):
            cluster.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
