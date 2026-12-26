#!/usr/bin/env python3
"""HMAC-verified webhook sink that projects tinyjump outgoing webhooks into a vector DB.

Compatible with tinyjump's `webhooks.json` outgoing format (`docs/host-protocol.md`):
- Verifies `X-TinyJump-Timestamp` and `X-TinyJump-Signature: v1=<hex(HMAC-SHA256)>`
  in constant time over `"{timestamp}.{raw_body}"`.
- Tracks `delivery_id` deduplication and monotone `seq` per `object_key` in a local
  SQLite ledger so duplicate/stale webhooks never overwrite newer embeddings.
- Rolls back ledger writes if the backend mutation raises so retries apply cleanly.
- On `state: null` (deletion/erasure), always deletes the vector point from the backend
  and scrubs `object_key` from `tj_deliveries` when `PURGE_ON_DELETE=1` (keeping only
  a minimal `tj_objects` tombstone for monotone `seq` guarding and dropping late `emit`s).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping

MIN_SECRET_LEN = 16
DEFAULT_MAX_AGE_SECS = 300
MAX_ALLOWED_AGE_SECS = 3600
MAX_BODY_BYTES = 2 * 1024 * 1024
HANDLER_TIMEOUT_SECS = 30
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
DIGITS_RE = re.compile(r"^[0-9]+\Z")
DEFAULT_TEXT_FIELDS = ("title", "body", "text", "summary", "description", "content")
RESERVED_TJ_META_KEYS = frozenset({"object_key", "class_name", "object_id", "seq"})
MAX_SQLITE_INT = 2**63 - 1


def _validate_delivery_id(raw: str | None) -> str:
    did = (raw or "").strip() or f"auto_{uuid.uuid4().hex}"
    if len(did) > 256 or any(ord(ch) < 32 or ord(ch) == 127 for ch in did):
        raise ValueError("invalid X-TinyJump-Delivery header")
    return did


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token}")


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


def _safe_sqlite_path(raw: str | Path) -> str:
    if str(raw) == ":memory:":
        return ":memory:"
    from mcp_server import _check_safe_child_file, _ensure_safe_dir

    p = Path(raw)
    if p.is_symlink():
        raise ValueError("VECTOR_SINK_STATE_DB must not be a symlink")
    root = _ensure_safe_dir(str(p.parent))
    return str(_check_safe_child_file(root, p.name))


def extract_text(state: Mapping[str, Any], fields: tuple[str, ...]) -> str:
    parts: list[str] = []
    for f in fields:
        val = state.get(f)
        if isinstance(val, str) and val.strip():
            parts.append(val.strip())
    return "\n\n".join(parts)


def _chmod_private_sqlite(raw_path: str) -> None:
    if os.name != "posix" or raw_path == ":memory:":
        return
    for suffix in ("", "-wal", "-shm"):
        target = Path(f"{raw_path}{suffix}")
        try:
            if target.exists() and not target.is_symlink():
                os.chmod(target, 0o600)
        except OSError:
            pass


class VectorWebhookSink:
    """Thread-safe webhook sink projecting tinyjump object changes into a vector backend."""

    def __init__(
        self,
        backend: Any,
        *,
        collection: str = "tj_objects",
        state_db_path: str | Path = ":memory:",
        embedder: Any = None,
        text_fields: tuple[str, ...] = DEFAULT_TEXT_FIELDS,
        vector_field: str = "",
        metadata_fields: tuple[str, ...] = (),
        purge_on_delete: bool = False,
        clock: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        from mcp_server import validate_collection

        self.backend = backend
        self.collection = validate_collection(collection)
        self.embedder = embedder
        self.text_fields = text_fields
        self.vector_field = vector_field.strip()
        self.metadata_fields = metadata_fields
        self.purge_on_delete = purge_on_delete
        self.clock = clock
        self.lock = threading.Lock()
        safe_path = _safe_sqlite_path(state_db_path)
        self.con = sqlite3.connect(safe_path, check_same_thread=False)
        self.con.execute("PRAGMA busy_timeout=5000")
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA synchronous=FULL")
        self.con.execute("PRAGMA secure_delete=ON")
        _chmod_private_sqlite(safe_path)
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS tj_deliveries (
              delivery_id TEXT PRIMARY KEY,
              object_key TEXT,
              received_at INTEGER NOT NULL
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS tj_objects (
              object_key TEXT PRIMARY KEY,
              seq INTEGER NOT NULL,
              deleted INTEGER NOT NULL,
              updated_at INTEGER NOT NULL
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS tj_meta (
              key TEXT PRIMARY KEY,
              value TEXT NOT NULL
            )
            """
        )
        row = self.con.execute("SELECT value FROM tj_meta WHERE key = 'tombstone_hmac_key'").fetchone()
        if row is None:
            key_hex = secrets.token_hex(32)
            self.con.execute(
                "INSERT INTO tj_meta (key, value) VALUES ('tombstone_hmac_key', ?)",
                (key_hex,),
            )
        else:
            key_hex = str(row[0])
        self._tomb_key = bytes.fromhex(key_hex)
        self.con.commit()

    def _hash_key(self, object_key: str) -> str:
        digest = hmac.new(self._tomb_key, object_key.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"hmac:{digest}"

    def close(self) -> None:
        with self.lock:
            self.con.close()

    def _lookup_obj_row(self, object_key: str) -> tuple[int, bool] | None:
        row = self.con.execute(
            "SELECT seq, deleted FROM tj_objects WHERE object_key = ?",
            (object_key,),
        ).fetchone()
        if row is not None:
            return int(row[0]), bool(row[1])
        if self.purge_on_delete:
            hrow = self.con.execute(
                "SELECT seq, deleted FROM tj_objects WHERE object_key = ?",
                (self._hash_key(object_key),),
            ).fetchone()
            if hrow is not None:
                return int(hrow[0]), bool(hrow[1])
        return None

    def ingest(self, delivery_id: str | None, payload: Mapping[str, Any]) -> dict[str, Any]:
        from mcp_server import MAX_TEXT_LEN, validate_metadata, validate_point_id, validate_vector

        event_type = payload.get("event")
        if event_type not in ("changed", "emit"):
            raise ValueError(f"unsupported webhook event type: {event_type!r}")
        object_key = validate_point_id(payload.get("object", ""))
        class_name, object_id = split_object_key(object_key)
        received_at = int(self.clock())
        did = _validate_delivery_id(delivery_id)

        # Pre-validate changed payload and run any embedding HTTP call OUTSIDE the SQLite write lock.
        seq: int | None = None
        deleted = False
        text = ""
        vec: list[float] | None = None
        meta: dict[str, Any] = {}
        if event_type == "changed":
            raw_seq = payload.get("seq")
            if not isinstance(raw_seq, int) or isinstance(raw_seq, bool):
                raise ValueError("changed webhook payload requires integer 'seq'")
            if not (0 <= raw_seq <= MAX_SQLITE_INT):
                raise ValueError("changed webhook 'seq' must be in range 0..=2^63-1")
            seq = raw_seq
            state = payload.get("state")
            deleted = state is None
            if not deleted:
                if not isinstance(state, Mapping):
                    raise ValueError("changed webhook 'state' must be an object or null")
                text = extract_text(state, self.text_fields)
                if len(text) > MAX_TEXT_LEN:
                    text = text[:MAX_TEXT_LEN]
                if self.vector_field and self.vector_field in state and state[self.vector_field] is not None:
                    vec = validate_vector(state[self.vector_field])
                elif self.embedder is not None and text:
                    # Pre-check dedup/seq under lock so duplicate/stale deliveries never burn embedding calls.
                    with self.lock:
                        dup_row = self.con.execute(
                            "SELECT 1 FROM tj_deliveries WHERE delivery_id = ?",
                            (did,),
                        ).fetchone()
                        if dup_row is not None:
                            return {"ok": True, "duplicate": True, "deliveryId": did}
                        pre_info = self._lookup_obj_row(object_key)
                        if pre_info is not None and pre_info[0] >= seq:
                            return {"ok": True, "stale": True, "deliveryId": did, "seq": seq}
                    vec = self.embedder.embed([text])[0]
                meta = {}
                for f in self.metadata_fields:
                    if f in RESERVED_TJ_META_KEYS or f.startswith("_tj"):
                        continue
                    if f in state:
                        val = state[f]
                        if val is None or isinstance(val, (str, int, float, bool)):
                            meta[f] = val
                meta["object_key"] = object_key
                meta["class_name"] = class_name
                meta["object_id"] = object_id
                meta["seq"] = seq
                meta = validate_metadata(meta)

        with self.lock:
            try:
                cur = self.con.execute(
                    "INSERT INTO tj_deliveries (delivery_id, object_key, received_at) "
                    "VALUES (?, ?, ?) ON CONFLICT(delivery_id) DO NOTHING",
                    (did, object_key, received_at),
                )
                if cur.rowcount == 0:
                    self.con.commit()
                    return {"ok": True, "duplicate": True, "deliveryId": did}

                obj_info = self._lookup_obj_row(object_key)
                stored_seq = obj_info[0] if obj_info is not None else None
                is_deleted = obj_info[1] if obj_info is not None else False

                if event_type == "emit":
                    if self.purge_on_delete and is_deleted:
                        self.con.execute(
                            "UPDATE tj_deliveries SET object_key = NULL WHERE delivery_id = ?",
                            (did,),
                        )
                        self.con.commit()
                        return {"ok": True, "purged": True, "deliveryId": did}
                    self.con.commit()
                    return {"ok": True, "duplicate": False, "ignored": True, "deliveryId": did}

                assert seq is not None
                if stored_seq is not None and stored_seq >= seq:
                    if self.purge_on_delete and is_deleted:
                        self.con.execute(
                            "UPDATE tj_deliveries SET object_key = NULL WHERE delivery_id = ?",
                            (did,),
                        )
                    self.con.commit()
                    return {"ok": True, "stale": True, "deliveryId": did, "seq": seq}

                if deleted:
                    self.backend.delete_by_ids(self.collection, [object_key])
                    if self.purge_on_delete:
                        self.con.execute("DELETE FROM tj_deliveries WHERE object_key = ? AND delivery_id != ?", (object_key, did))
                        self.con.execute("UPDATE tj_deliveries SET object_key = NULL WHERE delivery_id = ?", (did,))
                        # Replace plaintext object_key tombstone with keyed HMAC-SHA256 so no identifier remains.
                        self.con.execute("DELETE FROM tj_objects WHERE object_key = ?", (object_key,))
                        tomb_key = self._hash_key(object_key)
                    else:
                        tomb_key = object_key
                    self.con.execute(
                        "INSERT INTO tj_objects (object_key, seq, deleted, updated_at) VALUES (?, ?, 1, ?) "
                        "ON CONFLICT(object_key) DO UPDATE SET seq = excluded.seq, deleted = 1, updated_at = excluded.updated_at",
                        (tomb_key, seq, received_at),
                    )
                    self.con.commit()
                    return {"ok": True, "duplicate": False, "deleted": True, "deliveryId": did}

                if vec is None:
                    self.backend.delete_by_ids(self.collection, [object_key])
                    if self.purge_on_delete:
                        self.con.execute("DELETE FROM tj_objects WHERE object_key = ?", (self._hash_key(object_key),))
                    self.con.execute(
                        "INSERT INTO tj_objects (object_key, seq, deleted, updated_at) VALUES (?, ?, 0, ?) "
                        "ON CONFLICT(object_key) DO UPDATE SET seq = excluded.seq, deleted = 0, updated_at = excluded.updated_at",
                        (object_key, seq, received_at),
                    )
                    self.con.commit()
                    return {"ok": True, "duplicate": False, "skipped": True, "deliveryId": did}

                self.backend.upsert(
                    self.collection,
                    [{"id": object_key, "vector": vec, "text": text, "metadata": meta}],
                )
                if self.purge_on_delete:
                    self.con.execute("DELETE FROM tj_objects WHERE object_key = ?", (self._hash_key(object_key),))
                self.con.execute(
                    "INSERT INTO tj_objects (object_key, seq, deleted, updated_at) VALUES (?, ?, 0, ?) "
                    "ON CONFLICT(object_key) DO UPDATE SET seq = excluded.seq, deleted = 0, updated_at = excluded.updated_at",
                    (object_key, seq, received_at),
                )
                self.con.commit()
                return {"ok": True, "duplicate": False, "indexed": True, "deliveryId": did}
            except Exception:
                try:
                    self.con.rollback()
                except Exception:  # noqa: BLE001
                    pass
                raise


def make_handler(sink: VectorWebhookSink, secret: bytes, max_age_secs: int) -> type[BaseHTTPRequestHandler]:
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
                cl_headers = self.headers.get_all("Content-Length") or []
                if len(cl_headers) != 1:
                    self._send(400, {"error": "missing or duplicate Content-Length"})
                    return
                length_raw = cl_headers[0].strip()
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
                    payload = json.loads(raw_body.decode("utf-8"), parse_constant=_reject_json_constant)
                    if not isinstance(payload, dict):
                        raise ValueError("webhook body must be a JSON object")
                    result = sink.ingest(self.headers.get("X-TinyJump-Delivery"), payload)
                except (ValueError, RecursionError) as exc:
                    self._send(400, {"error": str(exc)})
                    return
                except Exception as exc:  # noqa: BLE001
                    sys.stderr.write(f"[tj-vector-sink] ingest error: {type(exc).__name__}\n")
                    self._send(500, {"error": "internal vector sink error"})
                    return
                self._send(200, result)
            finally:
                slots.release()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            cmd = getattr(self, "command", "-") or "-"
            path_only = str(getattr(self, "path", "-") or "-").split("?", 1)[0]
            sys.stderr.write(f"[tj-vector-sink] {cmd} {path_only}\n")

    return Handler


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def main() -> int:
    from mcp_server import EmbeddingClient, LocalVectorBackend, build_backend, is_loopback_host

    secret = os.environ.get("VECTOR_WEBHOOK_SECRET", "").encode("utf-8")
    if len(secret) < MIN_SECRET_LEN:
        sys.stderr.write(f"VECTOR_WEBHOOK_SECRET must be at least {MIN_SECRET_LEN} bytes\n")
        return 1
    listen = os.environ.get("VECTOR_WEBHOOK_LISTEN", "127.0.0.1:9596")
    host, port, is_ipv6 = parse_listen_addr(listen)
    env = dict(os.environ)
    if (
        not is_loopback_host(host)
        and env.get("TJ_TLS_TERMINATED", "") != "1"
        and env.get("VECTOR_ALLOW_INSECURE", "") != "1"
    ):
        sys.stderr.write(
            "refusing non-loopback plain HTTP listener (set TJ_TLS_TERMINATED=1 behind TLS or VECTOR_ALLOW_INSECURE=1)\n"
        )
        return 1
    backend = build_backend(env)
    embedder = EmbeddingClient(env) if env.get("VECTOR_EMBED_URL", "").strip() else None
    text_fields = tuple(
        f.strip() for f in env.get("VECTOR_TEXT_FIELDS", ",".join(DEFAULT_TEXT_FIELDS)).split(",") if f.strip()
    )
    meta_fields = tuple(f.strip() for f in env.get("VECTOR_METADATA_FIELDS", "").split(",") if f.strip())
    default_db = (
        str(Path(env["VECTOR_LOCAL_DIR"]) / "webhook_state.db")
        if isinstance(backend, LocalVectorBackend) and env.get("VECTOR_LOCAL_DIR", "").strip()
        else "vector_sink_state.db"
    )
    sink = VectorWebhookSink(
        backend,
        collection=env.get("VECTOR_COLLECTION", "tj_objects"),
        state_db_path=env.get("VECTOR_SINK_STATE_DB", default_db),
        embedder=embedder,
        text_fields=text_fields,
        vector_field=env.get("VECTOR_VECTOR_FIELD", ""),
        metadata_fields=meta_fields,
        purge_on_delete=env.get("PURGE_ON_DELETE", "") == "1",
    )
    max_age = parse_max_age(env.get("WEBHOOK_MAX_AGE_SECS"))
    server_cls = _IPv6ThreadingHTTPServer if is_ipv6 else ThreadingHTTPServer
    httpd = server_cls((host, port), make_handler(sink, secret, max_age))
    sys.stderr.write(f"[tj-vector-sink] listening on http://{listen}/webhooks/tinyjump\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        sink.close()
        close = getattr(backend, "close", None)
        if callable(close):
            close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
