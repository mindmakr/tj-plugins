#!/usr/bin/env python3
"""HMAC-verified webhook sink that mirrors tinyjump outgoing webhooks into a graph DB.

Compatible with tinyjump's `webhooks.json` outgoing format (`docs/host-protocol.md`):
- Verifies `X-TinyJump-Timestamp` and `X-TinyJump-Signature: v1=<hex(HMAC-SHA256)>`
  in constant time over `"{timestamp}.{raw_body}"`.
- Mirrors non-PII objects as `:TjObject:<Class>` nodes with delivery deduplication
  (`:TjDelivery`), monotone `seq` guard (`n.seq IS NULL OR n.seq < $seq`), and
  full-property replacement (`SET n = $props`).
- On `state: null` (deletion/erasure), detaches all relationships, replaces the node
  with a minimal `{id, seq, deleted: true}` tombstone (preventing stale resurrection
  and dropping late `emit`s), and removes `:TjEvent` nodes when `PURGE_ON_DELETE=1`.
- Executes Cypher ingest in a single atomic statement (Neo4j Query API v2 implicit tx
  or Bolt transaction) and rolls back local JSON snapshots if `_save()` fails.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import ipaddress
import json
import math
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
MAX_LOCAL_HISTORY = 5000
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
DIGITS_RE = re.compile(r"^[0-9]+\Z")
SAFE_LABEL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}\Z")

CONSTRAINT_CYPHER: tuple[str, ...] = (
    "CREATE CONSTRAINT tj_delivery_id IF NOT EXISTS FOR (d:TjDelivery) REQUIRE d.id IS UNIQUE",
    "CREATE CONSTRAINT tj_object_id IF NOT EXISTS FOR (n:TjObject) REQUIRE n.id IS UNIQUE",
)


class _PayloadError(ValueError):
    """Distinguishes caller payload errors (HTTP 400) from backend failures (HTTP 500)."""


def _validate_delivery_id(raw: str | None) -> str:
    did = (raw or "").strip() or f"auto_{uuid.uuid4().hex}"
    if len(did) > 256 or any(ord(ch) < 32 or ord(ch) > 126 for ch in did):
        raise _PayloadError("invalid X-TinyJump-Delivery header")
    return did


def _reject_json_constant(token: str) -> Any:
    raise _PayloadError(f"invalid JSON constant: {token}")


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


def _is_homogeneous_non_null_list(items: list[Any]) -> bool:
    if not items:
        return True
    for x in items:
        if x is None or not isinstance(x, (bool, int, float, str)):
            return False
        if isinstance(x, float) and not math.isfinite(x):
            return False
    first_kind = bool if isinstance(items[0], bool) else ((int, float) if isinstance(items[0], (int, float)) else str)
    for x in items[1:]:
        cur_kind = bool if isinstance(x, bool) else ((int, float) if isinstance(x, (int, float)) else str)
        if cur_kind != first_kind:
            return False
    return True


def flatten_state_props(state: Mapping[str, Any]) -> dict[str, Any]:
    """Keeps Neo4j-safe primitives/homogeneous non-null arrays; JSON-encodes everything else."""
    props: dict[str, Any] = {}
    for k, v in state.items():
        if not isinstance(k, str) or not SAFE_LABEL_RE.match(k):
            continue
        if k in ("id", "object_id", "class_name", "seq", "deleted", "state_json"):
            continue
        if v is None or isinstance(v, (bool, int, str)):
            props[k] = v
        elif isinstance(v, float):
            if math.isfinite(v):
                props[k] = v
        elif isinstance(v, list) and _is_homogeneous_non_null_list(v):
            props[k] = v
        else:
            props[k] = json.dumps(v, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return props


class GraphWebhookSink:
    """Thread-safe webhook sink projecting tinyjump objects into Neo4j/Memgraph or local JSON."""

    def __init__(
        self,
        backend: Any,
        *,
        purge_on_delete: bool = False,
        clock: Callable[[], int] = lambda: int(time.time()),
    ) -> None:
        self.backend = backend
        self.purge_on_delete = purge_on_delete
        self.clock = clock
        self.lock = threading.Lock()

    def _is_local(self) -> bool:
        from mcp_server import LocalGraphBackend

        return isinstance(self.backend, LocalGraphBackend)

    def ingest(self, delivery_id: str | None, payload: Mapping[str, Any]) -> dict[str, Any]:
        event_type = payload.get("event")
        if event_type not in ("changed", "emit"):
            raise _PayloadError(f"unsupported webhook event type: {event_type!r}")
        object_key = payload.get("object", "")
        try:
            class_name, object_id = split_object_key(object_key)
        except ValueError as exc:
            raise _PayloadError(str(exc)) from exc
        if not SAFE_LABEL_RE.match(class_name):
            raise _PayloadError(f"invalid class label in object key: {class_name!r}")
        received_at = int(self.clock())
        did = _validate_delivery_id(delivery_id)

        # Validate event-specific payload BEFORE mutating any delivery or graph state.
        if event_type == "changed":
            seq = payload.get("seq")
            if not isinstance(seq, int) or isinstance(seq, bool):
                raise _PayloadError("changed webhook payload requires integer 'seq'")
            state = payload.get("state")
            if state is not None and not isinstance(state, Mapping):
                raise _PayloadError("changed webhook 'state' must be an object or null")

        with self.lock:
            if self._is_local():
                return self._ingest_local(did, event_type, object_key, class_name, object_id, payload, received_at)
            return self._ingest_cypher(did, event_type, object_key, class_name, object_id, payload, received_at)

    def ensure_constraints(self) -> None:
        """Creates uniqueness constraints for concurrent multi-replica safety on Neo4j 5+."""
        if self._is_local():
            return
        for ddl in CONSTRAINT_CYPHER:
            self.backend.write(ddl, {})

    def _prune_local_history(self) -> None:
        events = self.backend.data.get("events", [])
        if len(events) > MAX_LOCAL_HISTORY:
            self.backend.data["events"] = events[-MAX_LOCAL_HISTORY:]
        deliveries = self.backend.data.get("deliveries", {})
        if len(deliveries) > MAX_LOCAL_HISTORY:
            excess = len(deliveries) - MAX_LOCAL_HISTORY
            # Sort by received_at so post-reload alphabetical sort_keys never evicts newest deliveries.
            oldest = sorted(
                deliveries.items(),
                key=lambda kv: (kv[1].get("received_at", 0) if isinstance(kv[1], Mapping) else 0, kv[0]),
            )[:excess]
            for k, _ in oldest:
                del deliveries[k]

    def _ingest_local(
        self,
        did: str,
        event_type: str,
        object_key: str,
        class_name: str,
        object_id: str,
        payload: Mapping[str, Any],
        received_at: int,
    ) -> dict[str, Any]:
        from mcp_server import _node_key

        with self.backend.lock:
            deliveries = self.backend.data.setdefault("deliveries", {})
            if did in deliveries:
                return {"ok": True, "duplicate": True, "deliveryId": did}

            snapshot = copy.deepcopy(self.backend.data)
            try:
                nid = _node_key("TjObject", "id", object_key)
                existing = self.backend.data["nodes"].get(nid)

                if event_type == "changed":
                    seq = payload["seq"]
                    if existing is not None and int(existing["props"].get("seq", -1)) >= seq:
                        self.backend.data["deliveries"][did] = {"received_at": received_at}
                        self._prune_local_history()
                        self.backend._save()
                        return {"ok": True, "stale": True, "deliveryId": did, "seq": seq}
                    state = payload.get("state")
                    if state is None:
                        # Detach edges and retain minimal tombstone for monotone seq + emit blocking.
                        self.backend.data["edges"] = [
                            e for e in self.backend.data["edges"] if e["from"] != nid and e["to"] != nid
                        ]
                        self.backend.data["nodes"][nid] = {
                            "labels": ["TjObject"],
                            "props": {"id": object_key, "seq": seq, "deleted": True},
                        }
                        if self.purge_on_delete:
                            self.backend.data["events"] = [
                                ev for ev in self.backend.data.get("events", []) if ev.get("object_key") != object_key
                            ]
                        self.backend.data["deliveries"][did] = {"received_at": received_at}
                        self._prune_local_history()
                        self.backend._save()
                        return {"ok": True, "duplicate": False, "deleted": True, "deliveryId": did}
                    props = {
                        "id": object_key,
                        "class_name": class_name,
                        "object_id": object_id,
                        "seq": seq,
                        "deleted": False,
                        "state_json": json.dumps(state, separators=(",", ":"), sort_keys=True, allow_nan=False),
                        **{k: v for k, v in flatten_state_props(state).items() if v is not None},
                    }
                    self.backend.data["nodes"][nid] = {"labels": ["TjObject", class_name], "props": props}
                    self.backend.data.setdefault("events", []).append(
                        {"delivery_id": did, "object_key": object_key, "seq": seq, "event_type": "changed", "received_at": received_at}
                    )
                    self.backend.data["deliveries"][did] = {"received_at": received_at}
                    self._prune_local_history()
                    self.backend._save()
                    return {"ok": True, "duplicate": False, "deliveryId": did}

                # emit event: drop if tombstoned and PURGE_ON_DELETE=1.
                if self.purge_on_delete and existing is not None and bool(existing["props"].get("deleted")):
                    self.backend.data["deliveries"][did] = {"received_at": received_at}
                    self._prune_local_history()
                    self.backend._save()
                    return {"ok": True, "purged": True, "deliveryId": did}
                event_name = payload.get("name")
                self.backend.data.setdefault("events", []).append(
                    {
                        "delivery_id": did,
                        "object_key": object_key,
                        "event_type": "emit",
                        "event_name": str(event_name) if event_name is not None else "",
                        "received_at": received_at,
                    }
                )
                self.backend.data["deliveries"][did] = {"received_at": received_at}
                self._prune_local_history()
                self.backend._save()
                return {"ok": True, "duplicate": False, "deliveryId": did}
            except Exception:
                self.backend.data = snapshot
                raise

    def _run_cypher_rows(self, cypher: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        if hasattr(self.backend, "write_rows"):
            return list(self.backend.write_rows(cypher, params))
        self.backend.write(cypher, params)
        return []

    def _ingest_cypher(
        self,
        did: str,
        event_type: str,
        object_key: str,
        class_name: str,
        object_id: str,
        payload: Mapping[str, Any],
        received_at: int,
    ) -> dict[str, Any]:
        """Executes dedup, monotone `seq` guard, object upsert/tombstone, and event/purge atomically."""
        if event_type == "changed":
            seq = payload["seq"]
            state = payload.get("state")
            if state is None:
                # Single atomic statement: dedup -> strip secondary label & tombstone -> detach edges -> optional event purge.
                purge_clause = (
                    "OPTIONAL MATCH (ev:TjEvent {object_key: $key}) "
                    "FOREACH (_ IN CASE WHEN shouldApply AND ev IS NOT NULL THEN [1] ELSE [] END | DETACH DELETE ev) "
                    if self.purge_on_delete
                    else ""
                )
                cypher = (
                    "OPTIONAL MATCH (existing:TjDelivery {id: $did}) "
                    "WITH existing WHERE existing IS NULL "
                    "MERGE (d:TjDelivery {id: $did}) ON CREATE SET d.received_at = $ts "
                    "WITH d "
                    "MERGE (n:TjObject {id: $key}) "
                    "WITH n, (n.seq IS NULL OR n.seq < $seq) AS shouldApply "
                    "FOREACH (_ IN CASE WHEN shouldApply THEN [1] ELSE [] END | "
                    f"  SET n = {{id: $key, seq: $seq, deleted: true}} REMOVE n:{class_name}) "
                    "WITH n, shouldApply "
                    "OPTIONAL MATCH (n)-[r]-() "
                    "FOREACH (_ IN CASE WHEN shouldApply AND r IS NOT NULL THEN [1] ELSE [] END | DELETE r) "
                    "WITH DISTINCT shouldApply "
                    + purge_clause
                    + "RETURN DISTINCT shouldApply"
                )
                rows = self._run_cypher_rows(cypher, {"did": did, "key": object_key, "seq": seq, "ts": received_at})
                if not rows and hasattr(self.backend, "write_rows"):
                    return {"ok": True, "duplicate": True, "deliveryId": did}
                if rows and not bool(rows[0].get("shouldApply", True)):
                    return {"ok": True, "stale": True, "deliveryId": did, "seq": seq}
                return {"ok": True, "duplicate": False, "deleted": True, "deliveryId": did}

            props = {
                "id": object_key,
                "class_name": class_name,
                "object_id": object_id,
                "seq": seq,
                "deleted": False,
                "state_json": json.dumps(state, separators=(",", ":"), sort_keys=True, allow_nan=False),
                **flatten_state_props(state),
            }
            cypher = (
                "OPTIONAL MATCH (existing:TjDelivery {id: $did}) "
                "WITH existing WHERE existing IS NULL "
                "MERGE (d:TjDelivery {id: $did}) ON CREATE SET d.received_at = $ts "
                "WITH d "
                "MERGE (n:TjObject {id: $key}) "
                "WITH n, (n.seq IS NULL OR n.seq < $seq) AS shouldApply "
                "FOREACH (_ IN CASE WHEN shouldApply THEN [1] ELSE [] END | "
                f"  SET n = $props, n:{class_name} "
                "  CREATE (:TjEvent {delivery_id: $did, object_key: $key, seq: $seq, event_type: 'changed', received_at: $ts})) "
                "RETURN shouldApply"
            )
            rows = self._run_cypher_rows(
                cypher, {"did": did, "key": object_key, "seq": seq, "props": props, "ts": received_at}
            )
            if not rows and hasattr(self.backend, "write_rows"):
                return {"ok": True, "duplicate": True, "deliveryId": did}
            if rows and not bool(rows[0].get("shouldApply", True)):
                return {"ok": True, "stale": True, "deliveryId": did, "seq": seq}
            return {"ok": True, "duplicate": False, "deliveryId": did}

        # emit event: single atomic statement respecting tombstone when PURGE_ON_DELETE=1.
        event_name = str(payload.get("name")) if payload.get("name") is not None else ""
        if self.purge_on_delete:
            cypher = (
                "OPTIONAL MATCH (existing:TjDelivery {id: $did}) "
                "WITH existing WHERE existing IS NULL "
                "MERGE (d:TjDelivery {id: $did}) ON CREATE SET d.received_at = $ts "
                "WITH d "
                "OPTIONAL MATCH (n:TjObject {id: $key}) "
                "WITH (n IS NULL OR coalesce(n.deleted, false) = false) AS shouldEmit "
                "FOREACH (_ IN CASE WHEN shouldEmit THEN [1] ELSE [] END | "
                "  CREATE (:TjEvent {delivery_id: $did, object_key: $key, event_type: 'emit', event_name: $ename, received_at: $ts})) "
                "RETURN shouldEmit"
            )
            rows = self._run_cypher_rows(cypher, {"did": did, "key": object_key, "ename": event_name, "ts": received_at})
            if not rows and hasattr(self.backend, "write_rows"):
                return {"ok": True, "duplicate": True, "deliveryId": did}
            if rows and not bool(rows[0].get("shouldEmit", True)):
                return {"ok": True, "purged": True, "deliveryId": did}
            return {"ok": True, "duplicate": False, "deliveryId": did}
        cypher = (
            "OPTIONAL MATCH (existing:TjDelivery {id: $did}) "
            "WITH existing WHERE existing IS NULL "
            "MERGE (d:TjDelivery {id: $did}) ON CREATE SET d.received_at = $ts "
            "CREATE (:TjEvent {delivery_id: $did, object_key: $key, event_type: 'emit', event_name: $ename, received_at: $ts}) "
            "RETURN true AS emitted"
        )
        rows = self._run_cypher_rows(cypher, {"did": did, "key": object_key, "ename": event_name, "ts": received_at})
        if not rows and hasattr(self.backend, "write_rows"):
            return {"ok": True, "duplicate": True, "deliveryId": did}
        return {"ok": True, "duplicate": False, "deliveryId": did}


def make_handler(sink: GraphWebhookSink, secret: bytes, max_age_secs: int) -> type[BaseHTTPRequestHandler]:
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
                        raise _PayloadError("duplicate X-TinyJump-Delivery header")
                    did_hdr = did_all[0] if did_all else None
                    payload = json.loads(raw_body.decode("utf-8"), parse_constant=_reject_json_constant)
                    if not isinstance(payload, dict):
                        raise _PayloadError("webhook body must be a JSON object")
                except (ValueError, RecursionError) as exc:
                    self._send(400, {"error": str(exc)})
                    return
                try:
                    result = sink.ingest(did_hdr, payload)
                except _PayloadError as exc:
                    self._send(400, {"error": str(exc)})
                    return
                except Exception as exc:  # noqa: BLE001
                    sys.stderr.write(f"[tj-graph-sink] ingest error: {type(exc).__name__}\n")
                    self._send(500, {"error": "internal graph sink error"})
                    return
                self._send(200, result)
            finally:
                slots.release()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            cmd = getattr(self, "command", "-") or "-"
            path_only = str(getattr(self, "path", "-") or "-").split("?", 1)[0]
            sys.stderr.write(f"[tj-graph-sink] {cmd} {path_only}\n")

    return Handler


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def main() -> int:
    from mcp_server import build_backend, is_loopback_host

    secret = os.environ.get("GRAPH_WEBHOOK_SECRET", "").encode("utf-8")
    if len(secret) < MIN_SECRET_LEN:
        sys.stderr.write(f"GRAPH_WEBHOOK_SECRET must be at least {MIN_SECRET_LEN} bytes\n")
        return 1
    listen = os.environ.get("GRAPH_WEBHOOK_LISTEN", "127.0.0.1:9598")
    host, port, is_ipv6 = parse_listen_addr(listen)
    env = dict(os.environ)
    if (
        not is_loopback_host(host)
        and env.get("TJ_TLS_TERMINATED", "") != "1"
        and env.get("GRAPH_ALLOW_INSECURE", "") != "1"
    ):
        sys.stderr.write(
            "refusing non-loopback plain HTTP listener (set TJ_TLS_TERMINATED=1 behind TLS or GRAPH_ALLOW_INSECURE=1)\n"
        )
        return 1
    backend = build_backend(env)
    httpd = None
    try:
        sink = GraphWebhookSink(backend, purge_on_delete=env.get("PURGE_ON_DELETE", "") == "1")
        if env.get("GRAPH_ENSURE_CONSTRAINTS", "1") == "1":
            if env.get("GRAPH_ALLOW_ADMIN", "") == "1":
                sink.ensure_constraints()
            elif not sink._is_local():
                sys.stderr.write(
                    "[tj-graph-sink] warning: skipping ensure_constraints() (set GRAPH_ALLOW_ADMIN=1 once "
                    "or create unique constraints on :TjDelivery(id) and :TjObject(id) for multi-replica safety)\n"
                )
        max_age = parse_max_age(env.get("WEBHOOK_MAX_AGE_SECS"))
        server_cls = _IPv6ThreadingHTTPServer if is_ipv6 else ThreadingHTTPServer
        httpd = server_cls((host, port), make_handler(sink, secret, max_age))
        sys.stderr.write(f"[tj-graph-sink] listening on http://{listen}/webhooks/tinyjump\n")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
    finally:
        if httpd is not None:
            httpd.server_close()
        close = getattr(backend, "close", None)
        if callable(close):
            close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
