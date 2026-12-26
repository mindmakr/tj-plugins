#!/usr/bin/env python3
"""Pure stdlib unit & regression tests for `tj:cassandra` (no live cluster or driver required)."""

from __future__ import annotations

import http.client
import io
import json
import sys
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mcp_server  # noqa: E402
import webhook_sink  # noqa: E402


class FakeResult(list):
    def __init__(self, rows=None, column_names=None, was_applied=None):
        super().__init__(rows or [])
        self.column_names = column_names or []
        self.was_applied = was_applied


class FakePrepared:
    def __init__(self, cql: str):
        self.cql = cql
        self.params: list = []
        self.consistency_level = None
        self.fetch_size = None

    def bind(self, params=None):
        inst = FakePrepared(self.cql)
        inst.params = list(params or [])
        return inst


class FakeCqlSession:
    """In-memory mock supporting `prepare()`, basic tj_* webhook sink queries, and MCP dispatch."""

    def __init__(self):
        self.executed: list[tuple[str, list]] = []
        self.prepared_count = 0
        self.deliveries: set[str] = set()
        self.objects: dict[str, dict] = {}
        self.events: dict[str, list[dict]] = {}

    def prepare(self, cql: str) -> FakePrepared:
        self.prepared_count += 1
        return FakePrepared(cql)

    def execute(self, stmt, params=None, timeout=None):
        if isinstance(stmt, FakePrepared):
            sql = stmt.cql.strip()
            p = list(stmt.params)
        else:
            sql = str(stmt).strip()
            p = list(params or [])
        self.executed.append((sql, p))
        up = " ".join(sql.upper().split())
        if up.startswith("CREATE TABLE"):
            return FakeResult(was_applied=True)
        if up.startswith("SELECT DELIVERY_ID FROM TJ_DELIVERIES"):
            return FakeResult([{"delivery_id": p[0]}] if p[0] in self.deliveries else [])
        if up.startswith("INSERT INTO TJ_DELIVERIES"):
            did = p[0]
            if did in self.deliveries:
                return FakeResult(was_applied=False)
            self.deliveries.add(did)
            return FakeResult(was_applied=True)
        if up.startswith("INSERT INTO TJ_OBJECTS"):
            key, cls, oid, seq, sjson, deleted, updated = p
            if key in self.objects:
                return FakeResult(was_applied=False)
            self.objects[key] = {"class_name": cls, "object_id": oid, "seq": seq, "state_json": sjson, "deleted": deleted, "updated_at": updated}
            return FakeResult(was_applied=True)
        if up.startswith("UPDATE TJ_OBJECTS"):
            cls, oid, seq, sjson, deleted, updated, key, guard = p
            cur = self.objects.get(key)
            if cur is None or not (cur["seq"] < guard):
                return FakeResult(was_applied=False)
            self.objects[key] = {"class_name": cls, "object_id": oid, "seq": seq, "state_json": sjson, "deleted": deleted, "updated_at": updated}
            return FakeResult(was_applied=True)
        if up.startswith("DELETE FROM TJ_EVENTS"):
            self.events.pop(p[0], None)
            return FakeResult(was_applied=True)
        if up.startswith("INSERT INTO TJ_EVENTS"):
            self.events.setdefault(p[0], []).append({"seq": p[1], "delivery_id": p[2], "event_type": p[4]})
            return FakeResult(was_applied=True)
        if up.startswith("SELECT SEQ FROM TJ_OBJECTS"):
            cur = self.objects.get(p[0])
            return FakeResult([{"seq": cur["seq"]}] if cur else [])
        if up.startswith("SELECT DELETED FROM TJ_OBJECTS"):
            cur = self.objects.get(p[0])
            return FakeResult([{"deleted": cur["deleted"]}] if cur else [])
        if up.startswith("SELECT KEYSPACE_NAME"):
            return FakeResult([("app",), ("system",)], column_names=["keyspace_name"])
        if up.startswith("SELECT TABLE_NAME, COLUMN_NAME"):
            return FakeResult([("orders", "id", "uuid", "partition_key")], column_names=["table_name", "column_name", "type", "kind"])
        if up.startswith("SELECT COLUMN_NAME"):
            return FakeResult([("id", "uuid", "partition_key")], column_names=["column_name", "type", "kind"])
        return FakeResult([("ok", 1)], column_names=["a", "b"], was_applied=True)


class FakeResponse:
    def __init__(self, body: bytes):
        self._buf = io.BytesIO(body)

    def read(self, n=-1):
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeOpener:
    def __init__(self, fn):
        self.fn = fn
        self.calls: list[tuple[str, dict]] = []

    def open(self, req, timeout=None):
        body = json.loads(req.data.decode("utf-8"))
        self.calls.append((req.full_url, body))
        return FakeResponse(json.dumps(self.fn(req.full_url, body)).encode("utf-8"))


class CqlGuardTests(unittest.TestCase):
    def test_lexer_and_read_only_guards(self):
        cql, bound = mcp_server.validate_read_only_cql(
            "SELECT id, note FROM orders WHERE tenant = ? // comment with ;\r\nAND status = ?;",
            ["acme", "open"],
        )
        self.assertEqual(bound, ["acme", "open"])
        self.assertFalse(cql.endswith(";"))

        # Literal '?' inside quotes and dollar strings must not count as placeholders.
        _, bound2 = mcp_server.validate_read_only_cql(
            "SELECT 'a?b', $$c?d$$ FROM orders WHERE id = ? ORDER BY ts DESC; -- trailing comment",
            ["o1"],
        )
        self.assertEqual(bound2, ["o1"])
        cleaned_semi, _ = mcp_server.validate_read_only_cql("SELECT * FROM orders; -- trailing comment", [])
        self.assertEqual(cleaned_semi, "SELECT * FROM orders")

        # Regression: valid DDL with `list<text>` is permitted when ALLOW_DDL=1.
        mcp_server.validate_write_cql(
            "CREATE TABLE t (id text PRIMARY KEY, tags list<text>)",
            [],
            allow_write=True,
            allow_ddl=True,
        )
        # Regression: trailing newline rejected by validate_ident.
        with self.assertRaises(ValueError):
            mcp_server.validate_ident("orders\n")

        for bad in (
            "INSERT INTO orders (id) VALUES ('1')",
            "UPDATE orders SET s = 'x' WHERE id = '1'",
            "DELETE FROM orders WHERE id = '1'",
            "DROP TABLE orders",
            "SELECT * FROM orders; SELECT * FROM users",
            "SELECT * FROM orders WHERE a = 1 ALLOW FILTERING",
            "SELECT * FROM orders /* unclosed",
            "COPY orders TO 'out.csv'",
        ):
            with self.assertRaises(ValueError, msg=bad):
                mcp_server.validate_read_only_cql(bad)

        # ALLOW FILTERING permitted only when opted in.
        mcp_server.validate_read_only_cql(
            "SELECT * FROM orders WHERE a = 1 ALLOW FILTERING", allow_filtering=True
        )
        # Placeholder mismatch rejected.
        with self.assertRaises(ValueError):
            mcp_server.validate_read_only_cql("SELECT * FROM orders WHERE a = ? AND b = ?", [1])

    def test_write_and_ddl_gates(self):
        with self.assertRaises(ValueError):
            mcp_server.validate_write_cql("INSERT INTO t (id) VALUES (?)", [1], allow_write=False)
        mcp_server.validate_write_cql("INSERT INTO t (id) VALUES (?)", [1], allow_write=True)
        with self.assertRaises(ValueError):
            mcp_server.validate_write_cql("DROP TABLE t", [], allow_write=True, allow_ddl=False)
        mcp_server.validate_write_cql("DROP TABLE t", [], allow_write=True, allow_ddl=True)
        with self.assertRaises(ValueError) as batch_err:
            mcp_server.validate_write_cql("BEGIN BATCH INSERT INTO t (id) VALUES (1) APPLY BATCH", [], allow_write=True)
        self.assertIn("batch()", str(batch_err.exception))

    def test_tls_and_endpoint_checks(self):
        opts_local = mcp_server.build_tls_options({}, ["127.0.0.1"])
        self.assertNotIn("ssl_context", opts_local)
        opts_remote = mcp_server.build_tls_options({}, ["cassandra.example.com"])
        self.assertIn("ssl_context", opts_remote)
        opts_insec = mcp_server.build_tls_options({"CASSANDRA_ALLOW_INSECURE": "1"}, ["cassandra.example.com"])
        self.assertNotIn("ssl_context", opts_insec)
        with self.assertRaises(ValueError):
            mcp_server.validate_endpoint_url("http://127.0.0.1.evil.com", "ASTRA_DB_API_ENDPOINT")
        with self.assertRaises(ValueError):
            mcp_server.validate_endpoint_url("http://astra.example.com", "ASTRA_DB_API_ENDPOINT")
        with self.assertRaises(ValueError):
            mcp_server.validate_endpoint_url("https://@astra.example.com", "ASTRA_DB_API_ENDPOINT")
        with self.assertRaises(RuntimeError):
            mcp_server._NoRedirectHandler().redirect_request(None, None, 307, "Redirect", {}, "https://evil.example/")


class CassandraMcpAndAstraTests(unittest.TestCase):
    def test_mcp_tools_and_astra_data_api(self):
        session = FakeCqlSession()
        opener = FakeOpener(
            lambda url, body: (
                {"data": {"documents": [{"_id": "d1", "title": "KB", "$similarity": 0.93}]}}
                if "find" in body
                else {"status": {"insertedIds": ["d1"], "deletedCount": 1}}
            )
        )
        astra = mcp_server.AstraDataClient(
            {"ASTRA_DB_API_ENDPOINT": "https://db.apps.astra.datastax.com", "ASTRA_DB_APPLICATION_TOKEN": "AstraCS:tok"},
            opener=opener,
        )
        srv = mcp_server.CassandraMcpServer(
            {"CASSANDRA_ALLOW_WRITE": "0", "CASSANDRA_KEYSPACE": "app"}, session=session, astra=astra
        )
        self.assertEqual(srv.call_tool("keyspaces", {}), ["app"])
        self.assertEqual(srv.call_tool("tables", {})[0]["name"], "orders")
        res = srv.call_tool("queryObjects", {"cql": "SELECT a, b FROM t"})
        self.assertEqual(res["rows"], [{"a": "ok", "b": 1}])

        docs = srv.call_tool("astraFind", {"collection": "kb", "filter": {"tenant": "a"}, "limit": 5, "vector": [1.0, 0.0]})
        self.assertEqual(docs[0]["id"], "d1")
        self.assertAlmostEqual(docs[0]["similarity"], 0.93)
        self.assertTrue(opener.calls[0][1]["find"]["options"]["includeSimilarity"])

        with self.assertRaises(ValueError):
            srv.call_tool("exec", {"cql": "INSERT INTO t (id) VALUES (1)"})
        with self.assertRaises(ValueError):
            srv.call_tool("astraDelete", {"collection": "kb", "filter": {}})

        w_srv = mcp_server.CassandraMcpServer(
            {"CASSANDRA_ALLOW_WRITE": "1", "CASSANDRA_KEYSPACE": "app"}, session=session, astra=astra
        )
        with self.assertRaises(ValueError):
            w_srv.call_tool("astraDelete", {"collection": "kb", "filter": {}})
        # Regression: broad operator wipe-all filters rejected on astraDelete.
        for bad_flt in ({"_id": {"$ne": ""}}, {"_id": {"$exists": True}}, {"$or": [{}]}, {"$and": []}):
            with self.assertRaises(ValueError, msg=repr(bad_flt)):
                w_srv.call_tool("astraDelete", {"collection": "kb", "filter": bad_flt})
        self.assertEqual(w_srv.call_tool("astraInsert", {"collection": "kb", "documents": [{"title": "Hi"}]})["affected"], 1)
        self.assertEqual(w_srv.call_tool("astraDelete", {"collection": "kb", "filter": {"_id": "d1"}})["affected"], 1)
        self.assertGreater(session.prepared_count, 0)

        # Regression: batch() prepares each statement and passes it to BatchStatement.add().
        import types
        from unittest import mock

        added: list[tuple] = []

        class _FakeCL:
            LOCAL_QUORUM = "LOCAL_QUORUM"

        class _FakeBatchType:
            LOGGED = "LOGGED"
            UNLOGGED = "UNLOGGED"
            COUNTER = "COUNTER"

        class _FakeBatchStmt:
            def __init__(self, batch_type=None, consistency_level=None):
                self.batch_type = batch_type
                self.consistency_level = consistency_level

            def add(self, stmt, params):
                added.append((stmt, list(params)))

        fake_cass = types.ModuleType("cassandra")
        fake_cass.ConsistencyLevel = _FakeCL
        fake_cass_query = types.ModuleType("cassandra.query")
        fake_cass_query.BatchStatement = _FakeBatchStmt
        fake_cass_query.BatchType = _FakeBatchType
        with mock.patch.dict(sys.modules, {"cassandra": fake_cass, "cassandra.query": fake_cass_query}):
            res_batch = w_srv.call_tool(
                "batch",
                {"statements": [{"cql": "INSERT INTO t (id) VALUES (?)", "params": [1]}], "consistency": "LOCAL_QUORUM"},
            )
        self.assertEqual(res_batch["affected"], 1)
        self.assertEqual(len(added), 1)
        self.assertIsInstance(added[0][0], FakePrepared)
        self.assertEqual(added[0][1], [1])

        # Regression: AstraDataClient.delete_many loops on status.moreData.
        pages = [
            {"status": {"deletedCount": 20, "moreData": True}},
            {"status": {"deletedCount": 5, "moreData": False}},
        ]
        paged_opener = FakeOpener(lambda url, body: pages.pop(0))
        paged_astra = mcp_server.AstraDataClient(
            {"ASTRA_DB_API_ENDPOINT": "https://db.apps.astra.datastax.com", "ASTRA_DB_APPLICATION_TOKEN": "tok"},
            opener=paged_opener,
        )
        self.assertEqual(paged_astra.delete_many("kb", {"tenant": "a"})["affected"], 25)
        self.assertEqual(len(paged_opener.calls), 2)

        # Regression: IPv6 listen address parses cleanly.
        self.assertEqual(webhook_sink.parse_listen_addr("[::1]:9597"), ("::1", 9597, True))

        # Regression: AstraDataClient._post redacts token BEFORE slicing at 400 chars.
        import urllib.error

        tok = "AstraCS:super-secret-token-999999"
        padded = ("x" * 395) + tok + "tail"

        class _ErrOpener:
            def open(self, req, timeout=None):
                raise urllib.error.HTTPError(
                    req.full_url, 401, "err", {}, io.BytesIO(padded.encode("utf-8"))
                )

        err_astra = mcp_server.AstraDataClient(
            {"ASTRA_DB_API_ENDPOINT": "https://db.apps.astra.datastax.com", "ASTRA_DB_APPLICATION_TOKEN": tok},
            opener=_ErrOpener(),
        )
        with self.assertRaises(RuntimeError) as ctx:
            err_astra.find("kb", {}, 1, [])
        self.assertNotIn("AstraCS:", str(ctx.exception))

        # Regression: handle_message redacts stripped token even when env has whitespace padding.
        class _LeakSession:
            def execute(self, *args, **kwargs):
                raise RuntimeError(f"boom {tok}")

        leak_srv = mcp_server.CassandraMcpServer(
            {"ASTRA_DB_APPLICATION_TOKEN": f"  {tok}  "},
            session=_LeakSession(),
        )
        resp_err = leak_srv.handle_message(
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "keyspaces", "arguments": {}}}
        )
        self.assertTrue(resp_err["result"]["isError"])
        self.assertNotIn("AstraCS:", resp_err["result"]["content"][0]["text"])

        # Regression: AstraDataClient.find follows nextPageState up to limit.
        find_pages = [
            {"data": {"documents": [{"_id": "1", "v": 1}], "nextPageState": "p2"}},
            {"data": {"documents": [{"_id": "2", "v": 2}]}},
        ]
        fp_opener = FakeOpener(lambda url, body: find_pages.pop(0))
        fp_astra = mcp_server.AstraDataClient(
            {"ASTRA_DB_API_ENDPOINT": "https://db.apps.astra.datastax.com", "ASTRA_DB_APPLICATION_TOKEN": "tok"},
            opener=fp_opener,
        )
        self.assertEqual([d["id"] for d in fp_astra.find("kb", {}, 5, [])], ["1", "2"])

        # Regression: describeTable returns column metadata.
        desc = srv.call_tool("describeTable", {"table": "orders"})
        self.assertEqual(desc["name"], "orders")
        self.assertEqual(desc["columns"][0]["kind"], "partition_key")

        # Regression: replace_one_if_newer handles DOCUMENT_ALREADY_EXISTS cleanly as False.
        rep_opener = FakeOpener(
            lambda url, body: {"errors": [{"errorCode": "DOCUMENT_ALREADY_EXISTS", "message": "conflict"}]}
        )
        rep_astra = mcp_server.AstraDataClient(
            {"ASTRA_DB_API_ENDPOINT": "https://db.apps.astra.datastax.com", "ASTRA_DB_APPLICATION_TOKEN": "tok"},
            opener=rep_opener,
        )
        self.assertFalse(rep_astra.replace_one_if_newer("tj_objects", "Order/1", 1, {"_id": "Order/1", "seq": 1}))

        init = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "tinyjump-cassandra")


class CassandraWebhookSinkTests(unittest.TestCase):
    def test_lwt_dedup_seq_guard_purge_and_http_hmac(self):
        session = FakeCqlSession()
        sink = webhook_sink.CassandraWebhookSink(session, purge_on_delete=True, clock=lambda: 1700000000)
        secret = b"0123456789abcdef0123456789abcdef"

        self.assertFalse(sink.ingest("d1", {"event": "changed", "object": "Order/1", "seq": 2, "state": {"ok": True}})["duplicate"])
        self.assertTrue(sink.ingest("d1", {"event": "changed", "object": "Order/1", "seq": 3, "state": None})["duplicate"])
        self.assertTrue(sink.ingest("d2", {"event": "changed", "object": "Order/1", "seq": 1, "state": {"ok": False}})["stale"])
        self.assertEqual(session.objects["Order/1"]["seq"], 2)

        # Regression: bad payload does not poison delivery_id in tj_deliveries.
        with self.assertRaises(ValueError):
            sink.ingest("d-retry", {"event": "changed", "object": "Order/9", "seq": "bad", "state": {}})
        self.assertFalse(sink.ingest("d-retry", {"event": "changed", "object": "Order/9", "seq": 1, "state": {"ok": True}})["duplicate"])

        sink.ingest("d3", {"event": "changed", "object": "Order/1", "seq": 3, "state": None})
        self.assertNotIn("Order/1", session.events)
        self.assertTrue(sink.ingest("d4", {"event": "emit", "object": "Order/1", "name": "late"})["purged"])

        # Regression: partial failure after tj_objects upsert (stored seq == incoming seq) completes step 2 on retry.
        session.events["Order/7"] = [{"seq": 1, "delivery_id": "pre-7", "event_type": "changed"}]
        session.objects["Order/7"] = {"class_name": "Order", "object_id": "7", "seq": 2, "state_json": None, "deleted": True, "updated_at": 1700000000}
        res_retry = sink.ingest("d-retry-purge", {"event": "changed", "object": "Order/7", "seq": 2, "state": None})
        self.assertFalse(res_retry.get("stale", False))
        self.assertNotIn("Order/7", session.events)

        # Regression: AstraWebhookSink uses atomic replace_one_if_newer and never deletes tj_deliveries.
        store: dict[str, dict] = {}
        events_store: list[dict] = []
        deliveries_store: dict[str, dict] = {}

        class FakeAstra:
            def find(self, coll, flt, limit, vec):
                if coll == "tj_deliveries":
                    d = deliveries_store.get(flt.get("_id"))
                    return [{"id": d["_id"], "data": d}] if d else []
                if coll == "tj_objects":
                    o = store.get(flt.get("_id"))
                    return [{"id": o["_id"], "data": o}] if o else []
                return []

            def replace_one_if_newer(self, coll, doc_id, seq, replacement):
                cur = store.get(doc_id)
                if cur is not None and (cur["seq"] is None or cur["seq"] >= seq):
                    return False
                store[doc_id] = dict(replacement)
                return True

            def insert_many(self, coll, docs):
                for doc in docs:
                    if coll == "tj_deliveries":
                        deliveries_store[doc["_id"]] = dict(doc)
                    elif coll == "tj_events":
                        events_store.append(dict(doc))
                return {"ok": True, "applied": True, "affected": len(docs)}

            def delete_many(self, coll, flt):
                if coll == "tj_events":
                    events_store[:] = [e for e in events_store if e.get("object_key") != flt.get("object_key")]
                return {"ok": True, "applied": True, "affected": 0}

        asink = webhook_sink.AstraWebhookSink(FakeAstra(), purge_on_delete=True, clock=lambda: 1700000000)
        asink.ingest("a1", {"event": "changed", "object": "Order/1", "seq": 2, "state": {"n": 1}})
        self.assertTrue(asink.ingest("a2", {"event": "changed", "object": "Order/1", "seq": 1, "state": {"n": 0}})["stale"])
        asink.ingest("a3", {"event": "changed", "object": "Order/1", "seq": 3, "state": None})
        self.assertEqual(events_store, [])
        self.assertIn("a1", deliveries_store)
        self.assertTrue(asink.ingest("a4", {"event": "emit", "object": "Order/1", "name": "late"})["purged"])

        # Regression: null seq on existing object raises RuntimeError (retryable), never silently drops as stale.
        store["Order/null"] = {"_id": "Order/null", "seq": None, "deleted": False}
        with self.assertRaises(RuntimeError):
            asink.ingest("a-null-seq", {"event": "changed", "object": "Order/null", "seq": 1, "state": {"ok": True}})
        # Regression: stored_seq < incoming seq after failed replace also raises RuntimeError to retry.
        store["Order/low"] = {"_id": "Order/low", "seq": 1, "deleted": False}
        orig_rep = asink.client.replace_one_if_newer
        asink.client.replace_one_if_newer = lambda *a, **kw: False
        try:
            with self.assertRaises(RuntimeError):
                asink.ingest("a-low-seq", {"event": "changed", "object": "Order/low", "seq": 5, "state": {"ok": True}})
        finally:
            asink.client.replace_one_if_newer = orig_rep
        # Regression: oversize or control-char X-TinyJump-Delivery rejected.
        with self.assertRaises(ValueError):
            asink.ingest("x" * 257, {"event": "emit", "object": "Order/1", "name": "bad"})
        with self.assertRaises(ValueError):
            asink.ingest("bad\nid", {"event": "emit", "object": "Order/1", "name": "bad"})

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), webhook_sink.make_handler(sink, secret, 300))
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            now = int(time.time())
            body = json.dumps({"event": "changed", "object": "Order/2", "seq": 1, "state": {"total": 42}}).encode("utf-8")
            sig = webhook_sink.sign_payload(secret, now, body)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", "/webhooks/tinyjump", body=body, headers={"X-TinyJump-Timestamp": str(now), "X-TinyJump-Signature": sig, "X-TinyJump-Delivery": "http-1"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            resp.read()
            conn.request("POST", "/webhooks/tinyjump", body=body, headers={"X-TinyJump-Timestamp": "9" * 13, "X-TinyJump-Signature": sig})
            resp2 = conn.getresponse()
            self.assertEqual(resp2.status, 401)
            resp2.read()
            conn.request("POST", "/webhooks/tinyjump", body=body, headers={"X-TinyJump-Timestamp": str(now), "X-TinyJump-Signature": sig, "Transfer-Encoding": "chunked"})
            resp3 = conn.getresponse()
            self.assertEqual(resp3.status, 400)
            resp3.read()
            conn.request("POST", "/webhooks/tinyjump", body=body, headers={"X-TinyJump-Timestamp": str(now), "X-TinyJump-Signature": sig, "Content-Length": str(webhook_sink.MAX_BODY_BYTES + 1)})
            resp4 = conn.getresponse()
            self.assertEqual(resp4.status, 413)
            resp4.read()
            conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
