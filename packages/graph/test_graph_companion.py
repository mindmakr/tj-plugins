#!/usr/bin/env python3
"""Pure stdlib unit & regression tests for `tj:graph` (no live Neo4j/Memgraph required)."""

from __future__ import annotations

import http.client
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mcp_server  # noqa: E402
import webhook_sink  # noqa: E402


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
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, dict, dict]] = []

    def open(self, req, timeout=None):
        body = json.loads(req.data.decode("utf-8"))
        self.calls.append((req.full_url, dict(req.header_items()), body))
        return FakeResponse(json.dumps(self.handler(req.full_url, body)).encode("utf-8"))


class CypherGuardTests(unittest.TestCase):
    def test_lexer_and_read_only_guards(self):
        cypher, params = mcp_server.validate_read_only_cypher(
            "MATCH (u:User {id: $id}) // CREATE comment ;\r\nRETURN u.name;",
            {"id": "u1"},
        )
        self.assertEqual(params, {"id": "u1"})
        self.assertFalse(cypher.endswith(";"))

        for bad in (
            "CREATE (n:User {id: '1'})",
            "MATCH (a) INSERT (:Evil)",
            "MERGE (n:User {id: '1'})",
            "MATCH (n) DELETE n",
            "MATCH (n) DETACH DELETE n",
            "MATCH (n) SET n.a = 1",
            "CALL dbms.procedures()",
            "CALL apoc.export.json.all('x', {})",
            "LOAD CSV FROM 'https://evil' AS row RETURN row",
            "MATCH (n) RETURN n; CREATE (m)",
            "MATCH (n) /* unclosed",
            "DROP INDEX foo",
        ):
            with self.assertRaises(ValueError, msg=bad):
                mcp_server.validate_read_only_cypher(bad)

        # Regression: `.prop` and `$param` matching keyword names are not false-positived.
        cleaned, _ = mcp_server.validate_read_only_cypher(
            "MATCH (e:Event {id: $start}) RETURN e.start, e.stop; // trailing",
            {"start": "s1"},
        )
        self.assertFalse(cleaned.endswith(";"))

    def test_write_and_admin_gates(self):
        with self.assertRaises(ValueError):
            mcp_server.validate_write_cypher("CREATE (n:Item)", {}, allow_write=False)
        mcp_server.validate_write_cypher("CREATE (n:Item)", {}, allow_write=True)
        for admin_q in (
            "LOAD CSV FROM 'file:///etc/passwd' AS r RETURN r",
            "CALL apoc.load.json('http://169.254.169.254/')",
            "DROP CONSTRAINT foo",
            "ALTER USER neo4j SET PASSWORD 'x'",
            "CREATE USER mallory SET PASSWORD 'x'",
            "CREATE OR REPLACE USER mallory SET PASSWORD 'x'",
            "CREATE FULLTEXT INDEX idx FOR (n:User) ON EACH [n.name]",
            "CREATE VECTOR INDEX vidx FOR (n:Doc) ON (n.emb)",
            "CREATE KAFKA STREAM s TOPICS t TRANSFORM m",
            "CREATE PULSAR STREAM s TOPICS t TRANSFORM m",
            "CREATE DATABASE evil",
            "SHOW USERS",
        ):
            with self.assertRaises(ValueError, msg=admin_q):
                mcp_server.validate_write_cypher(admin_q, {}, allow_write=True)
        # Labels like :User and variables like (user:Person) remain valid in write mode!
        mcp_server.validate_write_cypher("CREATE (user:User {id: $id})", {"id": "1"}, allow_write=True)
        mcp_server.validate_write_cypher("CREATE (:User {id: $id})", {"id": "1"}, allow_write=True)
        mcp_server.validate_write_cypher(
            "LOAD CSV FROM 'file:///x.csv' AS r RETURN r", {}, allow_write=True, allow_admin=True
        )

    def test_url_tls_and_identifier_guards(self):
        self.assertEqual(mcp_server.validate_http_url("https://abc.databases.neo4j.io/"), "https://abc.databases.neo4j.io")
        self.assertEqual(mcp_server.validate_http_url("http://127.0.0.1:7474"), "http://127.0.0.1:7474")
        self.assertEqual(mcp_server.validate_bolt_url("neo4j+s://abc.databases.neo4j.io"), "neo4j+s://abc.databases.neo4j.io")
        self.assertEqual(mcp_server.validate_bolt_url("bolt://localhost:7687"), "bolt://localhost:7687")
        for bad in ("http://neo4j.example.com", "http://127.0.0.1.evil.com", "https://u:p@neo4j.example.com"):
            with self.assertRaises(ValueError, msg=bad):
                mcp_server.validate_http_url(bad)
        for bad in ("bolt://neo4j.example.com:7687", "neo4j://127.0.0.1.evil.com", "bolt://u:p@localhost:7687"):
            with self.assertRaises(ValueError, msg=bad):
                mcp_server.validate_bolt_url(bad)
        with self.assertRaises(RuntimeError):
            mcp_server._NoRedirectHandler().redirect_request(None, None, 302, "Found", {}, "https://evil.example/")
        with self.assertRaises(ValueError):
            mcp_server.validate_ident("User}) RETURN 1 //")
        with self.assertRaises(ValueError):
            mcp_server.validate_ident("User\n")
        with self.assertRaises(ValueError):
            mcp_server.validate_props({"ok": {"nested": 1}})
        with self.assertRaises(ValueError):
            mcp_server.validate_props({"tags": ["a", None]})
        with self.assertRaises(ValueError):
            mcp_server.validate_props({"mixed": [1, "x"]})
        with self.assertRaises(ValueError):
            mcp_server.validate_primitive(None, "keyValue", allow_null=False)


class LocalGraphBackendTests(unittest.TestCase):
    def test_typed_crud_neighbors_shortest_path_and_detach_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "graph.json"
            backend = mcp_server.LocalGraphBackend(str(path))
            ro = mcp_server.GraphMcpServer({"GRAPH_ALLOW_WRITE": "0"}, backend=backend)
            with self.assertRaises(ValueError):
                ro.call_tool("upsertNode", {"label": "User", "keyField": "id", "keyValue": "u1"})

            rw = mcp_server.GraphMcpServer({"GRAPH_ALLOW_WRITE": "1"}, backend=backend)
            # Regression: upsertNode refuses conflicting keyField override in props.
            with self.assertRaises(ValueError):
                rw.call_tool("upsertNode", {"label": "User", "keyField": "id", "keyValue": "u1", "props": {"id": "admin"}})
            rw.call_tool("upsertNode", {"label": "User", "keyField": "id", "keyValue": "u1", "props": {"name": "Ali"}})
            rw.call_tool("upsertNode", {"label": "User", "keyField": "id", "keyValue": "u2", "props": {"name": "Sara"}})
            rw.call_tool("upsertNode", {"label": "Product", "keyField": "sku", "keyValue": "p1", "props": {"title": "Tea"}})
            rw.call_tool(
                "upsertEdge",
                {"fromLabel": "User", "fromKey": "id", "fromValue": "u1", "relType": "FOLLOWS", "toLabel": "User", "toKey": "id", "toValue": "u2"},
            )
            rw.call_tool(
                "upsertEdge",
                {"fromLabel": "User", "fromKey": "id", "fromValue": "u2", "relType": "BOUGHT", "toLabel": "Product", "toKey": "sku", "toValue": "p1"},
            )
            nbrs = rw.call_tool("neighbors", {"label": "User", "keyField": "id", "keyValue": "u1", "direction": "out", "depth": 2})
            self.assertEqual(len(nbrs), 2)

            sp = rw.call_tool(
                "shortestPath",
                {"fromLabel": "User", "fromKey": "id", "fromValue": "u1", "toLabel": "Product", "toKey": "sku", "toValue": "p1", "maxHops": 4},
            )
            self.assertTrue(sp["found"])
            self.assertEqual(sp["length"], 2)

            sc = rw.call_tool("schema", {})
            self.assertEqual(sc["labels"], ["Product", "User"])
            self.assertEqual(sc["relationshipTypes"], ["BOUGHT", "FOLLOWS"])

            # Regression: setting a property to None removes it on update in local mode.
            rw.call_tool("upsertNode", {"label": "User", "keyField": "id", "keyValue": "u1", "props": {"name": None}})
            nbrs_after = rw.call_tool("neighbors", {"label": "User", "keyField": "id", "keyValue": "u2", "direction": "in", "depth": 1})
            self.assertNotIn("name", nbrs_after[0]["node"]["props"])

            # Regression: self-path shortestPath returns length 0.
            sp0 = rw.call_tool("shortestPath", {"fromLabel": "User", "fromKey": "id", "fromValue": "u1", "toLabel": "User", "toKey": "id", "toValue": "u1"})
            self.assertTrue(sp0["found"])
            self.assertEqual(sp0["length"], 0)

            with self.assertRaises(ValueError):
                rw.call_tool("deleteNode", {"label": "User", "keyField": "id", "keyValue": "u2", "detach": False})
            res = rw.call_tool("deleteNode", {"label": "User", "keyField": "id", "keyValue": "u2", "detach": True})
            self.assertEqual(res["nodesDeleted"], 1)
            self.assertEqual(res["relationshipsDeleted"], 2)

    def test_rejects_symlink_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real.json"
            real.write_text("{}", encoding="utf-8")
            link = Path(tmp) / "link.json"
            try:
                os.symlink(real, link)
            except OSError:
                self.skipTest("symlinks require privilege on this Windows host")
            with self.assertRaises(ValueError):
                mcp_server.LocalGraphBackend(str(link))


class Neo4jHttpAndWebhookTests(unittest.TestCase):
    def test_query_api_v2_and_mcp_protocol(self):
        def handler(url, body):
            if body["accessMode"] == "Read":
                return {"data": {"fields": ["name"], "values": [["Ali"]]}}
            return {"data": {"fields": [], "values": []}, "counters": {"nodesCreated": 1}}

        opener = FakeOpener(handler)
        http_backend = mcp_server.Neo4jHttpBackend(
            {"GRAPH_URL": "https://abc.databases.neo4j.io", "GRAPH_USER": "neo4j", "GRAPH_PASSWORD": "pw"},
            opener=opener,
        )
        srv = mcp_server.GraphMcpServer({"GRAPH_ALLOW_WRITE": "1"}, backend=http_backend)
        q = srv.call_tool("query", {"cypher": "MATCH (u:User) RETURN u.name AS name"})
        self.assertEqual(q["rows"], [{"name": "Ali"}])
        self.assertTrue(opener.calls[0][0].endswith("/db/neo4j/query/v2"))
        self.assertEqual(opener.calls[0][2]["accessMode"], "Read")
        w = srv.call_tool("write", {"cypher": "CREATE (:User {id: $id})", "params": {"id": "u1"}})
        self.assertEqual(w["nodesCreated"], 1)
        self.assertEqual(opener.calls[1][2]["accessMode"], "Write")

        # Regression: Cypher webhook sink executes a single atomic statement with SET n = $props and reports dup/stale/purged.
        writes: list[tuple[str, dict]] = []

        class RecordingBackend:
            def __init__(self, next_rows=None):
                self.next_rows = list(next_rows or [])

            def write_rows(self, cypher, params):
                writes.append((cypher, params))
                return self.next_rows.pop(0) if self.next_rows else [{"shouldApply": True}]

            def write(self, cypher, params):
                writes.append((cypher, params))
                return {"ok": True}

        wsink = webhook_sink.GraphWebhookSink(
            RecordingBackend([[{"shouldApply": True}], [], [{"shouldApply": False}], [{"shouldApply": True}], [{"shouldEmit": False}]]),
            purge_on_delete=True,
            clock=lambda: 1700000000,
        )
        r_ok = wsink.ingest("cy-1", {"event": "changed", "object": "Product/p1", "seq": 1, "state": {"title": "Tea", "mixed": [1, "a"]}})
        self.assertFalse(r_ok["duplicate"])
        self.assertEqual(len(writes), 1)
        self.assertIn("MERGE (n:TjObject {id: $key})", writes[0][0])
        self.assertIn("SET n = $props, n:Product", writes[0][0])
        self.assertEqual(writes[0][1]["props"]["mixed"], '[1,"a"]')
        self.assertTrue(wsink.ingest("cy-1", {"event": "changed", "object": "Product/p1", "seq": 2, "state": {"title": "Dup"}})["duplicate"])
        self.assertTrue(wsink.ingest("cy-2", {"event": "changed", "object": "Product/p1", "seq": 0, "state": {"title": "Stale"}})["stale"])
        r_del = wsink.ingest("cy-3", {"event": "changed", "object": "Product/p1", "seq": 3, "state": None})
        self.assertTrue(r_del["deleted"])
        self.assertIn("REMOVE n:Product", writes[3][0])
        self.assertIn("RETURN DISTINCT shouldApply", writes[3][0])
        self.assertTrue(wsink.ingest("cy-4", {"event": "emit", "object": "Product/p1", "name": "late"})["purged"])

        # Regression: mocked BoltGraphBackend covers query/write, Memgraph schema fallback, and *BFS shortestPath fallback.
        import types
        from unittest import mock

        class _FakeSummary:
            counters = types.SimpleNamespace(
                nodes_created=1, nodes_deleted=0, relationships_created=0, relationships_deleted=0, properties_set=1
            )

        class _FakeRes:
            def __init__(self, rows, keys):
                self._rows = rows
                self._keys = keys

            def keys(self):
                return self._keys

            def __iter__(self):
                return iter(self._rows)

            def consume(self):
                return _FakeSummary()

        class _FakeTx:
            def __init__(self, log):
                self.log = log

            def run(self, query, params):
                q_str = getattr(query, "text", str(query))
                self.log.append(q_str)
                if "CALL db.labels()" in q_str:
                    raise RuntimeError("Unknown procedure db.labels")
                if "shortestPath(" in q_str:
                    raise RuntimeError("Unknown function shortestPath")
                if "UNWIND labels(n)" in q_str:
                    return _FakeRes([{"l": "User"}], ["l"])
                if "DISTINCT type(r)" in q_str:
                    return _FakeRes([{"t": "FOLLOWS"}], ["t"])
                if "UNWIND keys(n)" in q_str:
                    return _FakeRes([{"k": "id"}], ["k"])
                if "*BFS" in q_str:
                    return _FakeRes([{"len": 1, "nodes": [], "edges": []}], ["len", "nodes", "edges"])
                return _FakeRes([{"n": 1}], ["n"])

        class _FakeSession:
            def __init__(self, log):
                self.log = log

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute_read(self, fn):
                return fn(_FakeTx(self.log))

            def execute_write(self, fn):
                return fn(_FakeTx(self.log))

        class _FakeDriver:
            def __init__(self):
                self.log = []
                self.closed = False

            def session(self, database=None):
                return _FakeSession(self.log)

            def close(self):
                self.closed = True

        fake_neo4j = types.ModuleType("neo4j")
        fake_driver = _FakeDriver()

        class _FakeQuery:
            def __init__(self, text, timeout=None):
                self.text = text
                self.timeout = timeout

        fake_neo4j.GraphDatabase = types.SimpleNamespace(driver=lambda *a, **kw: fake_driver)
        fake_neo4j.basic_auth = lambda u, p: (u, p)
        fake_neo4j.bearer_auth = lambda t: ("bearer", t)
        fake_neo4j.Query = _FakeQuery
        with mock.patch.dict(sys.modules, {"neo4j": fake_neo4j}):
            bbe = mcp_server.BoltGraphBackend(
                {"GRAPH_URL": "bolt://127.0.0.1:7687", "GRAPH_USER": "neo4j", "GRAPH_PASSWORD": "pw"}
            )
            self.assertEqual(bbe.schema()["labels"], ["User"])
            self.assertTrue(bbe.shortest_path("User", "id", "a", "User", "id", "b", [], 3)["found"])
            bbe.close()
            self.assertTrue(fake_driver.closed)

        # Regression: Neo4jHttpBackend redacts Basic b64 and raw secrets BEFORE truncating at 400 chars.
        import base64
        import urllib.error

        pw = "super-secret-neo4j-pw-123456"
        b64 = base64.b64encode(f"neo4j:{pw}".encode("utf-8")).decode("ascii")
        padded = ("x" * 395) + pw + " " + b64

        class _ErrOpener:
            def open(self, req, timeout=None):
                raise urllib.error.HTTPError(
                    req.full_url, 401, "err", {}, io.BytesIO(padded.encode("utf-8"))
                )

        err_http = mcp_server.Neo4jHttpBackend(
            {"GRAPH_URL": "https://abc.databases.neo4j.io", "GRAPH_USER": "neo4j", "GRAPH_PASSWORD": pw},
            opener=_ErrOpener(),
        )
        with self.assertRaises(RuntimeError) as ctx:
            err_http.query("MATCH (n) RETURN n", {})
        self.assertNotIn("super-secret", str(ctx.exception))
        self.assertNotIn(b64[:10], str(ctx.exception))

        # Regression: handle_message rejects non-dict arguments and redacts Basic b64.
        bad_args = srv.handle_message({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "schema", "arguments": []}})
        self.assertTrue(bad_args["result"]["isError"])

        # Regression: IPv6 listen address parses cleanly.
        self.assertEqual(webhook_sink.parse_listen_addr("[::1]:9598"), ("::1", 9598, True))

        init = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "tinyjump-graph")

    def test_webhook_sink_local_dedup_seq_purge_and_hmac(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = mcp_server.LocalGraphBackend(str(Path(tmp) / "g.json"))
            sink = webhook_sink.GraphWebhookSink(backend, purge_on_delete=True, clock=lambda: 1700000000)
            secret = b"0123456789abcdef0123456789abcdef"

            self.assertFalse(sink.ingest("d1", {"event": "changed", "object": "Product/p1", "seq": 2, "state": {"title": "Tea"}})["duplicate"])
            self.assertTrue(sink.ingest("d1", {"event": "changed", "object": "Product/p1", "seq": 3, "state": None})["duplicate"])
            self.assertTrue(sink.ingest("d2", {"event": "changed", "object": "Product/p1", "seq": 1, "state": {"title": "Old"}})["stale"])
            self.assertEqual(len(backend.data["nodes"]), 1)

            # Regression: bad payload does not poison deliveries in local mode.
            with self.assertRaises(ValueError):
                sink.ingest("d-bad", {"event": "changed", "object": "Product/p9", "seq": "oops", "state": {}})
            self.assertNotIn("d-bad", backend.data["deliveries"])
            self.assertFalse(sink.ingest("d-bad", {"event": "changed", "object": "Product/p9", "seq": 1, "state": {"title": "Fixed"}})["duplicate"])

            deleted = sink.ingest("d3", {"event": "changed", "object": "Product/p1", "seq": 3, "state": None})
            self.assertTrue(deleted["deleted"])
            # Minimal tombstone remains to block late emit & stale seq resurrections.
            tomb = backend.data["nodes"][mcp_server._node_key("TjObject", "id", "Product/p1")]
            self.assertTrue(tomb["props"]["deleted"])
            self.assertEqual([e for e in backend.data["events"] if e.get("object_key") == "Product/p1"], [])
            self.assertTrue(sink.ingest("d-late-emit", {"event": "emit", "object": "Product/p1", "name": "late"})["purged"])
            self.assertTrue(sink.ingest("d-late-seq", {"event": "changed", "object": "Product/p1", "seq": 2, "state": {"title": "Ghost"}})["stale"])

            # Regression: _prune_local_history evicts oldest received_at even after alphabetical sort_keys reload.
            backend.data["deliveries"] = {
                "0_newest": {"received_at": 9999999999},
                **{f"z_{i:04d}": {"received_at": i} for i in range(webhook_sink.MAX_LOCAL_HISTORY)},
            }
            sink._prune_local_history()
            self.assertIn("0_newest", backend.data["deliveries"])
            self.assertNotIn("z_0000", backend.data["deliveries"])

            # Regression: _save() failure rolls back in-memory state cleanly.
            before_nodes = dict(backend.data["nodes"])
            orig_save = backend._save

            def _boom():
                raise OSError("disk full")

            backend._save = _boom
            try:
                with self.assertRaises(OSError):
                    sink.ingest("d-disk-full", {"event": "changed", "object": "Product/p99", "seq": 1, "state": {"title": "Fail"}})
            finally:
                backend._save = orig_save
            self.assertEqual(backend.data["nodes"], before_nodes)
            self.assertNotIn("d-disk-full", backend.data["deliveries"])

            httpd = ThreadingHTTPServer(("127.0.0.1", 0), webhook_sink.make_handler(sink, secret, 300))
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                now = int(time.time())
                body = json.dumps({"event": "changed", "object": "Product/p2", "seq": 1, "state": {"title": "Coffee"}}).encode("utf-8")
                sig = webhook_sink.sign_payload(secret, now, body)
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("POST", "/webhooks/tinyjump", body=body, headers={"X-TinyJump-Timestamp": str(now), "X-TinyJump-Signature": sig, "X-TinyJump-Delivery": "h1"})
                r1 = conn.getresponse()
                self.assertEqual(r1.status, 200)
                r1.read()
                conn.request("POST", "/webhooks/tinyjump", body=body, headers={"X-TinyJump-Timestamp": "5" * 13, "X-TinyJump-Signature": sig})
                r2 = conn.getresponse()
                self.assertEqual(r2.status, 401)
                r2.read()
                conn.request("POST", "/webhooks/tinyjump", body=body, headers={"X-TinyJump-Timestamp": str(now), "X-TinyJump-Signature": sig, "Transfer-Encoding": "chunked"})
                r3 = conn.getresponse()
                self.assertEqual(r3.status, 400)
                r3.read()
                conn.request("POST", "/webhooks/tinyjump", body=body, headers={"X-TinyJump-Timestamp": str(now), "X-TinyJump-Signature": sig, "Content-Length": str(webhook_sink.MAX_BODY_BYTES + 1)})
                r4 = conn.getresponse()
                self.assertEqual(r4.status, 413)
                r4.read()
                conn.request("GET", "/health")
                r5 = conn.getresponse()
                self.assertEqual(r5.status, 200)
                r5.read()
                conn.close()
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main()
