#!/usr/bin/env python3
"""Pure stdlib unit & regression tests for `tj:vector`."""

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
    def __init__(self, body: bytes, headers=None):
        self._buf = io.BytesIO(body)
        self.headers = headers or {}

    def read(self, n=-1):
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeOpener:
    def __init__(self, handler):
        self.handler = handler
        self.requests: list[tuple[str, str, dict, dict | None]] = []

    def open(self, req, timeout=None):
        body = json.loads(req.data.decode("utf-8")) if req.data else None
        self.requests.append((req.get_method(), req.full_url, dict(req.header_items()), body))
        resp_obj = self.handler(req.get_method(), req.full_url, body)
        return FakeResponse(json.dumps(resp_obj).encode("utf-8"))


class VectorValidationTests(unittest.TestCase):
    def test_endpoint_url_enforces_https_and_true_loopback(self):
        self.assertEqual(mcp_server.validate_endpoint_url("https://qdrant.example.com/", "QDRANT_URL"), "https://qdrant.example.com")
        self.assertEqual(mcp_server.validate_endpoint_url("http://127.0.0.1:6333", "QDRANT_URL"), "http://127.0.0.1:6333")
        self.assertEqual(mcp_server.validate_endpoint_url("http://[::1]:6333", "QDRANT_URL"), "http://[::1]:6333")
        self.assertEqual(mcp_server.validate_endpoint_url("http://localhost:6333", "QDRANT_URL"), "http://localhost:6333")
        for bad in (
            "http://qdrant.example.com",
            "http://127.0.0.1.evil.com:6333",
            "https://user:pass@qdrant.example.com",
            "https://qdrant.example.com?token=abc",
            "https://qdrant.example.com#frag",
            "ftp://qdrant.example.com",
            "https://qdrant.example.com\r\nEvil: 1",
        ):
            with self.assertRaises(ValueError, msg=bad):
                mcp_server.validate_endpoint_url(bad, "QDRANT_URL")
        self.assertEqual(
            mcp_server.validate_endpoint_url("http://qdrant.internal:6333", "QDRANT_URL", allow_insecure=True),
            "http://qdrant.internal:6333",
        )

    def test_collection_vector_and_filter_validation(self):
        self.assertEqual(mcp_server.validate_collection("kb_docs.v1"), "kb_docs.v1")
        for bad in ("", "../etc", "a..b", "bad/name", "a b", ".hidden"):
            with self.assertRaises(ValueError, msg=bad):
                mcp_server.validate_collection(bad)
        for bad_vec in ([], [float("nan")], [float("inf")], [True], ["1"]):
            with self.assertRaises(ValueError):
                mcp_server.validate_vector(bad_vec)
        with self.assertRaises(ValueError):
            mcp_server.validate_vector([1.0, 2.0], expected_dims=3)
        with self.assertRaises(ValueError):
            mcp_server.validate_filter({}, require_non_empty=True)
        with self.assertRaises(ValueError):
            mcp_server.validate_filter({"$where": "1==1"})
        with self.assertRaises(ValueError):
            mcp_server.validate_filter({"x": {"$regex": ".*"}})
        flt = mcp_server.validate_filter({"tenant": "acme", "score": {"$gte": 5}, "tag": {"$in": ["a", "b"]}})
        self.assertTrue(mcp_server.match_filter({"tenant": "acme", "score": 6, "tag": "b"}, flt))
        self.assertFalse(mcp_server.match_filter({"tenant": "other", "score": 6, "tag": "b"}, flt))
        self.assertFalse(mcp_server.match_filter({"tenant": "acme", "score": True, "tag": "b"}, flt))

    def test_no_redirect_handler_refuses_3xx(self):
        handler = mcp_server._NoRedirectHandler()
        with self.assertRaises(RuntimeError):
            handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/")


class LocalVectorBackendTests(unittest.TestCase):
    def test_crud_filtered_hybrid_search_and_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = mcp_server.LocalVectorBackend(tmp)
            try:
                srv = mcp_server.VectorMcpServer({"VECTOR_ALLOW_WRITE": "0"}, backend=backend)
                with self.assertRaises(ValueError):
                    srv.call_tool("createCollection", {"name": "kb", "dimensions": 3})

                w_srv = mcp_server.VectorMcpServer({"VECTOR_ALLOW_WRITE": "1"}, backend=backend)
                info = w_srv.call_tool("createCollection", {"name": "kb", "dimensions": 3, "distance": "cosine"})
                self.assertEqual(info["name"], "kb")
                self.assertEqual(info["count"], 0)

                w_srv.call_tool(
                    "upsert",
                    {
                        "collection": "kb",
                        "points": [
                            {"id": "p1", "vector": [1.0, 0.0, 0.0], "text": "password reset guide", "metadata": {"tenant": "a", "tier": 1}},
                            {"id": "p2", "vector": [0.9, 0.1, 0.0], "text": "billing invoice faq", "metadata": {"tenant": "a", "tier": 2}},
                            {"id": "p3", "vector": [1.0, 0.0, 0.0], "text": "password reset secret", "metadata": {"tenant": "b", "tier": 1}},
                        ],
                    },
                )
                cols = w_srv.call_tool("collections", {})
                self.assertEqual(cols[0]["count"], 3)

                hits = w_srv.call_tool(
                    "search",
                    {"collection": "kb", "vector": [1.0, 0.0, 0.0], "limit": 5, "filter": {"tenant": "a"}},
                )
                self.assertEqual([h["id"] for h in hits], ["p1", "p2"])

                hybrid_hits = w_srv.call_tool(
                    "search",
                    {
                        "collection": "kb",
                        "vector": [0.95, 0.05, 0.0],
                        "limit": 2,
                        "filter": {"tenant": "a"},
                        "queryText": "billing invoice",
                    },
                )
                self.assertEqual(hybrid_hits[0]["id"], "p2")

                got = w_srv.call_tool("get", {"collection": "kb", "ids": ["p1", "missing"]})
                self.assertEqual([g["id"] for g in got], ["p1"])

                with self.assertRaises(ValueError):
                    w_srv.call_tool("deleteByFilter", {"collection": "kb", "filter": {}})
                deleted = w_srv.call_tool("deleteByFilter", {"collection": "kb", "filter": {"tier": {"$gte": 2}}})
                self.assertEqual(deleted["count"], 1)
                self.assertEqual(w_srv.call_tool("deleteByIds", {"collection": "kb", "ids": ["p1"]})["count"], 1)

                # Regression: reserved _tj* filter keys, malformed dot paths, and huge ints raise ValueError.
                for bad_flt in ({"_tj_id": "x"}, {"a..b": 1}, {".a": 1}, {"tier": {"$gte": 10**400}}):
                    with self.assertRaises(ValueError, msg=repr(bad_flt)):
                        mcp_server.validate_filter(bad_flt)
                with self.assertRaises(ValueError):
                    mcp_server.validate_vector([10**400])

                # Regression: delete_by_filter chunks > 500 IDs cleanly.
                many = [
                    {"id": f"bulk-{i}", "vector": [1.0, 0.0, 0.0], "text": "bulk", "metadata": {"batch": "big"}}
                    for i in range(520)
                ]
                for start in range(0, len(many), 256):
                    w_srv.call_tool("upsert", {"collection": "kb", "points": many[start : start + 256]})
                self.assertEqual(w_srv.call_tool("deleteByFilter", {"collection": "kb", "filter": {"batch": "big"}})["count"], 520)
            finally:
                backend.close()

    def test_rejects_symlink_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            link_dir = Path(tmp) / "link"
            try:
                os.symlink(real_dir, link_dir)
            except OSError:
                self.skipTest("symlinks require privilege on this Windows host")
            with self.assertRaises(ValueError):
                mcp_server.LocalVectorBackend(str(link_dir))


class RemoteBackendAndEmbedTests(unittest.TestCase):
    def test_qdrant_pinecone_chroma_and_embeddings_dispatch(self):
        def q_handler(method, url, body):
            if url.endswith("/points/search"):
                return {"result": [{"id": "1", "score": 0.91, "payload": {"_tj_id": "doc1", "_tj_text": "hi", "tenant": "a"}}]}
            return {"result": {"status": "ok"}}

        qo = FakeOpener(q_handler)
        qb = mcp_server.QdrantBackend({"QDRANT_URL": "https://q.example.com", "QDRANT_API_KEY": "secret-q"}, opener=qo)
        hits = qb.search("kb", [1.0, 0.0], 5, mcp_server.validate_filter({"tenant": "a"}), "", None)
        self.assertEqual(hits[0]["id"], "doc1")
        self.assertEqual(hits[0]["metadata"], {"tenant": "a"})
        self.assertEqual(qo.requests[0][3]["filter"], {"must": [{"key": "tenant", "match": {"value": "a"}}]})

        def p_handler(method, url, body):
            if url.endswith("/query"):
                return {"matches": [{"id": "d1", "score": 0.88, "metadata": {"_tj_text": "hello", "tenant": "a"}}]}
            return {"upsertedCount": 1}

        po = FakeOpener(p_handler)
        pb = mcp_server.PineconeBackend(
            {"PINECONE_HOST": "https://idx.svc.pinecone.io", "PINECONE_API_KEY": "pc-secret"}, opener=po
        )
        pb.upsert("ns1", [{"id": "d1", "vector": [0.5, 0.5], "text": "hello", "metadata": {"tenant": "a"}}])
        phits = pb.search("ns1", [0.5, 0.5], 3, mcp_server.validate_filter({"tenant": "a"}), "", 0.5)
        self.assertEqual(phits[0]["id"], "d1")
        self.assertEqual(po.requests[1][3]["filter"], {"tenant": {"$eq": "a"}})

        # Regression: PineconeBackend.get chunks by encoded query-string byte budget (<= 4096 bytes).
        long_ids = [f"id-{i:02d}-" + ("x" * 240) for i in range(25)]
        fetched_urls: list[str] = []

        def pf_handler(method, url, body):
            fetched_urls.append(url)
            return {"vectors": {}}

        pb_fetch = mcp_server.PineconeBackend(
            {"PINECONE_HOST": "https://idx.svc.pinecone.io", "PINECONE_API_KEY": "pc-secret"},
            opener=FakeOpener(pf_handler),
        )
        pb_fetch.get("ns1", long_ids)
        self.assertGreater(len(fetched_urls), 1)
        for u in fetched_urls:
            self.assertLessEqual(len(u.split("?", 1)[1]), 4096)

        def c_handler(method, url, body):
            if method == "GET" and url.endswith("/collections/kb"):
                return {"id": "cid-1", "name": "kb", "metadata": {"hnsw:space": "l2"}}
            if url.endswith("/query"):
                return {"ids": [["c1"]], "documents": [["doc"]], "metadatas": [[{"tenant": "a"}]], "distances": [[9.0]]}
            return {}

        co = FakeOpener(c_handler)
        cb = mcp_server.ChromaBackend({"CHROMA_URL": "http://127.0.0.1:8000"}, opener=co)
        chits = cb.search("kb", [1.0, 0.0], 2, mcp_server.validate_filter({"tenant": "a"}), "", None)
        # Squared L2 distance 9.0 -> sqrt=3.0 -> 1 / (1 + 3) = 0.25
        self.assertAlmostEqual(chits[0]["score"], 0.25)

        # Regression: CHROMA_TENANT / CHROMA_DATABASE reject path traversal "..".
        with self.assertRaises(ValueError):
            mcp_server.ChromaBackend({"CHROMA_URL": "http://127.0.0.1:8000", "CHROMA_TENANT": ".."})

        # Regression: non-canonical UUIDs never collide in Qdrant point ID mapping.
        id_upper = mcp_server._qdrant_point_id("550E8400-E29B-41D4-A716-446655440000")
        id_lower = mcp_server._qdrant_point_id("550e8400-e29b-41d4-a716-446655440000")
        self.assertNotEqual(id_upper, id_lower)
        self.assertEqual(id_lower, "550e8400-e29b-41d4-a716-446655440000")

        eo = FakeOpener(lambda m, u, b: {"data": [{"index": 1, "embedding": [0.0, 1.0]}, {"index": 0, "embedding": [1.0, 0.0]}]})
        emb = mcp_server.EmbeddingClient(
            {"VECTOR_EMBED_URL": "http://127.0.0.1:11434/v1/embeddings", "VECTOR_EMBED_MODEL": "nomic-embed-text"},
            opener=eo,
        )
        self.assertEqual(emb.embed(["a", "b"]), [[1.0, 0.0], [0.0, 1.0]])

        # Regression: duplicate index / mismatched dims in embedding response rejected.
        bad_emb = mcp_server.EmbeddingClient(
            {"VECTOR_EMBED_URL": "http://127.0.0.1:11434/v1/embeddings", "VECTOR_EMBED_MODEL": "m"},
            opener=FakeOpener(lambda m, u, b: {"data": [{"index": 0, "embedding": [1.0]}, {"index": 0, "embedding": [1.0]}]}),
        )
        with self.assertRaises(RuntimeError):
            bad_emb.embed(["a", "b"])

        # Regression: dotted filter matches nested metadata locally.
        self.assertTrue(
            mcp_server.match_filter(
                {"user": {"role": "admin"}},
                mcp_server.validate_filter({"user.role": "admin"}),
            )
        )
        # Regression: reserved _tj* metadata keys rejected.
        with self.assertRaises(ValueError):
            mcp_server.validate_metadata({"_tj_id": "spoof"})

        # Regression: _http_json redacts secrets BEFORE truncating at 400 chars.
        import urllib.error

        secret = "sk-super-secret-token-1234567890"
        padded = ("x" * 395) + secret + "tail"

        class _ErrOpener:
            def open(self, req, timeout=None):
                raise urllib.error.HTTPError(
                    req.full_url, 500, "err", {}, io.BytesIO(padded.encode("utf-8"))
                )

        with self.assertRaises(RuntimeError) as ctx:
            mcp_server._http_json(_ErrOpener(), "GET", "https://q.example.com/x", redact_secrets=(secret,))
        self.assertNotIn("sk-super", str(ctx.exception))

        # Regression: _http_json enforces MAX_RESPONSE_BYTES.
        class _HugeOpener:
            def open(self, req, timeout=None):
                return FakeResponse(b"a" * 2048)

        with self.assertRaises(ValueError):
            mcp_server._http_json(_HugeOpener(), "GET", "https://q.example.com/x", max_bytes=1024)

        # Regression: minScore=-2.5 works on unbounded dot products (-1 sentinel disables).
        self.assertIsNone(mcp_server.validate_min_score(-1))
        self.assertEqual(mcp_server.validate_min_score(-2.5), -2.5)

        # Regression: duplicate/stale deliveries do NOT call embedder.embed.
        with tempfile.TemporaryDirectory() as tmp3:
            b3 = mcp_server.LocalVectorBackend(tmp3)
            b3.create_collection("tj_objects", 2, "cosine")
            embed_calls: list[list[str]] = []

            class _CountingEmbedder:
                def embed(self, texts):
                    embed_calls.append(list(texts))
                    return [[1.0, 0.0] for _ in texts]

            s3 = webhook_sink.VectorWebhookSink(b3, state_db_path=Path(tmp3) / "st.db", embedder=_CountingEmbedder())
            try:
                s3.ingest("e1", {"event": "changed", "object": "Doc/1", "seq": 2, "state": {"title": "Hi"}})
                s3.ingest("e1", {"event": "changed", "object": "Doc/1", "seq": 2, "state": {"title": "Hi"}})
                s3.ingest("e2", {"event": "changed", "object": "Doc/1", "seq": 1, "state": {"title": "Old"}})
                self.assertEqual(len(embed_calls), 1)
            finally:
                s3.close()
                b3.close()

        # Regression: upsertText and searchText end-to-end with pre-RRF minScore.
        with tempfile.TemporaryDirectory() as tmp2:
            lbe = mcp_server.LocalVectorBackend(tmp2)
            try:
                fake_emb = mcp_server.EmbeddingClient(
                    {"VECTOR_EMBED_URL": "http://127.0.0.1:11434/v1/embeddings", "VECTOR_EMBED_MODEL": "m"},
                    opener=FakeOpener(lambda m, u, b: {"data": [{"index": i, "embedding": [1.0, 0.0]} for i in range(len(b["input"]))]}),
                )
                tsrv = mcp_server.VectorMcpServer({"VECTOR_ALLOW_WRITE": "1"}, backend=lbe, embedder=fake_emb)
                tsrv.call_tool("createCollection", {"name": "docs", "dimensions": 2})
                tsrv.call_tool("upsertText", {"collection": "docs", "docs": [{"id": "d1", "text": "hello world", "metadata": {"tenant": "a"}}]})
                found = tsrv.call_tool("searchText", {"collection": "docs", "query": "hello", "filter": {"tenant": "a"}, "hybrid": True, "minScore": 0.5})
                self.assertEqual([f["id"] for f in found], ["d1"])
            finally:
                lbe.close()

    def test_mcp_jsonrpc_protocol(self):
        srv = mcp_server.VectorMcpServer({"VECTOR_ALLOW_WRITE": "0"})
        init = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "tinyjump-vector")
        tools = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in tools["result"]["tools"]}
        self.assertIn("searchText", names)
        self.assertIn("upsertText", names)
        err = srv.handle_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "createCollection", "arguments": {"name": "a", "dimensions": 2}}}
        )
        self.assertTrue(err["result"]["isError"])


class VectorWebhookSinkTests(unittest.TestCase):
    def test_hmac_dedup_seq_guard_and_purge_on_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = mcp_server.LocalVectorBackend(tmp)
            backend.create_collection("tj_objects", 2, "cosine")
            sink = webhook_sink.VectorWebhookSink(
                backend,
                collection="tj_objects",
                state_db_path=Path(tmp) / "state.db",
                vector_field="embedding",
                metadata_fields=("tenant",),
                purge_on_delete=True,
                clock=lambda: 1700000000,
            )
            secret = b"0123456789abcdef0123456789abcdef"
            try:
                r1 = sink.ingest(
                    "d1",
                    {
                        "event": "changed",
                        "object": "Article/a1",
                        "seq": 2,
                        "state": {"title": "Hello", "embedding": [1.0, 0.0], "tenant": "acme"},
                    },
                )
                self.assertTrue(r1["indexed"])
                self.assertTrue(sink.ingest("d1", {"event": "changed", "object": "Article/a1", "seq": 3, "state": None})["duplicate"])
                stale = sink.ingest(
                    "d2",
                    {
                        "event": "changed",
                        "object": "Article/a1",
                        "seq": 1,
                        "state": {"title": "Old", "embedding": [0.0, 1.0], "tenant": "acme"},
                    },
                )
                self.assertTrue(stale["stale"])
                self.assertEqual(len(backend.get("tj_objects", ["Article/a1"])), 1)

                deleted = sink.ingest("d3", {"event": "changed", "object": "Article/a1", "seq": 3, "state": None})
                self.assertTrue(deleted["deleted"])
                self.assertEqual(backend.get("tj_objects", ["Article/a1"]), [])
                left = sink.con.execute("SELECT COUNT(*) FROM tj_deliveries WHERE object_key = 'Article/a1'").fetchone()[0]
                self.assertEqual(left, 0)

                # Regression: duplicate d3 returns duplicate:true without re-recording object_key.
                self.assertTrue(sink.ingest("d3", {"event": "changed", "object": "Article/a1", "seq": 3, "state": None})["duplicate"])
                # Regression: late emit & stale seq do not re-record object_key after PURGE_ON_DELETE=1.
                self.assertTrue(sink.ingest("d-late-emit", {"event": "emit", "object": "Article/a1", "name": "late"})["purged"])
                self.assertTrue(sink.ingest("d-late-seq", {"event": "changed", "object": "Article/a1", "seq": 2, "state": {"title": "Ghost", "embedding": [1.0, 0.0]}})["stale"])
                left2 = sink.con.execute("SELECT COUNT(*) FROM tj_deliveries WHERE object_key = 'Article/a1'").fetchone()[0]
                self.assertEqual(left2, 0)
                # Regression: tj_objects tombstone stores SHA-256 hash instead of plaintext object_key.
                plain_tomb = sink.con.execute("SELECT COUNT(*) FROM tj_objects WHERE object_key = 'Article/a1'").fetchone()[0]
                self.assertEqual(plain_tomb, 0)
                # Regression: negative / >64-bit seq rejected as ValueError.
                with self.assertRaises(ValueError):
                    sink.ingest("d-neg-seq", {"event": "changed", "object": "Article/a5", "seq": -1, "state": {}})
                with self.assertRaises(ValueError):
                    sink.ingest("d-big-seq", {"event": "changed", "object": "Article/a5", "seq": 2**63, "state": {}})

                # Regression: failed delivery rolls back tj_deliveries so retry is NOT dropped.
                with self.assertRaises(ValueError):
                    sink.ingest("d-fail", {"event": "changed", "object": "Article/a9", "seq": 1, "state": {"title": "Bad", "embedding": [1.0, 2.0, 3.0]}})
                self.assertTrue(sink.ingest("d-ok-after", {"event": "changed", "object": "Article/a8", "seq": 1, "state": {"title": "OK", "embedding": [1.0, 0.0]}})["indexed"])
                self.assertTrue(sink.ingest("d-fail", {"event": "changed", "object": "Article/a9", "seq": 1, "state": {"title": "Fixed", "embedding": [0.0, 1.0]}})["indexed"])

                # Regression: clearing vector removes previously indexed point.
                self.assertTrue(sink.ingest("d-clear", {"event": "changed", "object": "Article/a9", "seq": 2, "state": {"title": "NoVec", "embedding": None}})["skipped"])
                self.assertEqual(backend.get("tj_objects", ["Article/a9"]), [])

                httpd = ThreadingHTTPServer(("127.0.0.1", 0), webhook_sink.make_handler(sink, secret, 300))
                port = httpd.server_address[1]
                t = threading.Thread(target=httpd.serve_forever, daemon=True)
                t.start()
                try:
                    now = int(time.time())
                    body = json.dumps({"event": "changed", "object": "Article/a2", "seq": 1, "state": {"title": "New", "embedding": [0.0, 1.0]}}).encode("utf-8")
                    sig = webhook_sink.sign_payload(secret, now, body)
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request("POST", "/webhooks/tinyjump", body=body, headers={"X-TinyJump-Timestamp": str(now), "X-TinyJump-Signature": sig, "X-TinyJump-Delivery": "http-1"})
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    resp.read()

                    conn.request("POST", "/webhooks/tinyjump", body=body, headers={"X-TinyJump-Timestamp": "1" * 13, "X-TinyJump-Signature": sig})
                    resp2 = conn.getresponse()
                    self.assertEqual(resp2.status, 401)
                    resp2.read()

                    conn.request("POST", "/webhooks/tinyjump", body=b"{}", headers={"X-TinyJump-Timestamp": str(now), "X-TinyJump-Signature": sig})
                    resp3 = conn.getresponse()
                    self.assertEqual(resp3.status, 401)
                    resp3.read()

                    # Regression: Transfer-Encoding rejected (400) and oversize body rejected (413).
                    conn.request("POST", "/webhooks/tinyjump", body=b"{}", headers={"X-TinyJump-Timestamp": str(now), "X-TinyJump-Signature": sig, "Transfer-Encoding": "chunked"})
                    resp4 = conn.getresponse()
                    self.assertEqual(resp4.status, 400)
                    resp4.read()

                    conn.request("POST", "/webhooks/tinyjump", body=b"{}", headers={"X-TinyJump-Timestamp": str(now), "X-TinyJump-Signature": sig, "Content-Length": str(webhook_sink.MAX_BODY_BYTES + 1)})
                    resp5 = conn.getresponse()
                    self.assertEqual(resp5.status, 413)
                    resp5.read()
                    conn.close()

                    # Regression: Handler.log_message tolerates malformed requests missing command/path.
                    handler_cls = webhook_sink.make_handler(sink, secret, 300)
                    bare = object.__new__(handler_cls)
                    bare.log_message("bad request %s", "line")
                finally:
                    httpd.shutdown()
                    httpd.server_close()
            finally:
                sink.close()
                backend.close()


if __name__ == "__main__":
    unittest.main()
