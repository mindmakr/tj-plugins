#!/usr/bin/env python3
"""Pure unit tests for `tj:postgres` (no live Postgres or psycopg required)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mcp_server  # noqa: E402
import webhook_sink  # noqa: E402


class FakeCursor:
    def __init__(self, rows=None, columns=None, rowcount=0):
        self.rows = list(rows or [])
        self.description = [(c,) for c in (columns or [])]
        self.rowcount = rowcount
        self.executed: list[tuple[str, list]] = []

    def execute(self, sql, params=None):
        self.executed.append((sql, list(params or [])))

    def fetchmany(self, n):
        return self.rows[:n]

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeConn:
    def __init__(self, cursor_factory):
        self._factory = cursor_factory
        self.cursors: list[FakeCursor] = []

    def cursor(self):
        cur = self._factory()
        self.cursors.append(cur)
        return cur


class PostgresGuardTests(unittest.TestCase):
    def test_read_only_sql_allows_queries_and_rejects_writes(self):
        self.assertEqual(mcp_server.validate_read_only_sql("SELECT 1;"), "SELECT 1")
        self.assertEqual(
            mcp_server.validate_read_only_sql("/* lead */ WITH c AS (SELECT 1) SELECT * FROM c"),
            "/* lead */ WITH c AS (SELECT 1) SELECT * FROM c",
        )
        for bad in ("INSERT INTO x VALUES (1)", "UPDATE x SET a = 1", "DELETE FROM x", "DROP TABLE x", "SELECT 1; SELECT 2"):
            with self.assertRaises(ValueError):
                mcp_server.validate_read_only_sql(bad)

    def test_translate_dollar_params_respects_strings_and_comments(self):
        sql = "SELECT '$1' AS lit, * FROM orders WHERE a = $1 AND b LIKE '%x%' AND c = $2 AND d = $1 -- $9\n /* $8 */"
        pg_sql, params = mcp_server.translate_dollar_params(sql, ["eu", 42])
        self.assertEqual(
            pg_sql,
            "SELECT '$1' AS lit, * FROM orders WHERE a = %s AND b LIKE '%%x%%' AND c = %s AND d = %s -- $9\n /* $8 */",
        )
        self.assertEqual(params, ["eu", 42, "eu"])

        with self.assertRaises(ValueError):
            mcp_server.translate_dollar_params("SELECT $3", ["only-one"])

    def test_postgres_url_requires_tls_for_non_loopback(self):
        self.assertEqual(
            mcp_server.validate_postgres_url("postgresql://u:p@127.0.0.1:5432/app"),
            "postgresql://u:p@127.0.0.1:5432/app",
        )
        self.assertEqual(
            mcp_server.validate_postgres_url("postgres://u:p@db.example.com:5432/app?sslmode=verify-full"),
            "postgres://u:p@db.example.com:5432/app?sslmode=verify-full",
        )
        with self.assertRaises(ValueError):
            mcp_server.validate_postgres_url("postgres://u:p@db.example.com:5432/app")
        with self.assertRaises(ValueError):
            mcp_server.validate_postgres_url("postgres://u:p@db.example.com:5432/app?sslmode=disable")
        self.assertTrue(
            mcp_server.validate_postgres_url(
                "postgres://u:p@db.example.com:5432/app",
                allow_insecure=True,
            ).startswith("postgres://")
        )

    def test_vector_search_validation_and_sql(self):
        sql, params = mcp_server.build_vector_search_sql(
            table="public.chunks",
            column="embedding",
            embedding=[0.1, 0.2, 0.3],
            limit=5,
            where_sql="tenant = $1",
            params=["acme"],
        )
        self.assertIn('FROM "public"."chunks" WHERE (tenant = %s)', sql)
        self.assertEqual(params, ["[0.1,0.2,0.3]", "acme", "[0.1,0.2,0.3]", 5])

        for bad_table in ("chunks; DROP TABLE users", "a.b.c", "1bad"):
            with self.assertRaises(ValueError):
                mcp_server.build_vector_search_sql(bad_table, "embedding", [1.0])
        for bad_where in ("tenant = 'a'; DROP TABLE x", "1 = 1 -- comment", "/* hi */ true"):
            with self.assertRaises(ValueError):
                mcp_server.build_vector_search_sql("chunks", "embedding", [1.0], where_sql=bad_where)
        with self.assertRaises(ValueError):
            mcp_server.build_vector_search_sql("chunks", "embedding", [float("nan")])
        with self.assertRaises(ValueError):
            mcp_server.build_vector_search_sql("chunks", "embedding", [1.0], limit=999)

    def test_mcp_dispatch_and_write_guard(self):
        def make_cursor():
            return FakeCursor(rows=[["doc1", 0.92, {"title": "A"}]], columns=["id", "score", "metadata"], rowcount=1)

        conn = FakeConn(make_cursor)
        srv = mcp_server.PostgresMcpServer(env={}, connection=conn)

        init = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "tinyjump-postgres")

        listed = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertEqual(names, ["query", "queryObjects", "exec", "tables", "vectorSearch"])

        err = srv.handle_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "exec", "arguments": {"sql": "DELETE FROM x"}}}
        )
        self.assertTrue(err["result"]["isError"])

        ok = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "vectorSearch",
                    "arguments": {"table": "chunks", "column": "vec", "embedding": [0.5, 0.5], "limit": 3},
                },
            }
        )
        self.assertFalse(ok["result"].get("isError", False))
        parsed = json.loads(ok["result"]["content"][0]["text"])
        self.assertEqual(parsed, [{"id": "doc1", "score": 0.92, "metadata": {"title": "A"}}])

    def test_webhook_hmac_verification(self):
        secret = b"0123456789abcdef0123456789abcdef"
        body = b'{"event":"changed","object":"Order/eu:1","seq":3,"state":{"amount":500}}'
        ts = 1700000000
        sig = webhook_sink.sign_payload(secret, ts, body)
        webhook_sink.verify_signature(secret, str(ts), sig, body, now_secs=ts + 10)
        with self.assertRaises(ValueError):
            webhook_sink.verify_signature(secret, str(ts), sig, body + b"x", now_secs=ts + 10)
        with self.assertRaises(ValueError):
            webhook_sink.verify_signature(secret, str(ts), sig, body, now_secs=ts + 9999)

    def test_webhook_sink_ingest_and_purge_on_delete(self):
        executed: list[tuple[str, list]] = []
        state = {"seq": {}}

        class SinkCursor:
            def __init__(self):
                self._next = None

            def execute(self, sql, params=None):
                p = list(params or [])
                executed.append((sql.strip(), p))
                if "SELECT 1 FROM tj_deliveries" in sql:
                    self._next = None
                elif "SELECT seq FROM tj_objects" in sql:
                    key = p[0]
                    self._next = (state["seq"][key],) if key in state["seq"] else None
                elif "INSERT INTO tj_objects" in sql:
                    state["seq"][p[0]] = p[3]

            def fetchone(self):
                return self._next

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class SinkConn:
            def cursor(self):
                return SinkCursor()

        sink = webhook_sink.PostgresWebhookSink(SinkConn(), purge_on_delete=True, clock=lambda: 100)
        r1 = sink.ingest("d1", {"event": "changed", "object": "Order/eu:1", "seq": 1, "state": {"total": 10}})
        self.assertEqual(r1, {"ok": True, "duplicate": False, "deliveryId": "d1"})
        r2 = sink.ingest("d2", {"event": "changed", "object": "Order/eu:1", "seq": 2, "state": None})
        self.assertEqual(r2, {"ok": True, "duplicate": False, "deliveryId": "d2"})
        self.assertTrue(any("DELETE FROM tj_events WHERE object_key = %s" in sql for sql, _ in executed))


if __name__ == "__main__":
    unittest.main()
