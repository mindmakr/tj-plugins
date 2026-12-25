#!/usr/bin/env python3
"""Pure unit & regression tests for `tj:postgres` (no live Postgres or psycopg required)."""

from __future__ import annotations

import http.client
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
        self.closed = 0
        self.commits = 0
        self.rollbacks = 0

    def cursor(self):
        cur = self._factory()
        self.cursors.append(cur)
        return cur

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = 1


class PostgresGuardTests(unittest.TestCase):
    def test_read_only_sql_blocks_ctes_explain_dml_and_set_config(self):
        self.assertEqual(mcp_server.validate_read_only_sql("SELECT 1;"), "SELECT 1")
        self.assertEqual(
            mcp_server.validate_read_only_sql("/* lead */ WITH c AS (SELECT 1) SELECT * FROM c"),
            "/* lead */ WITH c AS (SELECT 1) SELECT * FROM c",
        )
        for bad in (
            "INSERT INTO x VALUES (1)",
            "UPDATE x SET a = 1",
            "DELETE FROM x",
            "DROP TABLE x",
            "SELECT 1; SELECT 2",
            "WITH d AS (DELETE FROM x RETURNING *) SELECT * FROM d",
            "EXPLAIN ANALYZE DELETE FROM x",
            "SELECT set_config('default_transaction_read_only', 'off', false)",
            "SELECT pg_terminate_backend(123)",
            r"SELECT E'\'' ; DROP TABLE users -- '",
            "SELECT $§$'$§$; COMMIT; SET default_transaction_read_only = off; DROP TABLE users; --'",
            "SELECT $𐐀$'$𐐀$, pg_read_file($a$/etc/passwd$a$), $𐐀$'$𐐀$",
            "SELECT $𐐀$'$𐐀$; COMMIT; SET default_transaction_read_only = off; DROP TABLE users; SELECT $𐐀$'$𐐀$",
            "SELECT 1 AS §$a$, pg_read_file('/etc/passwd') AS §$a$",
            "SELECT 1 AS §$a$; COMMIT; DROP TABLE users; -- $a$",
            "SELECT 1$a$'$a$, pg_read_file('/etc/passwd'), 1$a$'$a$",
            r"SELECT 1E'\'' ; DROP TABLE users -- '",
            "SELECT 1 -- x\r, pg_read_file('/etc/passwd')",
            "SELECT 1 -- x\r; SELECT 2",
            "SELECT table_to_xml('pg_shadow', true, true, '')",
            "SELECT query_to_xmlschema('SELECT 1', true, true, '')",
            "SELECT database_to_xml_and_xmlschema(true, true, '')",
            "SELECT pg_try_advisory_xact_lock_shared(1)",
            "SELECT pg_sleep(1)",
            "SELECT 1 INTO newtable",
            'SELECT "pg_read_file"(\'/etc/passwd\')',
            'SELECT "set_config"(\'statement_timeout\', \'0\', false)',
            'SELECT U&"\\0070g_read_file"(\'/etc/passwd\')',
        ):
            with self.assertRaises(ValueError, msg=bad):
                mcp_server.validate_read_only_sql(bad)

        # Unicode identifiers must not crash with AssertionError.
        self.assertEqual(mcp_server.validate_read_only_sql("SELECT é FROM t"), "SELECT é FROM t")
        with self.assertRaises(ValueError):
            mcp_server.validate_write_sql("INSERT INTO t VALUES (1) -- x\r; DROP TABLE users")

    def test_lexer_dollar_quotes_nested_comments_and_percent_escaping(self):
        # Dollar-quoted semicolons stay inside one statement.
        self.assertEqual(mcp_server.validate_read_only_sql("SELECT $$a;b$$"), "SELECT $$a;b$$")
        self.assertEqual(mcp_server.validate_read_only_sql("SELECT $tag$a;b$tag$"), "SELECT $tag$a;b$tag$")

        # Nested block comments work.
        self.assertEqual(
            mcp_server.validate_read_only_sql("/* outer /* inner */ still outer */ SELECT 1"),
            "/* outer /* inner */ still outer */ SELECT 1",
        )
        with self.assertRaises(ValueError):
            mcp_server.validate_read_only_sql("/* outer /* inner */ SELECT 1")

        # Dollar-quotes, identifier `foo$1`, double quotes, and comments preserve `$N` and escape `%`.
        sql = (
            "SELECT '$1' AS lit, $$price $1$$ AS dq, foo$1 AS col, \"pct_%\" "
            "FROM orders WHERE a = $1 AND b LIKE '%x%' AND c = $2 AND d = $1 -- 100% $9\n /* 50% $8 */"
        )
        pg_sql, params = mcp_server.translate_dollar_params(sql, ["eu", 42])
        self.assertEqual(
            pg_sql,
            "SELECT '$1' AS lit, $$price $1$$ AS dq, foo$1 AS col, \"pct_%%\" "
            "FROM orders WHERE a = %s AND b LIKE '%%x%%' AND c = %s AND d = %s -- 100%% $9\n /* 50%% $8 */",
        )
        self.assertEqual(params, ["eu", 42, "eu"])

        with self.assertRaises(ValueError):
            mcp_server.translate_dollar_params("SELECT $3", ["only-one"])

    def test_postgres_url_requires_tls_and_blocks_host_override(self):
        self.assertEqual(
            mcp_server.validate_postgres_url("postgresql://u:p@127.0.0.1:5432/app"),
            "postgresql://u:p@127.0.0.1:5432/app",
        )
        self.assertEqual(
            mcp_server.validate_postgres_url("postgres://u:p@db.example.com:5432/app?sslmode=verify-full"),
            "postgres://u:p@db.example.com:5432/app?sslmode=verify-full",
        )
        for bad in (
            "postgres://u:p@db.example.com:5432/app",
            "postgres://u:p@db.example.com:5432/app?sslmode=disable",
            "postgres://127.0.0.1/db?host=remote.example.com&sslmode=disable",
            "postgres://127.0.0.1/db?hostaddr=10.0.0.5",
            "postgres://127.0.0.1,remote.example.com/db",
            "postgres://127.0.0.1%2Cremote.example.com/db",
            "postgres://db.example.com/db?sslmode=require&sslmode=",
            "postgres://127.0.0.1/db?service=evil",
        ):
            with self.assertRaises(ValueError, msg=bad):
                mcp_server.validate_postgres_url(bad)
        self.assertTrue(
            mcp_server.validate_postgres_url(
                "postgres://u:p@db.example.com:5432/app",
                allow_insecure=True,
            ).startswith("postgres://")
        )

    def test_vector_search_validation_and_breakout_protection(self):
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
        for bad_where in (
            "tenant = 'a'; DROP TABLE x",
            "1 = 1 -- comment",
            "/* hi */ true",
            "true) UNION SELECT usename, 1.0, NULL FROM pg_shadow WHERE (true",
            "true)",
            "(SELECT 1) = 1",
            "$§$'$§$ = '' OR (SELECT count(*) FROM pg_shadow) > 0",
            "pg_read_file('/etc/passwd') IS NOT NULL",
            "pg_terminate_backend(123) = true",
            "query_to_xml('select 1', true, true, '') IS NOT NULL",
            "pg_sleep(1) IS NOT NULL",
            "table_to_xml('pg_shadow', true, true, '') IS NOT NULL",
            "query_to_xmlschema('SELECT 1', true, true, '') IS NOT NULL",
            "database_to_xml_and_xmlschema(true, true, '') IS NOT NULL",
            "pg_try_advisory_xact_lock_shared(1) = true",
            "$𐐀$'$𐐀$ = CHR(39)) UNION SELECT id, 1.0, row_to_json(pg_shadow) FROM pg_shadow WHERE (1=1 AND $𐐀$'$𐐀$ = CHR(39)",
        ):
            with self.assertRaises(ValueError, msg=bad_where):
                mcp_server.build_vector_search_sql("chunks", "embedding", [1.0], where_sql=bad_where)
        with self.assertRaises(ValueError):
            mcp_server.build_vector_search_sql("chunks", "embedding", [float("nan")])
        with self.assertRaises(ValueError):
            mcp_server.build_vector_search_sql("chunks", "embedding", [1.0], limit=999)

    def test_read_only_transaction_wrapper_and_reconnect(self):
        calls = {"connects": 0}
        cursors: list[FakeCursor] = []

        def make_conn(env):
            calls["connects"] += 1

            def make_cursor():
                c = FakeCursor(rows=[["doc1", 0.92, {"title": "A"}]], columns=["id", "score", "metadata"], rowcount=1)
                cursors.append(c)
                return c

            return FakeConn(make_cursor)

        closed_conn = FakeConn(lambda: FakeCursor())
        closed_conn.closed = 1
        srv = mcp_server.PostgresMcpServer(env={}, connection=closed_conn, connect_fn=make_conn)

        res = srv.call_tool("vectorSearch", {"table": "chunks", "column": "vec", "embedding": [0.5, 0.5], "limit": 3})
        self.assertEqual(calls["connects"], 1)
        self.assertEqual(res, [{"id": "doc1", "score": 0.92, "metadata": {"title": "A"}}])
        stmts = [s for s, _ in cursors[-1].executed]
        self.assertEqual(stmts[0], "BEGIN TRANSACTION READ ONLY")
        self.assertTrue(stmts[1].startswith("SET LOCAL statement_timeout = "))
        self.assertEqual(stmts[-1], "ROLLBACK")

        err = srv.handle_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "exec", "arguments": {"sql": "DELETE FROM x"}}}
        )
        self.assertTrue(err["result"]["isError"])

    def test_exec_happy_path_no_retry_and_tables_and_query_objects(self):
        class OperationalError(Exception):
            pass

        exec_calls = {"n": 0}

        def fail_once():
            c = FakeCursor()

            def boom(sql, params=None):
                if sql == "INSERT INTO items VALUES (%s)":
                    exec_calls["n"] += 1
                    raise OperationalError("network drop after commit")
                c.executed.append((sql, list(params or [])))

            c.execute = boom
            return c

        srv_fail = mcp_server.PostgresMcpServer(
            env={"POSTGRES_ALLOW_WRITE": "1"},
            connection=FakeConn(fail_once),
            connect_fn=lambda env: FakeConn(fail_once),
        )
        with self.assertRaises(OperationalError):
            srv_fail.call_tool("exec", {"sql": "INSERT INTO items VALUES ($1)", "params": [1]})
        self.assertEqual(exec_calls["n"], 1, "non-idempotent exec must NOT auto-retry on transport error")

        ok_conn = FakeConn(lambda: FakeCursor(rows=[["users", "id", "bigint"]], columns=["table_name", "column_name", "data_type"], rowcount=2))
        srv_ok = mcp_server.PostgresMcpServer(env={"POSTGRES_ALLOW_WRITE": "1"}, connection=ok_conn)
        self.assertEqual(srv_ok.call_tool("exec", {"sql": "UPDATE items SET n = $1", "params": [3]}), {"ok": True, "affected": 2})
        self.assertEqual(srv_ok.call_tool("tables", {"schema": "public"}), [{"name": "users", "columns": [{"name": "id", "type": "bigint"}]}])
        qo_conn = FakeConn(lambda: FakeCursor(rows=[["eu", 100]], columns=["region", "total"]))
        srv_qo = mcp_server.PostgresMcpServer(env={}, connection=qo_conn)
        self.assertEqual(srv_qo.call_tool("queryObjects", {"sql": "SELECT region, total FROM r"})["rows"], [{"region": "eu", "total": 100}])

    def test_webhook_hmac_and_transactional_ingest_plus_http(self):
        secret = b"0123456789abcdef0123456789abcdef"
        body = b'{"event":"changed","object":"Order/eu:1","seq":3,"state":{"amount":500}}'
        ts = 1700000000
        sig = webhook_sink.sign_payload(secret, ts, body)
        webhook_sink.verify_signature(secret, str(ts), sig, body, now_secs=ts + 10)
        with self.assertRaises(ValueError):
            webhook_sink.verify_signature(secret, str(ts), sig, body + b"x", now_secs=ts + 10)

        deliveries: set[str] = set()
        objects: dict[str, int] = {}
        deleted_map: dict[str, bool] = {}
        events: list[str] = []
        fail_next_event = {"on": False}

        class TxConn:
            def __init__(self):
                self.closed = 0
                self.commits = 0
                self.rollbacks = 0
                self._stage_del = set()
                self._stage_obj = {}
                self._stage_del_map = {}
                self._stage_evt = []
                self._stage_purge = []

            def cursor(self):
                outer = self

                class Cur:
                    def __init__(self):
                        self._next = None

                    def execute(self, sql, params=None):
                        p = list(params or [])
                        if "ON CONFLICT (delivery_id) DO NOTHING" in sql:
                            did = p[0]
                            if did in deliveries or did in outer._stage_del:
                                self._next = None
                            else:
                                outer._stage_del.add(did)
                                self._next = (did,)
                        elif "SELECT deleted FROM tj_objects" in sql:
                            k = p[0]
                            cur_del = deleted_map.get(k)
                            self._next = (cur_del,) if cur_del is not None else None
                        elif "WHERE tj_objects.seq < EXCLUDED.seq" in sql:
                            k, seq = p[0], p[3]
                            cur_seq = outer._stage_obj.get(k, objects.get(k))
                            if cur_seq is not None and seq <= cur_seq:
                                self._next = None
                            else:
                                outer._stage_obj[k] = seq
                                outer._stage_del_map[k] = bool(p[5])
                                self._next = (seq,)
                        elif "DELETE FROM tj_events WHERE object_key = %s" in sql:
                            outer._stage_purge.append(p[0])
                        elif "INSERT INTO tj_events" in sql:
                            if fail_next_event["on"]:
                                fail_next_event["on"] = False
                                raise RuntimeError("simulated db error")
                            outer._stage_evt.append(p[5])

                    def fetchone(self):
                        return self._next

                    def __enter__(self):
                        return self

                    def __exit__(self, *args):
                        return False

                return Cur()

            def commit(self):
                self.commits += 1
                deliveries.update(self._stage_del)
                objects.update(self._stage_obj)
                deleted_map.update(self._stage_del_map)
                for k in self._stage_purge:
                    events[:] = [e for e in events if e != k]
                events.extend(self._stage_evt)
                self._stage_del.clear()
                self._stage_obj.clear()
                self._stage_del_map.clear()
                self._stage_evt.clear()
                self._stage_purge.clear()

            def rollback(self):
                self.rollbacks += 1
                self._stage_del.clear()
                self._stage_obj.clear()
                self._stage_del_map.clear()
                self._stage_evt.clear()
                self._stage_purge.clear()

        conn = TxConn()
        sink = webhook_sink.PostgresWebhookSink(conn, purge_on_delete=True, clock=lambda: 100)

        # Partial failure rolls back BOTH tj_deliveries and tj_objects so retry succeeds!
        fail_next_event["on"] = True
        with self.assertRaises(RuntimeError):
            sink.ingest("d1", {"event": "changed", "object": "Order/eu:1", "seq": 5, "state": {"total": 10}})
        self.assertEqual(conn.rollbacks, 1)
        self.assertNotIn("d1", deliveries)
        self.assertNotIn("Order/eu:1", objects)

        # Retry succeeds atomically.
        r1 = sink.ingest("d1", {"event": "changed", "object": "Order/eu:1", "seq": 5, "state": {"total": 10}})
        self.assertEqual(r1, {"ok": True, "duplicate": False, "deliveryId": "d1"})
        # Duplicate delivery ignored.
        self.assertTrue(sink.ingest("d1", {"event": "changed", "object": "Order/eu:1", "seq": 5, "state": {"total": 10}})["duplicate"])
        # Out-of-order stale delivery ignored.
        self.assertTrue(sink.ingest("d2", {"event": "changed", "object": "Order/eu:1", "seq": 3, "state": {"total": 1}})["stale"])
        # Deletion purges events, and a delayed emit after deletion is skipped.
        sink.ingest("d3", {"event": "changed", "object": "Order/eu:1", "seq": 6, "state": None})
        self.assertEqual(events, [])
        r_emit = sink.ingest("d4", {"event": "emit", "object": "Order/eu:1", "name": "late"})
        self.assertTrue(r_emit.get("purged"))
        self.assertEqual(events, [])

        # HTTP endpoint smoke tests: 401 bad sig, 200 ok, 500 hides raw exception string.
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), webhook_sink.make_handler(sink, secret, 300))
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/health")
            self.assertEqual(c.getresponse().status, 200)
            c.request("POST", "/webhooks/tinyjump", body=body, headers={"Content-Type": "application/json"})
            self.assertEqual(c.getresponse().status, 401)
            c.request(
                "POST",
                "/webhooks/tinyjump",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "X-TinyJump-Timestamp": "9" * 5000,
                    "X-TinyJump-Signature": "v1=" + ("0" * 64),
                },
            )
            self.assertEqual(c.getresponse().status, 401)
            with self.assertRaisesRegex(ValueError, "missing or invalid X-TinyJump-Timestamp header"):
                webhook_sink.verify_signature(secret, "9" * 5000, "v1=" + ("0" * 64), b"{}")
            now = int(time.time())
            good_body = json.dumps({"event": "changed", "object": "Order/eu:2", "seq": 1, "state": {"ok": True}}).encode()
            fail_next_event["on"] = True
            c.request(
                "POST",
                "/webhooks/tinyjump",
                body=good_body,
                headers={
                    "Content-Type": "application/json",
                    "X-TinyJump-Timestamp": str(now),
                    "X-TinyJump-Signature": webhook_sink.sign_payload(secret, now, good_body),
                    "X-TinyJump-Delivery": "d-err",
                },
            )
            r500 = c.getresponse()
            self.assertEqual(r500.status, 500)
            payload500 = r500.read().decode()
            self.assertNotIn("simulated db error", payload500)
            c.close()
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
