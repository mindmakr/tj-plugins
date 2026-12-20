#!/usr/bin/env python3
"""Unit tests for the tj:duckdb MCP server and webhook sink.

Uses stdlib `unittest` with an in-memory fake DuckDB connection so tests pass
without installing `duckdb`. If `duckdb` is installed, an additional end-to-end
smoke test runs against a real in-memory database.
"""

from __future__ import annotations

import datetime as dt
import decimal
import hashlib
import hmac
import importlib.util
import json
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mcp_server  # noqa: E402
import webhook_sink  # noqa: E402

HAS_DUCKDB = importlib.util.find_spec("duckdb") is not None


class FakeCursor:
    def __init__(self, columns: list[str], rows: list[tuple[Any, ...]], rowcount: int = 0) -> None:
        self.description = [(c,) for c in columns]
        self._rows = list(rows)
        self.rowcount = rowcount

    def fetchmany(self, size: int) -> list[tuple[Any, ...]]:
        out = self._rows[:size]
        self._rows = self._rows[size:]
        return out

    def fetchall(self) -> list[tuple[Any, ...]]:
        out = list(self._rows)
        self._rows.clear()
        return out

    def fetchone(self) -> tuple[Any, ...] | None:
        if not self._rows:
            return None
        return self._rows.pop(0)


class FakeMcpConnection:
    def __init__(self) -> None:
        self.calls: list[tuple[str, list[Any]]] = []

    def execute(self, sql: str, params: list[Any] | None = None) -> FakeCursor:
        bound = [] if params is None else list(params)
        self.calls.append((sql, bound))
        upper = sql.strip().upper()
        if "INFORMATION_SCHEMA.COLUMNS" in upper:
            return FakeCursor(
                ["table_name", "column_name", "data_type"],
                [
                    ("tj_events", "delivery_id", "VARCHAR"),
                    ("tj_events", "seq", "BIGINT"),
                    ("tj_objects", "object_key", "VARCHAR"),
                ],
            )
        if upper.startswith("COPY "):
            return FakeCursor([], [], rowcount=0)
        if upper.startswith("DELETE ") or upper.startswith("INSERT ") or upper.startswith("UPDATE "):
            return FakeCursor([], [], rowcount=2)
        if "BIG_RESULT" in upper:
            return FakeCursor(["n"], [(i,) for i in range(10)])
        return FakeCursor(
            ["region", "total", "ts", "ref"],
            [
                ("eu", decimal.Decimal("125.50"), dt.date(2026, 12, 20), uuid.UUID("00000000-0000-0000-0000-000000000001")),
            ],
        )


class FakeSinkConnection:
    """In-memory fake implementing the exact SQL statements issued by WebhookSink."""

    def __init__(self) -> None:
        self.ddl: list[str] = []
        self.copies: list[str] = []
        self.deliveries: dict[str, int] = {}
        self.objects: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []

    def execute(self, sql: str, params: list[Any] | None = None) -> FakeCursor:
        bound = [] if params is None else list(params)
        norm = " ".join(sql.strip().split())
        upper = norm.upper()

        if upper.startswith("CREATE TABLE"):
            self.ddl.append(norm)
            return FakeCursor([], [])

        if upper.startswith("SELECT 1 FROM TJ_DELIVERIES WHERE DELIVERY_ID = ?"):
            did = bound[0]
            return FakeCursor(["one"], [(1,)] if did in self.deliveries else [])

        if upper.startswith("SELECT SEQ FROM TJ_OBJECTS WHERE OBJECT_KEY = ?"):
            key = bound[0]
            obj = self.objects.get(key)
            return FakeCursor(["seq"], [(obj["seq"],)] if obj is not None else [])

        if upper.startswith("INSERT INTO TJ_DELIVERIES"):
            self.deliveries[bound[0]] = bound[1]
            return FakeCursor([], [], rowcount=1)

        if upper.startswith("INSERT INTO TJ_OBJECTS"):
            obj_key, cls_name, obj_id, seq, state_json, updated_at, deleted = bound
            self.objects[obj_key] = {
                "object_key": obj_key,
                "class_name": cls_name,
                "object_id": obj_id,
                "seq": seq,
                "state_json": state_json,
                "updated_at": updated_at,
                "deleted": deleted,
            }
            return FakeCursor([], [], rowcount=1)

        if upper.startswith("DELETE FROM TJ_EVENTS WHERE OBJECT_KEY = ?"):
            key = bound[0]
            before = len(self.events)
            self.events = [e for e in self.events if e["object_key"] != key]
            return FakeCursor([], [], rowcount=before - len(self.events))

        if upper.startswith("INSERT INTO TJ_EVENTS"):
            did, recv_at, ev_type, cls_name, obj_id, obj_key, seq, ev_name, payload_json = bound
            self.events.append(
                {
                    "delivery_id": did,
                    "received_at": recv_at,
                    "event_type": ev_type,
                    "class_name": cls_name,
                    "object_id": obj_id,
                    "object_key": obj_key,
                    "seq": seq,
                    "event_name": ev_name,
                    "payload_json": payload_json,
                }
            )
            return FakeCursor([], [], rowcount=1)

        if upper.startswith("COPY (SELECT * FROM"):
            self.copies.append(norm)
            # Extract quoted path from TO '...'
            start = norm.index("'") + 1
            end = norm.index("'", start)
            out_path = Path(norm[start:end].replace("''", "'"))
            out_path.write_bytes(b"PAR1FAKE")
            return FakeCursor([], [])

        raise AssertionError(f"unexpected SQL in FakeSinkConnection: {norm}")


class McpServerTests(unittest.TestCase):
    def test_initialize_ping_and_tools_list(self) -> None:
        srv = mcp_server.DuckDbMcpServer(env={}, connection=FakeMcpConnection())
        # Notification produces no reply.
        self.assertIsNone(srv.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))

        init = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        assert init is not None
        self.assertEqual(init["result"]["serverInfo"]["name"], "tinyjump-duckdb")
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")

        ping = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        assert ping is not None
        self.assertEqual(ping["result"], {})

        tools = srv.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        assert tools is not None
        names = [t["name"] for t in tools["result"]["tools"]]
        self.assertEqual(names, ["query", "queryObjects", "exec", "exportParquet", "tables"])

        unknown = srv.handle_message({"jsonrpc": "2.0", "id": 4, "method": "no/such"})
        assert unknown is not None
        self.assertEqual(unknown["error"]["code"], -32601)

    def test_query_query_objects_and_tables(self) -> None:
        con = FakeMcpConnection()
        srv = mcp_server.DuckDbMcpServer(env={}, connection=con)

        res = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "query", "arguments": {"sql": "SELECT region, total, ts, ref FROM orders WHERE total >= $1;", "params": [10]}},
            }
        )
        assert res is not None
        sc = res["result"]["structuredContent"]
        self.assertEqual(sc["columns"], ["region", "total", "ts", "ref"])
        self.assertEqual(sc["rows"], [["eu", 125.5, "2026-12-20", "00000000-0000-0000-0000-000000000001"]])
        self.assertFalse(sc["truncated"])

        res_obj = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "queryObjects", "arguments": {"sql": "WITH x AS (SELECT 1) SELECT * FROM x", "params": []}},
            }
        )
        assert res_obj is not None
        obj_rows = res_obj["result"]["structuredContent"]["rows"]
        self.assertEqual(obj_rows[0]["region"], "eu")
        self.assertEqual(obj_rows[0]["total"], 125.5)

        res_tables = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "tables", "arguments": {}},
            }
        )
        assert res_tables is not None
        parsed = json.loads(res_tables["result"]["content"][0]["text"])
        self.assertEqual(parsed[0]["name"], "tj_events")
        self.assertEqual(len(parsed[0]["columns"]), 2)
        self.assertNotIn("structuredContent", res_tables["result"])

    def test_read_only_sql_guard(self) -> None:
        for ok_sql in (
            "SELECT 1",
            "  -- comment\nSELECT ';' AS semi;",
            "/* block */ WITH cte AS (SELECT 1) SELECT * FROM cte",
            "SUMMARIZE tj_events",
            "SHOW TABLES",
            "DESCRIBE tj_objects",
        ):
            self.assertTrue(mcp_server.validate_read_only_sql(ok_sql))

        for bad_sql in (
            "",
            "   ",
            "DROP TABLE tj_objects",
            "INSERT INTO tj_objects VALUES (1)",
            "SELECT 1; DROP TABLE tj_objects",
            "SELECT 1; SELECT 2",
            "COPY (SELECT 1) TO '/tmp/x.parquet'",
            "ATTACH 'records.db' AS r",
        ):
            with self.assertRaises(ValueError, msg=f"should reject: {bad_sql!r}"):
                mcp_server.validate_read_only_sql(bad_sql)

    def test_exec_fail_closed_and_allowed(self) -> None:
        ro = mcp_server.DuckDbMcpServer(env={}, connection=FakeMcpConnection())
        err = ro.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "exec", "arguments": {"sql": "DELETE FROM t"}}}
        )
        assert err is not None
        self.assertTrue(err["result"]["isError"])
        self.assertIn("DUCKDB_ALLOW_WRITE=1", err["result"]["content"][0]["text"])

        rw = mcp_server.DuckDbMcpServer(env={"DUCKDB_ALLOW_WRITE": "1"}, connection=FakeMcpConnection())
        ok = rw.handle_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "exec", "arguments": {"sql": "DELETE FROM t WHERE id = $1", "params": [7]}}}
        )
        assert ok is not None
        self.assertEqual(ok["result"]["structuredContent"], {"ok": True, "affected": 2})

    def test_export_parquet_path_safety(self) -> None:
        con = FakeMcpConnection()
        disabled = mcp_server.DuckDbMcpServer(env={}, connection=con)
        with self.assertRaises(ValueError):
            disabled.call_tool("exportParquet", {"sql": "SELECT 1", "path": "out.parquet"})

        with tempfile.TemporaryDirectory() as tmp:
            srv = mcp_server.DuckDbMcpServer(env={"DUCKDB_EXPORT_DIR": tmp}, connection=con)
            for bad in ("../escape.parquet", "/abs/out.parquet", "notes.csv", "a\\b.parquet", ""):
                with self.assertRaises(ValueError, msg=f"should reject {bad!r}"):
                    srv.call_tool("exportParquet", {"sql": "SELECT 1", "path": bad})

            res = srv.call_tool("exportParquet", {"sql": "SELECT 1", "path": "reports/daily.parquet", "params": []})
            self.assertEqual(res, {"ok": True, "affected": 0})
            self.assertTrue((Path(tmp) / "reports").is_dir())
            self.assertIn("FORMAT PARQUET", con.calls[-1][0])

    def test_max_rows_truncation(self) -> None:
        srv = mcp_server.DuckDbMcpServer(env={"DUCKDB_MAX_ROWS": "3"}, connection=FakeMcpConnection())
        res = srv.call_tool("query", {"sql": "SELECT n FROM big_result"})
        self.assertEqual(len(res["rows"]), 3)
        self.assertTrue(res["truncated"])

    def test_quack_setup_sql_and_validation(self) -> None:
        stmts = mcp_server.build_quack_setup_sql("quack:127.0.0.1:9494", token="tok'en")
        self.assertEqual(
            stmts,
            [
                "INSTALL quack;",
                "LOAD quack;",
                "CREATE SECRET (TYPE quack, TOKEN 'tok''en');",
                "ATTACH 'quack:127.0.0.1:9494' AS tj_remote;",
                "USE tj_remote;",
            ],
        )
        for bad in ("http://example.com", "quack:host;DROP TABLE x", "quack:'bad", ""):
            with self.assertRaises(ValueError):
                mcp_server.build_quack_setup_sql(bad)


class WebhookSinkTests(unittest.TestCase):
    def test_hmac_verification_and_replay_window(self) -> None:
        secret = b"super-secret-analytics-key"
        body = b'{"event":"changed","object":"Order/o1","seq":1,"state":{"total":50}}'
        now = 1800000000
        sig = webhook_sink.sign_payload(secret, now, body)
        # Matches tinyjump's scheme: v1=<hex(HMAC-SHA256(secret, "{ts}.{body}"))>
        expected = "v1=" + hmac.new(secret, f"{now}.".encode() + body, hashlib.sha256).hexdigest()
        self.assertEqual(sig, expected)

        webhook_sink.verify_signature(secret, str(now), sig, body, now_secs=now, max_age_secs=300)

        with self.assertRaises(ValueError):
            webhook_sink.verify_signature(b"wrong-secret-0123456", str(now), sig, body, now_secs=now)
        with self.assertRaises(ValueError):
            webhook_sink.verify_signature(secret, str(now - 301), sig, body, now_secs=now, max_age_secs=300)
        with self.assertRaises(ValueError):
            webhook_sink.verify_signature(secret, str(now), "bad-format", body, now_secs=now)
        with self.assertRaises(ValueError):
            webhook_sink.verify_signature(secret, "not-a-number", sig, body, now_secs=now)
        with self.assertRaises(ValueError):
            webhook_sink.verify_signature(b"short", str(now), sig, body, now_secs=now)

    def test_ingestion_dedup_seq_guard_delete_and_emit(self) -> None:
        con = FakeSinkConnection()
        with tempfile.TemporaryDirectory() as tmp:
            sink = webhook_sink.WebhookSink(
                con,
                parquet_archive_dir=tmp,
                purge_on_delete=True,
                clock=lambda: 1800000100,
            )
            self.assertEqual(len(con.ddl), 3)

            r1 = sink.ingest(
                "whd_1",
                {"event": "changed", "object": "Order/o1", "seq": 10, "state": {"amountCents": 1200, "customer": "•••"}},
            )
            self.assertEqual(r1, {"ok": True, "duplicate": False, "deliveryId": "whd_1"})
            self.assertEqual(con.objects["Order/o1"]["seq"], 10)
            self.assertFalse(con.objects["Order/o1"]["deleted"])
            self.assertEqual(len(con.events), 1)

            # Duplicate delivery id ignored.
            dup = sink.ingest("whd_1", {"event": "changed", "object": "Order/o1", "seq": 11, "state": {"amountCents": 9999}})
            self.assertTrue(dup["duplicate"])
            self.assertEqual(con.objects["Order/o1"]["seq"], 10)

            # Stale seq ignored.
            stale = sink.ingest("whd_2", {"event": "changed", "object": "Order/o1", "seq": 9, "state": {"amountCents": 500}})
            self.assertTrue(stale["stale"])
            self.assertEqual(con.objects["Order/o1"]["seq"], 10)

            # Emit event recorded.
            em = sink.ingest("whd_3", {"event": "emit", "object": "Order/o1", "name": "shipped", "data": {"region": "eu"}})
            self.assertFalse(em["duplicate"])
            self.assertEqual(con.events[-1]["event_type"], "emit")
            self.assertEqual(con.events[-1]["event_name"], "shipped")

            # Export Parquet snapshots atomically.
            written = sink.export_parquet_snapshot()
            self.assertEqual(len(written), 2)
            for p in written:
                self.assertTrue(Path(p).exists())

            # Deletion / erasure (`state: null`) marks deleted and purges prior tj_events rows.
            sink.ingest("whd_4", {"event": "changed", "object": "Order/o1", "seq": 12, "state": None})
            self.assertTrue(con.objects["Order/o1"]["deleted"])
            self.assertIsNone(con.objects["Order/o1"]["state_json"])
            self.assertEqual(con.events, [])

    @unittest.skipUnless(HAS_DUCKDB, "duckdb package not installed")
    def test_live_duckdb_roundtrip(self) -> None:
        import duckdb  # type: ignore[import-not-found]

        con = duckdb.connect(":memory:")
        sink = webhook_sink.WebhookSink(con, clock=lambda: 1800000000)
        sink.ingest("whd_live_1", {"event": "changed", "object": "Order/o1", "seq": 1, "state": {"region": "eu", "amountCents": 4200}})
        srv = mcp_server.DuckDbMcpServer(env={}, connection=con)
        res = srv.call_tool("queryObjects", {"sql": "SELECT object_key, seq FROM tj_objects WHERE seq >= $1", "params": [1]})
        self.assertEqual(res["rows"], [{"object_key": "Order/o1", "seq": 1}])
        con.close()


if __name__ == "__main__":
    unittest.main()
