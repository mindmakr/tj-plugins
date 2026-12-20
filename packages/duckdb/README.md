# tj:duckdb

Opt-in analytics, reporting, and Parquet archival companion for [tinyjump](https://github.com/mindmakr/tinyjump).
It adds **0 bytes** to `tj-core`, WASM, Android, iOS, and the `tj` CLI binary.

## What's included

- `plugin.tj` — Typed tinyjump server plugin module (`query`, `queryObjects`, `exec`, `exportParquet`, `tables`).
- `mcp_server.py` — Stdio MCP server speaking local `.duckdb` files or **DuckDB 2.0 Quack** HTTP endpoints.
- `webhook_sink.py` — HMAC-verifying HTTP sink that ingests tinyjump outgoing webhooks (`webhooks.json`) into `tj_objects` and `tj_events`, handles `state: null` deletions/erasures, and optionally exports atomic Parquet snapshots and serves `quack_serve`.
- `test_duckdb_companion.py` — Unit tests for SQL guards, path safety, Quack SQL building, HMAC verification, and idempotent ingestion.

## Install

```sh
tj add duckdb
pip install -r .tj-packages/duckdb/requirements.txt   # or point at your checkout of packages/duckdb
```

## Configure `plugins.json` (Local DuckDB)

```json
{
  "duckdb": {
    "command": ["python3", "path/to/packages/duckdb/mcp_server.py"],
    "env": [
      "DUCKDB_PATH",
      "DUCKDB_ALLOW_WRITE",
      "DUCKDB_EXPORT_DIR",
      "DUCKDB_MAX_ROWS"
    ],
    "maxCallsPerHour": 600
  }
}
```

Defaults are fail-closed:
- Local `.duckdb` files open **read-only** unless `DUCKDB_ALLOW_WRITE=1`.
- `query` and `queryObjects` accept only single read-only SQL statements (`SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `SUMMARIZE`, `EXPLAIN`, `VALUES`, `FROM`, `TABLE`).
- `exec` is refused unless `DUCKDB_ALLOW_WRITE=1`.
- `exportParquet` is refused unless `DUCKDB_EXPORT_DIR` is set, and rejects absolute paths, `..` traversal, symlinks outside the root, and non-`.parquet` extensions.

## Configure DuckDB 2.0 Quack (Concurrent Read/Write)

Run the webhook sink with `QUACK_LISTEN` enabled so it owns writes while `mcp_server.py` and external BI tools query concurrently over HTTP:

```sh
export DUCKDB_WEBHOOK_SECRET="replace-with-a-random-secret-at-least-16-bytes"
export DUCKDB_PATH="./analytics.duckdb"
export QUACK_LISTEN="quack:127.0.0.1:9494"
export DUCKDB_QUACK_TOKEN="replace-with-a-quack-token"
python3 webhook_sink.py
```

Then configure `plugins.json` to pass `DUCKDB_QUACK_URL=quack:127.0.0.1:9494` and `DUCKDB_QUACK_TOKEN` to `mcp_server.py`.

## Configure `webhooks.json` (Ingest Non-PII Changes)

```json
{
  "outgoing": {
    "duckdb": {
      "url": "https://analytics.example.com/webhooks/tinyjump",
      "secretEnv": "DUCKDB_WEBHOOK_SECRET",
      "objects": ["Order/*"],
      "events": ["changed"],
      "roles": ["analytics"],
      "maxRetries": 5
    }
  }
}
```

## Privacy & Compliance Rules

- **Keep `@pii` out of DuckDB by default.** TinyJump's `erase()` crypto-shreds per-person keys in `<TJ_KEY_FILE>.own/`. Using a non-PII `analytics` role on outgoing webhooks automatically masks `@pii` and `"self"` fields to `"•••"` before events enter the durable queue.
- **Set `PURGE_ON_DELETE=1`** on `webhook_sink.py` if you also want historical `tj_events` rows removed when a `state: null` deletion/erasure arrives.
- **Never `ATTACH` TinyJump's `records.db` directly.** When `TJ_KEY_FILE` is enabled, records are encrypted with AES-256-GCM and keys are hashed; direct reads also bypass `@read`, `@pii`, and audit logging.
- **Always bind `caller.id` as a SQL parameter (`$1`)** in `@allow`-guarded `@server` methods rather than exposing raw SQL to clients or untrusted prompts.
- **Deterministic tests:** run `tj test` with `{"do": "plugin", "name": "duckdb", ...}` or `tj dev --plugin duckdb=fake:fake-duckdb.json`.
