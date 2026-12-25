# tj:postgres

Opt-in PostgreSQL relational query and `pgvector` RAG companion plugin for [tinyjump](https://github.com/mindmakr/tinyjump).
It adds **0 bytes** to `tj-core`, WASM, Android, iOS, and the `tj` CLI binary.

## What's included

- `plugin.tj` — Typed tinyjump server plugin module (`query`, `queryObjects`, `exec`, `tables`, `vectorSearch`).
- `mcp_server.py` — Stdio MCP server using `psycopg` (v3) or `psycopg2` with fail-closed read-only and TLS defaults.
- `webhook_sink.py` — HMAC-verifying HTTP sink that ingests tinyjump outgoing webhooks (`webhooks.json`) into `tj_objects` (`JSONB` + GIN index) and `tj_events`, handles `state: null` deletions/erasures, and supports `PURGE_ON_DELETE=1`.
- `test_postgres_companion.py` — Unit tests for SQL guards, `$1` placeholder translation, `vectorSearch` validation, TLS enforcement, HMAC webhook verification, and MCP dispatch.

## Install

```sh
tj add postgres
pip install "psycopg[binary]>=3.2"
```

For production read-only queries, use a least-privilege PostgreSQL role granted only `SELECT` on the target schemas.

## Configure `plugins.json`

```json
{
  "postgres": {
    "command": ["python3", "path/to/packages/postgres/mcp_server.py"],
    "env": [
      "POSTGRES_URL",
      "POSTGRES_ALLOW_WRITE",
      "POSTGRES_ALLOW_INSECURE",
      "POSTGRES_MAX_ROWS",
      "POSTGRES_STATEMENT_TIMEOUT_MS"
    ],
    "maxCallsPerHour": 600
  }
}
```

Defaults are fail-closed:
- Non-loopback `POSTGRES_URL` values require `sslmode=require|verify-ca|verify-full` unless `POSTGRES_ALLOW_INSECURE=1`.
- Read-only by default (`SET default_transaction_read_only = on`); `query` and `queryObjects` accept only single read-only SQL statements (`SELECT`, `WITH`, `SHOW`, `EXPLAIN`, `VALUES`, `TABLE`).
- `exec` is refused unless `POSTGRES_ALLOW_WRITE=1`.
- `POSTGRES_STATEMENT_TIMEOUT_MS` defaults to `15000` (15 s); `POSTGRES_MAX_ROWS` defaults to `1000` (max `10000`).
- Positional `$1`, `$2`, ... placeholders are translated safely outside strings and comments.

## Using `pgvector` for RAG / semantic memory

```ts
import { vectorSearch } from "tj:postgres"

const matches = await vectorSearch(
  "public.doc_chunks",
  "embedding",
  queryVector,
  5,
  "id",
  "metadata",
  "metadata->>'tenant' = $1",
  [caller.roles.includes("staff") ? "shared" : caller.id],
)
```

`table`, `column`, `idColumn`, and `metaColumn` are strictly identifier-validated before SQL construction. `whereSql` rejects `;`, `--`, and block comments.

## Configure `webhooks.json` (Project Non-PII Changes into Postgres)

```json
{
  "outgoing": {
    "postgres": {
      "url": "https://search.example.com/webhooks/tinyjump",
      "secretEnv": "POSTGRES_WEBHOOK_SECRET",
      "objects": ["Order/*"],
      "events": ["changed"],
      "roles": ["analytics"],
      "maxRetries": 5
    }
  }
}
```

## Privacy & Architecture Rules

- **Keep `records.db` as the transactional actor store.** Use `tj:postgres` for cross-object relational joins, PostGIS, full-text search, `pgvector` RAG, or integrating with an existing enterprise Postgres database — not to replace SQLite inside `tj serve`.
- **Keep `@pii` out of Postgres by default.** Use a non-PII `analytics` role on outgoing webhooks so `@pii` and `"self"` fields mask to `"•••"` before leaving tinyjump.
- **Set `PURGE_ON_DELETE=1`** on `webhook_sink.py` if you also want historical `tj_events` rows removed when `state: null` arrives.
- **Always bind `caller.id` as a SQL parameter (`$1`)** in `@allow`-guarded `@server` methods; never pass raw SQL from clients or untrusted prompts.
- **Deterministic tests:** run `tj test` with `{"do": "plugin", "name": "postgres", ...}` or `tj dev --plugin postgres=fake:fake-postgres.json`.
