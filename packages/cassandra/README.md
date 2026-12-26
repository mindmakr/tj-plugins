# tj:cassandra

Opt-in Apache Cassandra, ScyllaDB, and DataStax Astra DB (free & paid) companion plugin for [tinyjump](https://github.com/mindmakr/tinyjump).
It adds **0 bytes** to `tj-core`, WASM, Android, iOS, and the `tj` CLI binary.

## Supported backends

1. **Native CQL (`cassandra-driver` or `scylla-driver`):** Apache Cassandra, ScyllaDB, and Astra DB via Secure Connect Bundle.
2. **Astra DB Data API (pure Python 3 stdlib HTTPS):** DataStax Astra DB free & paid serverless collections (including `$vector` similarity search) with **zero pip dependencies**.

## What's included

- `plugin.tj` — Typed tinyjump server plugin module (`query`, `queryObjects`, `exec`, `batch`, `keyspaces`, `tables`, `describeTable`, `astraFind`, `astraInsert`, `astraDelete`).
- `mcp_server.py` — Stdio MCP server with strict CQL lexer, `PreparedStatement` `?` binding, `ALLOW FILTERING` guard, read-only & TLS fail-closed defaults, and pure-stdlib Astra Data API client (with `nextPageState` & `moreData` looping).
- `webhook_sink.py` — HMAC-verifying HTTP sink for Native CQL (LWT dedup + monotone `seq` guard + `LOCAL_SERIAL` tombstone checks + `LOCAL_QUORUM` purge deletes) and Astra Data API (atomic conditional `findOneAndReplace`), with `state: null` deletion, post-write tombstone re-check on `emit`, striped per-object locks, and `PURGE_ON_DELETE=1` history purge.
- `test_cassandra_companion.py` — Zero-dependency unit and regression tests.

## Install

```sh
tj add cassandra
# Optional (only needed for native CQL to Cassandra/ScyllaDB):
pip install "cassandra-driver>=3.29.0"
```

## Configure `plugins.json`

### Native CQL (Cassandra / ScyllaDB)

```json
{
  "cassandra": {
    "command": ["python3", "path/to/packages/cassandra/mcp_server.py"],
    "env": [
      "CASSANDRA_CONTACT_POINTS",
      "CASSANDRA_PORT",
      "CASSANDRA_KEYSPACE",
      "CASSANDRA_USERNAME",
      "CASSANDRA_PASSWORD",
      "CASSANDRA_CA_CERT",
      "CASSANDRA_SECURE_CONNECT_BUNDLE",
      "CASSANDRA_ALLOW_WRITE",
      "CASSANDRA_ALLOW_DDL",
      "CASSANDRA_ALLOW_FILTERING",
      "CASSANDRA_ALLOW_INSECURE",
      "CASSANDRA_MAX_ROWS",
      "CASSANDRA_TIMEOUT_MS"
    ],
    "maxCallsPerHour": 600
  }
}
```

### DataStax Astra DB Data API (zero pip deps)

```json
{
  "cassandra": {
    "command": ["python3", "path/to/packages/cassandra/mcp_server.py"],
    "env": [
      "ASTRA_DB_API_ENDPOINT",
      "ASTRA_DB_APPLICATION_TOKEN",
      "ASTRA_DB_KEYSPACE",
      "CASSANDRA_ALLOW_WRITE",
      "CASSANDRA_TIMEOUT_MS"
    ],
    "maxCallsPerHour": 600
  }
}
```

## Safety defaults (fail closed)

- **Read-only by default:** `exec`, `batch`, `astraInsert`, and `astraDelete` are refused unless `CASSANDRA_ALLOW_WRITE=1`. DDL statements (`CREATE`, `ALTER`, `DROP`, `TRUNCATE`, `GRANT`, `REVOKE`, `USE`) additionally require `CASSANDRA_ALLOW_DDL=1`.
- **Blocks `ALLOW FILTERING` by default:** prevents accidental full-cluster scans unless `CASSANDRA_ALLOW_FILTERING=1`.
- **Strict CQL lexer & prepared statements:** parses `'...'`, `$$...$$`, `"..."`, `--`, `//` (CR/LF), and `/* ... */` comments; rejects multi-statement inputs and shell command starters (`COPY`, `CAPTURE`, `SOURCE`, `CONSISTENCY`, `TRACING`, `EXPAND`, `PAGING`, `DESCRIBE`, `DESC`, `LIST`) without blocking `ORDER BY ... DESC` or `list<text>` columns. Verifies exact `?` placeholder count vs `params` and binds via `session.prepare()`.
- **TLS & redirects:** non-loopback CQL contact points require TLS (or Secure Connect Bundle) unless `CASSANDRA_ALLOW_INSECURE=1`. Astra Data API enforces `https://` for non-loopback hosts and refuses all HTTP 3xx redirects.
- **Bounded calls:** `CASSANDRA_MAX_ROWS` defaults to `1000` (max `10000`), `CASSANDRA_TIMEOUT_MS` defaults to `15000` (max `120000`), and `batch()` caps at `50` DML statements.
- **Delete safety:** `astraDelete` requires at least one concrete positive equality predicate (rejecting empty filters and broad operators such as `$ne`, `$or`, `$nor`, `$not`, `$exists`, `$nin`).

## Configure `webhooks.json`

```json
{
  "outgoing": {
    "cassandra": {
      "url": "https://events.example.com/webhooks/tinyjump",
      "secretEnv": "CASSANDRA_WEBHOOK_SECRET",
      "objects": ["Order/*"],
      "events": ["changed"],
      "roles": ["analytics"],
      "maxRetries": 5
    }
  }
}
```

Webhook sink environment variables:
- `CASSANDRA_WEBHOOK_SECRET` (required, >= 16 bytes)
- `CASSANDRA_WEBHOOK_LISTEN` (default `127.0.0.1:9597`, supports IPv6 `[::1]:9597`)
- `WEBHOOK_MAX_AGE_SECS` (default `300`, max `3600`)
- `PURGE_ON_DELETE=1` to delete `tj_events` partitions on `state: null` (and drop late `emit`s after checking the tombstone at `LOCAL_SERIAL`). `tj_deliveries` keeps only `(delivery_id, received_at)` dedup markers and is never purged.
- For Astra Data API mode, pre-create the `tj_deliveries`, `tj_objects`, and `tj_events` collections in `ASTRA_DB_KEYSPACE` (default `default_keyspace`) and pass `ASTRA_DB_API_ENDPOINT` + `ASTRA_DB_APPLICATION_TOKEN`.

## Privacy & testing

- Use least-privilege CQL roles (do not grant read access to `system_auth` for app queries).
- Keep `@pii` out of Cassandra/Astra projections by using a non-PII `analytics` role on outgoing webhooks.
- Always bind caller/tenant keys as `?` parameters in `@allow`-guarded `@server` methods.
- Run tests with `python3 -m unittest discover -s packages/cassandra -p "test_*.py" -v`.
