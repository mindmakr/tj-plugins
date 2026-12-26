# tj:graph

Opt-in provider-agnostic graph database plugin for [tinyjump](https://github.com/mindmakr/tinyjump).
Works with **Neo4j Community**, **Neo4j Aura Free & AuraDB Paid**, **Memgraph** (Community & Cloud), and a zero-dependency **local JSON dev store**.
It adds **0 bytes** to `tj-core`, WASM, Android, iOS, and the `tj` CLI binary.

## Supported backends

Set `GRAPH_BACKEND` (`http` | `bolt` | `local`), or let it auto-detect from env vars:

| Backend | Works with | Required env | Pip deps |
|---|---|---|---|
| `http` (Query API v2) | Neo4j Aura Free/Paid, Neo4j 5+ | `GRAPH_URL` (`https://...`), `GRAPH_USER`/`GRAPH_PASSWORD` or `GRAPH_BEARER_TOKEN` | **none (stdlib)** |
| `bolt` (`neo4j` driver) | Neo4j Community, Aura Free/Paid, Memgraph | `GRAPH_URL` (`neo4j+s://`, `bolt+s://`, or loopback `bolt://`) | `neo4j>=5.20.0` |
| `local` (JSON dev store) | `tj dev`, `tj test`, prototyping | `GRAPH_LOCAL_FILE` | **none (stdlib)** |

> Note: The `local` JSON store is single-process and supports all typed helpers (`upsertNode`, `upsertEdge`, `neighbors`, `shortestPath`, `deleteNode`, `deleteEdge`, `schema`). Arbitrary Cypher (`query` / `write`) requires `http` or `bolt`. On Memgraph via Bolt, `shortestPath()` falls back to `*BFS ..maxHops` and `schema()` falls back if `db.labels()` is unavailable.

## What's included

- `plugin.tj` — Typed tinyjump server plugin module (`query`, `write`, `schema`, `upsertNode`, `upsertEdge`, `neighbors`, `shortestPath`, `deleteNode`, `deleteEdge`).
- `mcp_server.py` — Stdio MCP server with strict Cypher lexer, read-only & TLS fail-closed defaults, Neo4j Query API v2 (`"Read"`/`"Write"`, stdlib), Bolt driver support, and atomic local JSON dev store.
- `webhook_sink.py` — HMAC-verifying HTTP sink that atomically projects non-PII tinyjump object changes into `:TjObject:<Class>` nodes with delivery dedup (`:TjDelivery`), monotone `seq` guard, `SET n = $props`, tombstone + edge detach on `state: null`, and `PURGE_ON_DELETE=1` history purge.
- `test_graph_companion.py` — Zero-dependency unit and regression tests.

## Install

```sh
tj add graph
# Optional (only needed for Bolt transport to Neo4j Community / Memgraph):
pip install "neo4j>=5.20.0"
```

## Configure `plugins.json`

### Neo4j Aura Free / Paid (Query API v2, zero pip deps)

```json
{
  "graph": {
    "command": ["python3", "path/to/packages/graph/mcp_server.py"],
    "env": [
      "GRAPH_BACKEND",
      "GRAPH_URL",
      "GRAPH_DATABASE",
      "GRAPH_USER",
      "GRAPH_PASSWORD",
      "GRAPH_BEARER_TOKEN",
      "GRAPH_ALLOW_WRITE",
      "GRAPH_ALLOW_ADMIN",
      "GRAPH_ALLOW_INSECURE",
      "GRAPH_MAX_ROWS",
      "GRAPH_TIMEOUT_MS"
    ],
    "maxCallsPerHour": 600
  }
}
```

### Local JSON dev store (zero external server)

```json
{
  "graph": {
    "command": ["python3", "path/to/packages/graph/mcp_server.py"],
    "env": ["GRAPH_LOCAL_FILE", "GRAPH_ALLOW_WRITE"]
  }
}
```

## Safety defaults (fail closed)

- **Read-only by default:** `write`, `upsertNode`, `upsertEdge`, `deleteNode`, and `deleteEdge` are refused unless `GRAPH_ALLOW_WRITE=1`. Admin/procedure/file/stream Cypher (`CALL`, `DROP`, `ALTER`, `RENAME`, `COPY`, `REALLOCATE`, `DEALLOCATE`, `SHOW`, `ENABLE`, `DISABLE`, `LOAD`, `CSV`, `PERIODIC`, `GRANT`, `REVOKE`, `DENY`, `USE`, `TERMINATE`, `STOP`, `START`, and `CREATE [modifiers] USER|ROLE|DATABASE|ALIAS|INDEX|CONSTRAINT|PRIVILEGE|PRIVILEGES|SERVER|TRIGGER|STREAM`, including Memgraph `CREATE KAFKA|PULSAR STREAM`) additionally requires `GRAPH_ALLOW_ADMIN=1`. Use a least-privilege DB role in production.
- **Strict Cypher lexer:** parses `'...'`, `"..."`, `` `...` `` identifiers, `//` (CR/LF), and `/* ... */` comments; skips `.prop` and `$param` names from keyword scans; rejects multi-statement Cypher and blocks `CALL`, `INSERT`, and all write keywords in read-only `query()`.
- **TLS & redirects:** non-loopback HTTP requires `https://` and non-loopback Bolt requires `bolt+s://`, `bolt+ssc://`, `neo4j+s://`, or `neo4j+ssc://` unless `GRAPH_ALLOW_INSECURE=1`. All HTTP 3xx redirects are refused so credentials cannot leak.
- **Strict identifiers & bounds:** labels, relationship types, property keys, and parameter keys are validated against `^[A-Za-z_][A-Za-z0-9_]{0,63}\Z`. Key values cannot be `null`, and `upsertNode` strips/rejects conflicting `props[keyField]`. `neighbors()` bounds `depth` `1..=4` and `limit` `1..=500`; `shortestPath()` bounds `maxHops` `1..=10`; `GRAPH_MAX_ROWS` defaults to `1000` (max `10000`).
- **Safe local store:** `GRAPH_LOCAL_FILE` rejects symlinks and writes atomically via temp file + `os.replace`.

## Usage example

```ts
import { neighbors, shortestPath } from "tj:graph"

const related = await neighbors("User", "id", caller.id, ["FOLLOWS", "PURCHASED"], "out", 2, 20)
const path = await shortestPath("User", "id", caller.id, "Product", "id", "sku-9", [], 4)
```

## Configure `webhooks.json`

```json
{
  "outgoing": {
    "graph": {
      "url": "https://graph-sink.example.com/webhooks/tinyjump",
      "secretEnv": "GRAPH_WEBHOOK_SECRET",
      "objects": ["Product/*", "Category/*"],
      "events": ["changed"],
      "roles": ["analytics"],
      "maxRetries": 5
    }
  }
}
```

Webhook sink environment variables:
- `GRAPH_WEBHOOK_SECRET` (required, >= 16 bytes)
- `GRAPH_WEBHOOK_LISTEN` (default `127.0.0.1:9598`, supports IPv6 `[::1]:9598`; non-loopback binds require `TJ_TLS_TERMINATED=1` behind a TLS proxy or `GRAPH_ALLOW_INSECURE=1`)
- `WEBHOOK_MAX_AGE_SECS` (default `300`, max `3600`)
- `GRAPH_ENSURE_CONSTRAINTS` (default `1`; runs idempotent uniqueness constraint DDL when `GRAPH_ALLOW_ADMIN=1`, else warns on stderr)
- Backend vars: `GRAPH_BACKEND`, `GRAPH_URL`, `GRAPH_DATABASE`, `GRAPH_USER`, `GRAPH_PASSWORD`, `GRAPH_BEARER_TOKEN`, or `GRAPH_LOCAL_FILE`
- Note: `shortestPath()` returns `elementId()` values for `edge.fromId`/`toId` on Neo4j/Bolt and internal JSON key strings on the `local` dev store; `upsertEdge()` returns `str(fromValue)`/`str(toValue)` across all backends.
- `PURGE_ON_DELETE=1` to detach all relationships, replace the object node with a minimal `{id, seq, deleted: true}` tombstone (stripping the secondary `:<Class>` label, dropping late `emit`s and stale `changed` resurrections), and delete `:TjEvent` history for erased objects. In local mode, mirrored objects use label `"TjObject"` with key field `"id"`.
- For concurrent multi-replica Cypher deployments, create uniqueness constraints on `:TjDelivery(id)` and `:TjObject(id)` (or run once with `GRAPH_ALLOW_ADMIN=1` so `ensure_constraints()` creates them automatically).

## Privacy & testing

- Keep `@pii` out of external graph databases by using a non-PII `analytics` role on outgoing webhooks.
- Always pass caller IDs and user values in `$params`, never interpolated into Cypher strings.
- Run tests with `python3 -m unittest discover -s packages/graph -p "test_*.py" -v`.
