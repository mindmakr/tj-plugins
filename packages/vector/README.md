# tj:vector

Opt-in provider-agnostic vector & hybrid knowledge-base search plugin for [tinyjump](https://github.com/mindmakr/tinyjump).
It adds **0 bytes** to `tj-core`, WASM, Android, iOS, and the `tj` CLI binary, and uses **zero pip dependencies** (pure Python 3 standard library).

## Supported backends

Set `VECTOR_BACKEND` (`local` | `qdrant` | `pinecone` | `chroma`), or let it auto-detect from the configured env vars:

| Backend | Required env | Optional env |
|---|---|---|
| `local` (SQLite dev store) | `VECTOR_LOCAL_DIR` | `VECTOR_ALLOW_WRITE` |
| `qdrant` (self-hosted / Cloud) | `QDRANT_URL` | `QDRANT_API_KEY`, `VECTOR_ALLOW_WRITE`, `VECTOR_ALLOW_INSECURE`, `VECTOR_TIMEOUT_MS` |
| `pinecone` (data plane) | `PINECONE_HOST`, `PINECONE_API_KEY` | `VECTOR_ALLOW_WRITE`, `VECTOR_ALLOW_INSECURE`, `VECTOR_TIMEOUT_MS` |
| `chroma` (v2 REST API) | `CHROMA_URL` | `CHROMA_API_KEY`, `CHROMA_TENANT`, `CHROMA_DATABASE`, `VECTOR_ALLOW_WRITE`, `VECTOR_ALLOW_INSECURE`, `VECTOR_TIMEOUT_MS` |

> Note: `ChromaBackend.collections()` always returns `dimensions: 0, count: 0` (Chroma v2's list endpoint omits them), `ChromaBackend.create_collection()` uses `get_or_create: True` without mismatch checking, and `PineconeBackend.collections()` reports `"distance": "cosine"` (`/describe_index_stats` omits the index metric).

Optional embeddings endpoint (for `upsertText` / `searchText` and `webhook_sink.py`):
- `VECTOR_EMBED_URL` — e.g. `https://api.openai.com/v1/embeddings`, `http://127.0.0.1:11434/v1/embeddings`, or `https://generativelanguage.googleapis.com/v1beta/openai/embeddings`
- `VECTOR_EMBED_MODEL` — e.g. `text-embedding-3-small`, `nomic-embed-text`
- `VECTOR_EMBED_API_KEY` — optional on loopback hosts

## What's included

- `plugin.tj` — Typed tinyjump server plugin module (`collections`, `createCollection`, `upsert`, `search`, `get`, `deleteByIds`, `deleteByFilter`, `upsertText`, `searchText`).
- `mcp_server.py` — Pure-stdlib stdio MCP server supporting `local`, `qdrant`, `pinecone`, and `chroma` backends with fail-closed HTTPS/redirect/write-gate defaults.
- `webhook_sink.py` — HMAC-verifying HTTP sink that projects non-PII tinyjump object changes into vectors, deletes points on `state: null` (or when text/vector clears), and purges `object_key` delivery links on `PURGE_ON_DELETE=1` (keeping only minimal `tj_objects` tombstones for monotone `seq` guarding).
- `test_vector_companion.py` — Zero-dependency unit and regression tests.

## Install

```sh
tj add vector
```

## Configure `plugins.json`

```json
{
  "vector": {
    "command": ["python3", "path/to/packages/vector/mcp_server.py"],
    "env": [
      "VECTOR_BACKEND",
      "VECTOR_LOCAL_DIR",
      "VECTOR_ALLOW_WRITE",
      "VECTOR_ALLOW_INSECURE",
      "VECTOR_TIMEOUT_MS",
      "VECTOR_EMBED_URL",
      "VECTOR_EMBED_MODEL",
      "VECTOR_EMBED_API_KEY",
      "QDRANT_URL",
      "QDRANT_API_KEY",
      "PINECONE_HOST",
      "PINECONE_API_KEY",
      "CHROMA_URL",
      "CHROMA_API_KEY",
      "CHROMA_TENANT",
      "CHROMA_DATABASE"
    ],
    "maxCallsPerHour": 1200
  }
}
```

## Safety defaults (fail closed)

- **Read-only by default:** `createCollection`, `upsert`, `upsertText`, `deleteByIds`, and `deleteByFilter` are refused unless `VECTOR_ALLOW_WRITE=1`.
- **TLS & redirects:** non-loopback endpoints require `https://` unless `VECTOR_ALLOW_INSECURE=1`. All HTTP 3xx redirects are refused so API keys cannot leak or downgrade.
- **Bounded inputs & reads:** collection names, IDs, vectors (finite floats only, max 8192 dims), batch sizes (max 256), limits (max 200), metadata size (max 64 KiB), filter depth (max 8), timeouts (default 15 s, max 120 s), and HTTP responses (max 16 MiB) are strictly validated. Reserved `_tj*` filter keys are rejected.
- **Safe local dev store:** `VECTOR_LOCAL_DIR` rejects symlinks (including `-wal` and `-shm`) and path traversal, and opens SQLite with `WAL`, `synchronous=FULL`, `secure_delete=ON`, and `busy_timeout=5000`.
- **Filter safety:** `deleteByFilter` refuses empty filters to prevent accidental collection wipes. Remote backends return `count: 0` when they do not report deleted row counts. Always pass a scoped tenant/owner filter when serving multi-user apps.

## Usage example

```ts
import { searchText } from "tj:vector"

// minScore (-1 disables) is applied to raw similarity BEFORE RRF fusion when hybrid=true.
const matches = await searchText(
  "kb_articles",
  "How do I reset my password?",
  5,
  { tenant: "acme" },
  true,
  -1,
)
```

## Configure `webhooks.json`

```json
{
  "outgoing": {
    "vector": {
      "url": "https://index.example.com/webhooks/tinyjump",
      "secretEnv": "VECTOR_WEBHOOK_SECRET",
      "objects": ["Article/*"],
      "events": ["changed"],
      "roles": ["analytics"],
      "maxRetries": 5
    }
  }
}
```

Environment variables for `webhook_sink.py`:
- `VECTOR_WEBHOOK_SECRET` (required, >= 16 bytes)
- `VECTOR_WEBHOOK_LISTEN` (default `127.0.0.1:9596`, supports IPv6 `[::1]:9596`; non-loopback binds require `TJ_TLS_TERMINATED=1` behind a TLS proxy or `VECTOR_ALLOW_INSECURE=1`)
- `WEBHOOK_MAX_AGE_SECS` (default `300`, max `3600`)
- `VECTOR_COLLECTION` (default `tj_objects`)
- `VECTOR_TEXT_FIELDS` (default `title,body,text,summary,description,content`)
- `VECTOR_VECTOR_FIELD` (optional field name holding precomputed `number[]` embeddings)
- `VECTOR_METADATA_FIELDS` (optional comma-separated list of extra non-PII fields to index)
- `VECTOR_SINK_STATE_DB` (SQLite ledger path for `delivery_id` dedup and monotone `seq` checks; defaults inside `VECTOR_LOCAL_DIR` only when backend is `local`, else `./vector_sink_state.db`)
- `PURGE_ON_DELETE=1` to scrub `object_key` from `tj_deliveries`, drop late `emit` events for erased objects, and hash `tj_objects` tombstones with a per-DB random-keyed HMAC-SHA256 (`hmac:<hex>`) so no plaintext or dictionary-linkable identifier remains while monotone `seq` guarding continues working.

## Privacy & testing

- Keep `@pii` out of external vector indexes by projecting with a non-PII role.
- Never rely on raw prompt text as a metadata filter — always bind `caller.id` or tenant ID server-side.
- Test deterministically with `tj dev --plugin vector=fake:fake-vector.json` or run `python3 -m unittest discover -s packages/vector -p "test_*.py" -v`.
