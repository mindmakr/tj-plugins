# tj-plugins

The official package, plugin, bridge and compliance-pack registry for [tinyjump](https://github.com/mindmakr/tinyjump).

**[Browse & search the registry](https://mindmakr.github.io/tj-plugins/)** · `tj search` · `tj info <name>` · `tj add <name>`

Every package in `index/` is pinned to an exact 40-character git commit SHA and a SHA-256 content hash, and declares the permissions it uses (`network`, `plugins`, `pii`, `device`). `tj add` verifies both before installing into `.tj-packages/` and recording the pin in `tj.lock`.

## Installing packages

```sh
# Install a library and pin it in tj.lock
tj add money
tj add slug
tj add csv
tj add validate

# Require Verified or Official packages only
tj add money --min-trust verified

# Install a compliance pack (stored at .tj-packages/<name>/pack.json)
tj add gdpr-eu
tj add pdpl-sa
tj check app.tj --compliance .tj-packages/pdpl-sa/pack.json
```

In your app:

```ts
import { toMinor, splitMinor, formatMinor } from "tj:money"
import { slugify } from "tj:slug"
import { parseCsv, toCsv } from "tj:csv"
import { isEmail, isIban } from "tj:validate"
```

Run `tj check app.tj --min-trust verified` in CI to verify every locked package's SHA-256, declared permissions, advisory status and trust mark.

## Available packages

| Package | Kind | Trust | Summary |
|---|---|---|---|
| `money` | `library` | Official | Integer minor-unit currency arithmetic (`toMinor`, `fromMinor`, `splitMinor`, `formatMinor`) |
| `slug` | `library` | Official | Clean URL-safe ASCII slug helpers (`slugify`, `slugifyMax`) |
| `csv` | `library` | Official | RFC 4180 CSV parser and serializer (`parseCsv`, `toCsv`) |
| `duckdb` | `plugin` | Official | Opt-in DuckDB & DuckDB 2.0 Quack analytics/Parquet server plugin (`query`, `queryObjects`, `exec`, `exportParquet`, `tables`) with Python MCP server and HMAC webhook sink |
| `postgres` | `plugin` | Official | Opt-in PostgreSQL relational SQL & `pgvector` RAG server plugin (`query`, `queryObjects`, `exec`, `tables`, `vectorSearch`) with Python MCP server and HMAC webhook sink |
| `vector` | `plugin` | Official | Opt-in vector & hybrid KB search plugin for Qdrant, Pinecone, Chroma v2, and local SQLite dev store (`collections`, `createCollection`, `upsert`, `search`, `get`, `deleteByIds`, `deleteByFilter`, `upsertText`, `searchText`) with pure-stdlib MCP server and HMAC webhook sink |
| `cassandra` | `plugin` | Official | Opt-in Apache Cassandra, ScyllaDB, and DataStax Astra DB plugin (`query`, `queryObjects`, `exec`, `batch`, `keyspaces`, `tables`, `describeTable`, `astraFind`, `astraInsert`, `astraDelete`) with CQL + pure-stdlib Astra Data API MCP server and HMAC webhook sink |
| `graph` | `plugin` | Official | Opt-in graph database plugin for Neo4j Community, Aura Free/Paid, Memgraph, and local JSON dev store (`query`, `write`, `schema`, `upsertNode`, `upsertEdge`, `neighbors`, `shortestPath`, `deleteNode`, `deleteEdge`) with Query API v2, Bolt, and HMAC webhook sink |
| `blob` | `plugin` | Official | Opt-in S3-compatible object storage plugin (`putBase64`, `getBase64`, `head`, `remove`, `list`, `presignGet`, `presignPut`) with pure-stdlib SigV4 MCP server |
| `geo` | `library` | Official | Deterministic geospatial math helpers (`distanceMeters`, `pointInPolygon`) for server and device code |
| `validate` | `library` | Official | Deterministic validators (`isEmail`, `isPhone`, `isUuid`, `isHttpsUrl`, `isIban`) |
| `whiteboard` | `library` | Official | Collaborative drawing board helpers (`PALETTE`, `isHexColor`, `clampWidth`, `strokeKey`, `validateStrokePoints`) for `<Native name="Whiteboard" />` |
| `camera` | `device-plugin` | Official | Opt-in JPEG photo capture (`capture`) across Web, Android, and iOS |
| `files` | `device-plugin` | Official | Opt-in native file picker and save dialog (`pick`, `save`) across Web, Android, and iOS |
| `location` | `device-plugin` | Official | Opt-in one-shot GPS/network geolocation (`currentPosition`) across Web, Android, and iOS |
| `notifications` | `device-plugin` | Official | Opt-in local OS notifications (`requestPermission`, `notify`) across Web, Android, and iOS |
| `webrtc` | `device-plugin` | Official | Opt-in WebRTC voice/video + screen-share helpers and `camera`+`microphone` permissions for `<Native name="VideoCall" />` |
| `gdpr-eu` | `compliance-pack` | Official | Sample EU GDPR compliance pack for `tj check --compliance` and `tj serve --compliance` |
| `pdpl-sa` | `compliance-pack` | Official | Sample Saudi Arabia PDPL compliance pack for `tj check --compliance` and `tj serve --compliance` |

A machine-readable summary index lives at [`catalog.json`](catalog.json).

## Built into tinyjump

These modules ship inside the runtime, so there is nothing to install: import one and use it, such as `import { ask } from "tj:ask"`. Their names cannot be used by packages here. The site lists them from `builtIn` in [`catalog.json`](catalog.json).

| Module | Summary | |
|---|---|---|
| `tj:ask` | Ask a person or agent a question with a time limit, or tell people something | [Docs](https://github.com/mindmakr/tinyjump/blob/main/docs/ask-tell.md) |
| `tj:ask-ui` | Opt-in UI presenter and structured composer for `tj:ask` | [Docs](https://github.com/mindmakr/tinyjump/blob/main/docs/ask-tell.md) |
| `tj:device` | Opt-in host attribute providers (`location`, `qr`) for `tj:ask` and `tj:ask-ui` | [Docs](https://github.com/mindmakr/tinyjump/blob/main/docs/ask-tell.md) |
| `tj:approve` | An AI agent's action waits for a person's yes, then runs with the rights of the person it works for | [Docs](https://github.com/mindmakr/tinyjump/blob/main/docs/plugins.md#approvals) |
| `tj:agent` | AI agents that act under the same access rules as people | [Docs](https://github.com/mindmakr/tinyjump/blob/main/docs/plugins.md#the-agent-loop-as-a-plugin-and-a-library) |
| `tj:ai` | Claude, OpenAI, Gemini or a local model | [Docs](https://github.com/mindmakr/tinyjump/blob/main/docs/plugins.md#the-apps-side) |
| `tj:ui` | Form fields, notices and actions | [Docs](https://github.com/mindmakr/tinyjump/blob/main/docs/language.md#ui) |
| `tj:privacy` | Export or erase everything held about a person | [Docs](https://github.com/mindmakr/tinyjump/blob/main/docs/privacy.md#from-app-code-tjprivacy) |
| `tj:consent` | Record consent and check it before use | [Docs](https://github.com/mindmakr/tinyjump/blob/main/docs/compliance.md#consent) |

## Trust marks

- **Community** — passed automated manifest, license, typosquat, compilation and permission checks. Community PRs may only submit `"trust": "community"`; maintainers promote packages to Verified or Official.
- **Verified** — checked by a reviewer; publisher identity verified; test suite passes cleanly.
- **Official** — maintained by `mindmakr` (`tinyjump` core team).

## Submitting a package

1. Host your `.tj` module or compliance-pack `.json` in a public HTTPS git repository under an OSI-approved license (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `MPL-2.0`, `Unlicense`, `0BSD`, `CC0-1.0`, `Zlib`, `BSL-1.0`).
   - If contributing directly into `packages/<name>/` in this repository, merge the package commit to `main` first (do not squash-merge `packages/*` together with `index/*`, which would rewrite the pinned commit SHA).
2. Add `index/<name>.json` pinned to a full 40-character commit SHA and exact SHA-256 hash, and add its summary entry to `catalog.json`:

```json
{
  "name": "example-pkg",
  "kind": "library",
  "version": "1.0.0",
  "trust": "community",
  "source": "https://github.com/you/tj-example-pkg",
  "entry": "plugin.tj",
  "commit": "<40-char lowercase git sha>",
  "sha256": "<64-char lowercase sha256 of entry file>",
  "license": "MIT",
  "publisher": "your-github-handle",
  "permissions": {
    "network": [],
    "plugins": [],
    "pii": [],
    "device": []
  }
}
```

Valid `kind` values: `library`, `plugin`, `port`, `bridge`, `device-plugin`, `compliance-pack`.
For `"kind": "port"`, include `"port": { "of": "<upstream repo>", "tests": "<passing test summary>" }`.

3. Validate locally before opening a PR:

```sh
tj registry check index/example-pkg.json --index index --source path/to/plugin.tj
```

4. Open a pull request to this repository. The review workflow validates every manifest against its pinned commit and SHA-256 (and re-scans nightly), compiles `.tj` modules, checks for typosquats, enforces community trust-mark rules, and verifies that every `fetch()`, `plugin()` and `@pii(...)` call matches `permissions`.

## Requesting a package

Need a library, an agent port of an existing package, or an API/MCP bridge? Open an issue using the [request forms](requests/README.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE). Keep [NOTICE](NOTICE) in copies and derivative works.
