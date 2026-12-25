# tj:blob

Opt-in S3-compatible object storage plugin (AWS S3, Cloudflare R2, MinIO, GCS S3 interop, or jailed local dev directory) for [tinyjump](https://github.com/mindmakr/tinyjump).
It uses **only Python 3 standard library** (zero pip packages) and adds **0 bytes** to `tj-core`, WASM, Android, iOS, and the `tj` CLI binary.

## What's included

- `plugin.tj` — Typed tinyjump server plugin module (`putBase64`, `getBase64`, `head`, `remove`, `list`, `presignGet`, `presignPut`).
- `mcp_server.py` — Pure-stdlib stdio MCP server with AWS SigV4 header & presigned URL signing and a jailed `BLOB_LOCAL_DIR` dev mode.
- `test_blob_companion.py` — Unit tests for key validation, traversal rejection, SigV4 signing, XML parsing, local-dir round-trips, byte caps, and MCP dispatch.

## Install

```sh
tj add blob
```

No `pip install` needed — Python 3 stdlib only.

## Configure `plugins.json` (S3 / R2 / MinIO / GCS)

```json
{
  "blob": {
    "command": ["python3", "path/to/packages/blob/mcp_server.py"],
    "env": [
      "BLOB_ENDPOINT",
      "BLOB_BUCKET",
      "BLOB_REGION",
      "BLOB_ACCESS_KEY_ID",
      "BLOB_SECRET_ACCESS_KEY",
      "BLOB_PATH_STYLE",
      "BLOB_KEY_PREFIX",
      "BLOB_MAX_BYTES",
      "BLOB_ALLOW_INSECURE"
    ],
    "maxCallsPerHour": 1200
  }
}
```

For local development without S3 credentials, pass `"BLOB_LOCAL_DIR": "./.tj-blobs"` (and optional `"BLOB_PUBLIC_BASE_URL"`).

## Security & Size Defaults

- Keys reject empty values, leading `/`, `.` and `..`, `\`, control characters, and lengths > 512.
- Set `BLOB_KEY_PREFIX` (e.g. `"prod/orders"`) to jail all operations inside a bucket prefix.
- Non-loopback `BLOB_ENDPOINT` requires `https://` unless `BLOB_ALLOW_INSECURE=1`.
- `BLOB_MAX_BYTES` defaults to 10 MiB (ceiling 50 MiB). For larger files, issue a short-lived `presignPut` / `presignGet` URL (`1..=3600` seconds) and keep only the object key and SHA-256 hash inside TinyJump objects.
- `presignPut` signs the `Content-Type` header in AWS SigV4: clients uploading via the returned URL must send the exact same `Content-Type` header or S3/R2 will reject the request with `403 SignatureDoesNotMatch`.
- Keep `TJ_MAX_OBJECT_BYTES` small (default 256 KB) by never embedding raw images, PDFs, or audio inside `@server` objects.
