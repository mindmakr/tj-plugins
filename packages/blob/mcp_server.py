#!/usr/bin/env python3
"""Stdio MCP server for the tinyjump `tj:blob` S3-compatible object storage plugin.

Pure Python 3 standard library (zero pip dependencies).
Supports two backends:
1. S3-compatible (`BLOB_ENDPOINT`, `BLOB_BUCKET`, `BLOB_ACCESS_KEY_ID`,
   `BLOB_SECRET_ACCESS_KEY`, optional `BLOB_REGION` default `"auto"`,
   optional `BLOB_PATH_STYLE=1`) using AWS SigV4 signing with redirects disabled
   and bounded streaming reads.
2. Local dev directory (`BLOB_LOCAL_DIR`) jailed to a single root directory with
   symlink rejection and atomic temp-file writes.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Mapping

DEFAULT_MAX_BYTES = 10 * 1024 * 1024
MAX_BYTES_CEILING = 50 * 1024 * 1024
MAX_KEY_LEN = 512
MIN_EXPIRES = 1
MAX_EXPIRES = 3600
MAX_LIST_LIMIT = 1000
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
SAFE_CONTENT_TYPE_RE = re.compile(r"^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+(\s*;.*)?$")
SAFE_BUCKET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,62}$")
META_SUFFIX = ".tjmeta.json"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses all HTTP 3xx redirects so credentials and requests cannot leak or downgrade."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise RuntimeError(f"HTTP redirect ({code}) refused for blob request")


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _canonical_header_value(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip())


def _strip_default_port(scheme: str, netloc: str) -> str:
    if scheme == "https" and netloc.endswith(":443"):
        return netloc[:-4]
    if scheme == "http" and netloc.endswith(":80"):
        return netloc[:-3]
    return netloc


def validate_bucket_name(bucket: str) -> str:
    cleaned = bucket.strip()
    if not cleaned or not SAFE_BUCKET_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"invalid BLOB_BUCKET name: {bucket!r}")
    return cleaned


def validate_blob_key(key: Any, *, allow_empty: bool = False) -> str:
    if not isinstance(key, str):
        raise ValueError("key must be a string")
    if "\x00" in key or any(ord(ch) < 32 or ord(ch) == 127 for ch in key):
        raise ValueError("key must not contain control characters")
    if "\\" in key:
        raise ValueError("key must use forward slashes")
    if key.startswith("/") or re.match(r"^[A-Za-z]:", key):
        raise ValueError("key must not be an absolute path")
    if len(key) > MAX_KEY_LEN:
        raise ValueError(f"key must be at most {MAX_KEY_LEN} characters")
    if not key:
        if allow_empty:
            return ""
        raise ValueError("key must not be empty")
    if key.lower().endswith(META_SUFFIX):
        raise ValueError(f"key must not end with reserved suffix {META_SUFFIX!r}")
    parts = key.split("/")
    if any(p in ("..", ".") or p == "" or p.lower().startswith(".tj-blob-") for p in parts):
        raise ValueError("key must not contain empty, '.', '..', or reserved '.tj-blob-' path segments")
    return key


def normalize_list_prefix(prefix: Any) -> tuple[str, bool]:
    if not isinstance(prefix, str):
        raise ValueError("prefix must be a string")
    if prefix.endswith("/") and len(prefix) > 1:
        return validate_blob_key(prefix[:-1], allow_empty=True), True
    return validate_blob_key(prefix, allow_empty=True), False


def apply_prefix(prefix: str, key: str, *, allow_empty: bool = False) -> str:
    clean_key = validate_blob_key(key, allow_empty=allow_empty)
    clean_prefix = prefix.strip().strip("/")
    if not clean_prefix:
        return clean_key
    validate_blob_key(clean_prefix)
    if not clean_key:
        return clean_prefix + "/"
    return f"{clean_prefix}/{clean_key}"


def validate_content_type(ct: Any) -> str:
    if ct is None or ct == "":
        return "application/octet-stream"
    if (
        not isinstance(ct, str)
        or any(ord(c) < 32 or ord(c) == 127 for c in ct)
        or not SAFE_CONTENT_TYPE_RE.match(ct.strip())
    ):
        raise ValueError(f"invalid contentType: {ct!r}")
    return _canonical_header_value(ct)


def validate_expires(raw: Any) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError("expiresSecs must be an integer")
    if not (MIN_EXPIRES <= raw <= MAX_EXPIRES):
        raise ValueError(f"expiresSecs must be between {MIN_EXPIRES} and {MAX_EXPIRES}")
    return raw


def validate_limit(raw: Any) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError("limit must be an integer")
    if not (1 <= raw <= MAX_LIST_LIMIT):
        raise ValueError(f"limit must be between 1 and {MAX_LIST_LIMIT}")
    return raw


def parse_max_bytes(raw: str | None) -> int:
    if not raw or not raw.strip():
        return DEFAULT_MAX_BYTES
    n = int(raw.strip())
    return max(1, min(n, MAX_BYTES_CEILING))


def validate_endpoint(url: str, allow_insecure: bool = False) -> urllib.parse.ParseResult:
    cleaned = url.strip().rstrip("/")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise ValueError("BLOB_ENDPOINT must not contain whitespace or control characters")
    if "?" in cleaned or "#" in cleaned:
        raise ValueError("BLOB_ENDPOINT must not contain query strings or fragments")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("https", "http"):
        raise ValueError("BLOB_ENDPOINT must start with https:// (or http:// for loopback)")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("BLOB_ENDPOINT must include a hostname")
    if parsed.username or parsed.password:
        raise ValueError("BLOB_ENDPOINT must not embed credentials")
    if parsed.scheme == "http" and host not in LOOPBACK_HOSTS and not allow_insecure:
        raise ValueError("non-loopback BLOB_ENDPOINT requires https:// (or set BLOB_ALLOW_INSECURE=1)")
    return parsed


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret_key: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode("utf-8"), hashlib.sha256).digest()
    return hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()


def _s3_encode_path(path: str) -> str:
    return urllib.parse.quote(path, safe="/-_.~")


def _canonical_query(params: Mapping[str, str]) -> str:
    items = sorted(params.items(), key=lambda kv: (kv[0], kv[1]))
    return "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in items
    )


def sign_s3_headers(
    *,
    method: str,
    host: str,
    canonical_uri: str,
    query_params: Mapping[str, str],
    payload: bytes,
    access_key: str,
    secret_key: str,
    region: str,
    content_type: str | None = None,
    now: dt.datetime | None = None,
) -> dict[str, str]:
    ts = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload).hexdigest()

    headers_to_sign = {
        "host": _canonical_header_value(host),
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    norm_ct: str | None = None
    if content_type is not None:
        norm_ct = _canonical_header_value(content_type)
        headers_to_sign["content-type"] = norm_ct

    sorted_keys = sorted(headers_to_sign.keys())
    canonical_headers = "".join(f"{k}:{headers_to_sign[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    canonical_request = "\n".join(
        [
            method.upper(),
            _s3_encode_path(canonical_uri),
            _canonical_query(query_params),
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    signing_key = _signing_key(secret_key, date_stamp, region)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out = {
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }
    if norm_ct is not None:
        out["Content-Type"] = norm_ct
    return out


def presign_s3_url(
    *,
    scheme: str,
    host: str,
    canonical_uri: str,
    method: str,
    access_key: str,
    secret_key: str,
    region: str,
    expires_secs: int,
    content_type: str | None = None,
    now: dt.datetime | None = None,
) -> str:
    ts = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    clean_host = _strip_default_port(scheme, _canonical_header_value(host))

    signed_headers_dict = {"host": clean_host}
    if content_type is not None and method.upper() == "PUT":
        signed_headers_dict["content-type"] = _canonical_header_value(content_type)
    sorted_keys = sorted(signed_headers_dict.keys())
    signed_headers = ";".join(sorted_keys)
    canonical_headers = "".join(f"{k}:{signed_headers_dict[k]}\n" for k in sorted_keys)

    q_params = {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": f"{access_key}/{credential_scope}",
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": str(expires_secs),
        "X-Amz-SignedHeaders": signed_headers,
    }
    canonical_request = "\n".join(
        [
            method.upper(),
            _s3_encode_path(canonical_uri),
            _canonical_query(q_params),
            canonical_headers,
            signed_headers,
            "UNSIGNED-PAYLOAD",
        ]
    )
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    signing_key = _signing_key(secret_key, date_stamp, region)
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    final_query = _canonical_query(q_params) + f"&X-Amz-Signature={signature}"
    return f"{scheme}://{clean_host}{_s3_encode_path(canonical_uri)}?{final_query}"


def parse_list_objects_v2_xml(xml_bytes: bytes, strip_prefix: str = "") -> tuple[list[dict[str, Any]], bool]:
    root = ET.fromstring(xml_bytes)

    def _tag_local(tag: str) -> str:
        return tag.split("}", 1)[-1] if "}" in tag else tag

    items: list[dict[str, Any]] = []
    truncated = False
    clean_strip = strip_prefix.strip("/")
    prefix_with_slash = clean_strip + "/" if clean_strip else ""

    for child in root:
        name = _tag_local(child.tag)
        if name == "IsTruncated" and (child.text or "").strip().lower() == "true":
            truncated = True
        elif name == "Contents":
            fields = {_tag_local(sub.tag): (sub.text or "") for sub in child}
            raw_key = fields.get("Key", "")
            if prefix_with_slash and raw_key.startswith(prefix_with_slash):
                raw_key = raw_key[len(prefix_with_slash) :]
            items.append(
                {
                    "key": raw_key,
                    "size": int(fields.get("Size", "0") or "0"),
                    "contentType": "application/octet-stream",
                    "etag": fields.get("ETag", "").strip('"'),
                    "lastModified": fields.get("LastModified", ""),
                }
            )
    return items, truncated


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tj-blob-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class LocalBlobBackend:
    """Filesystem backend jailed under `BLOB_LOCAL_DIR` for local development and tests."""

    def __init__(
        self,
        root_dir: str,
        prefix: str = "",
        public_base_url: str | None = None,
        allow_insecure: bool = False,
    ) -> None:
        self.root = Path(root_dir).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.prefix = prefix
        if public_base_url:
            parsed = validate_endpoint(public_base_url, allow_insecure=allow_insecure)
            self.public_base_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
        else:
            self.public_base_url = None

    def _resolve(self, full_key: str) -> Path:
        raw_target = self.root / full_key
        if raw_target.is_symlink():
            raise ValueError("symlinks are not permitted in BLOB_LOCAL_DIR")
        # Reject symlink parents along the relative path too.
        cur = self.root
        for part in Path(full_key).parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError("symlinks are not permitted in BLOB_LOCAL_DIR")
        target = raw_target.resolve()
        try:
            target.relative_to(self.root)
        except ValueError as exc:
            raise ValueError("blob key escapes BLOB_LOCAL_DIR") from exc
        if target == self.root:
            raise ValueError("blob key must name a file")
        return target

    def _meta_path(self, data_path: Path) -> Path:
        return data_path.with_name(data_path.name + META_SUFFIX)

    def put(self, key: str, data: bytes, content_type: str) -> dict[str, Any]:
        full_key = apply_prefix(self.prefix, key)
        path = self._resolve(full_key)
        sha = hashlib.sha256(data).hexdigest()
        etag = hashlib.md5(data, usedforsecurity=False).hexdigest()
        now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
        _atomic_write_bytes(path, data)
        meta_bytes = json.dumps({"contentType": content_type, "etag": etag, "lastModified": now_iso}).encode("utf-8")
        _atomic_write_bytes(self._meta_path(path), meta_bytes)
        return {"key": key, "size": len(data), "etag": etag, "sha256": sha}

    def get(self, key: str, max_bytes: int) -> dict[str, Any]:
        full_key = apply_prefix(self.prefix, key)
        path = self._resolve(full_key)
        if not path.is_file():
            raise FileNotFoundError(f"blob not found: {key}")
        if path.stat().st_size > max_bytes:
            raise ValueError(f"blob exceeds BLOB_MAX_BYTES ({path.stat().st_size} > {max_bytes})")
        with path.open("rb") as f:
            data = f.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"blob exceeds BLOB_MAX_BYTES ({len(data)} > {max_bytes})")
        meta = self._read_meta(path)
        return {
            "key": key,
            "contentType": meta["contentType"],
            "size": len(data),
            "base64": base64.b64encode(data).decode("ascii"),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def head(self, key: str) -> dict[str, Any]:
        full_key = apply_prefix(self.prefix, key)
        path = self._resolve(full_key)
        if not path.is_file():
            raise FileNotFoundError(f"blob not found: {key}")
        meta = self._read_meta(path)
        return {
            "key": key,
            "size": path.stat().st_size,
            "contentType": meta["contentType"],
            "etag": meta["etag"],
            "lastModified": meta["lastModified"],
        }

    def remove(self, key: str) -> bool:
        full_key = apply_prefix(self.prefix, key)
        path = self._resolve(full_key)
        if path.is_file():
            path.unlink()
        meta_path = self._meta_path(path)
        if meta_path.is_file() and not meta_path.is_symlink():
            meta_path.unlink()
        return True

    def list(self, prefix: str, limit: int) -> dict[str, Any]:
        clean_prefix, trailing = normalize_list_prefix(prefix)
        full_prefix = apply_prefix(self.prefix, clean_prefix, allow_empty=True)
        if clean_prefix and trailing:
            full_prefix += "/"
        strip_p = self.prefix.strip().strip("/")
        strip_with_slash = strip_p + "/" if strip_p else ""

        items: list[dict[str, Any]] = []
        truncated = False
        for p in sorted(self.root.rglob("*")):
            rel_path = p.relative_to(self.root)
            if p.is_symlink() or not p.is_file() or p.name.lower().endswith(META_SUFFIX) or any(part.lower().startswith(".tj-blob-") for part in rel_path.parts):
                continue
            try:
                resolved = p.resolve()
                resolved.relative_to(self.root)
            except ValueError:
                continue
            rel = rel_path.as_posix()
            if full_prefix and not rel.startswith(full_prefix):
                continue
            if len(items) >= limit:
                truncated = True
                break
            display_key = rel[len(strip_with_slash) :] if strip_with_slash and rel.startswith(strip_with_slash) else rel
            meta = self._read_meta(p)
            items.append(
                {
                    "key": display_key,
                    "size": p.stat().st_size,
                    "contentType": meta["contentType"],
                    "etag": meta["etag"],
                    "lastModified": meta["lastModified"],
                }
            )
        return {"items": items, "truncated": truncated}

    def presign(self, method: str, key: str, content_type: str | None, expires_secs: int) -> dict[str, Any]:
        if not self.public_base_url:
            raise ValueError("presign is unavailable in BLOB_LOCAL_DIR mode without BLOB_PUBLIC_BASE_URL")
        full_key = apply_prefix(self.prefix, key)
        return {
            "url": f"{self.public_base_url}/{_s3_encode_path(full_key)}?expiresIn={expires_secs}",
            "method": method.upper(),
            "expiresIn": expires_secs,
        }

    def _read_meta(self, path: Path) -> dict[str, str]:
        meta_path = self._meta_path(path)
        if meta_path.is_file() and not meta_path.is_symlink():
            try:
                raw = json.loads(meta_path.read_text(encoding="utf-8"))
                return {
                    "contentType": str(raw.get("contentType", "application/octet-stream")),
                    "etag": str(raw.get("etag", "")),
                    "lastModified": str(raw.get("lastModified", "")),
                }
            except json.JSONDecodeError:
                pass
        stat = path.stat()
        return {
            "contentType": "application/octet-stream",
            "etag": "",
            "lastModified": dt.datetime.fromtimestamp(stat.st_mtime, dt.timezone.utc).isoformat(),
        }


class S3BlobBackend:
    """Zero-dependency S3-compatible backend (AWS S3, Cloudflare R2, MinIO, GCS S3 interop)."""

    def __init__(self, env: Mapping[str, str], opener: Any = _NO_REDIRECT_OPENER) -> None:
        allow_insecure = env.get("BLOB_ALLOW_INSECURE", "") == "1"
        parsed = validate_endpoint(env.get("BLOB_ENDPOINT", ""), allow_insecure=allow_insecure)
        self.scheme = parsed.scheme
        self.endpoint_host = _strip_default_port(parsed.scheme, parsed.netloc)
        self.endpoint_path = urllib.parse.unquote(parsed.path).rstrip("/")
        self.bucket = validate_bucket_name(env.get("BLOB_BUCKET", ""))
        self.access_key = env.get("BLOB_ACCESS_KEY_ID", "").strip()
        self.secret_key = env.get("BLOB_SECRET_ACCESS_KEY", "").strip()
        if not self.access_key or not self.secret_key:
            raise ValueError("BLOB_ACCESS_KEY_ID and BLOB_SECRET_ACCESS_KEY are required")
        self.region = env.get("BLOB_REGION", "auto").strip() or "auto"
        self.path_style = env.get("BLOB_PATH_STYLE", "") == "1"
        self.prefix = env.get("BLOB_KEY_PREFIX", "")
        self._opener = opener

    def _target(self, key: str | None = None) -> tuple[str, str]:
        if self.path_style:
            host = self.endpoint_host
            base = f"{self.endpoint_path}/{self.bucket}"
        else:
            host = f"{self.bucket}.{self.endpoint_host}"
            base = self.endpoint_path
        uri = f"{base}/{key}" if key else (base or "/")
        return host, uri

    def _request(
        self,
        method: str,
        key: str | None,
        *,
        query: Mapping[str, str] | None = None,
        payload: bytes = b"",
        content_type: str | None = None,
        max_response_bytes: int = DEFAULT_MAX_BYTES,
    ) -> tuple[bytes, Mapping[str, str]]:
        q = {} if query is None else dict(query)
        host, uri = self._target(key)
        headers = sign_s3_headers(
            method=method,
            host=host,
            canonical_uri=uri,
            query_params=q,
            payload=payload,
            access_key=self.access_key,
            secret_key=self.secret_key,
            region=self.region,
            content_type=content_type,
        )
        qs = f"?{_canonical_query(q)}" if q else ""
        url = f"{self.scheme}://{host}{_s3_encode_path(uri)}{qs}"
        req = urllib.request.Request(
            url,
            data=payload if method in ("PUT", "POST") else None,
            headers=headers,
            method=method,
        )
        try:
            with self._opener.open(req, timeout=30) as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                if method == "HEAD":
                    return b"", resp_headers
                cl_raw = resp_headers.get("content-length")
                if cl_raw is not None:
                    try:
                        if int(cl_raw) > max_response_bytes:
                            raise ValueError(f"blob exceeds BLOB_MAX_BYTES ({int(cl_raw)} > {max_response_bytes})")
                    except ValueError as ve:
                        if "BLOB_MAX_BYTES" in str(ve):
                            raise
                data = resp.read(max_response_bytes + 1)
                if len(data) > max_response_bytes:
                    raise ValueError(f"blob exceeds BLOB_MAX_BYTES ({len(data)} > {max_response_bytes})")
                return data, resp_headers
        except urllib.error.HTTPError as exc:
            detail = exc.read(512).decode("utf-8", errors="replace")[:300]
            raise RuntimeError(f"S3 {method} failed (HTTP {exc.code}): {detail}") from exc

    def put(self, key: str, data: bytes, content_type: str) -> dict[str, Any]:
        full_key = apply_prefix(self.prefix, key)
        _, headers = self._request("PUT", full_key, payload=data, content_type=content_type, max_response_bytes=65536)
        etag = headers.get("etag", "").strip('"')
        return {"key": key, "size": len(data), "etag": etag, "sha256": hashlib.sha256(data).hexdigest()}

    def get(self, key: str, max_bytes: int) -> dict[str, Any]:
        full_key = apply_prefix(self.prefix, key)
        data, headers = self._request("GET", full_key, max_response_bytes=max_bytes)
        return {
            "key": key,
            "contentType": headers.get("content-type", "application/octet-stream"),
            "size": len(data),
            "base64": base64.b64encode(data).decode("ascii"),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def head(self, key: str) -> dict[str, Any]:
        full_key = apply_prefix(self.prefix, key)
        _, headers = self._request("HEAD", full_key, max_response_bytes=0)
        size = int(headers.get("content-length", "0") or "0")
        return {
            "key": key,
            "size": size,
            "contentType": headers.get("content-type", "application/octet-stream"),
            "etag": headers.get("etag", "").strip('"'),
            "lastModified": headers.get("last-modified", ""),
        }

    def remove(self, key: str) -> bool:
        full_key = apply_prefix(self.prefix, key)
        self._request("DELETE", full_key, max_response_bytes=65536)
        return True

    def list(self, prefix: str, limit: int) -> dict[str, Any]:
        clean_prefix, trailing = normalize_list_prefix(prefix)
        full_prefix = apply_prefix(self.prefix, clean_prefix, allow_empty=True)
        if clean_prefix and trailing:
            full_prefix += "/"
        query = {"list-type": "2", "max-keys": str(limit)}
        if full_prefix:
            query["prefix"] = full_prefix
        xml_bytes, _ = self._request("GET", None, query=query, max_response_bytes=4 * 1024 * 1024)
        items, truncated = parse_list_objects_v2_xml(xml_bytes, strip_prefix=self.prefix)
        return {"items": items, "truncated": truncated}

    def presign(self, method: str, key: str, content_type: str | None, expires_secs: int) -> dict[str, Any]:
        full_key = apply_prefix(self.prefix, key)
        host, uri = self._target(full_key)
        url = presign_s3_url(
            scheme=self.scheme,
            host=host,
            canonical_uri=uri,
            method=method,
            access_key=self.access_key,
            secret_key=self.secret_key,
            region=self.region,
            expires_secs=expires_secs,
            content_type=content_type,
        )
        return {"url": url, "method": method.upper(), "expiresIn": expires_secs}


def build_backend(env: Mapping[str, str]) -> Any:
    if env.get("BLOB_ENDPOINT", "").strip():
        return S3BlobBackend(env)
    local_dir = env.get("BLOB_LOCAL_DIR", "").strip()
    if local_dir:
        return LocalBlobBackend(
            local_dir,
            prefix=env.get("BLOB_KEY_PREFIX", ""),
            public_base_url=env.get("BLOB_PUBLIC_BASE_URL"),
            allow_insecure=env.get("BLOB_ALLOW_INSECURE", "") == "1",
        )
    raise ValueError("configure either BLOB_ENDPOINT (+ bucket/credentials) or BLOB_LOCAL_DIR")


def tool_definitions() -> list[dict[str, Any]]:
    return [
        {
            "name": "putBase64",
            "description": "Upload base64-encoded bytes to a blob key.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": {"type": "string"},
                    "base64Data": {"type": "string"},
                    "contentType": {"type": "string"},
                },
                "required": ["key", "base64Data"],
            },
        },
        {
            "name": "getBase64",
            "description": "Download a blob key as base64 bytes.",
            "inputSchema": {
                "type": "object",
                "properties": {"key": {"type": "string"}},
                "required": ["key"],
            },
        },
        {
            "name": "head",
            "description": "Fetch metadata for a blob key.",
            "inputSchema": {
                "type": "object",
                "properties": {"key": {"type": "string"}},
                "required": ["key"],
            },
        },
        {
            "name": "remove",
            "description": "Delete a blob key.",
            "inputSchema": {
                "type": "object",
                "properties": {"key": {"type": "string"}},
                "required": ["key"],
            },
        },
        {
            "name": "list",
            "description": "List blobs matching a prefix.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prefix": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
        },
        {
            "name": "presignGet",
            "description": "Generate a short-lived presigned GET URL.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": {"type": "string"},
                    "expiresSecs": {"type": "integer"},
                },
                "required": ["key"],
            },
        },
        {
            "name": "presignPut",
            "description": "Generate a short-lived presigned PUT URL (uploader must send matching Content-Type header).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "key": {"type": "string"},
                    "contentType": {"type": "string"},
                    "expiresSecs": {"type": "integer"},
                },
                "required": ["key"],
            },
        },
    ]


class BlobMcpServer:
    """MCP JSON-RPC 2.0 request handler for S3-compatible / local-dir blob storage."""

    def __init__(self, env: Mapping[str, str] | None = None, backend: Any = None) -> None:
        self.env = dict(os.environ if env is None else env)
        self.max_bytes = parse_max_bytes(self.env.get("BLOB_MAX_BYTES"))
        self._backend = backend

    def _store(self) -> Any:
        if self._backend is None:
            self._backend = build_backend(self.env)
        return self._backend

    def call_tool(self, name: str, arguments: Mapping[str, Any] | None) -> Any:
        args = {} if arguments is None else dict(arguments)
        if name == "putBase64":
            key = validate_blob_key(args.get("key", ""))
            raw_b64 = args.get("base64Data", "")
            if not isinstance(raw_b64, str):
                raise ValueError("base64Data must be a string")
            max_encoded = ((self.max_bytes + 2) // 3) * 4 + 4
            clean_b64 = raw_b64.strip()
            if len(clean_b64) > max_encoded:
                raise ValueError(f"base64Data exceeds BLOB_MAX_BYTES ({self.max_bytes} decoded bytes)")
            try:
                data = base64.b64decode(clean_b64, validate=True)
            except Exception as exc:  # noqa: BLE001
                raise ValueError(f"invalid base64Data: {exc}") from exc
            if len(data) > self.max_bytes:
                raise ValueError(f"blob exceeds BLOB_MAX_BYTES ({len(data)} > {self.max_bytes})")
            ct = validate_content_type(args.get("contentType"))
            return self._store().put(key, data, ct)

        if name == "getBase64":
            key = validate_blob_key(args.get("key", ""))
            return self._store().get(key, self.max_bytes)

        if name == "head":
            key = validate_blob_key(args.get("key", ""))
            return self._store().head(key)

        if name == "remove":
            key = validate_blob_key(args.get("key", ""))
            return bool(self._store().remove(key))

        if name == "list":
            prefix = args.get("prefix", "")
            limit = validate_limit(args.get("limit", 100))
            return self._store().list(prefix, limit)

        if name == "presignGet":
            key = validate_blob_key(args.get("key", ""))
            expires = validate_expires(args.get("expiresSecs", 300))
            return self._store().presign("GET", key, None, expires)

        if name == "presignPut":
            key = validate_blob_key(args.get("key", ""))
            ct = validate_content_type(args.get("contentType"))
            expires = validate_expires(args.get("expiresSecs", 300))
            return self._store().presign("PUT", key, ct, expires)

        raise ValueError(f"the blob plugin has no tool {name!r}")

    def handle_message(self, msg: Mapping[str, Any]) -> dict[str, Any] | None:
        if "id" not in msg or msg["id"] is None:
            return None
        req_id = msg["id"]
        method = msg.get("method", "")
        params = msg.get("params") or {}

        if method == "initialize":
            proto = params.get("protocolVersion") or "2025-06-18"
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "tinyjump-blob", "version": "1.0.4"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tool_definitions()}}

        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments")
            try:
                value = self.call_tool(tool_name, tool_args)
            except Exception as exc:  # noqa: BLE001
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": str(exc)}],
                        "isError": True,
                    },
                }
            text = json.dumps(value, separators=(",", ":"))
            result: dict[str, Any] = {"content": [{"type": "text", "text": text}]}
            if isinstance(value, dict):
                result["structuredContent"] = value
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"method not found: {method}"},
        }


def main() -> int:
    server = BlobMcpServer()
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        response = server.handle_message(msg)
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
