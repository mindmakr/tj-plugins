#!/usr/bin/env python3
"""Pure unit & regression tests for `tj:blob` (Python 3 stdlib only)."""

from __future__ import annotations

import base64
import datetime as dt
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mcp_server  # noqa: E402


class _FakeResp:
    def __init__(self, body: bytes, headers: dict[str, str]):
        self._buf = io.BytesIO(body)
        self.headers = headers
        self.read_calls: list[int | None] = []

    def read(self, n: int | None = -1) -> bytes:
        self.read_calls.append(n)
        return self._buf.read(n)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, resp: _FakeResp):
        self.resp = resp
        self.requests: list = []

    def open(self, req, timeout=30):
        self.requests.append(req)
        return self.resp


class BlobPluginTests(unittest.TestCase):
    def test_key_and_bucket_validation(self):
        self.assertEqual(mcp_server.validate_blob_key("invoices/2026/a.pdf"), "invoices/2026/a.pdf")
        self.assertEqual(mcp_server.validate_blob_key("", allow_empty=True), "")
        for bad in (
            "",
            "/abs",
            "../escape",
            "a/../b",
            "a/./b",
            "a//b",
            "a\\b",
            "C:/x",
            "a\x00b",
            "docs/a.pdf.tjmeta.json",
            "docs/a.pdf.TJMETA.JSON",
            "docs/.tj-blob-tmp",
            "docs/.TJ-BLOB-tmp",
        ):
            with self.assertRaises(ValueError, msg=bad):
                mcp_server.validate_blob_key(bad)

        with self.assertRaises(ValueError):
            mcp_server.validate_content_type("text/plain; charset=utf-8\x00")
        with self.assertRaises(ValueError):
            mcp_server.validate_endpoint("https://r2.example.com?foo=bar")
        with self.assertRaises(ValueError):
            mcp_server.validate_endpoint("https://r2.example.com#frag")

        self.assertEqual(mcp_server.validate_bucket_name("my-bucket.prod"), "my-bucket.prod")
        for bad_bucket in ("", "bad/bucket", "a..b", "bad?q=1", "x"):
            with self.assertRaises(ValueError, msg=bad_bucket):
                mcp_server.validate_bucket_name(bad_bucket)

    def test_endpoint_and_no_redirect_handler(self):
        self.assertEqual(mcp_server.validate_endpoint("https://r2.example.com").scheme, "https")
        self.assertEqual(mcp_server.validate_endpoint("http://127.0.0.1:9000").scheme, "http")
        with self.assertRaises(ValueError):
            mcp_server.validate_endpoint("http://minio.internal:9000")
        self.assertEqual(
            mcp_server.validate_endpoint("http://minio.internal:9000", allow_insecure=True).scheme,
            "http",
        )
        handler = mcp_server._NoRedirectHandler()
        with self.assertRaises(RuntimeError):
            handler.redirect_request(None, None, 302, "Found", {}, "http://169.254.169.254/")

    def test_sigv4_port_stripping_whitespace_canonicalization_and_presign_put(self):
        fixed_now = dt.datetime(2026, 12, 25, 12, 0, 0, tzinfo=dt.timezone.utc)
        headers = mcp_server.sign_s3_headers(
            method="PUT",
            host="my-bucket.r2.example.com",
            canonical_uri="/orders/eu:1.pdf",
            query_params={},
            payload=b"hello",
            access_key="AKIAEXAMPLE",
            secret_key="SECRETEXAMPLE",
            region="auto",
            content_type="text/plain;   charset=utf-8",
            now=fixed_now,
        )
        self.assertEqual(headers["Content-Type"], "text/plain; charset=utf-8")
        self.assertIn("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date", headers["Authorization"])

        url_get = mcp_server.presign_s3_url(
            scheme="https",
            host="my-bucket.r2.example.com:443",
            canonical_uri="/orders/eu:1.pdf",
            method="GET",
            access_key="AKIAEXAMPLE",
            secret_key="SECRETEXAMPLE",
            region="auto",
            expires_secs=300,
            now=fixed_now,
        )
        self.assertTrue(url_get.startswith("https://my-bucket.r2.example.com/orders/eu%3A1.pdf?"))
        self.assertNotIn(":443", url_get)

        url_put = mcp_server.presign_s3_url(
            scheme="https",
            host="my-bucket.r2.example.com:443",
            canonical_uri="/orders/eu:1.pdf",
            method="PUT",
            access_key="AKIAEXAMPLE",
            secret_key="SECRETEXAMPLE",
            region="auto",
            expires_secs=300,
            content_type="application/pdf",
            now=fixed_now,
        )
        self.assertIn("X-Amz-SignedHeaders=content-type%3Bhost", url_put)

    def test_s3_backend_bounded_read_and_path_style(self):
        env = {
            "BLOB_ENDPOINT": "https://s3.example.com:443/prefix%201",
            "BLOB_BUCKET": "app-blobs",
            "BLOB_ACCESS_KEY_ID": "AKIA",
            "BLOB_SECRET_ACCESS_KEY": "SECRET",
            "BLOB_REGION": "eu-central-1",
            "BLOB_PATH_STYLE": "1",
        }
        # Rejects upfront when Content-Length > max_bytes.
        big_resp = _FakeResp(b"x" * 100, {"Content-Length": "100"})
        backend = mcp_server.S3BlobBackend(env, opener=_FakeOpener(big_resp))
        self.assertEqual(backend.endpoint_host, "s3.example.com")
        self.assertEqual(backend.endpoint_path, "/prefix 1")
        with self.assertRaises(ValueError):
            backend.get("a.bin", max_bytes=16)
        self.assertEqual(big_resp.read_calls, [])

        # Streams at most max_bytes + 1 when Content-Length is absent.
        unbounded_resp = _FakeResp(b"x" * 50, {})
        backend2 = mcp_server.S3BlobBackend(env, opener=_FakeOpener(unbounded_resp))
        with self.assertRaises(ValueError):
            backend2.get("a.bin", max_bytes=16)
        self.assertEqual(unbounded_resp.read_calls, [17])

        # Happy-path GET uses path-style URI without double-encoding endpoint path.
        ok_opener = _FakeOpener(_FakeResp(b"hello", {"Content-Type": "text/plain"}))
        backend3 = mcp_server.S3BlobBackend(env, opener=ok_opener)
        res = backend3.get("docs/hi.txt", max_bytes=16)
        self.assertEqual(base64.b64decode(res["base64"]), b"hello")
        self.assertIn("/prefix%201/app-blobs/docs/hi.txt", ok_opener.requests[0].full_url)

    def test_parse_list_objects_v2_xml(self):
        xml = b"""
        <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
          <IsTruncated>true</IsTruncated>
          <Contents>
            <Key>prod/orders/a.pdf</Key>
            <LastModified>2026-12-25T10:00:00.000Z</LastModified>
            <ETag>"abc123"</ETag>
            <Size>42</Size>
          </Contents>
        </ListBucketResult>
        """
        items, truncated = mcp_server.parse_list_objects_v2_xml(xml, strip_prefix="prod")
        self.assertTrue(truncated)
        self.assertEqual(items[0]["key"], "orders/a.pdf")
        self.assertEqual(items[0]["size"], 42)
        self.assertEqual(items[0]["etag"], "abc123")

    def test_local_backend_round_trip_limits_and_symlink_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            srv = mcp_server.BlobMcpServer(
                env={
                    "BLOB_LOCAL_DIR": tmp,
                    "BLOB_KEY_PREFIX": "tenant-a",
                    "BLOB_MAX_BYTES": "16",
                    "BLOB_PUBLIC_BASE_URL": "https://cdn.example.com",
                }
            )
            payload = base64.b64encode(b"hello world").decode("ascii") + "\n"
            put_res = srv.call_tool("putBase64", {"key": "docs/hi.txt", "base64Data": payload, "contentType": "text/plain"})
            self.assertEqual(put_res["size"], 11)

            get_res = srv.call_tool("getBase64", {"key": "docs/hi.txt"})
            self.assertEqual(base64.b64decode(get_res["base64"]), b"hello world")
            self.assertEqual(get_res["contentType"], "text/plain")
            self.assertEqual(get_res["sha256"], put_res["sha256"])

            # Writing a file larger than max_bytes directly on disk is blocked on getBase64.
            big_path = Path(tmp) / "tenant-a" / "docs" / "huge.bin"
            big_path.write_bytes(b"z" * 40)
            with self.assertRaises(ValueError):
                srv.call_tool("getBase64", {"key": "docs/huge.bin"})
            big_path.unlink()

            # Upfront base64 encoded length cap rejects oversized payloads before decoding.
            oversized_b64 = base64.b64encode(b"q" * 100).decode("ascii")
            with self.assertRaises(ValueError):
                srv.call_tool("putBase64", {"key": "docs/too-big.bin", "base64Data": oversized_b64})

            # Temp files `.tj-blob-*` and ancestor `.TJ-BLOB-*` dirs are hidden from list().
            tmp_file = Path(tmp) / "tenant-a" / "docs" / ".tj-blob-partial"
            tmp_file.write_bytes(b"tmp")
            tmp_dir = Path(tmp) / "tenant-a" / "docs" / ".TJ-BLOB-DIR"
            tmp_dir.mkdir()
            (tmp_dir / "normal.txt").write_bytes(b"hidden")
            listed = srv.call_tool("list", {"prefix": "docs/", "limit": 10})
            self.assertEqual(len(listed["items"]), 1)
            self.assertEqual(listed["items"][0]["key"], "docs/hi.txt")
            tmp_file.unlink()
            (tmp_dir / "normal.txt").unlink()
            tmp_dir.rmdir()

            # Symlink escape check (skip only if OS denies symlink creation).
            with tempfile.TemporaryDirectory() as outside:
                secret_file = Path(outside) / "secret.txt"
                secret_file.write_bytes(b"topsecret")
                link_path = Path(tmp) / "tenant-a" / "docs" / "link.txt"
                try:
                    link_path.symlink_to(secret_file)
                except OSError:
                    self.skipTest("OS does not permit creating symlinks without elevated privileges")
                with self.assertRaises(ValueError):
                    srv.call_tool("getBase64", {"key": "docs/link.txt"})
                self.assertEqual(len(srv.call_tool("list", {"prefix": "docs/", "limit": 10})["items"]), 1)
                link_path.unlink()

            presigned = srv.call_tool("presignGet", {"key": "docs/hi.txt", "expiresSecs": 120})
            self.assertEqual(presigned["method"], "GET")
            self.assertIn("tenant-a/docs/hi.txt", presigned["url"])

            self.assertTrue(srv.call_tool("remove", {"key": "docs/hi.txt"}))
            self.assertEqual(srv.call_tool("list", {"prefix": "", "limit": 10})["items"], [])

            init = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            self.assertEqual(init["result"]["serverInfo"]["name"], "tinyjump-blob")
            err = srv.handle_message(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "getBase64", "arguments": {"key": "../secret"}}}
            )
            self.assertTrue(err["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
