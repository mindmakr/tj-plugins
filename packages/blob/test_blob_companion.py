#!/usr/bin/env python3
"""Pure unit tests for `tj:blob` (Python 3 stdlib only)."""

from __future__ import annotations

import base64
import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mcp_server  # noqa: E402


class BlobPluginTests(unittest.TestCase):
    def test_key_validation_blocks_traversal(self):
        self.assertEqual(mcp_server.validate_blob_key("invoices/2026/a.pdf"), "invoices/2026/a.pdf")
        self.assertEqual(mcp_server.validate_blob_key("", allow_empty=True), "")
        for bad in ("", "/abs", "../escape", "a/../b", "a/./b", "a//b", "a\\b", "C:/x", "a\x00b"):
            with self.assertRaises(ValueError):
                mcp_server.validate_blob_key(bad)

    def test_endpoint_requires_https_for_non_loopback(self):
        self.assertEqual(mcp_server.validate_endpoint("https://r2.example.com").scheme, "https")
        self.assertEqual(mcp_server.validate_endpoint("http://127.0.0.1:9000").scheme, "http")
        with self.assertRaises(ValueError):
            mcp_server.validate_endpoint("http://minio.internal:9000")
        self.assertEqual(
            mcp_server.validate_endpoint("http://minio.internal:9000", allow_insecure=True).scheme,
            "http",
        )

    def test_sigv4_headers_and_presigned_url(self):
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
            content_type="application/pdf",
            now=fixed_now,
        )
        self.assertIn("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261225/auto/s3/aws4_request", headers["Authorization"])
        self.assertIn("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date", headers["Authorization"])
        self.assertEqual(headers["x-amz-date"], "20261225T120000Z")

        url = mcp_server.presign_s3_url(
            scheme="https",
            host="my-bucket.r2.example.com",
            canonical_uri="/orders/eu:1.pdf",
            method="GET",
            access_key="AKIAEXAMPLE",
            secret_key="SECRETEXAMPLE",
            region="auto",
            expires_secs=300,
            now=fixed_now,
        )
        self.assertTrue(url.startswith("https://my-bucket.r2.example.com/orders/eu%3A1.pdf?"))
        self.assertIn("X-Amz-Algorithm=AWS4-HMAC-SHA256", url)
        self.assertIn("X-Amz-Expires=300", url)
        self.assertIn("X-Amz-Signature=", url)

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

    def test_local_backend_round_trip_and_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            srv = mcp_server.BlobMcpServer(
                env={
                    "BLOB_LOCAL_DIR": tmp,
                    "BLOB_KEY_PREFIX": "tenant-a",
                    "BLOB_MAX_BYTES": "16",
                    "BLOB_PUBLIC_BASE_URL": "https://cdn.example.com",
                }
            )
            payload = base64.b64encode(b"hello world").decode("ascii")
            put_res = srv.call_tool("putBase64", {"key": "docs/hi.txt", "base64Data": payload, "contentType": "text/plain"})
            self.assertEqual(put_res["size"], 11)

            get_res = srv.call_tool("getBase64", {"key": "docs/hi.txt"})
            self.assertEqual(base64.b64decode(get_res["base64"]), b"hello world")
            self.assertEqual(get_res["contentType"], "text/plain")
            self.assertEqual(get_res["sha256"], put_res["sha256"])

            head_res = srv.call_tool("head", {"key": "docs/hi.txt"})
            self.assertEqual(head_res["size"], 11)

            listed = srv.call_tool("list", {"prefix": "docs/", "limit": 10})
            self.assertEqual(len(listed["items"]), 1)
            self.assertEqual(listed["items"][0]["key"], "docs/hi.txt")

            presigned = srv.call_tool("presignGet", {"key": "docs/hi.txt", "expiresSecs": 120})
            self.assertEqual(presigned["method"], "GET")
            self.assertIn("tenant-a/docs/hi.txt", presigned["url"])

            too_big = base64.b64encode(b"x" * 17).decode("ascii")
            with self.assertRaises(ValueError):
                srv.call_tool("putBase64", {"key": "docs/big.bin", "base64Data": too_big})

            self.assertTrue(srv.call_tool("remove", {"key": "docs/hi.txt"}))
            self.assertEqual(srv.call_tool("list", {"prefix": "", "limit": 10})["items"], [])

            init = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            self.assertEqual(init["result"]["serverInfo"]["name"], "tinyjump-blob")
            listed_tools = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            names = [t["name"] for t in listed_tools["result"]["tools"]]
            self.assertEqual(names, ["putBase64", "getBase64", "head", "remove", "list", "presignGet", "presignPut"])
            err = srv.handle_message(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "getBase64", "arguments": {"key": "../secret"}}}
            )
            self.assertTrue(err["result"]["isError"])
            self.assertIn("..", json.loads(json.dumps(err["result"]["content"][0]["text"])))


if __name__ == "__main__":
    unittest.main()
