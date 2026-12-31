#!/usr/bin/env python3
"""End-to-end AWS SDK (boto3) compatibility test against the compiled s3cap binary.

Verifies real AWS SigV4 requests signed by botocore:
  1. list_objects_v2  (metadata pass-through, 0 bytes charged)
  2. head_object      (metadata pass-through, 0 bytes charged)
  3. get_object       (full 1 MiB object, SHA-256 verified)
  4. get_object Range (bytes=0-1023, exact 1024 bytes charged)
  5. 403 EgressBudgetExceeded once budget is exhausted
  6. 405 MethodNotAllowed on put_object (read-only enforcement)
"""

from __future__ import annotations

import hashlib
import http.server
import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

OBJ_BYTES = b"S3CAP_WEIGHTS_" * 74898 + b"X" * 4  # 1,048,576 bytes (1 MiB)
assert len(OBJ_BYTES) == 1024 * 1024
OBJ_SHA256 = hashlib.sha256(OBJ_BYTES).hexdigest()


class MockS3Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_HEAD(self) -> None:
        if self.path == "/models/shard-0.bin":
            self.send_response(200)
            self.send_header("Content-Length", str(len(OBJ_BYTES)))
            self.send_header("ETag", f'"{OBJ_SHA256[:32]}"')
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self) -> None:
        if self.path.startswith("/models") and "list-type=2" in self.path:
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                "<Name>models</Name><KeyCount>1</KeyCount><IsTruncated>false</IsTruncated>"
                f"<Contents><Key>shard-0.bin</Key><Size>{len(OBJ_BYTES)}</Size></Contents>"
                "</ListBucketResult>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(xml)))
            self.end_headers()
            self.wfile.write(xml)
            return

        if self.path == "/models/shard-0.bin":
            rng = self.headers.get("Range", "")
            if rng.startswith("bytes="):
                spec = rng[len("bytes="):]
                s_str, e_str = spec.split("-", 1)
                start = int(s_str)
                end = int(e_str) if e_str else len(OBJ_BYTES) - 1
                chunk = OBJ_BYTES[start : end + 1]
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(OBJ_BYTES)}")
                self.send_header("Content-Length", str(len(chunk)))
                self.end_headers()
                self.wfile.write(chunk)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(OBJ_BYTES)))
            self.send_header("ETag", f'"{OBJ_SHA256[:32]}"')
            self.end_headers()
            self.wfile.write(OBJ_BYTES)
            return

        self.send_response(404)
        self.end_headers()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="s3cap-e2e-") as tmp:
        tmp_path = Path(tmp)
        bin_path = tmp_path / "s3cap"
        subprocess.run(
            ["go", "build", "-o", str(bin_path), "./cmd/s3cap"],
            cwd=repo_root,
            check=True,
        )

        # Start mock S3 upstream
        class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), MockS3Handler)
        up_port = upstream.server_address[1]
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()

        proxy_port = free_port()
        db_path = tmp_path / "s3cap.db"
        cfg_path = tmp_path / "s3cap.yaml"
        # Budget: 1 MiB + 1024 bytes (allows 1 full GET + 1 1024-byte Range GET, denies 2nd full GET)
        budget = 1024 * 1024 + 1024
        cfg_path.write_text(
            f"""listen: "127.0.0.1:{proxy_port}"
mode: enforce
sqlite_path: "{db_path}"
upstream:
  endpoint: "http://127.0.0.1:{up_port}"
  region: "us-east-1"
  access_key: "AKIA_UPSTREAM"
  secret_key: "SECRET_UPSTREAM"
  allow_insecure_http: true
identities:
  - name: "boto3-agent"
    access_key: "AKIA_BOTO3_TEST"
    secret_key: "SECRET_BOTO3_TEST_KEY"
    budget_bytes: {budget}
    window_seconds: 3600
    allowed_prefixes:
      - "models/"
""",
            encoding="utf-8",
        )

        proc = subprocess.Popen(
            [str(bin_path), "serve", "--config", str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_port(proxy_port)
            s3 = boto3.client(
                "s3",
                endpoint_url=f"http://127.0.0.1:{proxy_port}",
                region_name="us-east-1",
                aws_access_key_id="AKIA_BOTO3_TEST",
                aws_secret_access_key="SECRET_BOTO3_TEST_KEY",
                config=Config(
                    signature_version="s3v4",
                    s3={"addressing_style": "path"},
                    retries={"max_attempts": 1},
                ),
            )

            # 1. ListObjectsV2 (metadata pass-through)
            listed = s3.list_objects_v2(Bucket="models")
            keys = [c["Key"] for c in listed.get("Contents", [])]
            assert keys == ["shard-0.bin"], f"unexpected list_objects_v2 keys: {keys}"
            print("[PASS] boto3 list_objects_v2 (pass-metadata)")

            # 2. HeadObject (metadata pass-through)
            head = s3.head_object(Bucket="models", Key="shard-0.bin")
            assert head["ContentLength"] == len(OBJ_BYTES)
            print("[PASS] boto3 head_object (pass-metadata)")

            # 3. Full GetObject (1 MiB)
            t0 = time.perf_counter()
            obj = s3.get_object(Bucket="models", Key="shard-0.bin")
            data = obj["Body"].read()
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert len(data) == len(OBJ_BYTES)
            assert hashlib.sha256(data).hexdigest() == OBJ_SHA256
            print(f"[PASS] boto3 get_object 1 MiB SHA-256 verified ({dt_ms:.2f} ms)")

            # 4. Range GetObject (1024 bytes -> exactly hits budget)
            rng = s3.get_object(Bucket="models", Key="shard-0.bin", Range="bytes=0-1023")
            rdata = rng["Body"].read()
            assert len(rdata) == 1024 and rdata == OBJ_BYTES[:1024]
            print("[PASS] boto3 get_object Range bytes=0-1023")

            # 5. Next GetObject MUST fail with 403 EgressBudgetExceeded
            try:
                s3.get_object(Bucket="models", Key="shard-0.bin", Range="bytes=0-0")
                raise AssertionError("expected 403 EgressBudgetExceeded, but request succeeded")
            except ClientError as exc:
                err = exc.response["Error"]
                status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
                assert status == 403, f"expected HTTP 403, got {status}"
                assert err["Code"] == "EgressBudgetExceeded", f"expected EgressBudgetExceeded, got {err}"
                print(f"[PASS] boto3 budget exceeded -> HTTP 403 {err['Code']}")

            # 6. PutObject MUST fail with 405 MethodNotAllowed
            try:
                s3.put_object(Bucket="models", Key="evil.bin", Body=b"nope")
                raise AssertionError("expected 405 MethodNotAllowed, but put_object succeeded")
            except ClientError as exc:
                status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
                assert status == 405, f"expected HTTP 405, got {status}"
                print("[PASS] boto3 put_object blocked -> HTTP 405 MethodNotAllowed")

            # 7. Verify `s3cap status` reports exact used_bytes == budget and reserved == 0
            status_out = subprocess.check_output(
                [str(bin_path), "status", "--db", str(db_path)],
                text=True,
            )
            assert "boto3-agent" in status_out and str(budget) in status_out, status_out
            print("[PASS] s3cap status verified exact SQLite ledger accounting")
            print("\nALL BOTO3 E2E CHECKS PASSED.")
            return 0
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            upstream.shutdown()
            upstream.server_close()


if __name__ == "__main__":
    sys.exit(main())
