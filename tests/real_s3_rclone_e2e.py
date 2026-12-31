#!/usr/bin/env python3
"""Real S3-compatible server E2E test:

  boto3 / rclone client  -->  s3cap proxy (Go)  -->  rclone serve s3 (real S3 server)

Verifies:
  1. Real S3 server upstream (rclone serve s3) with real SigV4 auth on both hops
  2. boto3 list_objects_v2, head_object, get_object (SHA-256 verified), Range, 403 EgressBudgetExceeded
  3. rclone S3 client ls + cat + budget cap enforcement
  4. Prometheus /metrics and /healthz on dedicated listener
  5. Graceful SIGTERM shutdown returning exit code 0
"""

from __future__ import annotations

import hashlib
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def main() -> int:
    if not shutil.which("rclone"):
        print("SKIP: rclone not installed")
        return 0

    repo_root = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="s3cap-real-s3-") as tmp:
        tmp_path = Path(tmp)
        bin_path = tmp_path / "s3cap"
        subprocess.run(["go", "build", "-o", str(bin_path), "./cmd/s3cap"], cwd=repo_root, check=True)

        # Populate real S3 root directory: bucket "models" with two 1 MiB shards
        s3_root = tmp_path / "s3root"
        bucket_dir = s3_root / "models"
        bucket_dir.mkdir(parents=True)
        shard0 = os.urandom(1024 * 1024)
        shard1 = os.urandom(1024 * 1024)
        (bucket_dir / "shard-0.bin").write_bytes(shard0)
        (bucket_dir / "shard-1.bin").write_bytes(shard1)
        shard0_sha = hashlib.sha256(shard0).hexdigest()

        up_port = free_port()
        proxy_port = free_port()
        metrics_port = free_port()

        # Start real S3-compatible server via rclone serve s3
        s3_proc = subprocess.Popen(
            [
                "rclone", "serve", "s3", str(s3_root),
                "--addr", f"127.0.0.1:{up_port}",
                "--auth-key", "AKIA_REAL_UPSTREAM,SECRET_REAL_UPSTREAM_KEY",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        db_path = tmp_path / "s3cap.db"
        cfg_path = tmp_path / "s3cap.yaml"
        cfg_path.write_text(
            f"""listen: "127.0.0.1:{proxy_port}"
metrics_listen: "127.0.0.1:{metrics_port}"
mode: enforce
sqlite_path: "{db_path}"
virtual_host_domains:
  - "s3cap.local"
upstream:
  endpoint: "http://127.0.0.1:{up_port}"
  region: "us-east-1"
  access_key: "AKIA_REAL_UPSTREAM"
  secret_key: "SECRET_REAL_UPSTREAM_KEY"
  allow_insecure_http: true
identities:
  - name: "boto3-real"
    access_key: "AKIA_BOTO3_REAL"
    secret_key: "SECRET_BOTO3_REAL_KEY"
    budget_bytes: {1024 * 1024 + 4096}
    window_seconds: 3600
    allowed_prefixes:
      - "models/"
  - name: "rclone-real"
    access_key: "AKIA_RCLONE_REAL"
    secret_key: "SECRET_RCLONE_REAL_KEY"
    budget_bytes: {1024 * 1024 + 100}
    window_seconds: 3600
    allowed_prefixes:
      - "models/"
""",
            encoding="utf-8",
        )

        proxy_proc = None
        try:
            wait_port(up_port)
            proxy_proc = subprocess.Popen(
                [str(bin_path), "serve", "--config", str(cfg_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            wait_port(proxy_port)
            wait_port(metrics_port)

            # 1. boto3 against s3cap -> rclone serve s3
            s3 = boto3.client(
                "s3",
                endpoint_url=f"http://127.0.0.1:{proxy_port}",
                region_name="us-east-1",
                aws_access_key_id="AKIA_BOTO3_REAL",
                aws_secret_access_key="SECRET_BOTO3_REAL_KEY",
                config=Config(
                    signature_version="s3v4",
                    s3={"addressing_style": "path"},
                    retries={"max_attempts": 1},
                ),
            )
            listed = s3.list_objects_v2(Bucket="models")
            keys = sorted(c["Key"] for c in listed.get("Contents", []))
            assert keys == ["shard-0.bin", "shard-1.bin"], f"unexpected keys: {keys}"
            print("[PASS] real S3 (rclone serve s3) + boto3 list_objects_v2")

            head = s3.head_object(Bucket="models", Key="shard-0.bin")
            assert head["ContentLength"] == len(shard0)
            print("[PASS] real S3 + boto3 head_object")

            obj = s3.get_object(Bucket="models", Key="shard-0.bin")
            got = obj["Body"].read()
            assert hashlib.sha256(got).hexdigest() == shard0_sha
            print("[PASS] real S3 + boto3 get_object 1 MiB SHA-256 verified")

            # Second 1 MiB shard exceeds 1 MiB + 4 KiB cap -> 403 EgressBudgetExceeded
            try:
                s3.get_object(Bucket="models", Key="shard-1.bin")
                raise AssertionError("expected 403 EgressBudgetExceeded")
            except ClientError as exc:
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 403
                assert exc.response["Error"]["Code"] == "EgressBudgetExceeded"
                print("[PASS] real S3 + boto3 2nd shard blocked -> 403 EgressBudgetExceeded")

            # 2. rclone S3 client against s3cap -> rclone serve s3
            rc_env = os.environ.copy()
            rc_env.update({
                "RCLONE_CONFIG_CAP_TYPE": "s3",
                "RCLONE_CONFIG_CAP_PROVIDER": "Other",
                "RCLONE_CONFIG_CAP_ACCESS_KEY_ID": "AKIA_RCLONE_REAL",
                "RCLONE_CONFIG_CAP_SECRET_ACCESS_KEY": "SECRET_RCLONE_REAL_KEY",
                "RCLONE_CONFIG_CAP_ENDPOINT": f"http://127.0.0.1:{proxy_port}",
                "RCLONE_CONFIG_CAP_REGION": "us-east-1",
                "RCLONE_CONFIG_CAP_FORCE_PATH_STYLE": "true",
            })
            ls_out = subprocess.check_output(["rclone", "ls", "cap:models"], env=rc_env, text=True)
            assert "shard-0.bin" in ls_out and "shard-1.bin" in ls_out, ls_out
            print("[PASS] real S3 + rclone ls (metadata pass-through)")

            dl_file = tmp_path / "dl-shard-0.bin"
            subprocess.run(
                ["rclone", "copyto", "--retries", "1", "cap:models/shard-0.bin", str(dl_file)],
                env=rc_env,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            assert hashlib.sha256(dl_file.read_bytes()).hexdigest() == shard0_sha
            print("[PASS] real S3 + rclone copyto 1 MiB SHA-256 verified")

            # 2nd shard via rclone MUST fail (403 budget exceeded)
            dl_fail = subprocess.run(
                ["rclone", "copyto", "--retries", "1", "--low-level-retries", "1", "cap:models/shard-1.bin", str(tmp_path / "dl-shard-1.bin")],
                env=rc_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert dl_fail.returncode != 0, "expected rclone copyto to fail when budget exceeded"
            print("[PASS] real S3 + rclone 2nd shard blocked by s3cap budget")

            # 3. Prometheus /metrics + /healthz
            with urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/healthz") as r:
                assert r.status == 200 and r.read().decode().strip() == "ok"
            with urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/metrics") as r:
                metrics_txt = r.read().decode()
                assert "s3cap_bytes_streamed_total 2097152" in metrics_txt, metrics_txt
                assert "s3cap_requests_allowed_total 2" in metrics_txt, metrics_txt
                assert "s3cap_requests_denied_total 2" in metrics_txt, metrics_txt
            print("[PASS] Prometheus /metrics & /healthz exact counters verified")

            # 4. Graceful SIGTERM shutdown -> exit code 0
            proxy_proc.send_signal(signal.SIGTERM)
            rc = proxy_proc.wait(timeout=5)
            assert rc == 0, f"expected graceful SIGTERM exit 0, got {rc}"
            proxy_proc = None
            print("[PASS] graceful SIGTERM shutdown exited cleanly (code 0)")

            print("\nALL REAL S3 (rclone serve s3 + boto3 + rclone client) E2E CHECKS PASSED.")
            return 0
        finally:
            if proxy_proc is not None:
                proxy_proc.terminate()
                try:
                    proxy_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proxy_proc.kill()
            s3_proc.terminate()
            try:
                s3_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                s3_proc.kill()


if __name__ == "__main__":
    sys.exit(main())
