# s3cap

[![CI](https://github.com/simodc/s3cap/actions/workflows/ci.yml/badge.svg)](https://github.com/simodc/s3cap/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8.svg)](go.mod)

**Drop-in read-only S3 SigV4 proxy with atomic per-identity download byte budgets — plus a read-only blast-radius scanner.**

AWS IAM answers *"can this identity read this bucket?"*, never *"how many gigabytes can it download before we stop it?"*. A single stolen 15-minute STS token or CI runner credential can exfiltrate **>1 TB at 10 Gbps** in parallel before any alert fires.

`s3cap` sits in front of S3 (or any S3-compatible store), verifies incoming AWS SigV4 requests, **atomically reserves** the exact byte count in a SQLite WAL ledger *before* streaming a single byte, and returns a standard S3 `403 EgressBudgetExceeded` XML error the instant a budget is reached — with **0 bytes overshoot under concurrency**.

![s3cap live terminal demo](assets/demo.svg)

---

## 30-Second Offline Demo (Zero AWS Credentials Needed)

```bash
git clone https://github.com/simodc/s3cap.git
cd s3cap
go build -o s3cap ./cmd/s3cap

# 1. Watch 32 simultaneous 1 MB SigV4 GETs hit a 10 MB cap (0 bytes overshoot)
./s3cap demo

# 2. See what an unbounded AI startup S3 blast-radius report looks like
./s3cap scan --demo
```

Example `s3cap demo` output:

```text
s3cap v0.1 (Go) — Offline Concurrent Exfiltration Demo
================================================================================
Scenario: stolen token fires 32 SIMULTANEOUS SigV4 GETs (1 MB each = 32 MB total)
Budget cap configured on s3cap: 10 MB / hour (atomic SQLite pre-reservation)

  [WITHOUT s3cap — Direct S3]                |  [WITH s3cap — SigV4 Drop-in Proxy]
  -------------------------------------------+-------------------------------------------
  200 OK downloads : 32                      |  200 OK downloads : 10
  403 Blocked      : 0                       |  403 Blocked      : 22
  Bytes exfiltrated: 32.00 MB                |  Bytes exfiltrated: 10.00 MB (cap: 10 MB)
  Overshoot        : UNBOUNDED               |  Overshoot        : 0 bytes (errors: 0)
  Elapsed          : 13ms                    |  Elapsed          : 17ms
```

---

## Why `s3cap` Exists

| Capability | AWS IAM / SCP | S3 Access Points | CloudTrail / GuardDuty | `s3cap` |
| :--- | :---: | :---: | :---: | :---: |
| Per-identity **byte download cap** | No | No | No (post-facto alert) | **Yes (inline, atomic)** |
| **Zero overshoot** on parallel GETs | No | No | No | **Yes (`BEGIN IMMEDIATE`)** |
| **Fail-closed** on ledger/size error | N/A | N/A | N/A | **Yes (`503` / `502`, 0 B)** |
| **Observe-only** rollout mode | N/A | N/A | Yes | **Yes (`mode: observe`)** |
| Drop-in `--endpoint-url` (`boto3`/CLI) | N/A | Yes | N/A | **Yes (SigV4 verify+re-sign)** |

---

## Architecture & Guarantees

1. **Drop-in AWS SigV4 Proxy (`s3cap serve`):**
   - Point `aws s3`, `boto3`, `rclone`, or any AWS SDK to `--endpoint-url http://127.0.0.1:9000` (supports both **path-style** and **virtual-hosted style** via `virtual_host_domains`).
   - Verifies client SigV4 header signature (constant-time compare + ±15 min anti-replay window), explicitly rejects query-string presigned URLs (`403`), and re-signs upstream requests over TLS 1.2+ with the proxy's own S3 credentials.
   - Read-only (`GET`/`HEAD` only; `PUT`/`DELETE` → `405 MethodNotAllowed`).
   - Metadata calls (`HEAD`, `ListBuckets`, `ListObjectsV2`) pass through without consuming byte budget.
   - `Range` requests reserve and charge only the requested byte slice.
   - Dedicated `metrics_listen` serves Prometheus `/metrics` and `/healthz` without ever colliding with S3 bucket paths, and `SIGTERM`/`SIGINT` triggers graceful drain + clean SQLite WAL close.
2. **Atomic Pre-Stream Reservation (`internal/ledger`):**
   - Pre-flight upstream `HEAD` determines `Content-Length` (fail-closed `502` if missing).
   - SQLite WAL `BEGIN IMMEDIATE` reserves `bytesNeeded` *before* any object byte is forwarded.
   - Streaming uses pooled 64 KiB buffers (`O(1)` memory even on multi-GB model weights) wrapped in `io.LimitReader(body, reservedBytes)`.
   - On client disconnect mid-download, `Finalize` reconciles actual bytes written and releases the unused reservation.
   - Any SQLite error fails closed (`503 BudgetLedgerUnavailable`, 0 bytes delivered).
3. **Read-Only Blast-Radius Scanner (`s3cap scan`):**
   - Measures how much S3 data each identity can drain and checks whether bucket policies block direct S3 access.
   - Supports `--demo`, live `--endpoint-url`, `--format table|json`, and CI gating (`--fail-on-unbounded --max-blast-radius 50GB`).

---

## Quickstart (Observe → Enforce)

1. Copy and edit [`examples/s3cap.yaml`](examples/s3cap.yaml) with `mode: observe` first.
2. Run the proxy:
   ```bash
   ./s3cap serve --config s3cap.yaml
   ```
3. Point your SDK / CLI to `s3cap`:
   ```bash
   aws --endpoint-url http://127.0.0.1:9000 s3 ls s3://your-bucket/
   ```
4. Inspect live usage and audit decisions:
   ```bash
   ./s3cap status --db ./s3cap.db
   ```
5. Switch `mode: enforce` and lock down direct S3 reads with [`examples/bucket-policy.json`](examples/bucket-policy.json).

---

## Verified Performance & Compatibility

- **Go stdlib data-plane** (HTTP, TLS 1.2+, SHA-256, HMAC-SHA256) with only 2 direct dependencies (`gopkg.in/yaml.v3`, `modernc.org/sqlite` pure-Go SQLite).
- **Throughput (`BenchmarkProxyThroughput1MB` on Ryzen 5 3450U):** ~328 MB/s (~3.2 ms/op for 1 MiB including HEAD pre-flight, SigV4 verify + re-sign, and SQLite WAL atomic reserve/finalize/audit; ~100 KB/op allocated).
- **Real AWS SDK & S3 Server E2E:** verified with `boto3` (`tests/aws_sdk_compat.py`) and against a live S3-compatible server (`rclone serve s3` + `boto3` + `rclone` client + Prometheus `/metrics` + graceful `SIGTERM` in `tests/real_s3_rclone_e2e.py`).
- **Container-ready:** multi-stage `scratch` [`Dockerfile`](Dockerfile) (`CGO_ENABLED=0`, non-root `65532:65532`).

Run the full test suite locally:

```bash
go test -v -race ./...
python3 tests/aws_sdk_compat.py
python3 tests/real_s3_rclone_e2e.py
```

---

## Security & Threat Model

Read [`THREAT_MODEL.md`](THREAT_MODEL.md) for an explicit breakdown of what `s3cap` stops, what it does **not** stop, and why attaching `examples/bucket-policy.json` is mandatory in production. To report a security issue privately, see [`SECURITY.md`](SECURITY.md).

## License

Apache License 2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
