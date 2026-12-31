# s3cap

[![CI](https://github.com/simodc/s3cap/actions/workflows/ci.yml/badge.svg)](https://github.com/simodc/s3cap/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.22+](https://img.shields.io/badge/Go-1.22%2B-00ADD8.svg)](go.mod)

**Drop-in read-only S3 SigV4 proxy with atomic per-identity download byte budgets — plus a read-only blast-radius scanner.**

AWS IAM answers *"can this identity read this bucket?"*, never *"how many gigabytes can it download before we stop it?"*. A single compromised credential with `s3:GetObject` can exfiltrate **>1 TB at 10 Gbps** in parallel before any post-facto alert fires.

`s3cap` sits in front of S3 (or any S3-compatible store), authenticates local SigV4 client identities, enforces **deny-by-default prefix authorization**, **atomically reserves** the exact byte count in a SQLite WAL (`synchronous=FULL`) ledger *before* streaming a single byte, and returns an S3-compatible `403 EgressBudgetExceeded` XML error once the window budget is reached — with **0 bytes overshoot under concurrency**.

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

---

## Why `s3cap` (and Why Not Nginx / Envoy / IAM?)

| Capability | AWS IAM / Access Grants | GuardDuty / CloudTrail | Nginx / Envoy Rate-Limit | `s3cap` |
| :--- | :---: | :---: | :---: | :---: |
| Per-identity **cumulative byte cap** | No | No (post-facto alert) | No (RPS / bandwidth only) | **Yes (inline, atomic)** |
| **Zero overshoot** on parallel GETs | No | No | No | **Yes (`BEGIN IMMEDIATE`)** |
| **AWS SigV4** verify + upstream re-sign | N/A | N/A | No | **Yes (stdlib Go)** |
| **Fail-closed** on ledger/size error | N/A | N/A | Rarely | **Yes (`503` / `502`, 0 B)** |
| **Observe-only** rollout mode | N/A | Yes | Partial | **Yes (`mode: observe`)** |

---

## Architecture & Guarantees

1. **Drop-in AWS SigV4 Proxy (`s3cap serve`):**
   - Point `aws s3`, `boto3`, `rclone`, or any AWS SDK to `--endpoint-url http://127.0.0.1:9000` (supports both **path-style** and **virtual-hosted style** via `virtual_host_domains`).
   - v0.1 authenticates **local SigV4 identities** configured in `s3cap.yaml` (using strict `${ENV_VAR}` expansion — no plaintext secrets on disk) and re-signs upstream requests over HTTPS/TLS 1.2+ using separate upstream credentials. *(Client-side STS session token federation is not implemented in v0.1.)*
   - Enforces **deny-by-default per-identity prefix authorization** (`allowed_prefixes`) on both objects and bucket listing, and blocks bucket subresources (`?policy`, `?acl`, `?cors`, `?lifecycle`, `?uploads`, `?versions`).
   - Enforces strict SigV4 scope (`region`, `service=s3`, `DateStamp == X-Amz-Date`, mandatory `host` & `x-amz-date` signed headers), configurable clock-skew window (default ±15 min), and rejects query-string presigned URLs (`403`).
   - Read-only (`GET`/`HEAD` only; `PUT`/`DELETE` → `405 MethodNotAllowed`). Disables upstream compression (`DisableCompression: true` — preserves gzip objects byte-for-byte) and disables upstream HTTP redirects.
   - Dedicated `metrics_listen` serves Prometheus `/metrics` and `/healthz` without colliding with S3 bucket paths, and `SIGTERM`/`SIGINT` triggers graceful drain + clean SQLite WAL close.
2. **Atomic Pre-Stream Reservation (`internal/ledger`):**
   - Pre-flight upstream `HEAD` determines `Content-Length` (fail-closed `502` if missing).
   - Strict single-range `Range` parsing: valid ranges reserve only the requested slice; unsatisfiable ranges return `416 InvalidRange` locally; invalid/inverted/multi-range headers are stripped and billed at full object size.
   - SQLite WAL (`synchronous=FULL`, `0600` pre-created) `BEGIN IMMEDIATE` reserves `bytesNeeded` *before* any object byte is forwarded.
   - Streaming uses pooled 64 KiB buffers (`O(1)` memory per active stream) wrapped in `io.LimitReader(body, reservedBytes)` on every allowed request, plus an upstream `Content-Length` coherence check before forwarding headers.
   - On client disconnect mid-download, `Finalize` runs with `context.WithoutCancel` to release unused reserved bytes without corrupting or locking the SQLite writer connection.
   - Reserve errors fail closed (`503 BudgetLedgerUnavailable`, 0 bytes delivered, in both `enforce` and `observe` modes).
3. **Read-Only Blast-Radius Scanner (`s3cap scan`):**
   - `--demo` renders a synthetic multi-identity blast-radius table.
   - Live mode (`--endpoint-url`) inventories buckets visible to the **caller's active credentials** (it does not enumerate all IAM principals in an AWS account) and checks whether bucket policies deny both `s3:GetObject` and `s3:GetObjectVersion` outside the proxy role.

---

## Quickstart (Observe → Enforce)

1. Copy [`examples/s3cap.yaml`](examples/s3cap.yaml), export the referenced `${S3CAP_*}` environment variables, restrict permissions (`chmod 0600 s3cap.yaml`), and start with `mode: observe`.
2. Run the proxy:
   ```bash
   ./s3cap serve --config s3cap.yaml
   ```
3. Point your SDK / CLI to `s3cap`:
   ```bash
   aws --endpoint-url http://127.0.0.1:9000 s3 ls s3://your-bucket/
   ```
4. Inspect live observed usage (recorded even above budget in `observe` mode):
   ```bash
   ./s3cap status --db ./s3cap.db
   ```
5. Switch `mode: enforce` and lock down direct S3 reads (`s3:GetObject` + `s3:GetObjectVersion`) with [`examples/bucket-policy.json`](examples/bucket-policy.json).

---

## Verified Test Coverage & Benchmarks

- **Go stdlib data-plane** (HTTP, TLS 1.2+, SHA-256, HMAC-SHA256) with 2 direct dependencies (`gopkg.in/yaml.v3`, `modernc.org/sqlite`).
- **Loopback benchmark (`BenchmarkProxy1MBObject` on Ryzen 5 3450U, mock upstream):** ~328 MB/s (~3.2 ms/op for 1 MiB including HEAD pre-flight, SigV4 verify + re-sign, and SQLite WAL reserve/finalize/audit; ~100 KB/op allocated). *Note: loopback benchmark against local mock S3, not live AWS S3.*
- **Automated E2E suites:** verified against local mock S3 with `boto3` (`tests/aws_sdk_compat.py`), against a local S3-compatible server (`rclone serve s3` + `boto3` + `rclone` client + Prometheus `/metrics` + `SIGTERM` in `tests/real_s3_rclone_e2e.py`), and live against **Cloudflare R2** (`region: "auto"`, `boto3` + `rclone`, intra-bucket prefix isolation, `Range` SHA-256, `403 EgressBudgetExceeded`, `405 MethodNotAllowed`, exact SQLite ledger & `/metrics`).
- **Container-ready:** multi-stage `scratch` [`Dockerfile`](Dockerfile) (`CGO_ENABLED=0`, non-root `65532:65532`, writable `/data` volume).

Run the full test suite locally:

```bash
go test -v -race -count=1 ./...
python3 tests/aws_sdk_compat.py
python3 tests/real_s3_rclone_e2e.py
```

---

## Security & Threat Model

Read [`THREAT_MODEL.md`](THREAT_MODEL.md) for an explicit breakdown of what `s3cap` stops, what it does **not** stop (including fixed-window boundary bursts, single-node state, and mandatory bucket policy), and why attaching [`examples/bucket-policy.json`](examples/bucket-policy.json) is required in production. To report a security issue privately, see [`SECURITY.md`](SECURITY.md).

## License

Apache License 2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
