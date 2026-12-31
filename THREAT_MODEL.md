# `s3cap` Threat Model

`s3cap` is a narrow, high-assurance control for one specific failure mode: **bulk S3 read exfiltration using valid, already-authenticated credentials** (stolen session tokens, compromised developer laptops, hijacked CI runners, or runaway agents).

AWS IAM decides *whether* an identity can call `s3:GetObject`, not *how many bytes* it may download before being stopped. Even a 15-minute temporary credential can exfiltrate **>1 TB at 10 Gbps** using parallel `GetObject` requests.

---

## 1. What `s3cap` Stops

| Attack / Failure Mode | How `s3cap` Mitigates It |
| :--- | :--- |
| **Parallel bulk exfiltration ("race to drain")** | Before forwarding a single byte, `s3cap` runs an upstream `HEAD` to determine exact `Content-Length` (or `Range` length) and executes an atomic SQLite `BEGIN IMMEDIATE` reservation. 32 simultaneous 1 MiB GETs against a 10 MiB budget deliver **exactly 10 MiB (0 bytes overshoot)**. |
| **Slow/large object memory exhaustion** | Streaming uses a pooled 64 KiB buffer (`io.CopyBuffer`) wrapped in `io.LimitReader(body, reservedBytes)` — O(1) memory regardless of object size and hard-capped even if upstream lies about `Content-Length`. |
| **Ledger failure / disk corruption** | **Fail-closed:** any SQLite error during `Reserve` returns `HTTP 503 BudgetLedgerUnavailable` with 0 bytes streamed. |
| **Missing upstream `Content-Length`** | **Fail-closed:** returns `HTTP 502 MissingContentLength` with 0 bytes streamed. |
| **Write/destructive operations through the proxy** | Read-only enforcement: anything other than `GET`/`HEAD` returns `HTTP 405 MethodNotAllowed`. |
| **Unsigned, presigned, or replayed client requests** | Incoming AWS SigV4 header signatures are verified with constant-time comparison (`crypto/subtle.ConstantTimeCompare`) and a configurable clock-skew window (default ±15 min). Query-string presigned URLs (`?X-Amz-Signature=...`) are explicitly rejected with `HTTP 403 AccessDenied`. |
| **Virtual-hosted vs path-style budget split** | Both `bucket.s3cap.local/key` (virtual-hosted) and `s3cap.local/bucket/key` (path-style) resolve to the same identity ledger window; SigV4 is always verified against the original client `Host` and path first. |
| **Query-string metadata bypass on object paths** | Only service root (`/`) and bucket root (`/bucket`, `/bucket/`) are treated as metadata pass-through. Any `GET` to `/bucket/key` — regardless of query parameters such as `?policy=1` or `?list-type=2` — always goes through atomic byte-budget enforcement. |
| **Plaintext credentials & DB exposure** | `s3cap.yaml` supports strict `${ENV_VAR}` secret expansion (fails closed if unset), warns on permissive config modes, enforces `0600` on the SQLite ledger file, XML-escapes all error responses, and never leaks internal DB error strings to clients. |
| **Client abort accounting drift** | On mid-stream disconnect, `Finalize` runs with `context.Background()` to release unused reserved bytes and charge only actual bytes delivered. |

---

## 2. What `s3cap` Does NOT Stop (Out of Scope)

1. **Direct S3 bypass without a Bucket Policy:**
   If a compromised identity can still reach `https://s3.<region>.amazonaws.com` directly, it can bypass `s3cap`.
   **Required control:** attach `examples/bucket-policy.json` (explicit `Deny` on `s3:GetObject` where `aws:PrincipalArn != s3cap-proxy-role`). Run `s3cap scan` to verify direct access is blocked.
2. **Exfiltration *within* the configured budget:**
   If an identity has a 50 GiB/hour budget, a stolen credential can still download up to 50 GiB before hitting `403 EgressBudgetExceeded`. `s3cap` caps the blast radius; it does not replace IAM least privilege or endpoint security.
3. **Slow-drip exfiltration across multiple windows:**
   An attacker with persistent access across many hours/days can drain `budget_bytes` per window. Pair `s3cap` audit logs (`audit_events` table) with alerting on repeated `deny` / high-utilization windows.
4. **Multi-node distributed budget state (v0.1):**
   `s3cap` v0.1 uses a single-node SQLite WAL ledger. Running multiple independent `s3cap` instances behind a load balancer without shared state multiplies the effective budget by the number of nodes.
5. **Compromise of the `s3cap` host or proxy IAM credentials:**
   The `s3cap` process holds upstream S3 read credentials. Run it in an isolated network/host boundary with restricted SSH/admin access.
6. **Non-S3 exfiltration paths:**
   `s3cap` governs S3 `GetObject` egress only. It does not inspect databases, Git repositories, or EBS snapshots.

---

## 3. Auditability & Dependency Surface

`s3cap` is written in pure Go using the Go standard library for HTTP, TLS 1.2+, SHA-256, and HMAC-SHA256. External runtime dependencies are intentionally minimal: `gopkg.in/yaml.v3` (config) and `modernc.org/sqlite` (pure-Go SQLite, zero CGo).
