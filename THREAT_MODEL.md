# `s3cap` Threat Model

`s3cap` is a narrow control for one specific failure mode: **bulk S3 read exfiltration using valid, already-authenticated credentials** (compromised developer laptops, hijacked CI runners, or runaway agents).

AWS IAM decides *whether* an identity can call `s3:GetObject`, not *how many bytes* it may download before being stopped.

---

## 1. What `s3cap` Stops

| Attack / Failure Mode | How `s3cap` Mitigates It |
| :--- | :--- |
| **Parallel bulk exfiltration ("race to drain")** | Pre-flight upstream `HEAD` determines `Content-Length` (or strict `Range` length) and executes an atomic SQLite WAL (`synchronous=FULL`) `BEGIN IMMEDIATE` reservation *before* forwarding any bytes. |
| **Invalid / inverted / overflow `Range` bypass** | Unsatisfiable ranges return `416 InvalidRange` locally; invalid/inverted/multi-range headers are stripped before upstream `GET` and billed at full object size. `io.LimitReader(body, reservedBytes)` is always active on allowed requests (including 0-byte objects), and upstream `Content-Length > reservedBytes` fails closed with `502`. |
| **Cross-bucket privilege escalation** | Every identity must declare explicit `allowed_prefixes` (deny-by-default), enforced on objects and bucket listings. Bucket subresources (`?policy`, `?acl`, `?cors`, `?lifecycle`, `?uploads`, `?versions`) are blocked. |
| **Query-string metadata bypass on object paths** | Only `/` and `/bucket` (bucket root) are metadata-only. Any `GET` to `/bucket/key` — including `/b//` or `?policy=1` / `?list-type=2` — always goes through atomic byte-budget enforcement. |
| **Silent gzip truncation & redirect credential leaks** | Upstream transport sets `DisableCompression: true` (preserving `Content-Encoding: gzip` byte-for-byte) and disables HTTP redirects (`http.ErrUseLastResponse`). Upstream requires `https://` by default unless `allow_insecure_http: true` is opted in. |
| **Ledger failure / client-abort lockup** | `Reserve` errors fail closed (`503 BudgetLedgerUnavailable`, 0 bytes, in both `enforce` and `observe` modes). Transactions use `context.WithoutCancel` + 5s timeout so client disconnects never wedge the SQLite writer connection. |
| **Plaintext credentials & DB exposure** | `s3cap.yaml` supports strict `${ENV_VAR}` secret expansion (fails closed if unset), warns on permissive config modes, pre-creates the SQLite ledger with `0600` (including `-wal`/`-shm`), XML-escapes error responses, and never leaks internal DB/upstream error strings to clients. |
| **SigV4 scope & timestamp abuse** | Enforces constant-time signature comparison, mandatory signed `host` and `x-amz-date`, `Credential` `DateStamp == X-Amz-Date`, expected `region` and `service=s3`, configurable timestamp skew window (default ±15 min), and rejects query-string presigned URLs (`403`). |

---

## 2. What `s3cap` Does NOT Stop (Out of Scope in v0.1)

1. **Direct S3 bypass without a Bucket Policy:**
   If a compromised identity can reach `https://s3.<region>.amazonaws.com` directly, it can bypass `s3cap`.
   **Required control:** attach `examples/bucket-policy.json` (explicit `Deny` on **both** `s3:GetObject` and `s3:GetObjectVersion` where `aws:PrincipalArn` is not `s3cap-egress-proxy` or your documented `break-glass-admin` role).
2. **Fixed-window boundary bursts (up to 2× budget):**
   v0.1 uses fixed aligned time windows (`window_seconds`). An attacker can download `budget_bytes` at `T-1s` and another `budget_bytes` at `T+1s` across a window boundary.
3. **Replay within the timestamp skew window:**
   The ±15 min clock-skew check limits the replay window; it is **not** nonce-based single-use replay prevention. Always terminate TLS in front of `s3cap` in production so client SigV4 headers cannot be sniffed in transit.
4. **Client STS federation & upstream IAM role auto-refresh:**
   v0.1 maps local SigV4 keys in `s3cap.yaml` to a separate upstream S3 credential. It does not validate client AWS STS session tokens or auto-refresh expiring upstream STS credentials.
5. **Metadata (`ListObjectsV2` / `HEAD`) exfiltration:**
   Key names and sizes returned by authorized `ListObjectsV2` calls are not byte-budgeted.
6. **Multi-node distributed budget state (v0.1):**
   v0.1 uses a single-node SQLite WAL ledger. Running multiple independent `s3cap` instances without shared state multiplies the effective budget by the number of nodes.
7. **Exfiltration *within* the configured budget / slow-drip across windows:**
   `s3cap` caps blast radius per window; monitor `s3cap_requests_denied_total` and `audit_events` for repeated exhaustion.
8. **Compromise of the `s3cap` host or proxy IAM credentials:**
   Run `s3cap` in an isolated network/host boundary with restricted admin access.

---

## 3. Auditability & Dependency Surface

`s3cap` uses the Go standard library for HTTP, TLS 1.2+, SHA-256, and HMAC-SHA256, with 2 direct external dependencies: `gopkg.in/yaml.v3` and `modernc.org/sqlite` (pure-Go SQLite, zero CGo).
