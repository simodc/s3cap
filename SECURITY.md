# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `s3cap` — especially a budget-enforcement bypass, AWS SigV4 verification flaw, fail-open edge case, or information leak — please report it privately before opening a public issue:

- **Preferred:** Use GitHub's private vulnerability reporting (**Security → Advisories → Report a vulnerability** on `simodc/s3cap`).
- Include a minimal reproduction (request headers/path, config snippet, expected vs. observed behavior).

We aim to acknowledge reports within 48 hours and ship a verified fix + regression test as quickly as possible.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` | Yes |

## Security Design Principles

- **Fail-closed by default:** SQLite ledger errors (`503`) and missing upstream `Content-Length` (`502`) deliver 0 bytes.
- **Zero plaintext secrets on disk:** use `${ENV_VAR}` expansion in `s3cap.yaml` and restrict config/DB file permissions (`chmod 0600`).
- **Explicit threat model:** see [`THREAT_MODEL.md`](THREAT_MODEL.md) for what `s3cap` does and does not protect against.
