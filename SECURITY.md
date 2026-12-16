# Security Policy

Author: Professor Ash (ash@keyexchange.org)

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.2.x` | Yes |
| `< 1.2.0` | No |

## Reporting a Vulnerability

Please do not open a public issue for unpatched security vulnerabilities. Email **ash@keyexchange.org** with:

- The affected edition (Python, Rust, or Vanilla TypeScript frontend) and version.
- Steps to reproduce and the expected versus observed behavior.
- Any relevant impact assessment (for example, authentication bypass, path traversal, or unintended process signaling).

We aim to acknowledge reports within 5 business days and coordinate a fix and release note before public disclosure.

## Security Defaults

- **Loopback only by default:** Both servers bind to `127.0.0.1:8765`. Binding to a non-loopback address requires `--allow-remote` plus TLS (`--tls-cert` and `--tls-key`), unless `--allow-insecure-remote` is explicitly passed.
- **Authenticated APIs and RBAC:** Every `/api/v1/*` data route and `/metrics` requires either a `Bearer` token or an `HttpOnly`, `SameSite=Strict` session cookie (`__Host-` prefixed and `Secure` when TLS is enabled). Separate `admin` and read-only `viewer` tokens are supported.
- **CSRF and DNS-rebinding defenses:** All cookie-authenticated `POST` requests and `/api/v1/auth/login` require a matching `X-CSRF-Token`. Both servers validate `Host` and `Origin` headers and never emit wildcard CORS headers.
- **Strict Content Security Policy:** No inline scripts, no inline styles, no `eval`, no external CDNs, and `frame-ancestors 'none'`.
- **Safe process and file controls:** Process actions block PID 0, PID 1, self, parent, other-UID processes, and protected OS processes. Remediation defaults to dry-run, confines paths to configured roots after symlink resolution, refuses active task logs and live daemon descriptors, and records a SHA-256 hash-chained audit entry.
- **Secret and PII redaction:** Antigravity daemon descriptor tokens are never stored or returned. Process command lines mask common credential flags. NVMe serial numbers are masked to their last four characters. Diagnostic exports redact home paths, hostname, and username by default.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full STRIDE analysis, trust boundaries, and planned items for multi-user remote deployments.
