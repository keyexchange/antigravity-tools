# Threat Model

- **Version:** `1.2.0`
- **Author:** Professor Ash (ash@keyexchange.org)
- **Methodology:** STRIDE (component and trust-boundary scoped)

## 1. Scope and Trust Boundaries

```mermaid
flowchart LR
    subgraph Untrusted["Untrusted Network / Other Browser Tabs"]
        Web["Third-party web page"]
        Remote["Remote host"]
    end
    subgraph UserBrowser["Local User Browser"]
        UI["Vanilla TS UI (strict CSP)"]
    end
    subgraph Guard["Antigravity Guard Process (User UID)"]
        GW["HTTP/SSE Gateway (127.0.0.1)"]
        Core["Collector, Scanner, Guardrails"]
        DB["SQLite 3 (RO + RW handles)"]
    end
    subgraph Host["Host OS & User Files"]
        OS["IOKit / libproc / Mach / procfs"]
        Agy["~/.gemini profiles (read-only scan)"]
        Q["Quarantine archive dir"]
    end

    Web -. "Blocked: CORS, Origin, CSRF, Host" .-> GW
    Remote -. "Blocked: loopback bind" .-> GW
    UI -- "HttpOnly cookie + X-CSRF-Token" --> GW
    GW --> Core
    Core --> DB
    Core -- "Read-only" --> OS
    Core -- "Read-only (100B hdr, stat)" --> Agy
    Core -- "Admin + path check + SHA-256" --> Q
```

### Assets

1. **Host stability and user processes** (preventing unauthorized `SIGTERM`/`SIGKILL`/`SIGSTOP`).
2. **Antigravity state and user workspace files** (preventing deletion of active data, path traversal, or symlink escape).
3. **Local secrets** (Antigravity `daemon/hub_*.json` `csrfToken`, credentials in process command lines, `AGY_GUARD_TOKEN`, session cookies).
4. **User privacy** (NVMe serial number, hostname, username, local home-directory paths).
5. **Audit trail integrity** (`audit_log` SHA-256 hash chain).
6. **SSD endurance** (preventing the monitor itself from being abused to trigger heavy disk writes).

### Out-of-Scope Adversary

A malicious process already executing as the **same local OS UID** (or `root`) can already read `~/.gemini`, signal the user's processes, and modify the user's SQLite file directly. Antigravity Guard does not claim to defeat a same-UID attacker, though its SHA-256 audit chain detects naive post-hoc row edits.

## 2. STRIDE Analysis

| Threat | Category | Attack Vector | Mitigation | Status |
| :--- | :--- | :--- | :--- | :--- |
| Unauthenticated API access | Spoofing | Local or remote caller hits `/api/v1/*` or `/metrics` | Loopback bind default; mandatory Bearer token or `HttpOnly` session cookie; constant-time compare; fail-closed in production when token missing | `IMPLEMENTED` |
| Token brute force | Spoofing | Rapid `POST /api/v1/auth/login` guesses | 32-byte CSPRNG default token; dedicated per-IP and global login rate limiter (`429` + `Retry-After`) | `IMPLEMENTED` |
| DNS rebinding | Spoofing | Attacker domain resolves to `127.0.0.1` | Strict `Host` header allow-list (`127.0.0.1`, `localhost`, `[::1]`, configured host) returning `403` | `IMPLEMENTED` |
| Cross-site request forgery | Tampering | Malicious tab posts to `/api/v1/processes/{pid}/action` or `/remediate` | `SameSite=Strict` cookie + `Origin` verification + mandatory `X-CSRF-Token` (double-submit on login, session-bound thereafter) + `application/json` `415` check | `IMPLEMENTED` |
| Stored/reflected XSS | Tampering | Crafted process name, filename, or log path containing HTML/JS | Zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`; `textContent` and `createElement` only; strict CSP (`script-src 'self'`, `style-src 'self'`, no `unsafe-inline`/`unsafe-eval`) | `IMPLEMENTED` |
| SQL injection | Tampering | Crafted query filters, alert IDs, or policy values | Parameterized prepared statements everywhere; `STRICT` tables; separate `query_only=ON` read handle; generic error messages | `IMPLEMENTED` |
| Path traversal / symlink escape | Tampering / Info | `../` or symlink in `probe-log`, `remediate`, `workspace/audit`, or static assets | `realpath`/`canonicalize` + strict root-prefix boundary check; sensitive-dir denylist (`.ssh`, `.gnupg`, `.aws`, `Keychains`, `gcloud`); filename allow-list for remediation | `IMPLEMENTED` |
| Command injection | Elevation | User input passed to OS probe commands or `/api/v1/antigravity/update-component` | Zero `shell=True` / zero shell invocation; hardcoded binary allow-lists and fixed argument arrays only; updater checks executable permissions/ownership, strips `AGY_GUARD_*` secrets from env, enforces `120 s` / `10 s` timeouts, redacts and caps output at `16 KiB`, and blocks concurrent runs with `409` | `IMPLEMENTED` |
| Audit log tampering | Repudiation | Deleting or altering a past action row | Append-only `audit_log` with SHA-256 chain (`prev_hash` -> `entry_hash`) and `GET /api/v1/audit/verify` | `IMPLEMENTED` |
| Daemon token / secret leak | Info Disclosure | Reading `hub_*.json` or `ps` args or exporting report | `csrfToken` stripped at parse time; cmdline secret-flag redaction; serial masked to last 4 chars; `redact=true` default on `/api/v1/export`; `Cache-Control: no-store` | `IMPLEMENTED` |
| Privilege escalation (viewer -> admin) | Elevation | Read-only token calls `POST` endpoint | Server-side RBAC check on every mutating route (`403` for `viewer`) | `IMPLEMENTED` |
| Clickjacking | Tampering | Embedding UI in an iframe | `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'` | `IMPLEMENTED` |
| Request-flood / disk-fill DoS | DoS | Huge `POST` body, unbounded `probe-log`, or repeated `benchmark` | 64 KiB body cap (`413`), rate limiting (`429`), bounded probe (`200..10000 ms`), bounded HTTP benchmark (120 samples in temp dir), bounded workspace walk (depth 4, 5,000 entries), self-write budget governor | `IMPLEMENTED` |
| Accidental OS/data harm | DoS | Killing `launchd`/self or quarantining an active log | Hard PID/UID/name interlocks; `observe` default mode; `dry_run: true` default; 60 s hot-log guard; live-PID guard; gzip backup + SHA-256 restore | `IMPLEMENTED` |
| Multi-user remote auth | Spoofing | Exposing one shared token across a team | `TODO(security)`: add OIDC/OAuth 2.0, MFA, and KMS secret loading for shared non-loopback deployments | `PLANNED` |
| Plain-HTTP loopback cookie | Info Disclosure | `__Host-` and `Secure` omitted on `http://127.0.0.1` for non-browser client compatibility | Enabled automatically whenever `--tls-cert` and `--tls-key` are configured; `TODO(security)` documented | `IMPLEMENTED` |

## 3. Sensitive Data Paths

| Source | Sensitive Element | Handling |
| :--- | :--- | :--- |
| `~/.gemini/*/daemon/hub_*.json` | `csrfToken` | Never deserialized into output structs, never logged, never stored |
| Process table (`ps` / `/proc/<pid>/cmdline`) | `--token`, `--api-key`, `PASSWORD=`, `Bearer`, etc. | Replaced with `[REDACTED]` before leaving the collector |
| NVMe controller metadata | Hardware serial number | Masked to `****<last4>` before storage and API serialization |
| `AGY_GUARD_TOKEN` / `AGY_GUARD_VIEWER_TOKEN` | Access token | Read from env or `0600` file; never logged or written to SQLite |
| Session cookie | Opaque 32-byte ID | Stored server-side only as SHA-256 digest; `HttpOnly; SameSite=Strict` |
| `GET /api/v1/export` | Home path, hostname, username | Replaced with `~`, `host-redacted`, `user-redacted` when `redact=true` |
