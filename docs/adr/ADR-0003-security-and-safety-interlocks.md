# ADR-0003: Security Model, Authentication, and Hardware-Safety Interlocks

- **Status:** Accepted
- **Date:** 2026-12-15
- **Author:** Professor Ash (ash@keyexchange.org)

## Context

A local health tool that can inspect processes, read daemon metadata, quarantine files, and send `SIGTERM`/`SIGKILL` is a high-value target for browser-based attacks (CSRF, DNS rebinding, XSS) and accidental self-inflicted harm (killing `launchd`, deleting an active log, or leaking a local daemon token into a screenshot or bug report).

## Decision

1. **Loopback-first network posture:** Default bind is `127.0.0.1:8765`. Non-loopback binds fail closed unless `--allow-remote` is paired with `--tls-cert` and `--tls-key` (or explicit `--allow-insecure-remote`).
2. **Token-to-cookie authentication with RBAC:**
   - All `/api/v1/*` data routes and `/metrics` require authentication. Only `/healthz`, `/api/v1/auth/{status,csrf,login}`, and static UI files are public.
   - Tokens are never accepted in URL query parameters and never stored in `localStorage` or `sessionStorage`.
   - `POST /api/v1/auth/login` validates a pre-auth double-submit CSRF token, compares the submitted token in constant time, and issues an opaque 32-byte random session ID (stored hashed with SHA-256 on the server) in an `HttpOnly; SameSite=Strict; Path=/` cookie (`__Host-` prefixed and `Secure` when TLS is enabled).
   - Two roles: `viewer` (read-only `GET`/`HEAD` and `/metrics`) and `admin` (reads plus state-changing `POST`s).
   - In `AGY_GUARD_ENV=production` or with `--require-token`, startup fails if no token is supplied via environment or `--token-file`.
3. **Browser hardening:**
   - `Host` header allow-list blocks DNS rebinding.
   - `Origin` check and synchronizer `X-CSRF-Token` block cross-site `POST` requests. No wildcard CORS.
   - Method allow-list permits only `GET`, `HEAD`, `POST`, and `OPTIONS` (`405` otherwise).
   - `POST` body cap of 64 KiB (`413`) and `application/json` check (`415`).
   - Strict CSP without `unsafe-inline` or `unsafe-eval`; zero `innerHTML` or inline `style` attributes in the UI.
   - Per-IP and global token-bucket rate limiting, with tighter limits on `/api/v1/auth/login`.
4. **In-memory secret and PII stripping:**
   - `daemon/hub_*.json` readers extract only `pid`, `httpPort`, `httpsPort`, and `lsVersion`. The `csrfToken` field is never placed in any model, log, response, or database row.
   - Process command lines mask common secret flags and `KEY=value` pairs.
   - NVMe serial numbers are masked to `****` plus the last four characters.
   - Diagnostic exports redact home directory, hostname, and username by default; the UI also provides a live Privacy Mask toggle for screenshots.
5. **Fail-safe process and file interlocks:**
   - Global guard mode defaults to `observe` (never signals processes automatically).
   - Hard blocks on PID 0, PID 1, self, parent, other-UID processes, and protected OS processes (`kernel_task`, `launchd`, `WindowServer`, `systemd`, `sshd`, `santad`, and others).
   - `renice` only accepts positive deltas (`1..=20`) so it can only lower priority.
   - Service cycling sends only graceful `SIGTERM` and refuses busy processes (active hot logs or WAL) unless `force_if_busy` is explicitly set.
   - File remediation defaults to `dry_run: true`, resolves symlinks before checking root containment, refuses active `task-*.log` files modified within 60 seconds and live daemon/crash PIDs, and writes gzip-compressed quarantine copies with SHA-256 receipts for verified rollback.
   - Every action appends a SHA-256 hash-chained record to `audit_log`.

## Deferred Scope (`TODO(security)`)

- **OIDC / OAuth 2.0 and MFA:** Not included in v1.0.0 because the primary deployment is single-user loopback. Multi-user remote deployments should sit behind an authenticating reverse proxy with mTLS/OIDC until native OIDC/MFA is added.
- **KMS-backed secrets:** Token provisioning uses environment variables or `0600` files; cloud KMS integration is planned for managed fleet nodes.
- **Plain-HTTP loopback cookie prefix:** `curl` and some HTTP clients omit `Secure` cookies over `http://127.0.0.1`, so `__Host-` and `Secure` are enabled whenever TLS is active and omitted on plain loopback HTTP.
