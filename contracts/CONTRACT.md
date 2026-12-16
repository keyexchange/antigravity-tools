# Antigravity Guard Shared Wire and Storage Contract (v1.2.0)

Author: Professor Ash (ash@keyexchange.org)

This document is the binding contract between the Python edition (`python/`), the Rust edition (`rust/`), and the Vanilla TypeScript frontend (`web/`). Both backends implement the exact same routes, JSON shapes, status codes, security headers, SQLite schema (`contracts/schema.sql`), audit hash chain, and CLI subcommands.

## 1. Security, Transport, and Headers

- **Default bind:** `127.0.0.1:8765` (never `0.0.0.0` by default). Non-loopback bind requires explicit `--allow-remote` AND TLS (`--tls-cert` + `--tls-key`) or `--allow-insecure-remote` (rejected otherwise with exit code 2).
- **Allowed HTTP methods:** `GET`, `HEAD`, `POST`, `OPTIONS`. Return `405` with `Allow: GET, HEAD, POST, OPTIONS` for `PUT`, `DELETE`, `PATCH`, `TRACE`, and any other method.
- **Host header check (DNS rebinding guard):** Accept only `127.0.0.1`, `localhost`, `[::1]`, the configured `--host` (excluding unspecified wildcard addresses), or entries in `--allowed-hosts` (ignoring valid `:port` in `1..65535`; rejecting whitespace, `/`, `@`, or trailing bytes). Reject mismatches with `403`.
- **Origin check (CSRF + CORS):** No wildcard `*` CORS (reject any entry containing `*` or case-insensitive `"null"`). On `POST`, if an `Origin` header is present, it must have no path, query, fragment, or userinfo, and must match the request scheme (`https` when TLS is active, `http` otherwise) and `Host` (or an exact entry in `--allowed-origins`); otherwise return `403`. When `Origin` matches an allowed origin, echo `Access-Control-Allow-Origin` + `Vary: Origin` (and `Access-Control-Max-Age: 600` on `OPTIONS`). Do not emit `Access-Control-Allow-Credentials`; session cookies are `SameSite=Strict` same-origin only, and cross-origin `--allowed-origins` callers authenticate with `Authorization: Bearer <token>`.
- **Body size limit:** `65536` bytes (64 KiB) on all `POST` endpoints; return `413` when exceeded. Require `application/json` on JSON `POST` bodies (return `415` otherwise, except empty body on parameterless `POST` endpoints).
- **Mandatory response headers on every response:**
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`
  - `Cross-Origin-Opener-Policy: same-origin`
  - `Cross-Origin-Resource-Policy: same-origin`
  - On `/api/*` and `/metrics`: `Cache-Control: no-store`
  - When TLS is enabled: `Strict-Transport-Security: max-age=31536000; includeSubDomains`
- **Authentication & RBAC:**
  - Admin token source order: `AGY_GUARD_TOKEN` env -> `--token-file` (must be readable file; warn if group/other readable) -> ephemeral `32`-byte CSPRNG URL-safe token (printed once to stderr/TTY on startup, with warning that it is instance-isolated; in `--require-token` / `AGY_GUARD_ENV=production`, error out if neither env nor file is set).
  - Optional viewer token: `AGY_GUARD_VIEWER_TOKEN` env or `--viewer-token-file` (grants `viewer` role: `GET`/`HEAD` only; `POST` returns `403`).
  - Constant-time comparison (`hmac.compare_digest` / `subtle::ConstantTimeEq`) for all tokens and CSRF checks.
  - Public (unauthenticated) routes: `GET /healthz`, `GET /api/v1/auth/status`, `GET /api/v1/auth/csrf`, `POST /api/v1/auth/login`, and static UI assets (`/`, `/index.html`, `/styles.css`, `/favicon.svg`, `/js/*`, `/assets/*`).
  - All other `/api/v1/*` routes and `GET /metrics` require either:
    1. `Authorization: Bearer <token>` (admin or viewer token; no CSRF header needed for Bearer-only requests with no session cookie), OR
    2. Session cookie set by `POST /api/v1/auth/login`:
       - Name: `__Host-agy_guard_session` with `HttpOnly; Secure; SameSite=Strict; Path=/` when TLS is active.
       - Name: `agy_guard_session` with `HttpOnly; SameSite=Strict; Path=/` on plain loopback HTTP (documented `TODO(security)` for TLS-only `__Host-` prefix).
       - Server-side session map storing SHA-256 of the opaque 32-byte random session ID, `role`, `csrf_token`, `created_at_ms`, `last_seen_ms`, `expires_at_ms` (default max TTL 8h = `28800s`, idle timeout 30m = `1800s`).
       - Every `POST` authenticated via cookie (and `POST /api/v1/auth/login`) MUST include `X-CSRF-Token` matching the session's `csrf_token` (for `/auth/login`, matching the pre-auth double-submit cookie `agy_guard_csrf` / `__Host-agy_guard_csrf` issued by `GET /api/v1/auth/csrf`). Missing or mismatched returns `403`.
  - Never accept tokens in URL query parameters. Never log tokens, cookies, or CSRF values.
  - `TODO(security)` noted in code and `docs/THREAT_MODEL.md`: multi-user OIDC/OAuth 2.0, MFA, and KMS-backed secret loading are planned for shared/remote deployments.
- **Rate limiting:** Per-client-IP token bucket (plus global cap). Default API: 120 req/min burst 60; `/api/v1/auth/login`: 10 req/min burst 5 (configurable via flags/env for tests). Exceeding returns `429` with `Retry-After` header and JSON error.
- **Error envelope:** `{"error_code": "string", "message": "plain human message"}` — never leak SQL errors, stack traces, or raw secrets.
- **Redaction invariants:**
  - `daemon/hub_*.json`: parse ONLY `pid`, `httpPort`, `httpsPort`, `lsVersion`; NEVER include `csrfToken` in any struct, JSON response, log, or DB row.
  - Process `cmdline`: redact values of flags/env-like tokens matching `token`, `secret`, `password`, `passwd`, `api[_-]?key`, `auth`, `cookie`, `bearer`, `credential`, `private[_-]?key` (both `--flag=val` and `--flag val` and `KEY=val`) to `[REDACTED]`.
  - NVMe serial number: always store and return `serial_masked` (last 4 chars prefixed with `****`, or `****` if length <= 4).
  - Diagnostic export (`GET /api/v1/export`): when `redact=true` (default), also replaces home directory prefix with `~`, hostname with `host-redacted`, and username with `user-redacted`.

## 2. Canonical Audit Hash Chain

For every row appended to `audit_log` (starting at `seq = 1`):
- `prev_hash` for `seq = 1` is `"0" * 64`; otherwise the previous row's `entry_hash`.
- `detail_json` MUST be compact canonical JSON (sorted keys, no extra whitespace: `separators=(",", ":")` in Python, `BTreeMap` + `serde_json::to_string` in Rust).
- `payload = f"{seq}\n{created_at_ms}\n{actor}\n{action}\n{target}\n{outcome}\n{detail_json}\n{prev_hash}"` (any `\r` or `\n` in `actor`, `action`, `target`, `outcome` replaced with space before hashing and storing).
- `entry_hash = sha256(payload.encode("utf-8")).hexdigest()` (lowercase 64 hex chars).
- `GET /api/v1/audit/verify` verifies every row in ascending `seq` order and returns `{"valid": bool, "checked_entries": int, "head_hash": str, "broken_seq": int | null, "reason": str | null}`.

## 3. Health Score Formula (Deterministic, Transparent, 0–100)

Start at `100`, subtract capped integer penalties, clamp to `[0, 100]`, and return `factors: [{id, label, category, penalty, severity, detail}]`:
- `nvme_critical_warning`: `critical_warning != 0` -> `-35` (critical)
- `nvme_media_errors`: `media_errors > 0` -> `-25` (critical)
- `nvme_spare`: `available_spare_pct <= spare_threshold_pct` -> `-25` (critical)
- `nvme_wear`: `percentage_used >= 80` -> `-25` (critical), `>= 50` -> `-15` (warning), `>= 20` -> `-8` (warning), `>= 10` -> `-4` (info)
- `tbw_nominal`: if `bytes_written_total / (rated_tbw * 1e12) >= 0.8` -> `-15` (critical), `>= 0.5` -> `-8` (warning), `>= 0.3` -> `-4` (info)
- `nvme_temp`: `>= 70 C` -> `-15` (critical), `>= 55 C` -> `-6` (warning)
- `disk_free`: primary data volume `free_pct < 10` -> `-18` (critical), `< 20` -> `-10` (warning)
- `write_rate`: `disk_write_bps >= crit` (default 200 MiB/s) -> `-20` (critical), `>= warn` (default 50 MiB/s) -> `-8` (warning)
- `memory_pressure`: `level >= 4` (critical) -> `-20`, `level == 2` (warning) -> `-10`
- `combined_mem_swap`: `(mem_used + swap_used) / mem_total >= 2.0` -> `-20` (critical), `>= 1.25` -> `-10` (warning)
- `swap_used`: `swap_used_bytes >= 16 GiB` -> `-12` (critical), `>= 4 GiB` -> `-6` (warning)
- `cpu_load`: `cpu_total_pct >= 90` -> `-12` (critical), `>= 75` -> `-5` (warning)
- `stale_vulnerable_daemons`: live daemon with `ls_version < 2.40.1` -> `-15` (critical); installed vulnerable app/CLI -> `-6` (warning)
- `oversized_task_logs`: any `task-*.log >= 50 MiB` -> `-10` (critical), `>= 5 MiB` -> `-5` (warning), active `O_TRUNC` detected -> `-20` (critical)
- `sqlite_wal_churn`: any DB `wal_to_db_ratio >= 50` (and `wal_bytes >= 10 MiB`) -> `-10` (warning); `page_size_32k_count > 0` -> `-3` (info)
- `fd_pressure`: `open_fds / max_fds >= 0.9` -> `-12` (critical), `>= 0.75` -> `-5` (warning)
- `self_write_budget`: `throttled == true` -> `-5` (warning)

Grade mapping: `>= 85` `"healthy"`, `>= 65` `"watch"`, `>= 40` `"degraded"`, `< 40` `"critical"`.

## 4. Default Guardrail Policy Rules (14 rules)

1. `ssd_write_rate_mibs` (SSD write rate, `MiB/s`, warn `50`, crit `200`, `notify`, cooldown `300`, sustain `10`)
2. `ssd_daily_write_gib` (Daily SSD writes, `GiB/day`, warn `100`, crit `500`, `notify`, cooldown `3600`, sustain `0`)
3. `ssd_wear_pct` (NVMe wear used, `%`, warn `20`, crit `80`, `notify`, cooldown `86400`, sustain `0`)
4. `ssd_temp_c` (NVMe temperature, `C`, warn `55`, crit `70`, `notify`, cooldown `300`, sustain `15`)
5. `disk_free_pct` (Minimum free disk space, `%`, warn `20`, crit `10`, `notify`, cooldown `3600`, sustain `0` — lower is worse)
6. `mem_swap_ratio_pct` (Combined RAM + swap of RAM, `%`, warn `125`, crit `200`, `notify`, cooldown `300`, sustain `15`)
7. `swap_used_gib` (Swap space used, `GiB`, warn `4`, crit `16`, `notify`, cooldown `600`, sustain `15`)
8. `swapout_rate_mibs` (Swap-out write rate, `MiB/s`, warn `10`, crit `50`, `notify`, cooldown `300`, sustain `10`)
9. `proc_footprint_gib` (Single process memory footprint, `GiB`, warn `8`, crit `24`, `notify`, cooldown `300`, sustain `30`)
10. `proc_write_rate_mibs` (Single process write rate, `MiB/s`, warn `25`, crit `100`, `notify`, cooldown `300`, sustain `10`)
11. `cpu_total_pct` (Total CPU utilization, `%`, warn `75`, crit `90`, `notify`, cooldown `300`, sustain `30`)
12. `task_log_size_mib` (Background task log size, `MiB`, warn `5`, crit `50`, `notify`, cooldown `1800`, sustain `0`)
13. `wal_ratio` (SQLite WAL-to-DB ratio, `x`, warn `10`, crit `100`, `notify`, cooldown `600`, sustain `0`)
14. `fd_used_pct` (System open file descriptors, `%`, warn `75`, crit `90`, `notify`, cooldown `600`, sustain `10`)

Global guard mode (`settings.guard_mode`): `"observe"` (default — never signals processes), `"dry_run"` (logs what it would do with `outcome="dry_run"`), `"protect"` (executes configured `action_mode` on non-protected user-owned runaway processes after `sustain_sec` and `cooldown_sec`).
Meeting/Focus Guard (`settings.meeting_guard`): boolean, default `false`; when `true`, applies a `0.75` multiplier to CPU, memory, and process write-rate thresholds.

## 5. HTTP API Endpoints (`/api/v1/*`)

| Method | Path | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | Public | Liveness: `{status, version, edition, uptime_sec}` |
| `GET` | `/metrics` | viewer+ | Prometheus/OpenMetrics text (`text/plain; version=0.0.4; charset=utf-8`) |
| `GET` | `/api/v1/auth/status` | Public | `{authenticated, role, auth_mode, tls_enabled, expires_at_ms, csrf_token}` (`csrf_token` only when authenticated) |
| `GET` | `/api/v1/auth/csrf` | Public | Issues pre-auth CSRF cookie + `{csrf_token}` |
| `POST` | `/api/v1/auth/login` | Public + CSRF | Body `{token}` -> sets session cookie, returns `{authenticated: true, role, csrf_token, expires_at_ms}` |
| `POST` | `/api/v1/auth/logout` | viewer+ + CSRF | Invalidates session cookie, returns `{ok: true}` |
| `GET` | `/api/v1/snapshot` | viewer+ | Full live `Snapshot` JSON (host, health, cpu, memory, ssd, volumes, thermal, battery, network, fds, processes_summary, top_writers, top_memory, top_cpu, leak_suspects, agy_summary, self_budget, alerts_summary, settings_summary) |
| `GET` | `/api/v1/stream` | viewer+ | SSE stream emitting `event: snapshot` (every sample interval), `event: alert`, `event: heartbeat` (15s) |
| `GET` | `/api/v1/history` | viewer+ | Query `?range=1m|5m|15m|1h|6h|24h|7d|30d|1y|all` -> `{range, tier, points: [...], smart_points: [...], daily_writers: [...]}` |
| `GET` | `/api/v1/ssd` | viewer+ | Detailed NVMe SMART, endurance projections, `nominal_tbw_presets`, volumes, category write attribution, `ramdisk_advice`, `smart_history` |
| `GET` | `/api/v1/processes` | viewer+ | Query `?category=&q=&sort=phys_written_bytes&order=desc&limit=250&orphans_only=false` -> `{captured_at_ms, total_processes, returned_processes, categories, groups, processes}` |
| `GET` | `/api/v1/processes/{pid}` | viewer+ | Detailed single process + parent chain + children PIDs + safety-interlock flags + rolling history |
| `POST` | `/api/v1/processes/{pid}/action` | admin + CSRF | Body `{action: "renice"|"pause"|"resume"|"term"|"kill", nice_delta?: int, dry_run?: bool, reason?: str}` -> executes with interlocks + audit log |
| `GET` | `/api/v1/antigravity` | viewer+ | Latest cached forensic scan (`versions`, `advisories`, `daemons`, `task_logs`, `sqlite_audit`, `profiles`, `duplicates`, `idle_churn`, `quota_watch`, `crash_logs`) |
| `POST` | `/api/v1/antigravity/scan` | admin + CSRF | Triggers fresh read-only forensic scan (returns updated report; optional `{include_deep_sizes?: bool}`) |
| `POST` | `/api/v1/antigravity/probe-log` | admin + CSRF | Body `{path: str, duration_ms?: int (200..10000), interval_ms?: int (5..200)}` -> live `O_TRUNC` & WAF burst probe (path strictly confined to configured gemini roots!) |
| `POST` | `/api/v1/antigravity/update-component` | admin + CSRF | Body `{component: "antigravity_desktop"\|"antigravity_ide"\|"agy_cli"\|"vscode_extension"\|"language_server", dry_run?: bool}` (default `dry_run: true`) -> previews or runs a server-constructed, allow-listed updater (never arbitrary paths/args; returns `409` if another update is already running), rescans versions after CLI upgrades, and records a redacted `audit_log` entry |
| `POST` | `/api/v1/workspace/audit` | admin + CSRF | Body `{path: str}` -> audits workspace exclusions, unignored build dirs, giant single-line files, returns findings + recommended `.antigravityignore` & `.vscode/settings.json` snippet (path confined to allowed workspace roots) |
| `POST` | `/api/v1/workspace/apply-exclusions` | admin + CSRF | Body `{path: str, target: "antigravityignore"|"geminiignore"|"vscode_settings", dry_run?: bool}` -> backs up prior file into quarantine (if exists) and writes/merges exclusions |
| `POST` | `/api/v1/remediate` | admin + CSRF | Body `{kind: "quarantine_task_log"|"quarantine_stale_daemon"|"quarantine_crash_log", paths: [str], compress?: bool, dry_run?: bool, reason?: str}` (default `dry_run: true`!) |
| `GET` | `/api/v1/quarantine` | viewer+ | `{items: [...]}` |
| `POST` | `/api/v1/quarantine/{item_id}/restore` | admin + CSRF | Body `{dry_run?: bool}` -> verifies SHA-256 and restores file to original path (refuses overwrite unless missing or safe) |
| `POST` | `/api/v1/cycle/preflight` | admin + CSRF | Body `{pids: [int]}` -> evaluates active WAL, hot task logs, cooldown, interlocks, returns per-PID safety verdict & plan |
| `POST` | `/api/v1/cycle/execute` | admin + CSRF | Body `{pids: [int], dry_run?: bool, force_if_busy?: bool, reason?: str}` -> graceful `SIGTERM` (never `SIGKILL` automatically in cycle) on eligible PIDs + audit receipt |
| `GET` | `/api/v1/alerts` | viewer+ | Query `?state=&severity=&category=&limit=200` -> `{alerts: [...], counts: {open_count, ack_count, muted_count, resolved_count, critical_open, warning_open}}` |
| `POST` | `/api/v1/alerts/{alert_id}/state` | admin + CSRF | Body `{state: "acknowledged"|"muted"|"resolved"|"open", mute_minutes?: int}` |
| `GET` | `/api/v1/policies` | viewer+ | `{guard_mode, meeting_guard, policies: [...]}` |
| `POST` | `/api/v1/policies` | admin + CSRF | Body `{guard_mode?, meeting_guard?, policies?: [{rule_id, enabled, warn_threshold, crit_threshold, action_mode, cooldown_sec, sustain_sec}]}` |
| `GET` | `/api/v1/audit` | viewer+ | Query `?limit=200&offset=0` -> `{entries: [...], total_entries}` |
| `GET` | `/api/v1/audit/verify` | viewer+ | `{valid, checked_entries, head_hash, broken_seq, reason}` |
| `GET` | `/api/v1/storage` | viewer+ | Persistence stats: SQLite version, pragmas, tier counts, ring buffer stats, DB/WAL/freelist bytes, self-write budget, `memory_only` flag |
| `POST` | `/api/v1/storage/action` | admin + CSRF | Body `{action: "flush"|"compact"|"integrity_check"|"benchmark"}` -> runs and returns result (benchmark runs strictly in a temporary directory with bounded small sample count and cleans up immediately!) |
| `GET` | `/api/v1/settings` | viewer+ | `{settings: {...}}` |
| `POST` | `/api/v1/settings` | admin + CSRF | Body `{rated_tbw?, sample_interval_sec?, flush_interval_sec?, daily_write_budget_bytes?, guard_mode?, meeting_guard?, gemini_roots?, workspace_roots?, quota_cache_path?, protected_names?, retention_1m_days?, retention_1h_days?, retention_1d_days?}` |
| `GET` | `/api/v1/export` | viewer+ | Query `?format=json|csv|markdown&redact=true|false` -> downloadable diagnostic bundle with `Content-Disposition: attachment` and `X-Report-SHA256` header (CSV header: `section,metric,reading,unit`; finite negative numbers are left unquoted, formula prefixes `= + - @ \t \r` are prefixed with `'`) |

Note on `/api/v1/workspace/audit`: require `admin` (since it is a `POST` reading arbitrary paths within configured `workspace_roots`), and default `workspace_roots` to `[HOME]` (excluding sensitive dirs like `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gcloud`, `~/Library/Keychains`, and any symlink escaping the root!).

## 6. Key JSON Object Shapes (Exact Field Names)

### `Snapshot`
```json
{
  "schema_version": "1.0.0",
  "edition": "python",
  "version": "1.2.0",
  "captured_at_ms": 0,
  "sample_seq": 0,
  "host": {
    "hostname": "string",
    "os_name": "macOS",
    "os_version": "string",
    "kernel_version": "string",
    "arch": "arm64",
    "cpu_brand": "string",
    "uptime_sec": 0,
    "boot_time_ms": 0,
    "username": "string"
  },
  "health": {
    "score": 0,
    "grade": "healthy",
    "factors": [
      { "id": "string", "label": "string", "category": "string", "penalty": 0, "severity": "info", "detail": "string" }
    ]
  },
  "cpu": {
    "total_pct": 0.0,
    "user_pct": 0.0,
    "system_pct": 0.0,
    "idle_pct": 0.0,
    "nice_pct": 0.0,
    "logical_cores": 0,
    "perf_cores": 0,
    "eff_cores": 0,
    "load_1m": 0.0,
    "load_5m": 0.0,
    "load_15m": 0.0,
    "cores": [
      { "core_index": 0, "cluster": "E", "total_pct": 0.0, "user_pct": 0.0, "system_pct": 0.0, "idle_pct": 0.0 }
    ]
  },
  "memory": {
    "total_bytes": 0,
    "used_bytes": 0,
    "available_bytes": 0,
    "free_bytes": 0,
    "active_bytes": 0,
    "inactive_bytes": 0,
    "wired_bytes": 0,
    "compressed_bytes": 0,
    "compressor_stored_bytes": 0,
    "compressor_ratio": null,
    "purgeable_bytes": 0,
    "file_backed_bytes": 0,
    "anonymous_bytes": 0,
    "used_pct": 0.0,
    "pressure_level": 1,
    "pressure_label": "normal",
    "pressure_free_pct": null,
    "swap_total_bytes": 0,
    "swap_used_bytes": 0,
    "swap_free_bytes": 0,
    "swap_encrypted": null,
    "swapfile_count": 0,
    "swapfiles": [{ "name": "string", "size_bytes": 0 }],
    "combined_used_bytes": 0,
    "combined_ratio_pct": 0.0,
    "swapins_total_bytes": 0,
    "swapouts_total_bytes": 0,
    "swapout_bps": 0.0,
    "swapin_bps": 0.0,
    "pageins_total": 0,
    "pageouts_total": 0,
    "compressions_total": 0,
    "decompressions_total": 0,
    "page_size_bytes": 0
  },
  "ssd": {
    "available": true,
    "source_kind": "iokit_nvme_smart",
    "unavailable_reason": null,
    "device_id": "disk0",
    "model_name": "string",
    "firmware_rev": "string",
    "serial_masked": "****0000",
    "capacity_bytes": 0,
    "block_size_bytes": 0,
    "trim_supported": null,
    "smart_status": "Verified",
    "nand_info": {
      "vendor": null,
      "cell_type": null,
      "bits_per_cell": null,
      "page_size_bytes": null,
      "chip_id": null,
      "encryption": null
    },
    "smart": {
      "critical_warning": 0,
      "warning_flags": [],
      "temperature_c": null,
      "available_spare_pct": null,
      "spare_threshold_pct": null,
      "percentage_used": null,
      "data_units_read": null,
      "data_units_written": null,
      "bytes_read_total": null,
      "bytes_written_total": null,
      "host_read_cmds": null,
      "host_write_cmds": null,
      "controller_busy_min": null,
      "power_cycles": null,
      "power_on_hours": null,
      "unsafe_shutdowns": null,
      "media_errors": null,
      "error_log_entries": null
    },
    "io": {
      "boot_read_bytes": 0,
      "boot_write_bytes": 0,
      "boot_read_ops": 0,
      "boot_write_ops": 0,
      "read_bps": 0.0,
      "write_bps": 0.0,
      "read_iops": 0.0,
      "write_iops": 0.0,
      "write_to_read_ratio": null,
      "read_errors": 0,
      "write_errors": 0
    },
    "endurance": {
      "rated_tbw": 300,
      "rated_tbw_source": "nominal_reference",
      "tbw_written": null,
      "tbw_used_pct": null,
      "controller_used_pct": null,
      "lifetime_gb_per_poh": null,
      "lifetime_gb_per_day": null,
      "boot_gb_per_day": null,
      "rolling_gb_per_day": null,
      "dwpd_lifetime": null,
      "dwpd_boot": null,
      "est_days_remaining_nominal": null,
      "est_days_remaining_controller": null,
      "free_space_waf_risk": "low"
    }
  },
  "volumes": [
    {
      "mount_point": "/",
      "device": "string",
      "fs_type": "string",
      "total_bytes": 0,
      "used_bytes": 0,
      "free_bytes": 0,
      "used_pct": 0.0,
      "free_pct": 0.0,
      "is_primary_data": true,
      "waf_risk": "low"
    }
  ],
  "thermal": {
    "state": "nominal",
    "nvme_temp_c": null,
    "battery_temp_c": null,
    "zones": [{ "name": "string", "temp_c": 0.0 }],
    "warning_note": null
  },
  "battery": {
    "present": false,
    "charge_pct": null,
    "is_charging": false,
    "external_connected": false,
    "cycle_count": null,
    "health_pct": null,
    "voltage_mv": null,
    "amperage_ma": null,
    "power_watts": null,
    "temperature_c": null,
    "time_remaining_min": null
  },
  "network": {
    "rx_total_bytes": 0,
    "tx_total_bytes": 0,
    "rx_bps": 0.0,
    "tx_bps": 0.0,
    "rx_errors": 0,
    "tx_errors": 0
  },
  "fds": {
    "open_fds": 0,
    "max_fds": 0,
    "max_fds_per_proc": 0,
    "used_pct": 0.0,
    "proc_count": 0,
    "max_procs": 0
  },
  "processes_summary": {
    "total_processes": 0,
    "agy_process_count": 0,
    "agy_cpu_pct": 0.0,
    "agy_footprint_bytes": 0,
    "agy_phys_written_bytes": 0,
    "agy_logical_written_bytes": 0,
    "agy_write_bps": 0.0,
    "orphan_agy_count": 0,
    "duplicate_ls_count": 0,
    "leak_suspect_count": 0,
    "indexing_loop_suspect_count": 0,
    "by_category": [
      { "category": "antigravity", "label": "Antigravity", "proc_count": 0, "cpu_pct": 0.0, "footprint_bytes": 0, "phys_written_bytes": 0, "logical_written_bytes": 0, "write_bps": 0.0 }
    ]
  },
  "top_writers": [],
  "top_memory": [],
  "top_cpu": [],
  "leak_suspects": [],
  "agy_summary": {
    "last_scan_ms": null,
    "scan_in_progress": false,
    "total_profile_bytes": 0,
    "task_log_count": 0,
    "task_log_bytes": 0,
    "oversized_log_count": 0,
    "critical_log_count": 0,
    "hot_log_count": 0,
    "truncation_events": 0,
    "sqlite_db_count": 0,
    "sqlite_total_bytes": 0,
    "sqlite_wal_bytes": 0,
    "sqlite_freelist_bytes": 0,
    "sqlite_32k_count": 0,
    "max_wal_ratio": 0.0,
    "live_daemon_count": 0,
    "stale_daemon_count": 0,
    "vulnerable_live_daemon_count": 0,
    "vulnerable_install_count": 0,
    "unannotated_backlog": 0,
    "duplicate_bytes_est": 0,
    "idle_churn_detected": false
  },
  "self_budget": {
    "memory_only": false,
    "day_utc": "2026-12-15",
    "budget_bytes": 5242880,
    "physical_bytes_today": 0,
    "logical_bytes_today": 0,
    "proc_phys_written_bytes": 0,
    "proc_logical_written_bytes": 0,
    "db_bytes": 0,
    "wal_bytes": 0,
    "flush_count_today": 0,
    "used_pct": 0.0,
    "throttled": false,
    "flush_interval_sec": 300,
    "pending_rollups": 0,
    "ring_len": 0,
    "ring_capacity": 1800
  },
  "alerts_summary": {
    "open_count": 0,
    "ack_count": 0,
    "muted_count": 0,
    "resolved_count": 0,
    "critical_open": 0,
    "warning_open": 0,
    "top_open": []
  },
  "settings_summary": {
    "guard_mode": "observe",
    "meeting_guard": false,
    "sample_interval_sec": 2,
    "flush_interval_sec": 300,
    "rated_tbw": 300
  }
}
```

### `ProcessItem`
`pid`, `ppid`, `uid`, `user`, `name`, `app_group`, `category` (`"antigravity"|"agent_mcp"|"vm_container"|"browser"|"companion"|"build_index"|"system"|"other"`), `exe_path`, `cmdline_redacted`, `state`, `elapsed_sec`, `start_time_ms`, `cpu_pct`, `mem_pct`, `rss_bytes`, `vsz_bytes`, `footprint_bytes`, `peak_footprint_bytes`, `phys_read_bytes`, `phys_written_bytes`, `logical_written_bytes`, `read_bps`, `write_bps`, `logical_write_bps`, `write_amp_ratio`, `write_to_read_ratio`, `pageins`, `interrupt_wakeups`, `idle_wakeups`, `open_fds`, `leak_slope_mib_per_min`, `is_orphan`, `is_stale_binary`, `is_indexing_suspect`, `is_leak_suspect`, `is_protected`, `protected_reason`, `io_available`.

### `AntigravityReport` (`GET /api/v1/antigravity`)
- `scan_id`, `started_at_ms`, `finished_at_ms`, `duration_ms`, `roots_scanned: [str]`
- `versions`: `[{component, display_name, installed, version, path, fixed_version, status ("patched"|"vulnerable"|"check_daemon"|"not_installed"|"unknown"), installed_at_ms, binary_mtime_ms, binary_inode, advisory_ids: [str]}]`
- `advisories`: array of advisory objects (`advisories` field loaded from `contracts/advisories.json`)
- `daemons`: `[{descriptor_path, profile, pid, http_port, https_port, ls_version, alive, status ("patched"|"vulnerable_live"|"stale_binary"|"dead_stale"|"unknown"), disk_version, started_before_update, elapsed_sec, footprint_bytes, phys_written_bytes, logical_written_bytes, write_bps, cpu_pct, is_orphan, mtime_ms}]` (ZERO `csrfToken`!)
- `task_logs`: `{total_count, total_bytes, oversized_count, critical_count, hot_count, truncation_events, items: [{path, profile, conversation_id, filename, size_bytes, mtime_ms, inode, severity ("ok"|"watch"|"warning"|"critical"), is_hot, is_duplicate, truncation_count, max_line_bytes_sampled, single_line_hazard, est_rewrite_gib_per_hr}]}` (top 100 by size + all hot/truncated)
- `sqlite_audit`: `{total_count, total_bytes, total_wal_bytes, total_freelist_bytes, freelist_pct, page_size_counts: {"4096": int, "32768": int}, page_size_32k_count, max_wal_ratio, high_wal_count, items: [{path, profile, filename, db_bytes, wal_bytes, shm_bytes, page_size, page_count, freelist_count, freelist_bytes, freelist_pct, change_counter, wal_checkpoint_seq, wal_salt, wal_to_db_ratio, wal_delta_bytes, mtime_ms, is_summary_db, is_clone_suspect, severity}]}` (top 100 by size/WAL + all summary DBs)
- `profiles`: `[{profile, path, exists, total_bytes, brain_bytes, conversations_bytes, log_bytes, other_bytes, brain_count, annotation_count, unannotated_gap, db_count, task_log_count, size_estimated}]`
- `duplicates`: `{duplicate_conversation_count, duplicate_bytes_est, items: [{conversation_id, profiles: [str], db_bytes_each, reclaimable_bytes_est}]}`
- `idle_churn`: `{detected, summary_db_mtime_ms, summary_wal_bytes, summary_wal_delta_bytes, proto_mtime_ms, proto_bytes, recent_annotation_updates, unannotated_backlog, active_task_logs, note}`
- `quota_watch`: `{configured, available, source_path, last_updated_ms, idle_drop_detected, note, buckets: [{name, remaining_pct, delta_pct, reset_hint}]}`
- `crash_logs`: `[{path, profile, filename, size_bytes, mtime_ms, pid_hint, pid_alive}]`

### `HistoryPoint` (Tier 0 & Tier 1/2/3 unified)
`ts_ms`, `sample_count`, `cpu_avg_pct`, `cpu_max_pct`, `load_1m_avg`, `mem_used_avg_bytes`, `mem_used_max_bytes`, `mem_pressure_max`, `swap_used_max_bytes`, `swapout_delta_bytes`, `disk_read_delta_bytes`, `disk_write_delta_bytes`, `disk_write_max_bps`, `disk_read_max_bps`, `agy_write_delta_bytes`, `agy_footprint_max_bytes`, `agy_cpu_avg_pct`, `nvme_temp_max_c`, `battery_watts_avg`, `net_rx_delta_bytes`, `net_tx_delta_bytes`, `open_fds_max`, `health_score_min`.

## 7. CLI Subcommands (Identical in `agy-guard-py` and `agy-guard`)

- `serve [--host 127.0.0.1] [--port 8765] [--db PATH | --memory] [--web-dir PATH] [--token-file PATH] [--viewer-token-file PATH] [--require-token] [--tls-cert PATH --tls-key PATH] [--allow-remote] [--allow-insecure-remote] [--allowed-hosts HOST ...] [--allowed-origins ORIGIN ...] [--sample-interval SEC (1..60)] [--flush-interval SEC (10..86400)] [--gemini-root PATH ...] [--workspace-root PATH ...] [--rate-limit N] [--login-rate-limit N] [--open] [--no-initial-scan]`
- `check [--json] [--gemini-root PATH ...] [--rated-tbw N]` (exit `0` healthy, `1` watch/warning, `2` degraded/critical)
- `smart [--json] [--rated-tbw N]`
- `scan [--json] [--gemini-root PATH ...] [--deep]`
- `probe-log <PATH> [--gemini-root PATH ...] [--duration-ms 3000] [--interval-ms 20] [--json]`
- `audit-workspace <PATH> [--json] [--apply antigravityignore|geminiignore|vscode_settings] [--db PATH]`
- `doctor [--json] [--db PATH] [--gemini-root PATH ...]`
- `remediate --kind quarantine_task_log|quarantine_stale_daemon|quarantine_crash_log --path <P> [--gemini-root PATH ...] [--apply] [--no-compress] [--db PATH] [--json]` (dry-run unless `--apply`; exit `1` if any item is denied or failed)
- `export [--format json|csv|markdown] [--no-redact] [--out PATH] [--db PATH]`
- `db <stats|verify-audit|compact|integrity|migrate> [--db PATH] [--json]` (`stats`, `verify-audit`, `integrity`, and `compact` exit `2` if the DB file does not exist)
- `bench-storage [--samples 300] [--json]` (runs in temp dir, measures exact bytes written for: `naive_json_rewrite`, `naive_sqlite_32k_full`, `coalesced_sqlite_4k_strict`)
- `version [--json]`

## 8. Safety Interlocks for Process Actions

Always refuse (`403` / `outcome="denied"`):
1. `pid <= 1` (kernel / `launchd` / `init`).
2. `pid == self_pid` or `pid == parent_pid`.
3. Process owned by a different UID than the current user (unless explicitly running as root, and even then never `uid == 0` protected system processes).
4. Protected process names (case-insensitive): `kernel_task`, `launchd`, `windowserver`, `loginwindow`, `opendirectoryd`, `securityd`, `systemd`, `systemd-journald`, `sshd`, `init`, `kthreadd`, `dock`, `finder`, `systemuiserver`, `santad`, plus any user-configured `protected_names`.
5. `action` outside `{"renice", "pause", "resume", "term", "kill"}`. `nice_delta` clamped/validated to `1..=20` (only lowers priority, never raises).
6. For `remediate`: canonicalize path with `realpath`, verify it stays strictly inside an allowed `gemini_root` (with trailing separator check — no symlink escape, no `..`), verify filename matches the exact allowed pattern (`task-*.log` inside `.system_generated/tasks/`, `hub_*.json` inside `daemon/` with **dead** PID, or `crash_*.log` inside `crashes/` with **dead** PID), and refuse to quarantine an active/hot `task-*.log` modified within the last 60 seconds!

## 9. Secondary Endpoint Response Shapes (Exact Field Names)

- `GET /api/v1/ssd`:
  `{ssd, volumes, nominal_tbw_presets, by_category, top_writers, smart_history: [SmartSnapshot], daily_writers: [DailyWriter], ramdisk_advice: {platform, recommended, available_ram_bytes, suggested_size_mib, reason, create_command, unmount_command}}`
  (Only set `recommended: true` when `available_ram_bytes >= 8 GiB` and `swap_used_bytes < 2 GiB` and `pressure_level == 1`, so a RAM disk never worsens swapping!)
- `GET /api/v1/processes/{pid}`:
  `{process: ProcessItem, parent_chain: [{pid, name, app_group}], children: [{pid, name, cpu_pct, footprint_bytes, phys_written_bytes}], allowed_actions: [str], history: [{ts_ms, cpu_pct, footprint_bytes, write_bps}]}`
- `POST /api/v1/processes/{pid}/action`:
  `{ok, pid, action, dry_run, outcome ("ok"|"dry_run"|"denied"|"failed"), message, audit_seq}`
- `POST /api/v1/antigravity/probe-log`:
  `{path, started_at_ms, duration_ms, interval_ms, sample_count, initial_bytes, final_bytes, net_delta_bytes, initial_inode, final_inode, inode_changed, truncation_count, zero_drop_count, agy_phys_write_delta_bytes, agy_logical_write_delta_bytes, empirical_waf, verdict ("clean"|"truncation_detected"|"high_amplification"|"idle"), summary, samples: [{elapsed_ms, size_bytes, inode, truncated}]}`
  (Note: `duration_ms` accepted in `200..=10000`, `interval_ms` in `5..=200`.)
- `POST /api/v1/antigravity/update-component`:
  `{ok, component, display_name, installed, installed_version, fixed_version, dry_run, method ("cli_update"|"vscode_cli"|"homebrew_cask"|"open_app"|"manual_only"), supported, outcome ("dry_run"|"updated"|"up_to_date"|"opened_app"|"manual_required"|"failed"|"timeout"), message, command_display: [str] | null, manual_steps: [str], docs_url: str | null, warning: str | null, requires_restart_of_pids: [int], exit_code: int | null, output_excerpt, new_version: str | null, rescan_recommended, audit_seq}`
  (Server-constructed allow-list only, `shell=false`, sanitized environment without `AGY_GUARD_*` secrets, bounded timeout (`120s` CLI/cask, `10s` macOS `open -a`), ANSI-stripped & secret-redacted `output_excerpt` capped at `16 KiB`. `audit_log` uses `action="component.update"` and schema-compliant `outcome` in `{"ok","dry_run","denied","failed"}` with exact `result` in `detail_json`. Never reports `"updated"` unless a CLI/cask updater exits `0` and `new_version != installed_version`.)
- `POST /api/v1/workspace/audit`:
  `{path, scanned_at_ms, exists, ignore_files: [{name, exists, pattern_count}], has_vscode_watcher_exclude, unignored_dirs: [{rel_path, kind, reason}], large_single_line_files: [{rel_path, size_bytes, max_line_bytes, reason}], missing_patterns: [str], risk_level ("low"|"medium"|"high"), recommended_ignore_text, recommended_vscode_settings, skipped_entries, capped}`
  (Bounded walk: max depth 4, max 5,000 entries, never crosses symlinks, checks first 4 MiB of files >= 1 MiB for lines > 256 KiB without `\n`.)
- `POST /api/v1/workspace/apply-exclusions`:
  `{ok, path, target, target_file, dry_run, added_patterns: [str], backup_item_id, preview_text, message, audit_seq}`
- `POST /api/v1/remediate`:
  `{kind, dry_run, results: [{path, ok, outcome ("ok"|"dry_run"|"denied"|"failed"), message, item_id, original_bytes, archive_bytes, sha256_hex}], total_reclaimed_bytes, audit_seq}`
- `GET /api/v1/quarantine`:
  `{items: [{item_id, item_kind, original_path, archive_path, original_bytes, archive_bytes, sha256_hex, compressed, status, created_at_ms, updated_at_ms, reason}]}`
- `POST /api/v1/quarantine/{item_id}/restore`:
  `{ok, item_id, dry_run, original_path, sha256_verified, message, audit_seq}`
- `POST /api/v1/cycle/preflight`:
  `{checked_at_ms, active_hot_logs, active_wal_bytes, plans: [{pid, name, app_group, alive, eligible, busy, busy_reasons: [str], blocked_reason, cooldown_remaining_sec, ls_version, footprint_bytes, phys_written_bytes, recommended_action}]}`
- `POST /api/v1/cycle/execute`:
  `{dry_run, results: [{pid, ok, outcome, message, audit_seq}]}`
- `GET /api/v1/storage`:
  `{edition, sqlite_version, schema_version, db_path, memory_only, pragmas: {page_size, journal_mode, synchronous, temp_store, wal_autocheckpoint, journal_size_limit, auto_vacuum}, sizes: {db_bytes, wal_bytes, shm_bytes, page_count, freelist_count, freelist_bytes}, tiers: {ring_len, ring_capacity, pending_1m, rollups_1m_count, rollups_1h_count, rollups_1d_count, smart_snapshots_count, process_writes_daily_count, alerts_count, policies_count, quarantine_count, audit_count, scan_runs_count}, self_budget, last_flush_ms, last_benchmark}`
- `POST /api/v1/storage/action`:
  `{ok, action, message, detail, audit_seq}`
  When `action == "benchmark"`, `detail` is:
  `{sample_count, flush_batch_size, modes: [{mode, label, page_size, transactions, bytes_written_est, final_file_bytes, wal_peak_bytes, elapsed_ms, bytes_per_sample, amp_vs_coalesced}]}`
  where `modes` has `naive_json_rewrite`, `naive_sqlite_32k_full`, and `coalesced_sqlite_4k_strict` (bounded to `sample_count = 120` via HTTP, configurable via CLI `bench-storage --samples N`, measured strictly via real temp-dir file I/O + cleanup!).
- `GET /api/v1/settings`:
  `{settings: {rated_tbw, sample_interval_sec, flush_interval_sec, daily_write_budget_bytes, guard_mode, meeting_guard, gemini_roots, workspace_roots, quota_cache_path, protected_names, retention_1m_days, retention_1h_days, retention_1d_days, quarantine_dir}}`
- `GET /api/v1/history`:
  `{range, tier ("ring"|"1m"|"1h"|"1d"), points: [HistoryPoint], smart_points: [SmartSnapshot], daily_writers: [DailyWriter]}`
  Range-to-tier mapping: `1m|5m|15m|1h` -> `ring` (merged with `1m` fallback if ring empty after restart); `6h|24h|7d` -> `1m` (includes pending unflushed 1m buckets in RAM!); `30d|1y` -> `1h`; `all` -> `1d`.
- `GET /api/v1/alerts`:
  `{alerts: [AlertItem], counts: {open_count, ack_count, muted_count, resolved_count, critical_open, warning_open}}`
- `POST /api/v1/alerts/{alert_id}/state`:
  `{ok, alert: AlertItem, audit_seq}`
- `GET /metrics` (OpenMetrics/Prometheus text, prefix `agy_guard_`, 30 metrics):
  - **Counters (`# TYPE ... counter`):** `agy_guard_nvme_bytes_written_total`, `agy_guard_nvme_bytes_read_total`, `agy_guard_nvme_media_errors_total`.
  - **Gauges (`# TYPE ... gauge`):** `agy_guard_health_score`, `agy_guard_cpu_total_pct`, `agy_guard_memory_used_bytes`, `agy_guard_memory_total_bytes`, `agy_guard_swap_used_bytes`, `agy_guard_swapout_bytes_per_sec`, `agy_guard_disk_read_bytes_per_sec`, `agy_guard_disk_write_bytes_per_sec`, `agy_guard_nvme_percentage_used`, `agy_guard_nvme_temperature_celsius`, `agy_guard_nvme_available_spare_pct`, `agy_guard_nvme_critical_warning`, `agy_guard_volume_free_pct{mount="..."}` (omitted when no volumes are mounted), `agy_guard_open_fds`, `agy_guard_max_fds`, `agy_guard_antigravity_processes`, `agy_guard_antigravity_footprint_bytes`, `agy_guard_antigravity_write_bytes_per_sec`, `agy_guard_vulnerable_live_daemons`, `agy_guard_stale_daemons`, `agy_guard_task_log_bytes_total`, `agy_guard_task_log_oversized_count`, `agy_guard_sqlite_bytes_total`, `agy_guard_sqlite_32k_count`, `agy_guard_self_write_bytes_today`, `agy_guard_self_write_throttled`, `agy_guard_alerts_open{severity="..."}`.
  - All 7 `agy_guard_nvme_*` metrics MUST be omitted when `ssd.available` is `false` (never emit zero placeholders).
