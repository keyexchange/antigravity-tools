# API and CLI Reference

- **Version:** `1.2.0`
- **Author:** Professor Ash (ash@keyexchange.org)
- **Machine-readable spec:** [contracts/openapi.yaml](../contracts/openapi.yaml)
- **Full wire contract:** [contracts/CONTRACT.md](../contracts/CONTRACT.md)

Both `agy-guard-py` (Python) and `agy-guard` (Rust) expose the same HTTP API, SSE stream, OpenMetrics endpoint, and 12 CLI subcommands (see [PARITY.md](PARITY.md) for minor CLI flag and `check --json` shape differences).

## 1. Authentication

### Bearer token (CLI, scripts, Prometheus)

```bash
curl -sS -H "Authorization: Bearer $AGY_GUARD_TOKEN" \
  http://127.0.0.1:8765/api/v1/snapshot
```

Use `AGY_GUARD_VIEWER_TOKEN` for read-only consumers such as Prometheus or dashboards.

### Browser session cookie + CSRF

```bash
# 1. Fetch pre-auth CSRF token and cookie
CSRF=$(curl -sS -c /tmp/cj.txt http://127.0.0.1:8765/api/v1/auth/csrf | python3 -c "import sys,json; print(json.load(sys.stdin)['csrf_token'])")

# 2. Sign in (sets HttpOnly, SameSite=Strict session cookie)
SESS_CSRF=$(curl -sS -b /tmp/cj.txt -c /tmp/cj.txt -X POST \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: $CSRF" \
  -d "{\"token\":\"$AGY_GUARD_TOKEN\"}" \
  http://127.0.0.1:8765/api/v1/auth/login | python3 -c "import sys,json; print(json.load(sys.stdin)['csrf_token'])")

# 3. Call a mutating route with the session cookie and X-CSRF-Token
curl -sS -b /tmp/cj.txt -X POST \
  -H "Content-Type: application/json" \
  -H "X-CSRF-Token: $SESS_CSRF" \
  -d '{"action":"integrity_check"}' \
  http://127.0.0.1:8765/api/v1/storage/action
```

Tokens are never accepted in URL query parameters.

## 2. HTTP Endpoints (33 Paths)

| Method | Path | Role | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | Public | Liveness check (`status`, `version`, `edition`, `uptime_sec`) |
| `GET` | `/metrics` | `viewer` | Prometheus / OpenMetrics text exposition |
| `GET` | `/api/v1/auth/status` | Public | Current session state, role, TLS flag, and expiry |
| `GET` | `/api/v1/auth/csrf` | Public | Issues pre-auth CSRF cookie and token |
| `POST` | `/api/v1/auth/login` | Public + CSRF | Exchanges token for `HttpOnly` session cookie |
| `POST` | `/api/v1/auth/logout` | `viewer` + CSRF | Revokes active session |
| `GET` | `/api/v1/snapshot` | `viewer` | Latest live host, SSD, process, and Antigravity snapshot |
| `GET` | `/api/v1/stream` | `viewer` | SSE stream (`snapshot`, `alert`, `heartbeat` events) |
| `GET` | `/api/v1/history` | `viewer` | Multi-resolution history (`range=1m\|5m\|15m\|1h\|6h\|24h\|7d\|30d\|1y\|all`) |
| `GET` | `/api/v1/ssd` | `viewer` | NVMe SMART, endurance projections, volumes, RAM-disk advice |
| `GET` | `/api/v1/processes` | `viewer` | Filterable, sortable process list + category/app groups |
| `GET` | `/api/v1/processes/{pid}` | `viewer` | Single process, parent chain, children, allowed actions, history |
| `POST` | `/api/v1/processes/{pid}/action` | `admin` + CSRF | `renice`, `pause`, `resume`, `term`, or `kill` (with interlocks) |
| `GET` | `/api/v1/antigravity` | `viewer` | Latest cached forensic scan report |
| `POST` | `/api/v1/antigravity/scan` | `admin` + CSRF | Trigger fresh read-only scan (`include_deep_sizes` optional) |
| `POST` | `/api/v1/antigravity/probe-log` | `admin` + CSRF | Bounded `O_TRUNC` and write-amplification burst probe |
| `POST` | `/api/v1/antigravity/update-component` | `admin` + CSRF | Dry-run (default) or run allow-listed component updater (`cli_update`, `vscode_cli`, `homebrew_cask`, `open_app`, `manual_only`); `409` if busy |
| `POST` | `/api/v1/workspace/audit` | `admin` + CSRF | Audit workspace ignore rules and giant single-line files |
| `POST` | `/api/v1/workspace/apply-exclusions` | `admin` + CSRF | Preview or apply exclusion entries with backup |
| `POST` | `/api/v1/remediate` | `admin` + CSRF | Dry-run (default) or quarantine inactive logs / stale descriptors |
| `GET` | `/api/v1/quarantine` | `viewer` | List quarantined files and SHA-256 receipts |
| `POST` | `/api/v1/quarantine/{item_id}/restore` | `admin` + CSRF | Verify SHA-256 and restore a quarantined file |
| `POST` | `/api/v1/cycle/preflight` | `admin` + CSRF | Check busy state, WAL, hot logs, cooldown, and interlocks |
| `POST` | `/api/v1/cycle/execute` | `admin` + CSRF | Gracefully send `SIGTERM` to eligible PIDs |
| `GET` | `/api/v1/alerts` | `viewer` | Active and historical alerts + state counts |
| `POST` | `/api/v1/alerts/{alert_id}/state` | `admin` + CSRF | Set `open`, `acknowledged`, `muted`, or `resolved` |
| `GET` / `POST` | `/api/v1/policies` | `viewer` / `admin` | Read or update `guard_mode`, `meeting_guard`, and 14 rules |
| `GET` | `/api/v1/audit` | `viewer` | Paginated tamper-evident audit ledger |
| `GET` | `/api/v1/audit/verify` | `viewer` | Verify SHA-256 hash chain across every audit entry |
| `GET` | `/api/v1/storage` | `viewer` | SQLite PRAGMAs, tier counts, sizes, self-write budget |
| `POST` | `/api/v1/storage/action` | `admin` + CSRF | `flush`, `compact`, `integrity_check`, or `benchmark` |
| `GET` / `POST` | `/api/v1/settings` | `viewer` / `admin` | Read or update runtime settings (diff-only writes) |
| `GET` | `/api/v1/export` | `viewer` | Download `json`, `csv`, or `markdown` report with `X-Report-SHA256` |

## 3. Error Codes and Statuses

All error responses return `{"error_code": "...", "message": "..."}` with no stack traces or SQL text:

- `400` — invalid JSON, unknown parameter, or out-of-range value
- `401` — missing, expired, or invalid token / session
- `403` — insufficient role, invalid CSRF token, rejected `Host`/`Origin`, path outside allowed roots, or safety-interlock refusal
- `404` — unknown route, PID, alert ID, or quarantine item
- `405` — disallowed HTTP method (`PUT`, `DELETE`, `PATCH`, `TRACE`)
- `409` — conflict (`update_in_progress` when another component update is already running, or quarantine restore hash mismatch / existing file)
- `413` — request body larger than 64 KiB
- `415` — non-JSON `Content-Type` on a `POST` with a body
- `429` — rate limit exceeded (includes `Retry-After`)

## 4. CLI Subcommands (12 Commands)

Replace `agy-guard` with `python3 -B -m agy_guard` (from `python/`) or `agy-guard-py` when using the Python edition:

```bash
agy-guard serve --host 127.0.0.1 --port 8765 --web-dir ./dist --db ~/.local/share/agy-guard/agy-guard.db
agy-guard serve --memory                     # zero-write forensic mode
agy-guard check --json                       # exit 0=healthy, 1=watch, 2=degraded/critical
agy-guard smart --rated-tbw 300 --json       # NVMe SMART Log Page 0x02 + endurance
agy-guard scan --json                        # fast read-only Antigravity scan (--deep for full sizes)
agy-guard probe-log PATH --duration-ms 3000 --interval-ms 20 --json
agy-guard audit-workspace /path/to/repo --json
agy-guard doctor --json                      # actionable health and config checklist
agy-guard remediate --kind quarantine_stale_daemon --path PATH          # dry-run
agy-guard remediate --kind quarantine_stale_daemon --path PATH --apply  # archive + remove
agy-guard export --format markdown --out report.md                      # redacted by default
agy-guard db stats --db PATH --json          # stats | verify-audit | compact | integrity | migrate
agy-guard bench-storage --samples 300 --json # temp-dir write-amplification benchmark
agy-guard version --json
```
