# Operations Runbook

- **Version:** `1.2.0`
- **Author:** Professor Ash (ash@keyexchange.org)

## 1. Running as a Background Service

### macOS (`launchd`)

1. Create a `0600` admin token file:
   ```bash
   mkdir -p ~/.config/agy-guard "$HOME/Library/Application Support/agy-guard"
   chmod 700 ~/.config/agy-guard "$HOME/Library/Application Support/agy-guard"
   python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > ~/.config/agy-guard/admin.token
   chmod 600 ~/.config/agy-guard/admin.token
   ```
2. Copy [deploy/com.antigravity-guard.plist](../deploy/com.antigravity-guard.plist) to `~/Library/LaunchAgents/com.antigravity-guard.agent.plist`, replace `/path/to/antigravity-tools` and `/Users/YOU`, and load it:
   ```bash
   launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.antigravity-guard.agent.plist
   ```
3. The template sets `ProcessType=Background`, `LowPriorityIO=true`, `Nice=5`, `Umask=63` (`077`), and an explicit `PATH` covering Homebrew and system Python, writing logs to `~/Library/Logs/agy-guard.{out,err}.log` so monitoring never contends with foreground work or video calls.

### Linux (`systemd` user unit)

1. Install the `agy-guard` binary to `~/.local/bin/` and `rust/dist/` to `~/.local/share/agy-guard/dist/`.
2. Create `~/.config/agy-guard/admin.token` (`chmod 600`).
3. Copy [deploy/agy-guard.service](../deploy/agy-guard.service) to `~/.config/systemd/user/` and run:
   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now agy-guard.service
   ```
4. The unit enforces `NoNewPrivileges=true`, `ProtectSystem=strict`, `IOSchedulingClass=idle`, `MemoryMax=256M`, and `CPUQuota=15%`.

### Containers (Podman / Docker)

Use [deploy/compose.yaml](../deploy/compose.yaml) with `AGY_GUARD_TOKEN` set. Containers run as a non-root user with a read-only root filesystem, `cap_drop: [ALL]`, and `no-new-privileges`. The Python and Rust profiles mount separate named volumes (`agy-guard-data` and `agy-guard-rust-data`) so both profiles never open the same SQLite database concurrently. `${HOME}/.gemini` is mounted read-only (`:ro`), which blocks quarantine moves unless you remove `:ro`. Because `network_mode: host` with `--host 127.0.0.1` is Linux-only, on macOS run `./run.sh` directly on the host so the browser reaches `127.0.0.1:8765` and the collector can access IOKit NVMe SMART and `proc_pid_rusage` for host processes (or run `./run.sh --rust --podman` for a published-port Linux container).

## 2. Service-Level Indicators and Targets

| SLI | Target | How to verify |
| :--- | :--- | :--- |
| Self-write budget | `< 5 MiB/day` (default 300 s flush) | `GET /api/v1/storage` (`self_budget`) or `agy_guard_self_write_bytes_today` |
| Fast forensic scan | `< 5 s` on 30k+ task logs / 2k+ DBs | `agy-guard scan --json` (`duration_ms`) |
| Liveness | `HTTP 200` on `/healthz` | `curl -sf http://127.0.0.1:8765/healthz` |
| Audit chain integrity | `valid: true` | `agy-guard db verify-audit --db PATH --json` |
| Database integrity | `ok` | `agy-guard db integrity --db PATH --json` |
| Target DB invariance | 0 bytes written to `~/.gemini` DBs | SHA-256 unchanged before and after scan |

## 3. Prometheus / OpenMetrics Scraping

Configure a read-only `AGY_GUARD_VIEWER_TOKEN` and load the sample alert rules in [deploy/prometheus-alerts.yml](../deploy/prometheus-alerts.yml):

```yaml
scrape_configs:
  - job_name: agy-guard
    scrape_interval: 30s
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/agy-guard-viewer.token
    static_configs:
      - targets: ["127.0.0.1:8765"]
```

## 4. Backup, Compaction, and Rollback

- **Database backup:** Stop the service (which flushes pending rollups and runs a `TRUNCATE` WAL checkpoint), or run `sqlite3 agy-guard.db ".backup 'backup.db'"` while online.
- **Incremental compaction:** `agy-guard db compact --db PATH` (or **Storage & Settings -> Compact**). Uses `PRAGMA incremental_vacuum` and `wal_checkpoint(TRUNCATE)` without copying the entire file.
- **Switching editions:** Stop Python, start Rust pointing `--db` at the exact same file (or vice versa). Both share `user_version = 1` and the exact same SHA-256 audit-chain format. Do not run both writers concurrently against the same file.
- **Restoring quarantined files:** Every quarantine action saves a SHA-256 digest in `quarantine_items`. Restore via **Guardrails & Cycling -> Quarantine & Rollback** or `POST /api/v1/quarantine/{item_id}/restore`.

## 5. Troubleshooting

| Symptom | Likely cause | Fix |
| :--- | :--- | :--- |
| `401` on API calls | Missing/expired session or wrong token | Sign in again or verify `AGY_GUARD_TOKEN` |
| `403` on `POST` | Missing `X-CSRF-Token`, `viewer` role, or mismatched `Host`/`Origin` | Use `admin` token; send `X-CSRF-Token` with cookie auth; access via `127.0.0.1` or `localhost` |
| `ssd.available: false` on Linux | Running in a container or without NVMe/SMART permission | Run on the host; install `smartmontools` or `nvme-cli` if NVMe SMART is needed |
| `io_available: false` on root processes | Expected without `sudo` on macOS/Linux | User-owned processes (including Antigravity, browsers, and VMs) still report full I/O |
| `self_budget.throttled: true` | Daily self-write cap reached or NVMe `critical_warning != 0` | Check SMART status first; widen `flush_interval_sec` or raise `daily_write_budget_bytes` if healthy |
| Rust binary killed with `SIGKILL` (137) on macOS | Endpoint binary-authorization lockdown (e.g. Santa) | Run the Python edition on the locked-down host; run Rust builds/tests in Podman or on an unlocked host |
