# Edition and Platform Parity Matrix

- **Version:** `1.2.0`
- **Author:** Professor Ash (ash@keyexchange.org)

## 1. Python vs. Rust Edition Parity

| Capability | Python (`agy-guard-py`) | Rust (`agy-guard`) | Notes |
| :--- | :---: | :---: | :--- |
| OpenAPI 3.1 HTTP API (33 paths) | `IMPLEMENTED` | `IMPLEMENTED` | Verified by `contracts/conformance/test_conformance.py` |
| SSE live stream (`/api/v1/stream`) | `IMPLEMENTED` | `IMPLEMENTED` | `snapshot`, `alert`, `heartbeat` |
| OpenMetrics (`/metrics`) | `IMPLEMENTED` | `IMPLEMENTED` | Identical 30 `agy_guard_*` names & types (7 NVMe omitted when unavailable) |
| Shared Vanilla TS UI (9 views, 3 themes) | `IMPLEMENTED` | `IMPLEMENTED` | Byte-identical SHA-256 mirror of `web/dist/` |
| SQLite 3 schema (`user_version = 1`) | `IMPLEMENTED` | `IMPLEMENTED` | Bidirectional file + audit-chain interop |
| 4-tier RAM ring + coalesced flush | `IMPLEMENTED` | `IMPLEMENTED` | Default 1,800-slot ring, 300 s flush, 5 MiB/day cap |
| `--memory` zero-write forensic mode | `IMPLEMENTED` | `IMPLEMENTED` | Zero disk writes |
| `bench-storage` comparison | `IMPLEMENTED` | `IMPLEMENTED` | Temp-dir, cleaned up automatically |
| Auth (Bearer + `HttpOnly` cookie + CSRF + RBAC) | `IMPLEMENTED` | `IMPLEMENTED` | `admin` and `viewer` roles |
| TLS 1.2+ (`--tls-cert` / `--tls-key`) | `IMPLEMENTED` | `IMPLEMENTED` | Python `ssl` / Rust `rustls` |
| Rate limiting, `Host`/`Origin`, CSP, `405`/`413`/`415` | `IMPLEMENTED` | `IMPLEMENTED` | Identical status codes and headers |
| Antigravity forensic scanner & `O_TRUNC` probe | `IMPLEMENTED` | `IMPLEMENTED` | Zero-lock 100B SQLite + 32B WAL header |
| Click-to-update component planner & runner | `IMPLEMENTED` | `IMPLEMENTED` | `dry_run: true` default; allow-listed commands; `409` concurrency lock |
| Workspace exclusion auditor & apply | `IMPLEMENTED` | `IMPLEMENTED` | Backup stored in quarantine |
| Guardrails, Meeting Guard, safe cycling | `IMPLEMENTED` | `IMPLEMENTED` | 14 default rules, strict PID/UID interlocks |
| Quarantine (gzip + SHA-256) & restore | `IMPLEMENTED` | `IMPLEMENTED` | `dry_run: true` default |
| Redacted exports (JSON, CSV, Markdown) | `IMPLEMENTED` | `IMPLEMENTED` | Includes `X-Report-SHA256`; shared `section,metric,reading,unit` CSV header (finite negative numbers left unquoted in both editions and UI) |
| CLI (12 subcommands) | `IMPLEMENTED` | `IMPLEMENTED` | Shared subcommands, `version --json`, and exit codes; see CLI flag notes below |

**Runtime dependencies:** Python uses the Python 3.11+ standard library only (zero third-party runtime packages). Rust compiles static crates pinned in `rust/Cargo.lock`, audited via `cargo audit` and `cargo deny`.

**Minor CLI and payload differences in v1.2.0:**
- `check --json` returns the full `Snapshot` object in Python and a compact 9-key summary in Rust (both return `health`, `edition`, `version`, `agy_summary`, and identical exit codes `0`/`1`/`2`).
- `probe-log` accepts `--gemini-root` and validates the target path against configured roots in both editions.
- `--allowed-hosts` and `--allowed-origins` accept comma-separated values in both editions (Python also accepts space-separated values); `--gemini-root` and `--workspace-root` accept repeated flags and expand `~` in both.
- When NVMe SMART is unavailable, both editions return `available: false` and `source_kind: "unavailable"` (or `"sysfs_only"` in Rust when an NVMe node exists without `smartctl`/`nvme-cli` permission); `smart_status` is `"Unknown"` in Python and `"Unavailable"` in Rust (when SMART succeeds on macOS but `diskutil` omits `smart_status`, both default to `"Unknown"`).

## 2. Operating System Support

| Telemetry / Feature | macOS (Apple Silicon & Intel) | Linux (x86_64 & arm64) | Windows |
| :--- | :--- | :--- | :--- |
| NVMe SMART Log Page `0x02` | `IMPLEMENTED` (IOKit `NVMeSMARTLib.plugin`, zero root) | `IMPLEMENTED` (`smartctl -j` / `nvme smart-log` + `/sys/class/nvme`) | `PLANNED` |
| Block I/O throughput & IOPS | `IMPLEMENTED` (`IOBlockStorageDriver`) | `IMPLEMENTED` (`/proc/diskstats`) | `PLANNED` |
| Per-process physical/logical writes | `IMPLEMENTED` (`proc_pid_rusage` v4, user-owned PIDs) | `IMPLEMENTED` (`/proc/<pid>/io`, permitted PIDs) | `PLANNED` |
| Per-process physical footprint | `IMPLEMENTED` (`ri_phys_footprint`) | `IMPLEMENTED` (`VmRSS` / `VmSwap` from `/proc/<pid>/status`) | `PLANNED` |
| Per-core CPU + E/P cluster tags | `IMPLEMENTED` (Mach `host_processor_info` + `IODeviceTree`) | `IMPLEMENTED` (`/proc/stat`, cluster `U`) | `PLANNED` |
| Memory, pressure & swapfiles | `IMPLEMENTED` (`vm_stat`, `sysctl`, `/System/Volumes/VM`) | `IMPLEMENTED` (`/proc/meminfo`, `/proc/vmstat`, `/proc/swaps`) | `PLANNED` |
| Battery & thermal sensors | `IMPLEMENTED` (`AppleSmartBattery`, `pmset`, NVMe temp) | `IMPLEMENTED` (`/sys/class/thermal`, `/sys/class/power_supply`) | `PLANNED` |
| Open file descriptors | `IMPLEMENTED` (`sysctl` + `proc_pidinfo`) | `IMPLEMENTED` (`/proc/sys/fs/file-nr` + `/proc/<pid>/fd`) | `PLANNED` |
| Stale in-memory binary check | `IMPLEMENTED` (`hub_*.json` `lsVersion` + start time vs disk) | `IMPLEMENTED` (`hub_*.json` + `/proc/<pid>/exe (deleted)`) | `PLANNED` |
| Antigravity scanner & SQLite audit | `IMPLEMENTED` | `IMPLEMENTED` | `PLANNED` |
| Process signals & `renice` | `IMPLEMENTED` (POSIX) | `IMPLEMENTED` (POSIX) | `PLANNED` |

## 3. Host Verification Scope for v1.2.0

- **Python edition:** Executed and verified live on macOS (Apple Silicon, arm64) and Linux (aarch64 container).
- **Rust edition:** Full workspace built, tested, and served live on Linux (aarch64 container). The zero-dependency `agy-guard-darwin` FFI crate is compiled and verified live on macOS (Apple Silicon, arm64) via `cdylib` (`dlopen`). Full native macOS `agy-guard` Mach-O binary execution is configured in CI (`.github/workflows/ci.yml`, `macos-15`) because the development Mac enforces binary-execution lockdown (Santa).
