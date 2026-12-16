<div align="center">

<img src="docs/assets/hero-banner.svg" alt="Antigravity Guard — SSD wear, memory, CPU, and agent safety suite" width="100%">

<br>

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-0284C7.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.2.0-0D9488.svg)](VERSION)
[![Python](https://img.shields.io/badge/python-3.11%2B%20stdlib%20only-38BDF8.svg)](python/README.md)
[![Rust](https://img.shields.io/badge/rust-1.98%2B%20safe%20core-F59E0B.svg)](rust/README.md)
[![Frontend](https://img.shields.io/badge/UI-Vanilla%20TypeScript%20(0%20deps)-10B981.svg)](web/)
[![OpenAPI](https://img.shields.io/badge/API-OpenAPI%203.1-64748B.svg)](contracts/openapi.yaml)

[Quick start](#quick-start-single-command-launch) · [Screenshots](#screenshots) · [Why this exists](#why-this-exists) · [Features](#features) · [Architecture](#architecture) · [Persistence](#persistence-layer) · [Security](#security) · [Docs](#documentation) · [Q&A](#questions-and-answers)

</div>

---

**Antigravity Guard (`agy-guard`)** protects developer workstations from silent SSD wear, runaway memory and swap thrashing, recursive indexing loops, and stale background agent daemons. It ships in **two complete, standalone editions**—**Rust + Vanilla TypeScript** and **Python + Vanilla TypeScript**—that share one OpenAPI 3.1 contract, one 4 KiB SQLite schema, and one zero-dependency web UI.

> **Disclaimer:** This is not an officially supported Google product. "Antigravity" and "Gemini" are used solely to identify the local software whose files and processes this tool inspects. See [NOTICE](NOTICE).

## Screenshots

Captured from a live local macOS session running in `--memory` mode with **Privacy Mask** (`m`) enabled (hostname, username, and NVMe serial masked; zero synthetic data).

<p align="center">
  <img src="docs/assets/screenshots/overview-dark.png" alt="Overview view in Obsidian dark theme showing health score, KPI cards, and live disk and swap I/O timeline" width="100%">
</p>

<table>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/ssd-endurance.png" alt="SSD and Endurance view with linear 5-year burn-rate forecaster and NVMe SMART Log Page 0x02"><br><sub><b>SSD &amp; Endurance</b> — IOKit NVMe SMART Log Page <code>0x02</code>, dual-ring wear gauge, and interactive burn-rate forecaster.</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/antigravity-audit.png" alt="Antigravity forensic view showing installed versions and live versus stale daemon descriptors"><br><sub><b>Antigravity Audit</b> — Installed versions, live vs. on-disk daemon comparison, physical writes, and safe cycle preflight.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/processes.png" alt="Process explorer showing per-process physical writes, logical writes, footprint, VSZ, leak slope, FDs, and age"><br><sub><b>Process Explorer</b> — Per-process physical/logical writes, write-to-read ratio, footprint vs. VSZ, leak slope, and open FDs.</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/overview-light.png" alt="Overview view in Alabaster light theme"><br><sub><b>Alabaster Light Theme</b> — Switch between Obsidian, Alabaster, High Contrast, and System with <code>t</code>.</sub></td>
  </tr>
</table>

<details>
<summary><b>More views</b> (Memory &amp; Swap, CPU &amp; Thermals, Guardrails, Alerts, Storage, and Mobile)</summary>
<br>
<table>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/memory-swap.png" alt="Memory and Swap view with unified memory breakdown, swap-induced NAND wear, and leak velocity"><br><sub><b>Memory &amp; Swap</b> — Combined RAM + swap ring, swapfile wear, and rolling leak-velocity ranking.</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/cpu-thermals.png" alt="CPU and Thermals view with 12-core E and P topology grid and FD headroom"><br><sub><b>CPU &amp; Thermals</b> — Apple Silicon E/P-core topology with rolling sparklines, battery, and FD headroom.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/guardrails.png" alt="Guardrails and Cycling view with 14 threshold policy rules and Meeting Guard"><br><sub><b>Guardrails &amp; Cycling</b> — Observe/Dry-Run/Protect modes, Meeting Guard (0.75×), and 14 diff-only policy rules.</sub></td>
    <td width="50%"><img src="docs/assets/screenshots/alerts.png" alt="Alerts and Audit view showing deduplicated alerts with acknowledge, mute, and resolve controls"><br><sub><b>Alerts &amp; Audit</b> — Fingerprint-deduplicated alerts, evidence inspection, and SHA-256 hash-chained audit ledger.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/storage-settings.png" alt="Storage and Settings view showing four-tier persistence, SQLite PRAGMAs, and self-write budget"><br><sub><b>Storage &amp; Settings</b> — Four-tier persistence counts, readable SQLite PRAGMAs, self-write budget, and benchmark trigger.</sub></td>
    <td width="50%" align="center"><img src="docs/assets/screenshots/mobile-overview.png" alt="Responsive 390px mobile Overview layout with bottom navigation bar" width="240"><br><sub><b>Mobile (390 px)</b> — Responsive layout with stacked alerts and bottom navigation bar.</sub></td>
  </tr>
</table>
</details>

## Why This Exists

In December 2026, developers reported severe SSD write amplification in Antigravity (tracked publicly in [antigravity-cli #1641](https://github.com/google-antigravity/antigravity-cli/issues/1641), [#1486](https://github.com/google-antigravity/antigravity-cli/issues/1486), and [#2579](https://github.com/google-antigravity/antigravity-cli/issues/2579)), including reports of up to 210 TB written and roughly 20% of a new Mac SSD's rated endurance consumed without triggering ordinary disk-full alerts.

Three failure modes stack together on real workstations:

1. **Quadratic background task log rewrites (`O_TRUNC`):** Releases prior to Desktop `2.40.1` and CLI `1.5.31` truncated and rewrote `task-*.log` from byte zero on each progress tick instead of appending. Worse, after an auto-update swaps the binary on disk, **already-running sessions keep executing the older binary in memory** until restarted.
2. **SQLite WAL and idle summary churn:** 32 KiB database pages (8× SQLite's default), redundant index updates, oversized or duplicated conversation databases, and background summary/annotation updates ([forum thread #214274](https://discuss.ai.google.dev/t/bug-gemini-quota-draining-while-idle-correlated-with-conversation-summaries-db-and-annotation-updates/214274)) add continuous writes.
3. **Memory leaks, indexing loops, and swap thrashing:** Unignored build folders, duplicate `language_server` processes, and heavy browser/VM workloads can push combined RAM + swap far past physical RAM, turning a laptop into a space heater and burning NAND through swapouts.

<p align="center">
  <img src="docs/assets/write-amplification.svg" alt="Analytical comparison of O_TRUNC full-file rewrite versus O_APPEND and SQLite page sizes" width="100%">
</p>

<p align="center">
  <img src="docs/assets/endurance-anatomy.svg" alt="Hardware stress pathways and built-in detectors" width="100%">
</p>

## Quick Start (Single-Command Launch)

Run one command from the repository root. Both editions listen on `http://127.0.0.1:8765` by default and require zero root privileges.

```bash
# Auto-selects the best runnable edition on this host (native Rust binary if runnable, else Python 3.11+)
./run.sh --copy-token --open
```

- **Local development tokens:** If `AGY_GUARD_TOKEN` is unset outside production, `--copy-token` generates a one-time 32-byte token and copies it to your clipboard (`pbcopy`, `wl-copy`, `xclip`, or `xsel`). Without a clipboard tool (or without `--copy-token`), the server prints the one-time token once to stderr.
- **Zero-write forensic mode:** Pass `--memory` when inspecting a drive with a SMART warning or critically low free space (`./run.sh --memory --open`).
- **Rebuild UI and binary:** Pass `--build` (`./run.sh --build --open`) to compile `web/dist/`, sync mirrored assets, and build the Rust release binary when Rust is selected.

### Choose an edition directly

```bash
./run-python.sh --copy-token --open     # Python 3.11+ stdlib only (same as ./run.sh --python)
./run-rust.sh --copy-token --open       # Rust native binary or Podman (same as ./run.sh --rust)
./run.sh --rust --podman --open         # Rust inside Podman; browser opens on the host once healthy
./run.sh --help                         # Full launcher options and examples
```

You can also run the standalone launchers inside `python/` or `rust/` (for example `cd python && ./run.sh --copy-token --open` or `cd rust && ./run.sh --copy-token --open`), or via `make run`, `make run-python`, and `make run-rust` (passing flags with `RUN_ARGS="--memory --open"`).

### Production mode (fail-closed)

```bash
mkdir -p -m 700 ~/.config/agy-guard && (umask 077 && python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > ~/.config/agy-guard/admin.token)
./run.sh --token-file ~/.config/agy-guard/admin.token --require-token
```

When `--require-token` or `AGY_GUARD_ENV=production` is set, `--copy-token` never generates an ephemeral token; startup exits with code `2` unless `AGY_GUARD_TOKEN` or `--token-file` is provided.

### One-shot CLI checks (no server required)

```bash
./run.sh smart                          # NVMe SMART Log Page 0x02 (zero root on macOS)
./run.sh check                          # Exit 0 healthy, 1 watch, 2 degraded/critical
./run.sh scan                           # Fast read-only Antigravity forensic scan
./run.sh doctor                         # Actionable checklist
./run.sh bench-storage --samples 300    # Measure persistence write amplification
./run.sh version --json                 # Version, edition, and wire schema version
```

## Features

| Area | What Antigravity Guard does |
| :--- | :--- |
| **NVMe SMART & endurance** | Reads raw 512-byte NVMe Log Page `0x02` natively on macOS via IOKit (`NVMeSMARTLib.plugin`, no `sudo`, no `smartctl`) and via `smartctl`/`nvme` + `sysfs` on Linux. Tracks `percentage_used`, TBW vs. configurable nominal reference, DWPD, write-to-read ratio, temperature, spare, media errors, lifespan projections, and free-space NAND amplification risk. |
| **Per-process write attribution** | Uses macOS `proc_pid_rusage` v4 and Linux `/proc/<pid>/io` to rank physical writes, logical writes, write rate, physical footprint, wakeups, and open file descriptors—grouped by Antigravity, MCP/agent tools, VMs/containers, browsers, companion apps, build/indexing, and system. |
| **Stale daemon & version auditor** | Checks installed Desktop, IDE, CLI, and VS Code extension versions against `contracts/advisories.json`, and compares every live `daemon/hub_*.json` `lsVersion` (with `csrfToken` stripped) and start time against the binary on disk to catch unpatched sessions still running in memory. |
| **`O_TRUNC` & task-log scanner** | Finds oversized, hot, duplicate, and giant-single-line `task-*.log` files. Includes a bounded live **burst probe** that detects same-inode truncation drops and computes empirical write amplification. |
| **Zero-lock SQLite & WAL audit** | Reads only the first 100 bytes of `.db` files and 32 bytes of `.db-wal` files—never locking or modifying Antigravity's databases. Reports 32 KiB page-size counts, WAL-to-DB ratios, dead freelist space, clone suspects, idle summary/annotation backlog, and optional local quota-cache drift. |
| **Workspace exclusion auditor** | Flags missing ignore files, unignored build folders (`target/`, `node_modules/`, `.venv/`, `dist/`), and large single-line files, with one-click dry-run/apply for `.antigravityignore`, `.geminiignore`, and `.vscode/settings.json` (with backup). |
| **Memory, swap, CPU & power** | Tracks combined RAM + swap vs. physical RAM, swapfiles and swapout NAND wear, linear-regression memory-leak slope (MiB/min), Apple Silicon E/P-core topology, battery wattage/health/cycles, thermals, file descriptors, and network I/O. Clearly separates Physical Footprint from uncommitted 64-bit VSZ. |
| **Guardrails & safe cycling** | 14 configurable rules with `observe` (default), `dry_run`, and `protect` modes, **Meeting Guard** (0.75× thresholds), pre-flight checks before graceful `SIGTERM` cycling, strict PID/UID/OS-process interlocks, and dry-run-first gzip quarantine with SHA-256 verified restore. |
| **Web UI (Vanilla TS)** | 9 views, 3 themes (Obsidian, Alabaster, High-Contrast) + system follow, DPR-scaled Canvas charts with crosshair and drag-zoom, SSE streaming with instant REST hydration, `Cmd/Ctrl+K` command palette, keyboard shortcuts, **Privacy Mask** for safe screenshots, and zero runtime dependencies. |
| **Fleet & reporting** | Authenticated OpenMetrics `/metrics` endpoint, Prometheus alert rules, `launchd`/`systemd`/container templates, SHA-256 hash-chained audit ledger, and redacted JSON/CSV/Markdown diagnostic exports. |

## Architecture

<p align="center">
  <img src="docs/assets/architecture-flow.svg" alt="System architecture and live data flow" width="100%">
</p>

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the component status table, six Mermaid sequence diagrams, and the guardrail state machine.

## Persistence Layer

A tool that guards your SSD must not wear out your SSD. Ten storage engines were evaluated in [ADR-0001](docs/adr/ADR-0001-persistence-layer.md) against write amplification, dual-runtime parity, RAM footprint, ACID guarantees, and managed-host constraints.

<p align="center">
  <img src="docs/assets/persistence-tiers.svg" alt="Four-tier write-coalesced persistence architecture" width="100%">
</p>

- **Tier 0 (RAM only):** 1,800 live samples, zero disk writes.
- **Tiers 1–3 (SQLite 3, 4 KiB `WAL`, `STRICT`, `WITHOUT ROWID`):** 1-minute (7 d), 1-hour (365 d), and 1-day + delta-suppressed SMART (10 yr), flushed in one batched transaction every 300 s with `synchronous=NORMAL`, `temp_store=MEMORY`, `auto_vacuum=INCREMENTAL`, and zero secondary indexes on rollup tables.
- **Self-write-budget governor:** Tracks the monitor's own writes (default cap 5 MiB/day) and pauses non-critical flushes if exceeded or if NVMe `critical_warning` fires. Pass `--memory` for 0-byte forensic mode.
- **Cross-edition file parity:** Stop Python and open the exact same `.db` file with Rust (or vice versa), including the SHA-256 hash-chained `audit_log`.

<p align="center">
  <img src="docs/assets/storage-benchmark.svg" alt="Measured storage write-amplification benchmark comparing 32 KiB FULL SQLite, JSON full-file rewrite, and coalesced 4 KiB STRICT SQLite across Python and Rust" width="100%">
</p>

## Security

<p align="center">
  <img src="docs/assets/guardrail-interlocks.svg" alt="Six-gate safety interlock pipeline" width="100%">
</p>

- Binds to `127.0.0.1` by default; remote binds require `--allow-remote` plus TLS (or explicit `--allow-insecure-remote`).
- Every data route and `/metrics` requires a `Bearer` token or `HttpOnly; SameSite=Strict` session cookie (`__Host-` + `Secure` over TLS), with `admin` and read-only `viewer` roles.
- Mandatory `X-CSRF-Token` on login and cookie-authenticated `POST`s, strict `Host`/`Origin` checks, `GET/HEAD/POST/OPTIONS` allow-list, 64 KiB body cap, and per-IP + global rate limiting.
- Strict CSP (no `unsafe-inline`, no `unsafe-eval`, no external CDNs) and zero `innerHTML` in the frontend.
- `daemon/hub_*.json` tokens are stripped at parse time; command-line secrets and NVMe serial numbers are masked; exports are redacted by default.

Details: [SECURITY.md](SECURITY.md) · [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · [ADR-0003](docs/adr/ADR-0003-security-and-safety-interlocks.md).

## Repository Layout

```text
antigravity-tools/
├── VERSION                  # Canonical SemVer 2.0.0 (1.2.0)
├── run.sh                   # Unified single-command launcher (auto/python/rust/podman)
├── run-python.sh            # Single-command launcher for the Python edition
├── run-rust.sh              # Single-command launcher for the Rust edition
├── Makefile                 # Run, build, test, coverage, sync, and audit targets
├── contracts/               # Shared schema.sql, advisories.json, openapi.yaml, CONTRACT.md, conformance/
├── python/                  # Standalone Python 3.11+ stdlib edition + mirrored static UI
├── rust/                    # Standalone Rust workspace (6 crates) + mirrored dist UI
├── web/                     # Canonical Vanilla TypeScript UI (zero runtime deps)
├── deploy/                  # Containerfiles, compose.yaml, launchd, systemd, Prometheus rules
├── docs/                    # Architecture, ADRs, threat model, API, guides, animated SVGs, verification
└── scripts/                 # Asset sync, static security check, public-repo hygiene check
```

## Documentation

| Document | Contents |
| :--- | :--- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | High-level design, status table, 6 sequence diagrams, state machine |
| [docs/DATA_DICTIONARY.md](docs/DATA_DICTIONARY.md) | All 13 SQLite tables, rollup columns, NVMe Log Page `0x02` offsets, and source lines |
| [docs/adr/ADR-0001-persistence-layer.md](docs/adr/ADR-0001-persistence-layer.md) | 10-engine persistence evaluation and write-amplification design |
| [docs/adr/ADR-0002-dual-runtime-and-shared-contract.md](docs/adr/ADR-0002-dual-runtime-and-shared-contract.md) | Why Rust + Python + Vanilla TS + SSE |
| [docs/adr/ADR-0003-security-and-safety-interlocks.md](docs/adr/ADR-0003-security-and-safety-interlocks.md) | Auth, CSRF, CSP, redaction, and process/file interlocks |
| [docs/adr/ADR-0004-native-zero-root-telemetry.md](docs/adr/ADR-0004-native-zero-root-telemetry.md) | IOKit SMART, `proc_pid_rusage`, Mach CPU, zero-lock SQLite headers |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | STRIDE analysis, trust boundaries, sensitive data paths |
| [docs/API.md](docs/API.md) | REST, SSE, OpenMetrics, and CLI reference |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Walkthrough of all 9 views, shortcuts, and metric interpretation |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | `launchd`, `systemd`, containers, SLIs, Prometheus, backup/restore |
| [docs/PARITY.md](docs/PARITY.md) | Python vs. Rust and macOS vs. Linux vs. Windows matrix |
| [docs/verification/VERIFICATION.md](docs/verification/VERIFICATION.md) | Measured test, coverage, benchmark, conformance, and audit results |

## Questions and Answers

**Does Antigravity Guard modify my Antigravity conversations or databases?**  
No. Forensic scans read only file metadata, the first 100 bytes of `.db` files, and the first 32 bytes of `.db-wal` files. Remediation only acts when you explicitly disable `dry_run` (or pass `--apply`), and only on inactive `task-*.log` files, dead `hub_*.json` descriptors, or dead `crash_*.log` files—always saving a SHA-256-verified archive in quarantine first.

**Will it automatically kill my running agent?**  
No. The default guardrail mode is `observe`. You can switch to `dry_run` to preview actions, or explicitly confirm `protect` mode. Even in `protect` mode, PID 0/1, self, parent, other-UID, and critical OS processes are always blocked.

**Why ship both Python and Rust?**  
Many corporate Macs block unsigned compiled binaries via endpoint lockdown, where the zero-dependency Python edition runs immediately. On personal Macs, Linux servers, and containers, the Rust edition offers a compact native binary with `#![forbid(unsafe_code)]` across its core, store, server, and CLI crates.

**Does it need `sudo` or `smartctl` on macOS?**  
No. Both editions read NVMe SMART Log Page `0x02` directly through Apple's `IOKit` `NVMeSMARTLib.plugin` and per-process disk writes through `libproc` as an ordinary user.

**Is Windows supported?**  
Not in v1.2.0. Native Windows telemetry is listed as `PLANNED` in [docs/PARITY.md](docs/PARITY.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).  
Author: Professor Ash (ash@keyexchange.org).
