# User Guide

- **Version:** `1.2.0`
- **Author:** Professor Ash (ash@keyexchange.org)

## 1. Choosing an Edition

| Edition | Best for | Runtime requirements |
| :--- | :--- | :--- |
| **Python + Vanilla TS** (`python/`) | Managed macOS laptops with binary-execution lockdown, quick zero-install checks | Python 3.11+ (standard library only) |
| **Rust + Vanilla TS** (`rust/`) | Personal Macs, Linux workstations, servers, and containers | Prebuilt `agy-guard` binary (or Rust 1.98+ to build) |

Both editions serve the exact same web UI, share the same SQLite database file, and expose the same CLI and API.

## 2. Quick Start (Single-Command Launch)

From the repository root, launch with one command:

```bash
# Auto-selects the native Rust binary if runnable on this host, otherwise Python 3.11+
./run.sh --copy-token --open
```

Or pick an edition explicitly:

```bash
./run-python.sh --copy-token --open     # Python 3.11+ stdlib only
./run-rust.sh --copy-token --open       # Rust native binary or Podman fallback
./run.sh --rust --podman --open         # Rust inside Podman (opens browser on host once ready)
```

Standalone launchers (`cd python && ./run.sh` and `cd rust && ./run.sh`) also work when either directory is copied on its own.

If you omit `AGY_GUARD_TOKEN` in local development, `--copy-token` generates a random one-time token and copies it to your clipboard (`pbcopy`, `wl-copy`, `xclip`, or `xsel`); without a clipboard tool (or without `--copy-token`), the server prints the one-time token once to your terminal. In production (`AGY_GUARD_ENV=production` or `--require-token`), supply `AGY_GUARD_TOKEN` or `--token-file`; `--copy-token` refuses to generate an ephemeral token and exits `2`.

### Zero-write forensic mode

When inspecting a drive that already shows a SMART warning or critically low free space, pass `--memory` so Antigravity Guard writes zero bytes to disk:

```bash
./run.sh --memory --open
```

## 3. Reading the Nine Views

1. **Overview (`1`):** Starts with any active critical or warning alerts. Shows the 0–100 Health Score (click it to inspect every penalty), four live KPI cards with sparklines, a zoomable read/write/swapout timeline, top disk writers and memory consumers, the self-write budget meter, and a quick safety checklist.
2. **SSD & Endurance (`2`):** Compares the NVMe controller's `percentage_used` against a configurable **Rated TBW** nominal reference (150–4,800 TBW presets or custom). Includes an interactive lifespan forecaster (disabled when NVMe SMART data is unavailable), all 15 NVMe SMART Log Page `0x02` fields (plus derived summary row), decoded `critical_warning` bits, NAND metadata, volume free-space bars (80% and 90% markers), write attribution by app category, and a RAM-disk / `tmpfs` advisor that stays gated off when free RAM is tight.
3. **Antigravity (`3`):**
   - **Versions & Live Daemons:** Checks installed Desktop, IDE, CLI, and VS Code extension versions against `contracts/advisories.json`, and inspects every `daemon/hub_*.json` descriptor (with tokens stripped) to catch old pre-update processes still running in memory after an auto-update. Click any installed component row (or its **Update** / **Check update** button) to open a dry-run preview modal showing the exact command (for `agy update`, VS Code `code --install-extension`, or Homebrew cask) or to open the macOS app bundle so you can run its in-app updater (Squirrel), with a **Preflight restart** shortcut for any stale live daemons afterward.
   - **Task Logs & Rewrite Probe:** Lists oversized, hot, duplicate, and long-single-line `task-*.log` files. Click **Run burst probe** to sample a log at high frequency and detect same-inode `O_TRUNC` drops and empirical write amplification.
   - **SQLite & WAL Audit:** Reads only the 100-byte SQLite header and 32-byte WAL header (zero locks, zero writes). Highlights 32 KiB page-size databases, high WAL-to-DB ratios, dead freelist space, suspected duplicate/clone DBs, idle summary/annotation churn, and optional local quota-cache drift.
   - **Profiles & Duplicates:** Shows storage per profile directory, cross-profile duplicate conversations, and stale crash logs.
   - **Workspace Exclusion Auditor:** Scans a repository for missing ignore files, unignored build folders (`target/`, `node_modules/`, `.venv/`, `dist/`), and large single-line files that can bloat background task logs. Generates and optionally applies `.antigravityignore`, `.geminiignore`, or `.vscode/settings.json` exclusions (backing up any existing file first).
4. **Memory & Swap (`4`):** Tracks **combined RAM + swap** as a percentage of physical RAM so silent swap growth (for example 100 GB+ combined on a 24 GB laptop) is caught early. Shows unified memory breakdown, swapfile count, swap-induced NAND write rate, and per-process memory leak slope (MiB/min).
5. **CPU & Thermals (`5`):** Displays per-core utilization grouped by Efficiency (`E`) and Performance (`P`) clusters on Apple Silicon, load averages, NVMe and battery temperatures, real-time battery wattage, file-descriptor headroom, network I/O, and indexing-loop suspects.
6. **Processes (`6`):** Search, filter by category or orphans, switch between Flat, Grouped by app, and Tree modes, sort by physical or logical writes, export CSV, and click any row to open the slide-over inspector with safety-guarded actions (`Lower priority`, `Pause`, `Resume`, `Stop`, `Force kill`).
7. **Guardrails & Cycling (`7`):** Switch between `Observe` (default), `Dry-Run`, and `Protect`, toggle **Meeting Guard** (tightens CPU, memory, and process write-rate thresholds by 25%), edit the 14 threshold rules, run pre-flight checks before gracefully cycling stale or leaking processes, and restore quarantined files with SHA-256 verification.
8. **Alerts & Audit (`8`):** Acknowledge, mute, resolve, or reopen alerts; verify the SHA-256 audit hash chain; and export redacted JSON, CSV, or Markdown diagnostic reports.
9. **Storage & Settings (`9`):** Inspect the 4-tier persistence engine, SQLite PRAGMAs, and self-write budget; run flush, incremental compact, integrity check, or the write-amplification benchmark; and configure roots, retention, theme, density, privacy mask, and optional notifications.

## 4. Interpreting Common Numbers

- **Controller `percentage_used` vs. Nominal TBW:** Apple does not publish official TBW ratings for internal Mac SSDs. The controller's `percentage_used` comes straight from NVMe Log Page `0x02` (in whole percent). The Rated TBW ring is a user-configurable reference (for example 300 TBW for a typical 512 GB TLC drive) so you can compare against standard industry baselines.
- **Why does a browser or Electron process show 1.8 TB of Virtual Memory (VSZ)?** On 64-bit macOS, Chromium/V8 reserves large *uncommitted* virtual address regions for pointer-compression cages and guard pages. That reservation uses neither RAM nor swap and causes **zero** SSD writes. Watch **Physical Footprint** and **Swap Used / Swapouts** instead.
- **Why does `agy --version` say `1.5.31` while a daemon is flagged vulnerable?** When an auto-updater replaces the binary on disk, already-running sessions keep executing the older binary in memory until restarted. Check the **Versions & Live Daemons** table and gracefully restart older PIDs after their active tasks finish.
- **Why does free disk space matter for SSD wear?** Below 20% free space (and sharply below 10%), the SSD controller has fewer erased blocks for garbage collection and wear leveling, increasing internal NAND write amplification.

## 5. Keyboard Shortcuts

| Key | Action |
| :--- | :--- |
| `1` – `9` | Switch directly to views 1 through 9 |
| `Cmd+K` / `Ctrl+K` | Open command palette |
| `/` | Focus search / filter |
| `P` | Pause or resume live stream |
| `R` | Refresh snapshot now |
| `T` | Cycle theme (Obsidian / Alabaster / High-Contrast / System) |
| `[` | Collapse or expand navigation rail |
| `M` | Toggle Privacy Mask (safe screenshots) |
| `?` | Open keyboard shortcuts help |
| `Esc` | Close modal, drawer, or command palette |
