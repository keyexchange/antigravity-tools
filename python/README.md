# Antigravity Guard — Python Edition (`agy-guard-py`)

Author: Professor Ash (ash@keyexchange.org)  
Version: 1.2.0  
License: Apache-2.0

`agy-guard-py` is the Python 3.11+ standard-library backend for Antigravity Guard. It runs with zero third-party runtime packages, reads live OS and NVMe telemetry directly, scans local Antigravity profile directories in read-only mode, and serves the shared REST, Server-Sent Events, OpenMetrics, and Vanilla TypeScript UI contract defined in `../contracts/CONTRACT.md`.

## Requirements

- Python 3.11 or newer with SQLite 3.37.0 or newer (required for `STRICT` tables).
- macOS (Apple Silicon or Intel; uses IOKit, CoreFoundation, libproc, and Mach APIs with no root required) or Linux (`/proc`, `/sys`, plus optional `smartctl` or `nvme` for SMART counters).
- Optional development tools: `pytest` and `pytest-cov` for running the test suite.

## Quick Start

From the repository root, run `./run-python.sh --copy-token --open` (or `./run.sh --python --copy-token --open`). From inside `python/`, start the local server on `127.0.0.1:8765`, copy a fresh session token to your clipboard, and open the browser:

```bash
./run.sh --copy-token --open
```

The standalone launcher defaults to `serve` when called with no arguments or leading flags, and passes through all subcommands and flags (`./run.sh smart`, `./run.sh check --json`, `./run.sh --help`, `./run.sh --version`). Outside production, `--copy-token` generates an ephemeral token only when a clipboard tool (`pbcopy`, `wl-copy`, `xclip`, or `xsel`) is present; if none is installed, the server prints the token once to stderr. With `--require-token` or `AGY_GUARD_ENV=production`, `--copy-token` refuses to generate an ephemeral token and exits `2` unless `AGY_GUARD_TOKEN` or `--token-file` is set.

Or run the module directly without bytecode files:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m agy_guard serve --memory
```

To install the `agy-guard-py` console script in editable mode with test dependencies:

```bash
python3 -m pip install -e ".[dev]"
```

## Authentication and Bind Rules

- The server binds to `127.0.0.1:8765` by default. Binding to a non-loopback address requires `--allow-remote` together with `--tls-cert` and `--tls-key` (or explicit `--allow-insecure-remote`).
- Admin token lookup order: `AGY_GUARD_TOKEN` environment variable, then `--token-file`, then an ephemeral 32-byte URL-safe token printed once to stderr at startup.
- Set `--require-token` or `AGY_GUARD_ENV=production` to refuse startup without an explicit token.
- Optional read-only access is configured via `AGY_GUARD_VIEWER_TOKEN` or `--viewer-token-file`.
- Browser sessions use `HttpOnly; SameSite=Strict` cookies (`__Host-` prefix and `Secure` flag when TLS is active) with `X-CSRF-Token` checks on every cookie-authenticated `POST` and on login.
- Tokens are never accepted in URL query parameters and are never written to logs.

## CLI Commands

```bash
python3 -B -m agy_guard serve [--host 127.0.0.1] [--port 8765] [--db PATH | --memory]
python3 -B -m agy_guard check [--json] [--gemini-root PATH ...] [--rated-tbw N]
python3 -B -m agy_guard smart [--json] [--rated-tbw N]
python3 -B -m agy_guard scan [--json] [--gemini-root PATH ...] [--deep]
python3 -B -m agy_guard probe-log PATH [--duration-ms 3000] [--interval-ms 20] [--json]
python3 -B -m agy_guard audit-workspace PATH [--json] [--apply antigravityignore|geminiignore|vscode_settings]
python3 -B -m agy_guard doctor [--json] [--db PATH] [--gemini-root PATH ...]
python3 -B -m agy_guard remediate --kind quarantine_task_log --path PATH [--apply] [--no-compress] [--json]
python3 -B -m agy_guard export [--format json|csv|markdown] [--no-redact] [--out PATH] [--db PATH]
python3 -B -m agy_guard db stats|verify-audit|compact|integrity|migrate [--db PATH] [--json]
python3 -B -m agy_guard bench-storage [--samples 300] [--json]
python3 -B -m agy_guard version [--json]
```

Exit codes for `check`: `0` when healthy, `1` when on watch, and `2` when degraded or critical.

## Storage and Self-Write Budget

- Live 2-second samples stay in a bounded RAM ring buffer and generate zero disk writes.
- One-minute, one-hour, and one-day rollups accumulate in RAM and flush in a single coalesced SQLite transaction using 4 KiB pages, `WAL`, `synchronous = NORMAL`, `temp_store = MEMORY`, and `STRICT, WITHOUT ROWID` tables.
- Reads on file-backed databases use a separate read-only SQLite connection with `query_only = ON`.
- A daily self-write budget (default 5 MiB) and NVMe critical-warning check automatically stretch the flush interval if writes climb or the drive reports a warning.
- Every process action, remediation, restore, and policy or setting change is appended to a SHA-256 hash-chained audit ledger, verifiable via `db verify-audit` or `GET /api/v1/audit/verify`.

## Safety and Redaction

- Guard mode defaults to `observe` and never signals processes unless explicitly switched to `protect`.
- Remediation and workspace exclusion updates default to dry-run mode and move replaced files to a SHA-256-verified quarantine directory before changing anything.
- Daemon descriptor parsing reads only `pid`, `httpPort`, `httpsPort`, and `lsVersion`; session tokens inside descriptor files are never read into output objects, logs, or SQLite.
- NVMe serial numbers are always masked to their last four characters, and sensitive flags in process command lines are replaced with `[REDACTED]`.

## Running Tests

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m pytest --cov=agy_guard --cov-report=term-missing
```
