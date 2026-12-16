# Antigravity Guard — Rust Edition

Author: Professor Ash (ash@keyexchange.org)  
License: Apache-2.0  
Version: 1.2.0

`agy-guard-rs` is the Rust backend and CLI for Antigravity Guard. It shares the same HTTP API, Server-Sent Events stream, OpenMetrics output, SQLite schema, SHA-256 audit hash chain, and CLI subcommands as the Python edition, and serves the compiled Vanilla TypeScript UI from `dist/`.

## Workspace layout

| Crate | Purpose | Unsafe code |
| :--- | :--- | :--- |
| `agy-guard-darwin` | Zero-dependency macOS IOKit NVMe SMART, `libproc`, and Mach CPU bindings (`rlib` and `cdylib`) | Isolated FFI |
| `agy-guard-sys` | Small POSIX signal, priority, and `statvfs` wrappers | Isolated FFI |
| `agy-guard-core` | Wire models, parsers, health score, forensic scanner, telemetry collector, and exporters | Forbidden |
| `agy-guard-store` | Four-tier SQLite persistence, audit hash chain, storage benchmark, and safety guardrails | Forbidden |
| `agy-guard-server` | Axum HTTP and TLS server, token and session auth, RBAC, CSRF, rate limiting, and SSE | Forbidden |
| `agy-guard-cli` | The `agy-guard` binary implementing all 12 CLI subcommands | Forbidden |

None of the workspace crates define a `build.rs` script.

## Build and run

From the repository root, run `./run-rust.sh --copy-token --open` (or `./run.sh --rust --podman --open`). From inside `rust/`, start the local server in one command (uses the release binary if runnable on this host, builds via Cargo, or falls back to Podman when needed):

```bash
./run.sh --copy-token --open
```

Pass `--build` to rebuild the release binary before launching, or pass any subcommand directly (`./run.sh smart`, `./run.sh check --json`, `./run.sh --help`, `./run.sh --version`). In Podman mode, `./run.sh` publishes `-p 127.0.0.1:<port>:<port>` only when serving, respects custom `--port`/`--host`/`--web-dir`, mounts `--token-file` read-only into the container, and handles `--open` on the host after `/healthz` responds. With `--require-token` or `AGY_GUARD_ENV=production`, `--copy-token` never generates an ephemeral token (exits `2` unless `AGY_GUARD_TOKEN` or `--token-file` is set).

Or build the release binary manually with Cargo:

```bash
cargo build --release --bin agy-guard
```

Provide a persistent admin token via environment variable or a `0600` file. If neither is set outside production, `serve` prints a one-time random token to standard error:

```bash
AGY_GUARD_TOKEN="$(openssl rand -base64 32)" ./target/release/agy-guard serve --web-dir ./dist
```

To run with zero disk writes, pass `--memory`. To bind a non-loopback address, pass `--allow-remote` together with `--tls-cert` and `--tls-key` (or `--allow-insecure-remote` on a trusted private network).

## CLI subcommands

```bash
agy-guard serve [--host 127.0.0.1] [--port 8765] [--db PATH | --memory] [--web-dir PATH]
agy-guard check [--json] [--gemini-root PATH] [--rated-tbw N]
agy-guard smart [--json] [--rated-tbw N]
agy-guard scan [--json] [--gemini-root PATH] [--deep]
agy-guard probe-log <PATH> [--duration-ms 3000] [--interval-ms 20] [--json]
agy-guard audit-workspace <PATH> [--json] [--apply antigravityignore|geminiignore|vscode_settings]
agy-guard doctor [--json] [--db PATH] [--gemini-root PATH]
agy-guard remediate --kind <KIND> --path <PATH> [--apply] [--no-compress] [--db PATH] [--json]
agy-guard export [--format json|csv|markdown] [--no-redact] [--out PATH] [--db PATH]
agy-guard db <stats|verify-audit|compact|integrity|migrate> [--db PATH] [--json]
agy-guard bench-storage [--samples 300] [--json]
agy-guard version [--json]
```

`check` exits `0` when healthy, `1` on watch, and `2` when degraded or critical. `remediate` runs as a dry run unless `--apply` is supplied.

## Running in a Linux container

On managed macOS hosts that block unsigned newly built executables, build and test the workspace inside Podman:

```bash
AGY_GUARD_USE_PODMAN=1 ./run.sh version --json
```

The `agy-guard-darwin` crate has no external dependencies, so it can also be compiled natively on macOS as a shared library for `dlopen` checks:

```bash
rustc --edition=2021 --crate-type=cdylib --crate-name=agy_guard_darwin -O \
  crates/agy-guard-darwin/src/lib.rs -o /tmp/libagy_guard_darwin.dylib
```

## Security notes

- Reads use a separate read-only SQLite connection with `PRAGMA query_only = ON`, and all queries bind parameters.
- External telemetry commands run without a shell against a fixed binary allow-list.
- Daemon descriptors keep only PID, ports, and version; secret tokens are dropped during parsing, command-line secrets are redacted, and NVMe serial numbers show only the last four characters.
- Plain loopback HTTP omits the `__Host-` cookie prefix and `Secure` flag; enable TLS to turn both on along with HSTS. Multi-user OIDC, MFA, and KMS-backed secret loading are tracked as future work for shared deployments.

## Checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit
cargo deny check
```
