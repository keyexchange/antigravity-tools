# Verification Report — v1.2.0

- **Version:** `1.2.0`
- **Wire Schema Version:** `1.0.0` (SQLite `PRAGMA user_version = 1`)
- **Date:** `2026-12-15`
- **Author:** Professor Ash (ash@keyexchange.org)

## 1. Known Gaps and Scope Disclosures

Read these limitations before the passing checks below:

1. **Rust line coverage is 96.73%, not 100.00% (+0.04 pp vs. v1.1.0; function coverage -0.23 pp):** `cargo llvm-cov --workspace --summary-only` measured `13,217 / 13,664` lines (`447` missed; up from `96.69%` / `12,488 / 12,916` in v1.1.0; `routes.rs` dipped `-0.18 pp` from `94.10%` to `93.92%`), `95.04%` regions (`19,401 / 20,413`, `+0.04 pp`), and `90.36%` functions (`928 / 1,027`, down from `90.59%`). Remaining uncovered lines are defensive OS/SQLite/I/O error arms (`JoinError`, runtime-builder errors, `accept` errors, `fs::remove_file`/`hard_link` failures while running as root in a container), unset-`HOME`/`XDG_DATA_HOME` paths, the 5,000-entry and 25,000-entry scan caps (skipped to avoid unnecessary SSD writes during tests), and 18 lines across the four `#[no_mangle] extern "C"` symbols in `agy-guard-darwin` on Linux (verified live on macOS via `dlopen`).
2. **Frontend branch and function coverage are below 100%:** Vanilla TypeScript reached `100.00%` line coverage across all 24 compiled modules, with `93.99%` branch coverage (`+0.12 pp` vs. `93.87%`) and `96.40%` function coverage (`-0.15 pp` vs. `96.55%`, zero coverage-ignore comments). Python reached `100.00%` statement coverage (`6,343 / 6,343`, 1 `# pragma: no cover` on `if __name__ == "__main__":` in `python/agy_guard/__main__.py:13`); branch coverage was not enabled in `pytest-cov`.
3. **Full Rust Mach-O binary was not executed natively on macOS:** The development Mac enforces endpoint binary-execution lockdown (Santa), which blocks unsigned compiled executables. The full Rust workspace and release binary (`8,942,952` bytes) were built, tested, and served live inside a Linux `aarch64` container (`Debian GNU/Linux`, `rustc 1.99.1`). The zero-dependency `agy-guard-darwin` crate was compiled natively on macOS `arm64` (`rustc 1.98.1`, `cdylib`, `-D warnings`) and verified live against IOKit, `libproc`, and Mach via `dlopen`. Native macOS binary execution is configured in `.github/workflows/ci.yml` (`macos-15`).
4. **Live destructive component updates were not invoked against the host workstation during automated verification:** To avoid mutating the user's live Antigravity Desktop, IDE, CLI, or VS Code extension installations during verification, live HTTP and Chrome E2E checks exercised `POST /api/v1/antigravity/update-component` strictly in `dry_run: true` mode (returning real host-detected `open_app`, `cli_update`, and `vscode_cli` plans). Full `dry_run: false` execution paths (`updated`, `up_to_date`, `opened_app`, `manual_required`, `failed`, `timeout`, `409` concurrency, `audit_log` chaining, ANSI stripping, redaction, and 16 KiB truncation) and real child-process spawning (environment isolation, timeout, error) are verified in isolated Python and Rust tests using temporary directories and benign stub runners.
5. **Desktop in-app updaters and VS Code advisory status:** `Antigravity.app` and `Antigravity IDE.app` ship Electron `Squirrel.framework` in-app updaters with no standalone headless CLI updater (unless installed via Homebrew cask). When no Homebrew cask is present on macOS, clicking **Update** invokes `/usr/bin/open -a` and honestly reports `outcome: "opened_app"` with manual steps rather than claiming an upgrade succeeded. `Antigravity VS Code Extension` currently lists `fixed_version: null` (`No fix listed`) in `contracts/advisories.json`; running `code --install-extension google.google-antigravity --force` installs a newer release only if one has been published and shows an explicit warning beforehand.
6. **Linux NVMe SMART and container E2E scope:** The Linux verification container exposes a virtual block device with no `/sys/class/nvme` controller (both editions return `available: false` and omit all 7 unavailable `agy_guard_nvme_*` OpenMetrics families) and has no installed Antigravity applications (so the Rust container Chrome E2E had no clickable installed component rows to open the update modal; the interactive modal check ran live against the macOS Python server with 4 installed components, and Rust `POST /api/v1/antigravity/update-component` passed both unit/integration tests and cross-edition conformance).
7. **Non-fatal dependency notices in Rust:** `cargo deny check` passed with 1 non-fatal warning: duplicate transitive `getrandom` (`0.2.17` via `rand`/`ring` and `0.4.4` via `tempfile`). `rustls 0.23.49` deprecates `rustls::crypto::ring::default_provider` (no post-quantum key exchange); tracked with `#[allow(deprecated)]` and a `TODO(security)` comment in `rust/crates/agy-guard-server/src/tls.rs`.
8. **Planned features, storage benchmark baseline, and external scanner scope:** Native Windows telemetry, OIDC/MFA/KMS integration, and remote Turso/libSQL replica sync remain `PLANNED` in [ARCHITECTURE.md](../ARCHITECTURE.md) and [PARITY.md](../PARITY.md). The SQLite persistence schema and storage engine (`contracts/schema.sql`, `store.py`, `store.rs`, `benchmark.rs`) were unchanged in v1.2.0; Section 4 reproduces the v1.1.0 benchmark measurements verbatim. No external IDE-hosted SAST daemon was running in this environment. `rust/Cargo.toml` retains the existing `repository = "https://github.com/amozano/antigravity-tools"` URL.

## 2. Summary of Verification Gates

| Gate | Environment | Result | Key Measurement |
| :--- | :--- | :---: | :--- |
| Python unit tests & coverage | macOS `arm64`, Python `3.14.5`, `pytest 9.1.1` | PASS | 36 passed (`11.24 s`), `6,343 / 6,343` stmts (`100.00%`) |
| Python lint (`ruff 0.9.6`) | Linux container | PASS | `All checks passed!` |
| Python live macOS conformance | macOS `arm64`, Python `3.14.5` | PASS | `116/116` HTTP/SSE/security + `5/5` CLI basics; DB SHA-256 unchanged |
| Vanilla TS build & coverage | macOS `arm64`, Node `v26.8.2`, TS `5.8.3` | PASS | 27 files (`450,151` B / `439.6 KiB`), 30 passed (`1.76 s`), `100.00%` lines (`93.99%` branch, `96.40%` funcs) |
| Rust format & clippy | Linux `aarch64`, `rustc 1.99.1` | PASS | `cargo fmt --check` and `clippy -D warnings` clean |
| Rust workspace tests | Linux `aarch64`, `rustc 1.99.1` | PASS | 32 passed, 0 failed, 0 ignored |
| Rust workspace coverage | Linux `aarch64`, `cargo-llvm-cov` | PASS (gap noted) | `13,217 / 13,664` lines (`96.73%`), `95.04%` regions, `90.36%` funcs |
| Rust `cargo audit` | Linux `aarch64` | PASS | 160 crate deps, 1,651 advisories, 0 vulnerabilities |
| Rust `cargo deny check` | Linux `aarch64` | PASS | `advisories ok, bans ok, licenses ok, sources ok` (1 warning: duplicate `getrandom`) |
| Rust release binary | Linux `aarch64` | PASS | `8,942,952` bytes (`agy-guard`), `--version` prints `agy-guard 1.2.0` |
| Rust macOS `cdylib` (`dlopen`) | macOS `arm64`, `rustc 1.98.1` | PASS | Live IOKit SMART (`rc=0`), `rusage` (`rc=0`), `self_fd_count=4`, 12 cores, null/short-buffer rejected |
| Cross-edition conformance | Linux `aarch64` (Python `3.13.5` + Rust release) | PASS | Python `114/114` + `5/5` CLI, Rust `114/114` + `5/5` CLI, read-only DB SHA-256 unchanged on both |
| Bidirectional SQLite interop | Linux `aarch64` | PASS | `python -> rust -> python` (`24` entries) and `rust -> python` (`1` entry) valid |
| Live Python vs. Rust diff | macOS `127.0.0.1` vs. Linux `127.0.0.1` | PASS | `2,298` differing leaf entries on `/api/v1/snapshot`; served `index.html`, `api.js` (`2` `fetch(` calls), and `modals.js` byte-identical |
| Live Chrome E2E (Python) | macOS `arm64`, headless Chrome | PASS | 9/9 views, 3 themes, palette, interactive click-to-update modal (`dry_run: true`, `0` leaks), 390 px mobile (0 overflow), 0 errors, 0 CSP violations, 0 leaks |
| Live Chrome E2E (Rust) | Linux `aarch64` server, headless Chrome | PASS | 9/9 views, 3 themes, palette, 390 px mobile (0 overflow), 0 errors, 0 CSP violations, 0 leaks |
| Single-launch scripts & ShellCheck | Linux `shellcheck` | PASS | 5 scripts (`run.sh`, `run-python.sh`, `run-rust.sh`, `python/run.sh`, `rust/run.sh`): `0` warnings/errors |
| Asset mirror parity (`make sync-check`) | macOS `arm64` | PASS | 2 contracts + 27 `web/dist` files byte-identical (SHA-256) |
| Static security check (`make security-check`) | macOS `arm64` | PASS | 59 unique files checked, 0 findings |
| Public-repo hygiene (`make oss-check`) | macOS `arm64` | PASS | 235 files scanned, 0 findings (3-way version/schema/DB lockstep + local denylist) |
| Fixture & plain-copy gates | macOS `arm64` | PASS | `scan-fixtures`: `85` files, `0` violations; `plain-copy`: `45` files, `0` findings |
| Truth-controls gate (`make truth-check`) | macOS `arm64` | PASS | `0` violations with `--require-docs` |
| Secret scan (`gitleaks`) | Linux container (excl. build/VCS dirs) | PASS | `4.20 MB` scanned (`434 ms`), no leaks found |
| Config, SVG & link checks | macOS `arm64` | PASS | 4 YAML (33 OpenAPI paths) + 1 plist + 8 doc SVGs valid; `0` broken links or fragment anchors across 20 Markdown files; `40/40` `DATA_DICTIONARY.md` line refs verified |

Note on conformance count (`116` on macOS vs. `114` on Linux): when `ssd.available` is `true` (macOS), the suite asserts `# TYPE ... counter` on all 3 NVMe counter metrics; when `ssd.available` is `false` (Linux VM), it executes the single assertion confirming `0` `agy_guard_nvme_*` lines.

## 3. Coverage Tables

### 3.1 Python (`python/agy_guard`, `pytest-cov 7.1.0`)

| Module | Statements | Missed | Cover |
| :--- | ---: | ---: | ---: |
| `agy_guard/__init__.py` | 6 | 0 | 100.0% |
| `agy_guard/__main__.py` | 3 | 0 | 100.0% |
| `agy_guard/auth.py` | 270 | 0 | 100.0% |
| `agy_guard/cli.py` | 394 | 0 | 100.0% |
| `agy_guard/collector.py` | 407 | 0 | 100.0% |
| `agy_guard/config.py` | 375 | 0 | 100.0% |
| `agy_guard/exporter.py` | 133 | 0 | 100.0% |
| `agy_guard/guardrails.py` | 588 | 0 | 100.0% |
| `agy_guard/parsers.py` | 887 | 0 | 100.0% |
| `agy_guard/platform_linux.py` | 318 | 0 | 100.0% |
| `agy_guard/platform_macos.py` | 421 | 0 | 100.0% |
| `agy_guard/scanner.py` | 937 | 0 | 100.0% |
| `agy_guard/server.py` | 857 | 0 | 100.0% |
| `agy_guard/store.py` | 747 | 0 | 100.0% |
| **Total** | **6,343** | **0** | **100.0%** |

### 3.2 Vanilla TypeScript (`web/dist/js`, Node `v26.8.2` `--experimental-test-coverage --test-coverage-include-all`)

All 24 compiled modules in `web/dist/js/` reached `100.00%` line coverage (`30` tests passed across `6` suites, `0` failed, `0` skipped, `0` coverage-ignore directives). Aggregate: **`100.00%` lines, `93.99%` branches, `96.40%` functions**.

### 3.3 Rust (`rust/crates`, `cargo llvm-cov --workspace --summary-only`)

| File | Regions | Region % | Functions | Func % | Lines | Missed | Line % |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `agy-guard-cli/src/lib.rs` | 1,011 | 92.88% | 39 | 84.62% | 781 | 43 | 94.49% |
| `agy-guard-cli/src/main.rs` | 3 | 100.00% | 1 | 100.00% | 2 | 0 | 100.00% |
| `agy-guard-core/src/collector.rs` | 2,319 | 98.23% | 89 | 95.51% | 1,503 | 21 | 98.60% |
| `agy-guard-core/src/config.rs` | 878 | 96.47% | 54 | 94.44% | 527 | 14 | 97.34% |
| `agy-guard-core/src/exporter.rs` | 470 | 97.45% | 21 | 80.95% | 374 | 6 | 98.40% |
| `agy-guard-core/src/models.rs` | 15 | 93.33% | 3 | 100.00% | 18 | 0 | 100.00% |
| `agy-guard-core/src/parsers.rs` | 3,203 | 98.41% | 131 | 98.47% | 2,096 | 20 | 99.05% |
| `agy-guard-core/src/scanner.rs` | 2,605 | 96.31% | 125 | 92.80% | 1,583 | 53 | 96.65% |
| `agy-guard-darwin/src/lib.rs` | 214 | 85.51% | 18 | 77.78% | 139 | 18 | 87.05% |
| `agy-guard-server/src/auth.rs` | 711 | 96.91% | 55 | 94.55% | 457 | 11 | 97.59% |
| `agy-guard-server/src/lib.rs` | 1,073 | 94.69% | 68 | 77.94% | 763 | 25 | 96.72% |
| `agy-guard-server/src/routes.rs` | 1,719 | 93.02% | 112 | 95.54% | 1,152 | 70 | 93.92% |
| `agy-guard-server/src/tls.rs` | 169 | 92.90% | 12 | 75.00% | 98 | 8 | 91.84% |
| `agy-guard-store/src/benchmark.rs` | 289 | 94.12% | 7 | 57.14% | 190 | 6 | 96.84% |
| `agy-guard-store/src/guardrails.rs` | 2,616 | 93.88% | 152 | 77.63% | 2,038 | 106 | 94.80% |
| `agy-guard-store/src/store.rs` | 2,787 | 89.81% | 120 | 96.67% | 1,762 | 38 | 97.84% |
| `agy-guard-sys/src/lib.rs` | 331 | 98.49% | 20 | 100.00% | 181 | 8 | 95.58% |
| **Total** | **20,413** | **95.04%** | **1,027** | **90.36%** | **13,664** | **447** | **96.73%** |

## 4. Storage Write-Amplification Benchmark (`bench-storage --samples 300`, v1.1.0 Baseline)

The SQLite schema and storage engine (`contracts/schema.sql`, `store.py`, `store.rs`, `benchmark.rs`) were not modified in v1.2.0. The SVG chart and table below preserve the measured v1.1.0 benchmark baseline verbatim (identical byte counts to v1.0.0).

![Measured storage write-amplification benchmark](../assets/storage-benchmark.svg)

| Edition / Host | Mode | Tx | Est. Bytes Written | Bytes / Sample | WAL Peak | Elapsed (v1.1.0) | Ratio |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python (macOS `arm64`, SQLite `3.50.4`) | `naive_json_rewrite` | 300 | 6,772,800 B | 22,576.0 | 0 B | 53.70 ms | 182.73× |
| Python (macOS `arm64`, SQLite `3.50.4`) | `naive_sqlite_32k_full` | 300 | 19,904,704 B | 66,349.0 | 19,806,400 B | 31.38 ms | 537.04× |
| Python (macOS `arm64`, SQLite `3.50.4`) | `coalesced_sqlite_4k_strict` | 5 | 37,064 B | 123.5 | 28,872 B | 1.62 ms | 1.00× |
| Rust (Linux `aarch64`, bundled SQLite) | `naive_json_rewrite` | 300 | 7,997,068 B | 26,656.89 | 0 B | 30.86 ms | 176.61× |
| Rust (Linux `aarch64`, bundled SQLite) | `naive_sqlite_32k_full` | 300 | 29,807,864 B | 99,359.55 | 29,676,792 B | 15.24 ms | 658.30× |
| Rust (Linux `aarch64`, bundled SQLite) | `coalesced_sqlite_4k_strict` | 5 | 45,280 B | 150.93 | 32,992 B | 0.76 ms | 1.00× |

## 5. Live Telemetry, Component Update Dry-Run, and OpenMetrics Checks

- **macOS Rust `agy-guard-darwin` (`make rust-darwin-dylib`):** `ok: true`, `smart_rc: 0`, `percentage_used: 6`, `available_spare_pct: 100`, `temperature_c: 41.9`, `self_fd_count: 4`, `logical_cores: 12`, `rusage_rc: 0`, `short_buf_rejected: true`, `null_buf_rejected: true`.
- **macOS Python live `POST /api/v1/antigravity/update-component` (`dry_run: true`):**
  - `antigravity_desktop` (`2.35.2`, fixed `2.40.1`): `method=open_app`, `supported=true`, `outcome=dry_run` (`/usr/bin/open -a /Applications/Antigravity.app`)
  - `antigravity_ide` (`2.10.0`, fixed `null`): `method=open_app`, `supported=true`, `outcome=dry_run` (`/usr/bin/open -a "/Applications/Antigravity IDE.app"`)
  - `agy_cli` (`1.5.31`, fixed `1.5.31`): `method=cli_update`, `supported=true`, `outcome=dry_run` (`~/.gemini/bin/agy update`)
  - `vscode_extension` (`1.13.0`, fixed `null`): `method=vscode_cli`, `supported=true`, `outcome=dry_run` (`"/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code" --install-extension google.google-antigravity --force`)
- **OpenMetrics `/metrics`:** Both editions emit `agy_guard_nvme_bytes_written_total`, `agy_guard_nvme_bytes_read_total`, and `agy_guard_nvme_media_errors_total` as `counter` (matching `deploy/prometheus-alerts.yml`), omit `agy_guard_volume_free_pct` when no volumes are mounted, and omit all 7 `agy_guard_nvme_*` families when `ssd.available` is `false`.

## 6. Security Checks Performed

- **Static invariants (`make security-check`):** Verified zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`DOMParser`/`createContextualFragment`/`javascript:`/`document.write`/`eval`/`new Function`/blocking dialogs in `web/src`, zero inline scripts/handlers in `web/public`, zero external CSS `url()`/`@import`, zero `shell=True` or dynamic `.execute(f"...")` SQL in `python/agy_guard`, `#![forbid(unsafe_code)]` on `agy-guard-{core,store,server,cli}`, zero `build.rs` files across workspace crates, and zero wildcard-bind literals in non-test production code.
- **Component updater hardening (`POST /api/v1/antigravity/update-component`):** Requires `admin` + CSRF (`403` for `viewer`), validates `component` against a fixed 5-item allow-list (`400` otherwise), defaults `dry_run` to `true`, rejects concurrent `dry_run: false` runs with `409 Conflict`, rejects world-writable/non-executable/other-user-owned binaries and symlink escapes outside `gemini_roots`, clears `AGY_GUARD_*` environment variables, enforces `120 s` (CLI/cask) and `10 s` (`open -a`) timeouts, strips ANSI escapes, redacts secret flags, caps captured output to `16 KiB`, releases the Rust `Store` mutex before running child processes, and records a hash-chained `audit_log` row (`action="component.update"`).
- **Live HTTP and CLI security conformance (`make conformance`):** Verified unauthenticated `401`, viewer `403` on admin `POST`s (including `/api/v1/antigravity/update-component`), missing/invalid CSRF `403`, `Host`/`Origin` rejection `403`, exact CSP match, omitted `Server` and `Access-Control-Allow-Credentials` headers, method allow-list `405` with `Allow`, body cap `413`, non-JSON `415`, non-finite `NaN` JSON rejection `400`, unknown component `400`, rate-limit `429` with `Retry-After`, path-traversal blocking, `csrfToken` stripping, protected-PID interlocks, `remediate` and `update-component` default `dry_run: true`, quarantine SHA-256 restore, CLI fail-closed exit `2`, and zero-mutation read-only SQLite SHA-256 invariance on both Python and Rust.
- **Browser runtime:** Verified access token is never written to `localStorage` or `sessionStorage`, zero `securitypolicyviolation` events fired across all 9 views and 3 themes on both editions, and Privacy Mask masked paths, hostnames, and commands inside the live click-to-update modal (`0` leaks).
- **Dependency and secret scans:** `cargo audit` (0 vulnerabilities), `cargo deny check` (passed, 1 warning), `gitleaks` (`4.20 MB`, 0 leaks), `ruff` (passed), `shellcheck` (5 scripts, 0 warnings).

## 7. Canonical Artifact SHA-256 Digests

| Artifact | SHA-256 |
| :--- | :--- |
| `VERSION` | `1e5b51cde515396a9fa762909cf8ca6584ccc564b325d2eebeea76175fe95c4d` |
| `run.sh` | `692149aa42a0f99841027a0f00b883780361f5870e0569c46790bdc6fa7e0c0e` |
| `run-python.sh` | `a108cf432672fab80fa5e95a22587ddfd6c5b67339fbffaf3a93331c0435ad28` |
| `run-rust.sh` | `cb7c33492be842644b6d4deaf9488c59cbc35fcbd07d3887c4442e453efba827` |
| `python/run.sh` | `dc88a75e580872827fceb34a9601b3fa1a7e264ac24acc8c9b9fd70e91302e95` |
| `rust/run.sh` | `4e91155eead49f91d6186cbbf2fbc84b2373ffe7f0f051414b19f30039165633` |
| `contracts/schema.sql` | `32f9662281a593ad0fbe5baba3df498b632bd39cc6a501ad2ef43a3d2b05cb8f` |
| `contracts/advisories.json` | `81de72bf7c0306fac42ee52834f6fde598cea2259087870267516a2b0e4ad505` |
| `contracts/openapi.yaml` | `b92e056f26f6e5d4a409d5bf696affc04ff2e45df7a7ffa8d27c5cdfaafaa973` |
| `contracts/CONTRACT.md` | `6bf6d3678abbdc270607da3291ba3bce11cdebb9c551024eeae2993cd0ae320b` |
| `web/dist/index.html` | `524c8455f34b609401955349df72a3aaeddea81ecf3cc513001df0f83febe64d` |
| `web/dist/styles.css` | `bbb76fcf0231af693db58d97ee174e3295f2f7b2cc48d63d94f0e111ab3b0632` |
| `web/dist/js/app.js` | `87af0d5ba9acb281a8d1d4d17b2c2ac24a8e9d7d8a69a10d480cb6790bd9bd1b` |
| `web/dist/js/api.js` | `af4b517efabb0c1183258145827abc3064f396e594c44343718cf269d9c900d2` |
| `web/dist/js/charts.js` | `58bda4b7e86ab47b78fe3bd950eb4df8e672a94747cdbd86364c90f4c253b18e` |
| `web/dist/js/modals.js` | `aad41011c97d36f173e89f7c5a61d50d15dfe3cbecaad349bd23aea7bf2bbfae` |
| `web/dist/js/views/antigravity.js` | `bb2cd29bbdae164c11f3eeaa68256471d3ee66ff641bd87ae6dee0975a06ea12` |
| `web/dist/js/views/overview.js` | `279d2159a42e098708190fd50b9c3ce197a1ade9ed2f271a3356f6fe001c877f` |
| `web/dist/js/views/ssd.js` | `c4313efe5218633205d9b50ccabef19b29c86070c767ba8f9ec97c7150ab95fb` |
| `scripts/oss_hygiene_check.py` | `0d210e6854561a1a19b51a83ed687f8312d90abeb8f69301d21c349bd7e2b575` |
| `scripts/security_audit_check.py` | `0895d08517613f1ea6cbad444c29bdb80f180b4660081d221d0a8ea4a259145e` |
| `scripts/sync_assets.py` | `0f78c53d8cad999dccc379f2816798dfbb5e13a8e36a959b006eb065bfc6ea94` |

## 8. Reproducing Locally

```bash
./run.sh --help                 # Unified single-command launcher
make sync-check
make shellcheck
make web-build web-cov
make py-cov
make security-check oss-check
make rust-darwin-dylib          # macOS only
make rust-podman-all            # or `make rust-check` on hosts without lockdown
make conformance CONFORMANCE_ARGS="--rust-bin rust/target/release/agy-guard"
```
