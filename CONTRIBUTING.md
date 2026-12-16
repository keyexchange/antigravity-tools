# Contributing to Antigravity Guard

Author: Professor Ash (ash@keyexchange.org)

Thank you for contributing. Antigravity Guard maintains strict contract parity across its Python and Rust backends and shares one Vanilla TypeScript frontend.

## Repository Rules

1. **Contract first:** Any change to an HTTP route, JSON field, SQLite table, advisory, or CLI flag starts in `contracts/` (`CONTRACT.md`, `openapi.yaml`, `schema.sql`, `advisories.json`). Run `make sync` to mirror contracts and built frontend assets into both editions.
2. **No synthetic runtime data:** Every value served by either backend must come from a real OS, hardware, process, or filesystem read. If a sensor is unavailable on a platform, return `null` or `available: false` with a plain reason. Keep test stubs strictly inside `tests/` or `#[cfg(test)]`.
3. **First, do no harm to the SSD:** Keep live 1–2 second samples in RAM, coalesce rollups into batched transactions, avoid new secondary indexes on rollup tables, and never open Antigravity's own SQLite databases for writing.
4. **Zero runtime dependencies in Python and Web:** `python/agy_guard` uses only the Python 3.11+ standard library. `web/` uses only `typescript` as a build-time dependency.
5. **Safe Rust:** Keep `#![forbid(unsafe_code)]` on `agy-guard-core`, `agy-guard-store`, `agy-guard-server`, and `agy-guard-cli`. Do not add `build.rs` files to workspace crates.
6. **Safe DOM:** Never use `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, or blocking browser dialogs in `web/src/`.
7. **SemVer 2.0.0 lockstep:** Keep `VERSION`, `python/pyproject.toml`, `python/agy_guard/__init__.py`, `rust/Cargo.toml`, `web/package.json`, and `contracts/openapi.yaml` aligned.
8. **Plain copy:** Write direct, clear English. Avoid marketing buzzwords and decorative emojis.

## Local Checks

```bash
make sync
make web-build web-test
make py-test
make rust-check
make security-check oss-check
make conformance
```

On macOS hosts with binary-execution lockdown, run Rust checks inside a Linux container via `make rust-podman-all` (override `RUST_IMAGE` if needed). Frontend coverage (`make web-cov`) uses Node.js 26.7+ for `--test-coverage-include-all`.

## License

By submitting a contribution, you agree that your work is licensed under the Apache License, Version 2.0.
