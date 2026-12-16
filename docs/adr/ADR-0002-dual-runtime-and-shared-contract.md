# ADR-0002: Dual Runtime (Rust and Python) with One Shared Contract and Vanilla TS UI

- **Status:** Accepted
- **Date:** 2026-12-15
- **Author:** Professor Ash (ash@keyexchange.org)

## Context

Developers run Antigravity on two very different classes of machines:

1. **Managed enterprise laptops** with binary-authorization policies (such as Santa Lockdown on macOS) that block newly compiled, unsigned native executables via `execve`, and often restrict arbitrary third-party package installs.
2. **Personal workstations, Linux servers, and containers** where a compact, compiled, memory-safe native binary with minimal RAM and CPU overhead is preferred.

Earlier prototypes solved this with two separate repositories (`mac-sysmon-py` and `mac-sysmon-rs`), which risked API drift and duplicated frontend fixes.

## Options Considered

1. **Rust only:** Fastest and lowest memory, but cannot execute unsigned Mach-O binaries on locked-down macOS endpoints without waiting on per-hash binary allowlisting.
2. **Python only:** Runs anywhere an allowlisted Python 3.11+ interpreter exists, but uses more memory and lacks compile-time memory safety and single-binary distribution for Linux/personal-Mac fleets.
3. **Dual backend (Rust + Python) sharing one contract and one Vanilla TypeScript UI (Selected):** Both backends implement `contracts/openapi.yaml`, `contracts/CONTRACT.md`, and `contracts/schema.sql`, and both ship a physically mirrored, SHA-256-verified copy of `web/dist/`.

## Key Sub-Decisions

- **Zero runtime dependencies in Python:** `python/agy_guard` uses only the Python 3.11+ standard library (`sqlite3`, `ctypes`, `http.server`, `ssl`, `hashlib`, `hmac`, `secrets`, `gzip`, `plistlib`, `argparse`). No `pip install` is needed to run on a locked-down machine.
- **Server-Sent Events (SSE) over WebSockets:** Telemetry flows strictly server-to-client, while commands are authenticated `POST` requests with CSRF tokens. SSE works over standard HTTP/1.1 and HTTP/2, requires zero WebSocket library in Python's standard library, supports native browser `EventSource` with `HttpOnly` cookies, and fits strict `connect-src 'self'` CSP.
- **Pure-JS TypeScript build, zero runtime npm dependencies:** `web/` compiles with `typescript` (`tsc`) directly to native ES2022 modules with explicit `.js` imports. Avoiding native-binary bundlers ensures the frontend builds cleanly on locked-down macOS hosts.
- **Isolated FFI crates (`agy-guard-darwin` and `agy-guard-sys`):** Native macOS IOKit, `libproc`, and Mach FFI live in `agy-guard-darwin` with zero external dependencies and `crate-type = ["rlib", "cdylib"]`, and minimal POSIX signal/priority/UID wrappers live in `agy-guard-sys`. All other Rust crates (`core`, `store`, `server`, `cli`) enforce `#![forbid(unsafe_code)]` and contain zero `build.rs` scripts.
- **Physical asset mirroring (no symlinks):** `make sync` copies `contracts/schema.sql`, `contracts/advisories.json`, and `web/dist/` into `python/` and `rust/`, and `make sync-check` verifies SHA-256 parity. Either directory can be packaged independently.

## Verification

`contracts/conformance/test_conformance.py` exercises both live servers against the same HTTP, SSE, security, and redaction assertions, and verifies bidirectional SQLite file and SHA-256 audit-chain compatibility (Python writes, Rust verifies and appends, Python verifies).
