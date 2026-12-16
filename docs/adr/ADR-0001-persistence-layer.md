# ADR-0001: Persistence Layer Selection and Write-Amplification Control

- **Status:** Accepted
- **Date:** 2026-12-15
- **Author:** Professor Ash (ash@keyexchange.org)
- **Applies to:** `agy-guard` v1.0.0 (Python and Rust editions)

## Context

Antigravity Guard exists primarily to catch and stop silent SSD wear, memory/swap thrashing, and runaway CPU caused by local AI coding agents. A monitor that writes gigabytes per week to track disk writes would defeat its own purpose.

At the same time, the suite must store:

1. High-frequency live telemetry (every 1–2 s) for responsive charts and leak-slope math.
2. Multi-resolution history from 1 minute up to 10 years so users can track NVMe wear across a laptop's full lifespan and across reboots.
3. Relational, transactional state: deduplicated alerts, 14 guardrail policies, runtime settings, quarantine receipts, and a tamper-evident SHA-256 hash-chained audit ledger.
4. One shared on-disk format readable and writable by both the Python (standard-library-only) and Rust editions, with zero background database daemon.

## Non-Functional Requirements (NFRs)

| ID | Requirement | Target |
| :--- | :--- | :--- |
| NFR-P1 | Self-write budget (SSD safety) | Under 5 MiB/day at default 2 s sampling and 300 s flush; 0 bytes in `--memory` mode |
| NFR-P2 | Bounded 10-year disk footprint | Under 25 MiB steady state for all rollups, SMART snapshots, and daily writers |
| NFR-P3 | Zero-daemon, low RAM | In-process embedded engine; under 10 MiB storage-layer RAM overhead |
| NFR-P4 | Dual-runtime binary parity | Identical file format and schema in Python 3.11+ stdlib and Rust |
| NFR-P5 | Managed-host installability | Zero third-party Python wheels required; no external service ports |
| NFR-P6 | Crash safety and ACID | Atomic batched commits; concurrent read-only readers during writes |
| NFR-P7 | Least-privilege reads | Separate read-only handle (`query_only = ON`) for all `GET` routes |
| NFR-P8 | Strict schema and queryability | Typed columns, indexed time-range scans, deterministic audit-chain verification |

## Candidates Evaluated

Ten storage options were scored against NFR-P1 through NFR-P8 on a 1–5 scale (5 = best fit, weighted toward SSD write budget and dual-runtime parity):

| Candidate | Category | Write Amp (w=0.25) | Dual-Runtime Parity (w=0.20) | Zero-Ops / RAM (w=0.15) | ACID & Audit (w=0.15) | Time-Series Fit (w=0.15) | Managed-Host Fit (w=0.10) | Weighted Score | Decision |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Tiered RAM Ring + SQLite 3 (4 KiB WAL, `STRICT`, `WITHOUT ROWID`)** | Embedded relational + RAM ring | 5 | 5 | 5 | 5 | 4 | 5 | **4.85** | **Selected** |
| Naive SQLite 3 (1 Hz, 32 KiB, `FULL`, indexed) | Embedded relational | 1 | 5 | 5 | 5 | 3 | 5 | 3.70 | Rejected (high WAL churn) |
| Turso / libSQL (embedded replica) | SQLite fork + sync | 4 | 3 | 4 | 5 | 4 | 2 | 3.75 | Deferred (future sync option) |
| DuckDB | Embedded columnar OLAP | 2 | 3 | 3 | 4 | 5 | 2 | 3.10 | Rejected (256 KiB blocks, heavy binary) |
| RocksDB / fjall | Embedded LSM-tree KV | 3 | 2 | 3 | 4 | 4 | 2 | 3.00 | Rejected (compaction WAF, no SQL/stdlib) |
| redb | Pure-Rust B-tree KV | 3 | 1 | 5 | 5 | 3 | 3 | 3.20 | Rejected (no Python parity) |
| RRDtool | Fixed-size round-robin | 4 | 2 | 4 | 1 | 4 | 2 | 2.95 | Rejected (no ACID, alerts, or audit) |
| Parquet / Polars | Immutable columnar files | 2 | 3 | 2 | 2 | 4 | 2 | 2.50 | Rejected (poor tiny appends/updates) |
| TimescaleDB / InfluxDB / VictoriaMetrics | Client-server TSDB | 3 | 4 | 1 | 5 | 5 | 1 | 3.30 | Rejected locally; pair via `/metrics` |
| JSON / NDJSON flat files | Plain files | 1 | 5 | 5 | 1 | 1 | 5 | 2.80 | Rejected (JSON rewrite is O(N²)) |

### Why Not DuckDB, RocksDB, redb, or a Standalone TSDB?

- **DuckDB** excels at scanning gigabytes of Parquet, but its 256 KiB storage blocks and single-writer file lock are poorly matched to flushing a handful of 1-minute rollup rows and updating individual alert states. It also adds a large native dependency unavailable in Python's standard library.
- **RocksDB / fjall** avoid per-row B-tree splits on ingest, but background LSM compaction rewrites data repeatedly, neither offers SQL or `STRICT` relational schemas, and Python lacks a standard-library binding.
- **redb** is clean and safe for Rust-only tools, but has no Python reader/writer, breaking binary-level interoperability between editions.
- **Client-server TSDBs** (TimescaleDB, InfluxDB, VictoriaMetrics, Prometheus) consume hundreds of megabytes of RAM on a developer laptop. Instead, Antigravity Guard exposes an authenticated OpenMetrics `/metrics` endpoint so enterprise fleets can scrape many workstations into an existing central TSDB.
- **Turso / libSQL** remains a compatible future upgrade path because `contracts/schema.sql` uses standard SQLite 3.37+ DDL without proprietary extensions.
- **JSON full-file rewrite** creates the exact quadratic write-amplification defect this tool guards against.

## Decision

Adopt a **four-tier, write-coalesced persistence architecture** combining an in-memory ring buffer with a tuned, single-file **SQLite 3** database (`contracts/schema.sql`, `user_version = 1`):

![Four-tier persistence diagram](../assets/persistence-tiers.svg)

1. **Tier 0 — RAM Ring Buffer (0 bytes written to SSD):** Holds up to 1,800 live snapshots (1 hour at 2 s sampling). Serves `1m`, `5m`, `15m`, and `1h` queries directly from memory.
2. **Tier 1 — `rollups_1m` (7 days, up to 10,080 rows):** 1-minute buckets are accumulated in RAM and flushed in **one batched transaction** every `flush_interval_sec` (default 300 s, or 288 transactions/day).
3. **Tier 2 — `rollups_1h` (365 days, up to 8,760 rows):** Folded from 1-minute buckets in the same transaction.
4. **Tier 3 — `rollups_1d` and `smart_snapshots` (3,650 days / 10 years):** Daily aggregates, `process_writes_daily` (so top writers survive reboots), and delta-suppressed NVMe SMART snapshots (written only when a counter changes or at most once per hour).
5. **Immediate-flush state tables:** `alerts` (deduplicated by deterministic fingerprint), `policies` and `settings` (diff-only writes — unchanged values skip SQL `UPDATE`), `quarantine_items`, `scan_runs`, and `audit_log` (append-only SHA-256 hash chain).

### Write-Amplification Controls

| Setting | Configured Value | Why |
| :--- | :--- | :--- |
| `page_size` | `4096` | Matches 4 KiB NVMe/APFS/ext4 logical block size (8× smaller than 32 KiB) |
| Table options | `STRICT, WITHOUT ROWID` | Enforces column types; removes the duplicate rowid B-tree on clustered keys |
| Secondary indexes | 1 index (`idx_alerts_state_seen`) | Zero secondary indexes on any rollup, SMART, or daily-writer table |
| `journal_mode` | `WAL` | Sequential append frames and non-blocking concurrent readers |
| `synchronous` | `NORMAL` | Safe against app crashes in WAL mode without per-commit `fsync` storms |
| `temp_store` | `MEMORY` | Keeps sort and temp B-trees off the SSD |
| `wal_autocheckpoint` | `256` (~1 MiB) | Prevents unbounded WAL growth |
| `journal_size_limit` | `4194304` (4 MiB) | Caps retained WAL file size after checkpoint |
| `auto_vacuum` | `INCREMENTAL` | Reclaims freed pages in small bounded steps instead of rewriting the whole DB |
| Read handle | `SQLITE_OPEN_READONLY` + `query_only = ON` | Prevents accidental writes from `GET` handlers |
| Self-write governor | 5 MiB/day default (`self_write_daily`) | Pauses non-critical rollup flushes if exceeded or if NVMe `critical_warning != 0` |
| Forensic mode | `--memory` | Zero bytes written to disk when inspecting a failing SSD |

## Trade-Offs and Consequences

- **Up to 5 minutes of unflushed 1-minute rollups on sudden power loss:** Graceful shutdown (`SIGTERM`/`SIGINT`) flushes pending rollups and runs a `TRUNCATE` WAL checkpoint. On hard kernel panic or power loss, at most one `flush_interval_sec` window of telemetry rollups is lost; committed alerts and audit records are flushed immediately. This is an intentional trade-off in favor of minimal NAND wear.
- **SQLite 3.37+ floor:** `STRICT` tables require SQLite 3.37.0 (released 2021-11-27). Python 3.11+ on macOS/Linux ships much newer versions, and the Rust edition bundles modern SQLite via `rusqlite`.
- **Single-host scope:** SQLite is for one workstation or server. Multi-host fleet storage should scrape `GET /metrics` or ingest `GET /api/v1/export` rather than placing the SQLite file on NFS/SMB.

## Measured Benchmark (`bench-storage`)

Both editions include `bench-storage` (and `POST /api/v1/storage/action` with `{"action": "benchmark"}`), which compares `naive_json_rewrite`, `naive_sqlite_32k_full`, and `coalesced_sqlite_4k_strict` in a temporary directory and deletes the directory afterward.

### Measured `bench-storage --samples 300` Results (v1.0.0, batch size 60)

| Edition / Host | Mode | Page Size | Tx | Est. Bytes Written | Bytes / Sample | WAL Peak | Elapsed | Ratio vs. Coalesced |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Python (macOS arm64, SQLite 3.50.4) | `naive_json_rewrite` | — | 300 | 6,772,800 B | 22,576.0 | 0 B | 44.99 ms | 182.73× |
| Python (macOS arm64, SQLite 3.50.4) | `naive_sqlite_32k_full` | 32,768 B | 300 | 19,904,704 B | 66,349.0 | 19,806,400 B | 26.09 ms | 537.04× |
| Python (macOS arm64, SQLite 3.50.4) | `coalesced_sqlite_4k_strict` | 4,096 B | 5 | 37,064 B | 123.5 | 28,872 B | 1.65 ms | 1.00× |
| Python (Linux aarch64, Alpine 3.24) | `naive_json_rewrite` | — | 300 | 6,772,800 B | 22,576.0 | 0 B | 56.45 ms | 182.73× |
| Python (Linux aarch64, Alpine 3.24) | `naive_sqlite_32k_full` | 32,768 B | 300 | 19,904,704 B | 66,349.0 | 19,806,400 B | 14.87 ms | 537.04× |
| Python (Linux aarch64, Alpine 3.24) | `coalesced_sqlite_4k_strict` | 4,096 B | 5 | 37,064 B | 123.5 | 28,872 B | 0.81 ms | 1.00× |
| Rust (Linux aarch64, bundled SQLite) | `naive_json_rewrite` | — | 300 | 7,997,068 B | 26,656.89 | 0 B | 21.18 ms | 176.61× |
| Rust (Linux aarch64, bundled SQLite) | `naive_sqlite_32k_full` | 32,768 B | 300 | 29,807,864 B | 99,359.55 | 29,676,792 B | 20.73 ms | 658.30× |
| Rust (Linux aarch64, bundled SQLite) | `coalesced_sqlite_4k_strict` | 4,096 B | 5 | 45,280 B | 150.93 | 32,992 B | 0.64 ms | 1.00× |

*Note:* `bytes_written_est` reflects user-space file and WAL bytes written inside each edition's self-contained benchmark harness (Python and Rust use slightly different synthetic sample payload widths and WAL accounting, so compare each mode against that edition's own `coalesced_sqlite_4k_strict` baseline). Full verification records are in [docs/verification/VERIFICATION.md](../verification/VERIFICATION.md).
