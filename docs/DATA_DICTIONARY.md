# Data Dictionary

- **Version:** `1.2.0`
- **Author:** Professor Ash (ash@keyexchange.org)
- **Canonical DDL:** [contracts/schema.sql](../contracts/schema.sql) (`PRAGMA user_version = 1`, SQLite 3.37+, `page_size = 4096`)

Every table in Antigravity Guard uses `STRICT, WITHOUT ROWID` to enforce column types and avoid a duplicate rowid B-tree. Rollup, SMART, and daily-writer tables carry zero secondary indexes.

## 1. Entity-Relationship Overview

```mermaid
erDiagram
    schema_migrations {
        INTEGER schema_version PK
        INTEGER applied_at_ms
        TEXT applied_by
        TEXT description
    }
    rollups_1m {
        INTEGER bucket_ts_ms PK
        INTEGER sample_count
        REAL cpu_avg_pct
        INTEGER disk_write_delta_bytes
        INTEGER health_score_min
    }
    rollups_1h {
        INTEGER bucket_ts_ms PK
        INTEGER sample_count
        INTEGER disk_write_delta_bytes
    }
    rollups_1d {
        INTEGER bucket_ts_ms PK
        INTEGER sample_count
        INTEGER disk_write_delta_bytes
    }
    smart_snapshots {
        TEXT device_id PK
        INTEGER captured_at_ms PK
        INTEGER percentage_used
        INTEGER bytes_written_total
        INTEGER media_errors
    }
    process_writes_daily {
        TEXT day_utc PK
        TEXT app_group PK
        TEXT category
        INTEGER phys_written_bytes
        INTEGER logical_written_bytes
    }
    policies {
        TEXT rule_id PK
        TEXT category
        REAL warn_threshold
        REAL crit_threshold
        TEXT action_mode
    }
    alerts {
        TEXT alert_id PK
        TEXT rule_id
        TEXT severity
        TEXT state
        INTEGER occurrence_count
    }
    quarantine_items {
        TEXT item_id PK
        TEXT item_kind
        TEXT sha256_hex
        TEXT status
    }
    audit_log {
        INTEGER seq PK
        TEXT action
        TEXT outcome
        TEXT prev_hash
        TEXT entry_hash
    }
    settings {
        TEXT setting_key PK
        TEXT setting_json
    }
    self_write_daily {
        TEXT day_utc PK
        INTEGER physical_bytes
        INTEGER budget_bytes
        INTEGER throttled
    }
    scan_runs {
        TEXT scan_id PK
        INTEGER duration_ms
        TEXT summary_json
    }

    policies ||--o{ alerts : "triggers (rule_id)"
    rollups_1m ||--o{ rollups_1h : "folds into"
    rollups_1h ||--o{ rollups_1d : "folds into"
    audit_log ||--o| audit_log : "prev_hash -> entry_hash"
```

## 2. SQLite Table Inventory

| Table | Tier / Role | Primary Key | Default Retention | DDL Source | Python Query | Rust Query | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `schema_migrations` | Migration ledger | `schema_version` | Permanent | `contracts/schema.sql:29` | `python/agy_guard/store.py:371` | `rust/crates/agy-guard-store/src/store.rs:2040` | `IMPLEMENTED` |
| `rollups_1m` | Tier 1 (1-min rollups) | `bucket_ts_ms` | 7 days (10,080 max) | `contracts/schema.sql:37` | `python/agy_guard/store.py:77` | `rust/crates/agy-guard-store/src/store.rs:225` | `IMPLEMENTED` |
| `rollups_1h` | Tier 2 (1-hour rollups) | `bucket_ts_ms` | 365 days (8,760 max) | `contracts/schema.sql:64` | `python/agy_guard/store.py:78` | `rust/crates/agy-guard-store/src/store.rs:226` | `IMPLEMENTED` |
| `rollups_1d` | Tier 3 (1-day rollups) | `bucket_ts_ms` | 3,650 days (10 yr) | `contracts/schema.sql:91` | `python/agy_guard/store.py:79` | `rust/crates/agy-guard-store/src/store.rs:227` | `IMPLEMENTED` |
| `smart_snapshots` | Tier 3b (NVMe SMART) | `(device_id, captured_at_ms)` | 3,650 days (delta-suppressed) | `contracts/schema.sql:122` | `python/agy_guard/store.py:406` | `rust/crates/agy-guard-store/src/store.rs:608` | `IMPLEMENTED` |
| `process_writes_daily` | Per-app daily I/O | `(day_utc, app_group)` | 3,650 days | `contracts/schema.sql:148` | `python/agy_guard/store.py:603` | `rust/crates/agy-guard-store/src/store.rs:1002` | `IMPLEMENTED` |
| `alerts` | Active/past alerts | `alert_id` | Retained until pruned | `contracts/schema.sql:162` | `python/agy_guard/store.py:966` | `rust/crates/agy-guard-store/src/store.rs:1290` | `IMPLEMENTED` |
| `policies` | 14 guardrail rules | `rule_id` | Permanent (diff-only) | `contracts/schema.sql:183` | `python/agy_guard/store.py:377` | `rust/crates/agy-guard-store/src/store.rs:1493` | `IMPLEMENTED` |
| `settings` | Runtime config | `setting_key` | Permanent (diff-only) | `contracts/schema.sql:198` | `python/agy_guard/store.py:1200` | `rust/crates/agy-guard-store/src/store.rs:582` | `IMPLEMENTED` |
| `quarantine_items` | Archive & rollback | `item_id` | Permanent | `contracts/schema.sql:205` | `python/agy_guard/store.py:1255` | `rust/crates/agy-guard-store/src/store.rs:1647` | `IMPLEMENTED` |
| `audit_log` | SHA-256 hash chain | `seq` | Append-only | `contracts/schema.sql:225` | `python/agy_guard/store.py:1329` | `rust/crates/agy-guard-store/src/store.rs:1733` | `IMPLEMENTED` |
| `self_write_daily` | Own SSD write budget | `day_utc` | 3,650 days | `contracts/schema.sql:238` | `python/agy_guard/store.py:398` | `rust/crates/agy-guard-store/src/store.rs:619` | `IMPLEMENTED` |
| `scan_runs` | Forensic scan history | `scan_id` | Bounded recent runs | `contracts/schema.sql:249` | `python/agy_guard/store.py:1453` | `rust/crates/agy-guard-store/src/store.rs:1886` | `IMPLEMENTED` |

Secondary indexes: `idx_alerts_state_seen` on `alerts (state, last_seen_ms DESC)` (`contracts/schema.sql:180`).

## 3. Rollup Columns (`rollups_1m`, `rollups_1h`, `rollups_1d`)

| Column | SQLite Type | Nullable | Unit / Meaning |
| :--- | :--- | :---: | :--- |
| `bucket_ts_ms` | `INTEGER` | No | UTC epoch ms aligned to bucket start (60 s / 3,600 s / 86,400 s) |
| `sample_count` | `INTEGER` | No | Number of live samples folded into the bucket |
| `cpu_avg_pct` / `cpu_max_pct` | `REAL` | No | Total CPU utilization (0–100%) |
| `load_1m_avg` | `REAL` | No | Mean 1-minute OS load average |
| `mem_used_avg_bytes` / `mem_used_max_bytes` | `INTEGER` | No | Used physical RAM in bytes |
| `mem_pressure_max` | `INTEGER` | No | Peak pressure level (`1` normal, `2` warning, `4` critical) |
| `swap_used_max_bytes` | `INTEGER` | No | Peak swap used in bytes |
| `swapout_delta_bytes` | `INTEGER` | No | Bytes swapped out to disk during the bucket |
| `disk_read_delta_bytes` / `disk_write_delta_bytes` | `INTEGER` | No | Block-layer bytes read/written during the bucket |
| `disk_write_max_bps` / `disk_read_max_bps` | `REAL` | No | Peak observed throughput (bytes/sec) |
| `agy_write_delta_bytes` | `INTEGER` | No | Physical bytes written by Antigravity-category processes |
| `agy_footprint_max_bytes` | `INTEGER` | No | Peak combined Antigravity physical footprint in bytes |
| `agy_cpu_avg_pct` | `REAL` | No | Mean combined Antigravity CPU percentage |
| `nvme_temp_max_c` | `REAL` | Yes | Peak NVMe composite temperature in Celsius (`NULL` if unavailable) |
| `battery_watts_avg` | `REAL` | Yes | Mean signed battery power in watts (negative = discharging) |
| `net_rx_delta_bytes` / `net_tx_delta_bytes` | `INTEGER` | No | Network bytes received/transmitted during the bucket |
| `open_fds_max` | `INTEGER` | No | Peak system-wide open file descriptors |
| `health_score_min` | `INTEGER` | No | Lowest composite health score (0–100) in the bucket |

## 4. NVMe SMART / Health Information Log (Log Page `0x02`, 512 Bytes)

Decoded in both Python and Rust from the NVMe Base Specification (little-endian):

| Byte Offset | Width | Field | Conversion |
| :---: | :---: | :--- | :--- |
| `0` | 1 B | `critical_warning` | Bit 0 spare, bit 1 temp, bit 2 reliability, bit 3 read-only, bit 4 volatile backup |
| `1..2` | 2 B (`u16`) | `temperature_c` | Kelvin minus `273.15` (ignored if `0`) |
| `3` | 1 B | `available_spare_pct` | 0–100% remaining spare capacity |
| `4` | 1 B | `spare_threshold_pct` | Controller low-spare warning threshold (%) |
| `5` | 1 B | `percentage_used` | Vendor-estimated % of NVM subsystem life used (may exceed 100%) |
| `32..47` | 16 B (`u128`) | `data_units_read` | Multiply by `512,000` bytes (1,000 × 512 B units) |
| `48..63` | 16 B (`u128`) | `data_units_written` | Multiply by `512,000` bytes (1,000 × 512 B units) |
| `64..79` | 16 B (`u128`) | `host_read_cmds` | Completed host read commands |
| `80..95` | 16 B (`u128`) | `host_write_cmds` | Completed host write commands |
| `96..111` | 16 B (`u128`) | `controller_busy_min` | Minutes controller was busy with I/O |
| `112..127` | 16 B (`u128`) | `power_cycles` | Cumulative power cycles |
| `128..143` | 16 B (`u128`) | `power_on_hours` | Cumulative power-on hours |
| `144..159` | 16 B (`u128`) | `unsafe_shutdowns` | Shutdowns without notification |
| `160..175` | 16 B (`u128`) | `media_errors` | Unrecovered data integrity errors |
| `176..191` | 16 B (`u128`) | `error_log_entries` | Lifetime error information log entries |

## 5. Zero-Lock SQLite and WAL Binary Header Offsets

Used strictly read-only when inspecting Antigravity's own `.db` and `.db-wal` files (big-endian):

| File | Offset | Width | Field | Notes |
| :--- | :---: | :---: | :--- | :--- |
| `*.db` | `0..15` | 16 B | Magic string | Must equal `SQLite format 3\0` |
| `*.db` | `16..17` | 2 B (`u16`) | `page_size` | Value `1` encodes `65536` bytes |
| `*.db` | `24..27` | 4 B (`u32`) | `change_counter` | File change counter |
| `*.db` | `28..31` | 4 B (`u32`) | `page_count` | Database size in pages |
| `*.db` | `36..39` | 4 B (`u32`) | `freelist_count` | Total unused freelist pages (`freelist_bytes = freelist_count * page_size`) |
| `*.db-wal` | `0..3` | 4 B (`u32`) | WAL magic | `0x377f0682` or `0x377f0683` |
| `*.db-wal` | `12..15` | 4 B (`u32`) | `wal_checkpoint_seq` | Incremented on each WAL checkpoint |
| `*.db-wal` | `16..23` | 8 B (`u32` × 2) | `wal_salt` | Salt-1 and salt-2; rotation signals WAL reset/churn |
