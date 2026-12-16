-- Antigravity Guard (agy-guard) Canonical Persistence Schema v1
-- Author: Professor Ash (ash@keyexchange.org)
-- License: Apache-2.0
--
-- Shared byte-for-byte between the Python (sqlite3) and Rust (rusqlite) editions.
-- Requires SQLite >= 3.37.0 (STRICT tables).
--
-- Connection PRAGMAs applied BEFORE schema creation on the writer connection:
--   PRAGMA page_size = 4096;            -- matches 4 KiB NVMe/APFS/ext4 logical block
--   PRAGMA auto_vacuum = INCREMENTAL;   -- reclaim space without full-file rewrite
--   PRAGMA journal_mode = WAL;          -- concurrent readers, sequential log writes
--   PRAGMA synchronous = NORMAL;        -- crash-safe in WAL, avoids per-commit fsync storm
--   PRAGMA temp_store = MEMORY;         -- zero temp-file SSD writes
--   PRAGMA wal_autocheckpoint = 256;    -- ~1 MiB WAL cap before passive checkpoint
--   PRAGMA journal_size_limit = 4194304;-- 4 MiB WAL ceiling after truncate
--   PRAGMA busy_timeout = 5000;
--   PRAGMA foreign_keys = ON;
--   PRAGMA cache_size = -4096;          -- 4 MiB RAM page cache
--
-- Read-only connections open with SQLITE_OPEN_READONLY / ?mode=ro and:
--   PRAGMA query_only = ON;
--   PRAGMA temp_store = MEMORY;
--   PRAGMA busy_timeout = 5000;
--
-- Design note: Tier 0 (1-2s live samples) stays strictly in RAM (0 SSD writes).
-- Rollup tables use STRICT + WITHOUT ROWID keyed by bucket_ts_ms to eliminate the
-- separate rowid B-tree and avoid secondary-index write amplification.

CREATE TABLE IF NOT EXISTS schema_migrations (
    schema_version  INTEGER PRIMARY KEY,
    applied_at_ms   INTEGER NOT NULL,
    applied_by      TEXT    NOT NULL,
    description     TEXT    NOT NULL
) STRICT, WITHOUT ROWID;

-- Tier 1: 1-minute rollups (default retention: 7 days = 10,080 rows)
CREATE TABLE IF NOT EXISTS rollups_1m (
    bucket_ts_ms          INTEGER PRIMARY KEY,
    sample_count          INTEGER NOT NULL,
    cpu_avg_pct           REAL    NOT NULL,
    cpu_max_pct           REAL    NOT NULL,
    load_1m_avg           REAL    NOT NULL,
    mem_used_avg_bytes    INTEGER NOT NULL,
    mem_used_max_bytes    INTEGER NOT NULL,
    mem_pressure_max      INTEGER NOT NULL,
    swap_used_max_bytes   INTEGER NOT NULL,
    swapout_delta_bytes   INTEGER NOT NULL,
    disk_read_delta_bytes INTEGER NOT NULL,
    disk_write_delta_bytes INTEGER NOT NULL,
    disk_write_max_bps    REAL    NOT NULL,
    disk_read_max_bps     REAL    NOT NULL,
    agy_write_delta_bytes INTEGER NOT NULL,
    agy_footprint_max_bytes INTEGER NOT NULL,
    agy_cpu_avg_pct       REAL    NOT NULL,
    nvme_temp_max_c       REAL,
    battery_watts_avg     REAL,
    net_rx_delta_bytes    INTEGER NOT NULL,
    net_tx_delta_bytes    INTEGER NOT NULL,
    open_fds_max          INTEGER NOT NULL,
    health_score_min      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Tier 2: 1-hour rollups (default retention: 365 days = 8,760 rows)
CREATE TABLE IF NOT EXISTS rollups_1h (
    bucket_ts_ms          INTEGER PRIMARY KEY,
    sample_count          INTEGER NOT NULL,
    cpu_avg_pct           REAL    NOT NULL,
    cpu_max_pct           REAL    NOT NULL,
    load_1m_avg           REAL    NOT NULL,
    mem_used_avg_bytes    INTEGER NOT NULL,
    mem_used_max_bytes    INTEGER NOT NULL,
    mem_pressure_max      INTEGER NOT NULL,
    swap_used_max_bytes   INTEGER NOT NULL,
    swapout_delta_bytes   INTEGER NOT NULL,
    disk_read_delta_bytes INTEGER NOT NULL,
    disk_write_delta_bytes INTEGER NOT NULL,
    disk_write_max_bps    REAL    NOT NULL,
    disk_read_max_bps     REAL    NOT NULL,
    agy_write_delta_bytes INTEGER NOT NULL,
    agy_footprint_max_bytes INTEGER NOT NULL,
    agy_cpu_avg_pct       REAL    NOT NULL,
    nvme_temp_max_c       REAL,
    battery_watts_avg     REAL,
    net_rx_delta_bytes    INTEGER NOT NULL,
    net_tx_delta_bytes    INTEGER NOT NULL,
    open_fds_max          INTEGER NOT NULL,
    health_score_min      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Tier 3: 1-day rollups (default retention: 3,650 days / 10 years)
CREATE TABLE IF NOT EXISTS rollups_1d (
    bucket_ts_ms          INTEGER PRIMARY KEY,
    sample_count          INTEGER NOT NULL,
    cpu_avg_pct           REAL    NOT NULL,
    cpu_max_pct           REAL    NOT NULL,
    load_1m_avg           REAL    NOT NULL,
    mem_used_avg_bytes    INTEGER NOT NULL,
    mem_used_max_bytes    INTEGER NOT NULL,
    mem_pressure_max      INTEGER NOT NULL,
    swap_used_max_bytes   INTEGER NOT NULL,
    swapout_delta_bytes   INTEGER NOT NULL,
    disk_read_delta_bytes INTEGER NOT NULL,
    disk_write_delta_bytes INTEGER NOT NULL,
    disk_write_max_bps    REAL    NOT NULL,
    disk_read_max_bps     REAL    NOT NULL,
    agy_write_delta_bytes INTEGER NOT NULL,
    agy_footprint_max_bytes INTEGER NOT NULL,
    agy_cpu_avg_pct       REAL    NOT NULL,
    nvme_temp_max_c       REAL,
    battery_watts_avg     REAL,
    net_rx_delta_bytes    INTEGER NOT NULL,
    net_tx_delta_bytes    INTEGER NOT NULL,
    open_fds_max          INTEGER NOT NULL,
    health_score_min      INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Tier 3b: NVMe SMART snapshots (delta-suppressed: written only when a counter
-- changes meaningfully or at most once per hour; 10-year retention).
-- Note: byte and command counters are stored as signed 64-bit INTEGER values
-- (holding up to 9.2 EB / 9.2e18 commands); 128-bit NVMe data_units are converted
-- to bytes before insertion and raw data_units_* are not separate columns.
CREATE TABLE IF NOT EXISTS smart_snapshots (
    device_id             TEXT    NOT NULL,
    captured_at_ms        INTEGER NOT NULL,
    model_name            TEXT    NOT NULL,
    firmware_rev          TEXT    NOT NULL,
    serial_masked         TEXT    NOT NULL,
    capacity_bytes        INTEGER NOT NULL,
    critical_warning      INTEGER NOT NULL,
    temperature_c         REAL,
    available_spare_pct   INTEGER,
    spare_threshold_pct   INTEGER,
    percentage_used       INTEGER,
    bytes_read_total      INTEGER,
    bytes_written_total   INTEGER,
    host_read_cmds        INTEGER,
    host_write_cmds       INTEGER,
    power_cycles          INTEGER,
    power_on_hours        INTEGER,
    unsafe_shutdowns      INTEGER,
    media_errors          INTEGER,
    error_log_entries     INTEGER,
    source_kind           TEXT    NOT NULL,
    PRIMARY KEY (device_id, captured_at_ms)
) STRICT, WITHOUT ROWID;

-- Daily per-app write attribution (survives reboots; flushed on batch cadence)
CREATE TABLE IF NOT EXISTS process_writes_daily (
    day_utc               TEXT    NOT NULL,  -- YYYY-MM-DD
    app_group             TEXT    NOT NULL,  -- normalized app/binary name
    category              TEXT    NOT NULL,
    phys_written_bytes    INTEGER NOT NULL,
    logical_written_bytes INTEGER NOT NULL,
    phys_read_bytes       INTEGER NOT NULL,
    peak_footprint_bytes  INTEGER NOT NULL,
    peak_cpu_pct          REAL    NOT NULL,
    updated_at_ms         INTEGER NOT NULL,
    PRIMARY KEY (day_utc, app_group)
) STRICT, WITHOUT ROWID;

-- Active and historical alerts (keyed by deterministic fingerprint for dedup)
CREATE TABLE IF NOT EXISTS alerts (
    alert_id              TEXT    PRIMARY KEY,
    fingerprint           TEXT    NOT NULL,
    rule_id               TEXT    NOT NULL,
    category              TEXT    NOT NULL,
    severity              TEXT    NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    state                 TEXT    NOT NULL CHECK (state IN ('open', 'acknowledged', 'muted', 'resolved')),
    title                 TEXT    NOT NULL,
    summary               TEXT    NOT NULL,
    remediation_hint      TEXT    NOT NULL,
    evidence_json         TEXT    NOT NULL,
    first_seen_ms         INTEGER NOT NULL,
    last_seen_ms          INTEGER NOT NULL,
    occurrence_count      INTEGER NOT NULL,
    muted_until_ms        INTEGER,
    resolved_at_ms        INTEGER
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_alerts_state_seen ON alerts (state, last_seen_ms DESC);

-- Guardrail & threshold policies (diff-only writes)
CREATE TABLE IF NOT EXISTS policies (
    rule_id               TEXT    PRIMARY KEY,
    label                 TEXT    NOT NULL,
    category              TEXT    NOT NULL,
    enabled               INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    warn_threshold        REAL    NOT NULL,
    crit_threshold        REAL    NOT NULL,
    unit                  TEXT    NOT NULL,
    action_mode           TEXT    NOT NULL CHECK (action_mode IN ('observe', 'notify', 'renice', 'pause', 'graceful_stop')),
    cooldown_sec          INTEGER NOT NULL,
    sustain_sec           INTEGER NOT NULL,
    updated_at_ms         INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Key-value runtime settings (diff-only writes; never stores raw auth secrets)
CREATE TABLE IF NOT EXISTS settings (
    setting_key           TEXT    PRIMARY KEY,
    setting_json          TEXT    NOT NULL,
    updated_at_ms         INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Quarantined / archived files with rollback metadata and SHA-256 receipts
CREATE TABLE IF NOT EXISTS quarantine_items (
    item_id               TEXT    PRIMARY KEY,
    item_kind             TEXT    NOT NULL CHECK (item_kind IN ('task_log', 'stale_daemon', 'crash_log', 'workspace_backup')),
    original_path         TEXT    NOT NULL,
    archive_path          TEXT    NOT NULL,
    original_bytes        INTEGER NOT NULL,
    archive_bytes         INTEGER NOT NULL,
    sha256_hex            TEXT    NOT NULL,
    compressed            INTEGER NOT NULL CHECK (compressed IN (0, 1)),
    status                TEXT    NOT NULL CHECK (status IN ('quarantined', 'restored', 'purged')),
    created_at_ms         INTEGER NOT NULL,
    updated_at_ms         INTEGER NOT NULL,
    reason                TEXT    NOT NULL
) STRICT, WITHOUT ROWID;

-- Tamper-evident append-only SHA-256 hash-chained audit ledger.
-- Canonical hash input (UTF-8, single-line LF-free fields joined by '\n'):
--   f"{seq}\n{created_at_ms}\n{actor}\n{action}\n{target}\n{outcome}\n{detail_json}\n{prev_hash}"
-- Genesis prev_hash is 64 ASCII '0' characters.
-- entry_hash is lowercase 64-char hex SHA-256 of that exact UTF-8 byte string.
CREATE TABLE IF NOT EXISTS audit_log (
    seq                   INTEGER PRIMARY KEY,
    created_at_ms         INTEGER NOT NULL,
    actor                 TEXT    NOT NULL,
    action                TEXT    NOT NULL,
    target                TEXT    NOT NULL,
    outcome               TEXT    NOT NULL CHECK (outcome IN ('ok', 'dry_run', 'denied', 'failed')),
    detail_json           TEXT    NOT NULL,
    prev_hash             TEXT    NOT NULL,
    entry_hash            TEXT    NOT NULL
) STRICT, WITHOUT ROWID;

-- Self-write daily ledger (tracks the monitor's own SSD write budget)
CREATE TABLE IF NOT EXISTS self_write_daily (
    day_utc               TEXT    PRIMARY KEY,
    flush_count           INTEGER NOT NULL,
    logical_bytes         INTEGER NOT NULL,
    physical_bytes        INTEGER NOT NULL,
    budget_bytes          INTEGER NOT NULL,
    throttled             INTEGER NOT NULL CHECK (throttled IN (0, 1)),
    updated_at_ms         INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- Cached Antigravity forensic scan summary (written only on explicit/periodic scan)
CREATE TABLE IF NOT EXISTS scan_runs (
    scan_id               TEXT    PRIMARY KEY,
    started_at_ms         INTEGER NOT NULL,
    finished_at_ms        INTEGER NOT NULL,
    duration_ms           INTEGER NOT NULL,
    summary_json          TEXT    NOT NULL
) STRICT, WITHOUT ROWID;

PRAGMA user_version = 1;
