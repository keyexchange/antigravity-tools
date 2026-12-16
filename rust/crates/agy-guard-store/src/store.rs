//! 4-tier SQLite persistence engine with RAM ring, coalesced batch rollups,
//! delta-suppressed SMART history, separate read-only connection, self-write
//! budget governor, and tamper-evident SHA-256 audit hash chain.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use agy_guard_core::config::{
    apply_settings_patch, canonical_audit_hash, canonical_json_string, day_utc_from_ms,
    default_policy_rules, default_settings, has_audit_newline, now_ms, sanitize_audit_field,
    sha256_hex, DEFAULT_RING_CAPACITY, GENESIS_HASH, VALID_ACTION_MODES,
};
use agy_guard_core::models::{
    AlertCounts, AlertItem, AlertsResponse, AlertsSummary, AntigravityReport, AuditEntry,
    AuditListResponse, AuditVerifyResponse, DailyWriter, HistoryPoint, HistoryResponse,
    PolicyPatch, PolicyRule, ProcessItem, QuarantineItem, SelfBudget, Settings, SettingsPatch,
    SmartSnapshot, Snapshot, SsdInfo, StorageBenchmarkReport, StoragePragmas, StorageSizes,
    StorageStatsResponse, StorageTiers,
};
use agy_guard_core::parsers::round2;
use agy_guard_core::scanner::summarize_report;
use agy_guard_core::{EDITION, SCHEMA_SQL};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use thiserror::Error;

const MIN_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;
const SMART_MIN_WRITE_DELTA: u64 = 1024 * 1024 * 1024; // 1 GiB

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("storage I/O error: {0}")]
    Io(String),
    #[error("database is opened read-only")]
    ReadOnly,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlushReport {
    pub flushed: bool,
    pub skipped_reason: Option<String>,
    pub rollups_1m_written: usize,
    pub rollups_1h_written: usize,
    pub rollups_1d_written: usize,
    pub smart_written: usize,
    pub daily_writers_written: usize,
    pub logical_bytes_est: u64,
    pub physical_bytes_delta: u64,
    pub throttled: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct PrevSampleTotals {
    swapout: u64,
    disk_read: u64,
    disk_write: u64,
    agy_write: u64,
    net_rx: u64,
    net_tx: u64,
}

#[derive(Debug, Clone)]
struct RollupAcc {
    bucket_ts_ms: i64,
    sample_count: u64,
    cpu_sum: f64,
    cpu_max: f64,
    load_sum: f64,
    mem_sum: u128,
    mem_max: u64,
    mem_pressure_max: u32,
    swap_max: u64,
    swapout_delta: u64,
    disk_read_delta: u64,
    disk_write_delta: u64,
    disk_write_max_bps: f64,
    disk_read_max_bps: f64,
    agy_write_delta: u64,
    agy_footprint_max: u64,
    agy_cpu_sum: f64,
    nvme_temp_max: Option<f64>,
    battery_watts_sum: f64,
    battery_watts_count: u64,
    net_rx_delta: u64,
    net_tx_delta: u64,
    open_fds_max: u64,
    health_score_min: i32,
}

impl RollupAcc {
    fn from_point(bucket_ts_ms: i64, p: &HistoryPoint) -> Self {
        Self {
            bucket_ts_ms,
            sample_count: p.sample_count.max(1),
            cpu_sum: p.cpu_avg_pct * p.sample_count.max(1) as f64,
            cpu_max: p.cpu_max_pct,
            load_sum: p.load_1m_avg * p.sample_count.max(1) as f64,
            mem_sum: u128::from(p.mem_used_avg_bytes) * u128::from(p.sample_count.max(1)),
            mem_max: p.mem_used_max_bytes,
            mem_pressure_max: p.mem_pressure_max,
            swap_max: p.swap_used_max_bytes,
            swapout_delta: p.swapout_delta_bytes,
            disk_read_delta: p.disk_read_delta_bytes,
            disk_write_delta: p.disk_write_delta_bytes,
            disk_write_max_bps: p.disk_write_max_bps,
            disk_read_max_bps: p.disk_read_max_bps,
            agy_write_delta: p.agy_write_delta_bytes,
            agy_footprint_max: p.agy_footprint_max_bytes,
            agy_cpu_sum: p.agy_cpu_avg_pct * p.sample_count.max(1) as f64,
            nvme_temp_max: p.nvme_temp_max_c,
            battery_watts_sum: p.battery_watts_avg.unwrap_or(0.0)
                * if p.battery_watts_avg.is_some() {
                    p.sample_count.max(1) as f64
                } else {
                    0.0
                },
            battery_watts_count: if p.battery_watts_avg.is_some() {
                p.sample_count.max(1)
            } else {
                0
            },
            net_rx_delta: p.net_rx_delta_bytes,
            net_tx_delta: p.net_tx_delta_bytes,
            open_fds_max: p.open_fds_max,
            health_score_min: p.health_score_min,
        }
    }

    fn merge_point(&mut self, p: &HistoryPoint) {
        let sc = p.sample_count.max(1);
        self.sample_count = self.sample_count.saturating_add(sc);
        self.cpu_sum += p.cpu_avg_pct * sc as f64;
        self.cpu_max = self.cpu_max.max(p.cpu_max_pct);
        self.load_sum += p.load_1m_avg * sc as f64;
        self.mem_sum = self
            .mem_sum
            .saturating_add(u128::from(p.mem_used_avg_bytes) * u128::from(sc));
        self.mem_max = self.mem_max.max(p.mem_used_max_bytes);
        self.mem_pressure_max = self.mem_pressure_max.max(p.mem_pressure_max);
        self.swap_max = self.swap_max.max(p.swap_used_max_bytes);
        self.swapout_delta = self.swapout_delta.saturating_add(p.swapout_delta_bytes);
        self.disk_read_delta = self.disk_read_delta.saturating_add(p.disk_read_delta_bytes);
        self.disk_write_delta = self
            .disk_write_delta
            .saturating_add(p.disk_write_delta_bytes);
        self.disk_write_max_bps = self.disk_write_max_bps.max(p.disk_write_max_bps);
        self.disk_read_max_bps = self.disk_read_max_bps.max(p.disk_read_max_bps);
        self.agy_write_delta = self.agy_write_delta.saturating_add(p.agy_write_delta_bytes);
        self.agy_footprint_max = self.agy_footprint_max.max(p.agy_footprint_max_bytes);
        self.agy_cpu_sum += p.agy_cpu_avg_pct * sc as f64;
        self.nvme_temp_max = match (self.nvme_temp_max, p.nvme_temp_max_c) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        };
        if let Some(w) = p.battery_watts_avg {
            self.battery_watts_sum += w * sc as f64;
            self.battery_watts_count = self.battery_watts_count.saturating_add(sc);
        }
        self.net_rx_delta = self.net_rx_delta.saturating_add(p.net_rx_delta_bytes);
        self.net_tx_delta = self.net_tx_delta.saturating_add(p.net_tx_delta_bytes);
        self.open_fds_max = self.open_fds_max.max(p.open_fds_max);
        self.health_score_min = self.health_score_min.min(p.health_score_min);
    }

    fn to_point(&self) -> HistoryPoint {
        let sc = self.sample_count.max(1);
        HistoryPoint {
            ts_ms: self.bucket_ts_ms,
            sample_count: sc,
            cpu_avg_pct: round2(self.cpu_sum / sc as f64),
            cpu_max_pct: round2(self.cpu_max),
            load_1m_avg: round2(self.load_sum / sc as f64),
            mem_used_avg_bytes: (self.mem_sum / u128::from(sc)) as u64,
            mem_used_max_bytes: self.mem_max,
            mem_pressure_max: self.mem_pressure_max,
            swap_used_max_bytes: self.swap_max,
            swapout_delta_bytes: self.swapout_delta,
            disk_read_delta_bytes: self.disk_read_delta,
            disk_write_delta_bytes: self.disk_write_delta,
            disk_write_max_bps: round2(self.disk_write_max_bps),
            disk_read_max_bps: round2(self.disk_read_max_bps),
            agy_write_delta_bytes: self.agy_write_delta,
            agy_footprint_max_bytes: self.agy_footprint_max,
            agy_cpu_avg_pct: round2(self.agy_cpu_sum / sc as f64),
            nvme_temp_max_c: self.nvme_temp_max.map(round2),
            battery_watts_avg: if self.battery_watts_count > 0 {
                Some(round2(
                    self.battery_watts_sum / self.battery_watts_count as f64,
                ))
            } else {
                None
            },
            net_rx_delta_bytes: self.net_rx_delta,
            net_tx_delta_bytes: self.net_tx_delta,
            open_fds_max: self.open_fds_max,
            health_score_min: self.health_score_min,
        }
    }
}

#[derive(Clone, Copy)]
enum RollupTier {
    M1,
    H1,
    D1,
}

impl RollupTier {
    fn select_one_sql(self) -> &'static str {
        match self {
            Self::M1 => "SELECT bucket_ts_ms, sample_count, cpu_avg_pct, cpu_max_pct, load_1m_avg, mem_used_avg_bytes, mem_used_max_bytes, mem_pressure_max, swap_used_max_bytes, swapout_delta_bytes, disk_read_delta_bytes, disk_write_delta_bytes, disk_write_max_bps, disk_read_max_bps, agy_write_delta_bytes, agy_footprint_max_bytes, agy_cpu_avg_pct, nvme_temp_max_c, battery_watts_avg, net_rx_delta_bytes, net_tx_delta_bytes, open_fds_max, health_score_min FROM rollups_1m WHERE bucket_ts_ms = ?1",
            Self::H1 => "SELECT bucket_ts_ms, sample_count, cpu_avg_pct, cpu_max_pct, load_1m_avg, mem_used_avg_bytes, mem_used_max_bytes, mem_pressure_max, swap_used_max_bytes, swapout_delta_bytes, disk_read_delta_bytes, disk_write_delta_bytes, disk_write_max_bps, disk_read_max_bps, agy_write_delta_bytes, agy_footprint_max_bytes, agy_cpu_avg_pct, nvme_temp_max_c, battery_watts_avg, net_rx_delta_bytes, net_tx_delta_bytes, open_fds_max, health_score_min FROM rollups_1h WHERE bucket_ts_ms = ?1",
            Self::D1 => "SELECT bucket_ts_ms, sample_count, cpu_avg_pct, cpu_max_pct, load_1m_avg, mem_used_avg_bytes, mem_used_max_bytes, mem_pressure_max, swap_used_max_bytes, swapout_delta_bytes, disk_read_delta_bytes, disk_write_delta_bytes, disk_write_max_bps, disk_read_max_bps, agy_write_delta_bytes, agy_footprint_max_bytes, agy_cpu_avg_pct, nvme_temp_max_c, battery_watts_avg, net_rx_delta_bytes, net_tx_delta_bytes, open_fds_max, health_score_min FROM rollups_1d WHERE bucket_ts_ms = ?1",
        }
    }

    fn select_since_sql(self) -> &'static str {
        match self {
            Self::M1 => "SELECT bucket_ts_ms, sample_count, cpu_avg_pct, cpu_max_pct, load_1m_avg, mem_used_avg_bytes, mem_used_max_bytes, mem_pressure_max, swap_used_max_bytes, swapout_delta_bytes, disk_read_delta_bytes, disk_write_delta_bytes, disk_write_max_bps, disk_read_max_bps, agy_write_delta_bytes, agy_footprint_max_bytes, agy_cpu_avg_pct, nvme_temp_max_c, battery_watts_avg, net_rx_delta_bytes, net_tx_delta_bytes, open_fds_max, health_score_min FROM rollups_1m WHERE bucket_ts_ms >= ?1 ORDER BY bucket_ts_ms ASC LIMIT 10080",
            Self::H1 => "SELECT bucket_ts_ms, sample_count, cpu_avg_pct, cpu_max_pct, load_1m_avg, mem_used_avg_bytes, mem_used_max_bytes, mem_pressure_max, swap_used_max_bytes, swapout_delta_bytes, disk_read_delta_bytes, disk_write_delta_bytes, disk_write_max_bps, disk_read_max_bps, agy_write_delta_bytes, agy_footprint_max_bytes, agy_cpu_avg_pct, nvme_temp_max_c, battery_watts_avg, net_rx_delta_bytes, net_tx_delta_bytes, open_fds_max, health_score_min FROM rollups_1h WHERE bucket_ts_ms >= ?1 ORDER BY bucket_ts_ms ASC LIMIT 8760",
            Self::D1 => "SELECT bucket_ts_ms, sample_count, cpu_avg_pct, cpu_max_pct, load_1m_avg, mem_used_avg_bytes, mem_used_max_bytes, mem_pressure_max, swap_used_max_bytes, swapout_delta_bytes, disk_read_delta_bytes, disk_write_delta_bytes, disk_write_max_bps, disk_read_max_bps, agy_write_delta_bytes, agy_footprint_max_bytes, agy_cpu_avg_pct, nvme_temp_max_c, battery_watts_avg, net_rx_delta_bytes, net_tx_delta_bytes, open_fds_max, health_score_min FROM rollups_1d WHERE bucket_ts_ms >= ?1 ORDER BY bucket_ts_ms ASC LIMIT 3650",
        }
    }

    fn upsert_sql(self) -> &'static str {
        match self {
            Self::M1 => "INSERT OR REPLACE INTO rollups_1m (bucket_ts_ms, sample_count, cpu_avg_pct, cpu_max_pct, load_1m_avg, mem_used_avg_bytes, mem_used_max_bytes, mem_pressure_max, swap_used_max_bytes, swapout_delta_bytes, disk_read_delta_bytes, disk_write_delta_bytes, disk_write_max_bps, disk_read_max_bps, agy_write_delta_bytes, agy_footprint_max_bytes, agy_cpu_avg_pct, nvme_temp_max_c, battery_watts_avg, net_rx_delta_bytes, net_tx_delta_bytes, open_fds_max, health_score_min) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)",
            Self::H1 => "INSERT OR REPLACE INTO rollups_1h (bucket_ts_ms, sample_count, cpu_avg_pct, cpu_max_pct, load_1m_avg, mem_used_avg_bytes, mem_used_max_bytes, mem_pressure_max, swap_used_max_bytes, swapout_delta_bytes, disk_read_delta_bytes, disk_write_delta_bytes, disk_write_max_bps, disk_read_max_bps, agy_write_delta_bytes, agy_footprint_max_bytes, agy_cpu_avg_pct, nvme_temp_max_c, battery_watts_avg, net_rx_delta_bytes, net_tx_delta_bytes, open_fds_max, health_score_min) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)",
            Self::D1 => "INSERT OR REPLACE INTO rollups_1d (bucket_ts_ms, sample_count, cpu_avg_pct, cpu_max_pct, load_1m_avg, mem_used_avg_bytes, mem_used_max_bytes, mem_pressure_max, swap_used_max_bytes, swapout_delta_bytes, disk_read_delta_bytes, disk_write_delta_bytes, disk_write_max_bps, disk_read_max_bps, agy_write_delta_bytes, agy_footprint_max_bytes, agy_cpu_avg_pct, nvme_temp_max_c, battery_watts_avg, net_rx_delta_bytes, net_tx_delta_bytes, open_fds_max, health_score_min) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)",
        }
    }
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn to_u64(v: i64) -> u64 {
    v.max(0) as u64
}

fn row_to_history(row: &Row<'_>) -> rusqlite::Result<HistoryPoint> {
    Ok(HistoryPoint {
        ts_ms: row.get(0)?,
        sample_count: to_u64(row.get(1)?),
        cpu_avg_pct: row.get(2)?,
        cpu_max_pct: row.get(3)?,
        load_1m_avg: row.get(4)?,
        mem_used_avg_bytes: to_u64(row.get(5)?),
        mem_used_max_bytes: to_u64(row.get(6)?),
        mem_pressure_max: to_u64(row.get(7)?) as u32,
        swap_used_max_bytes: to_u64(row.get(8)?),
        swapout_delta_bytes: to_u64(row.get(9)?),
        disk_read_delta_bytes: to_u64(row.get(10)?),
        disk_write_delta_bytes: to_u64(row.get(11)?),
        disk_write_max_bps: row.get(12)?,
        disk_read_max_bps: row.get(13)?,
        agy_write_delta_bytes: to_u64(row.get(14)?),
        agy_footprint_max_bytes: to_u64(row.get(15)?),
        agy_cpu_avg_pct: row.get(16)?,
        nvme_temp_max_c: row.get(17)?,
        battery_watts_avg: row.get(18)?,
        net_rx_delta_bytes: to_u64(row.get(19)?),
        net_tx_delta_bytes: to_u64(row.get(20)?),
        open_fds_max: to_u64(row.get(21)?),
        health_score_min: row.get(22)?,
    })
}

fn row_to_smart(row: &Row<'_>) -> rusqlite::Result<SmartSnapshot> {
    Ok(SmartSnapshot {
        device_id: row.get(0)?,
        captured_at_ms: row.get(1)?,
        model_name: row.get(2)?,
        firmware_rev: row.get(3)?,
        serial_masked: row.get(4)?,
        capacity_bytes: to_u64(row.get(5)?),
        critical_warning: row.get::<_, i64>(6)?.clamp(0, 255) as u8,
        temperature_c: row.get(7)?,
        available_spare_pct: row.get::<_, Option<i64>>(8)?.map(|v| v.clamp(0, 255) as u8),
        spare_threshold_pct: row.get::<_, Option<i64>>(9)?.map(|v| v.clamp(0, 255) as u8),
        percentage_used: row
            .get::<_, Option<i64>>(10)?
            .map(|v| v.clamp(0, 255) as u8),
        bytes_read_total: row.get::<_, Option<i64>>(11)?.map(to_u64),
        bytes_written_total: row.get::<_, Option<i64>>(12)?.map(to_u64),
        host_read_cmds: row.get::<_, Option<i64>>(13)?.map(to_u64),
        host_write_cmds: row.get::<_, Option<i64>>(14)?.map(to_u64),
        power_cycles: row.get::<_, Option<i64>>(15)?.map(to_u64),
        power_on_hours: row.get::<_, Option<i64>>(16)?.map(to_u64),
        unsafe_shutdowns: row.get::<_, Option<i64>>(17)?.map(to_u64),
        media_errors: row.get::<_, Option<i64>>(18)?.map(to_u64),
        error_log_entries: row.get::<_, Option<i64>>(19)?.map(to_u64),
        source_kind: row.get(20)?,
    })
}

fn row_to_alert(row: &Row<'_>) -> rusqlite::Result<AlertItem> {
    Ok(AlertItem {
        alert_id: row.get(0)?,
        fingerprint: row.get(1)?,
        rule_id: row.get(2)?,
        category: row.get(3)?,
        severity: row.get(4)?,
        state: row.get(5)?,
        title: row.get(6)?,
        summary: row.get(7)?,
        remediation_hint: row.get(8)?,
        evidence_json: row.get(9)?,
        first_seen_ms: row.get(10)?,
        last_seen_ms: row.get(11)?,
        occurrence_count: to_u64(row.get(12)?),
        muted_until_ms: row.get(13)?,
        resolved_at_ms: row.get(14)?,
    })
}

fn row_to_policy(row: &Row<'_>) -> rusqlite::Result<PolicyRule> {
    Ok(PolicyRule {
        rule_id: row.get(0)?,
        label: row.get(1)?,
        category: row.get(2)?,
        enabled: row.get::<_, i64>(3)? != 0,
        warn_threshold: row.get(4)?,
        crit_threshold: row.get(5)?,
        unit: row.get(6)?,
        action_mode: row.get(7)?,
        cooldown_sec: to_u64(row.get(8)?),
        sustain_sec: to_u64(row.get(9)?),
        updated_at_ms: row.get(10)?,
    })
}

fn row_to_quarantine(row: &Row<'_>) -> rusqlite::Result<QuarantineItem> {
    Ok(QuarantineItem {
        item_id: row.get(0)?,
        item_kind: row.get(1)?,
        original_path: row.get(2)?,
        archive_path: row.get(3)?,
        original_bytes: to_u64(row.get(4)?),
        archive_bytes: to_u64(row.get(5)?),
        sha256_hex: row.get(6)?,
        compressed: row.get::<_, i64>(7)? != 0,
        status: row.get(8)?,
        created_at_ms: row.get(9)?,
        updated_at_ms: row.get(10)?,
        reason: row.get(11)?,
    })
}

fn row_to_audit(row: &Row<'_>) -> rusqlite::Result<AuditEntry> {
    Ok(AuditEntry {
        seq: row.get(0)?,
        created_at_ms: row.get(1)?,
        actor: row.get(2)?,
        action: row.get(3)?,
        target: row.get(4)?,
        outcome: row.get(5)?,
        detail_json: row.get(6)?,
        prev_hash: row.get(7)?,
        entry_hash: row.get(8)?,
    })
}

fn row_to_daily_writer(row: &Row<'_>) -> rusqlite::Result<DailyWriter> {
    Ok(DailyWriter {
        day_utc: row.get(0)?,
        app_group: row.get(1)?,
        category: row.get(2)?,
        phys_written_bytes: to_u64(row.get(3)?),
        logical_written_bytes: to_u64(row.get(4)?),
        phys_read_bytes: to_u64(row.get(5)?),
        peak_footprint_bytes: to_u64(row.get(6)?),
        peak_cpu_pct: row.get(7)?,
        updated_at_ms: row.get(8)?,
    })
}

fn file_sizes(path: Option<&Path>) -> (u64, u64, u64) {
    let Some(p) = path else {
        return (0, 0, 0);
    };
    let db = fs::metadata(p).map_or(0, |m| m.len());
    let wal = fs::metadata(format!("{}-wal", p.display())).map_or(0, |m| m.len());
    let shm = fs::metadata(format!("{}-shm", p.display())).map_or(0, |m| m.len());
    (db, wal, shm)
}

fn harden_db_permissions(path: &Path) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", path.display()));
        if sidecar.exists() {
            let _ = fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600));
        }
    }
}

/// 4-tier persistence store.
pub struct Store {
    writer: Option<Connection>,
    reader: Option<Connection>,
    db_path: Option<PathBuf>,
    memory_only: bool,
    settings: Settings,
    ring: VecDeque<HistoryPoint>,
    ring_capacity: usize,
    pending_1m: BTreeMap<i64, RollupAcc>,
    pending_1h: BTreeMap<i64, RollupAcc>,
    pending_1d: BTreeMap<i64, RollupAcc>,
    pending_smart: Vec<SmartSnapshot>,
    last_smart: Option<SmartSnapshot>,
    pending_daily_writers: BTreeMap<(String, String), DailyWriter>,
    prev_proc_io: HashMap<u32, (u64, u64, u64, i64)>, // pid -> (pw, lw, pr, start_ms)
    prev_totals: Option<PrevSampleTotals>,
    opened_at_ms: i64,
    last_flush_ms: Option<i64>,
    last_prune_ms: i64,
    last_benchmark: Option<StorageBenchmarkReport>,
    critical_warning_active: bool,
    day_utc: String,
    flush_count_today: u64,
    logical_bytes_today: u64,
    physical_bytes_today: u64,
    throttled: bool,
    proc_phys_written: u64,
    proc_logical_written: u64,
}

impl Store {
    /// Open or create a file-backed SQLite store with a separate `SQLITE_OPEN_READ_ONLY`
    /// (`PRAGMA query_only = ON`) reader connection.
    pub fn open_file(path: &Path, initial: Option<Settings>) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| StoreError::Io(e.to_string()))?;
            let tmp = std::env::temp_dir();
            let is_shared = parent == Path::new("/")
                || parent == tmp
                || (fs::canonicalize(parent).ok().is_some()
                    && fs::canonicalize(parent).ok() == fs::canonicalize(&tmp).ok());
            if !is_shared {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let mut writer = Connection::open(path)?;
        harden_db_permissions(path);
        apply_writer_pragmas(&writer, false)?;
        init_schema(&mut writer)?;
        harden_db_permissions(path);

        let reader = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        reader.execute_batch(
            "PRAGMA query_only = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA busy_timeout = 5000;",
        )?;

        let mut store = Self::from_parts(
            Some(writer),
            Some(reader),
            Some(path.to_path_buf()),
            false,
            initial,
        )?;
        store.load_state_from_db()?;
        Ok(store)
    }

    /// Open an existing file-backed SQLite database strictly read-only (no writes or schema init).
    pub fn open_readonly(path: &Path) -> Result<Self, StoreError> {
        let reader = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        reader.execute_batch(
            "PRAGMA query_only = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA busy_timeout = 5000;",
        )?;
        let mut store =
            Self::from_parts(None, Some(reader), Some(path.to_path_buf()), false, None)?;
        store.load_state_from_db()?;
        Ok(store)
    }

    /// Open an in-memory SQLite store (zero SSD writes).
    pub fn open_memory(initial: Option<Settings>) -> Result<Self, StoreError> {
        let mut writer = Connection::open_in_memory()?;
        apply_writer_pragmas(&writer, true)?;
        init_schema(&mut writer)?;
        let mut store = Self::from_parts(Some(writer), None, None, true, initial)?;
        store.load_state_from_db()?;
        Ok(store)
    }

    fn from_parts(
        writer: Option<Connection>,
        reader: Option<Connection>,
        db_path: Option<PathBuf>,
        memory_only: bool,
        initial: Option<Settings>,
    ) -> Result<Self, StoreError> {
        let now = now_ms();
        Ok(Self {
            writer,
            reader,
            db_path,
            memory_only,
            settings: initial.unwrap_or_else(default_settings),
            ring: VecDeque::with_capacity(DEFAULT_RING_CAPACITY),
            ring_capacity: DEFAULT_RING_CAPACITY,
            pending_1m: BTreeMap::new(),
            pending_1h: BTreeMap::new(),
            pending_1d: BTreeMap::new(),
            pending_smart: Vec::new(),
            last_smart: None,
            pending_daily_writers: BTreeMap::new(),
            prev_proc_io: HashMap::new(),
            prev_totals: None,
            opened_at_ms: now,
            last_flush_ms: None,
            last_prune_ms: 0,
            last_benchmark: None,
            critical_warning_active: false,
            day_utc: day_utc_from_ms(now),
            flush_count_today: 0,
            logical_bytes_today: 0,
            physical_bytes_today: 0,
            throttled: false,
            proc_phys_written: 0,
            proc_logical_written: 0,
        })
    }

    fn read_conn(&self) -> &Connection {
        self.reader
            .as_ref()
            .or(self.writer.as_ref())
            .expect("store always holds at least one connection")
    }

    fn write_conn(&mut self) -> Result<&mut Connection, StoreError> {
        self.writer.as_mut().ok_or(StoreError::ReadOnly)
    }

    /// Return `true` if this store has a dedicated `SQLITE_OPEN_READ_ONLY` reader connection.
    pub fn has_readonly_reader(&self) -> bool {
        self.reader.is_some()
    }

    /// Verify the reader connection enforces `PRAGMA query_only = ON`.
    pub fn reader_is_query_only(&self) -> Result<bool, StoreError> {
        let v: i64 = self
            .read_conn()
            .query_row("PRAGMA query_only", [], |r| r.get(0))?;
        Ok(v == 1)
    }

    fn load_state_from_db(&mut self) -> Result<(), StoreError> {
        // Merge persisted settings keys individually so a single malformed or
        // disallowed row never wipes other valid settings; skip `quarantine_dir`.
        let setting_rows: Vec<(String, String)> = {
            let mut stmt = self
                .read_conn()
                .prepare("SELECT setting_key, setting_json FROM settings")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for (k, vj) in setting_rows {
            if k == "quarantine_dir" {
                continue;
            }
            let Ok(val) = serde_json::from_str::<Value>(&vj) else {
                continue;
            };
            let mut single = serde_json::Map::new();
            single.insert(k, val);
            let Ok(patch) = serde_json::from_value::<SettingsPatch>(Value::Object(single)) else {
                continue;
            };
            if let Ok(updated) = apply_settings_patch(&self.settings, &patch) {
                self.settings = updated;
            }
        }

        // Load latest SMART snapshot for delta suppression.
        self.last_smart = self
            .read_conn()
            .query_row(
                "SELECT device_id, captured_at_ms, model_name, firmware_rev, serial_masked, capacity_bytes, critical_warning, temperature_c, available_spare_pct, spare_threshold_pct, percentage_used, bytes_read_total, bytes_written_total, host_read_cmds, host_write_cmds, power_cycles, power_on_hours, unsafe_shutdowns, media_errors, error_log_entries, source_kind FROM smart_snapshots ORDER BY captured_at_ms DESC LIMIT 1",
                [],
                row_to_smart,
            )
            .optional()?;

        // Load today's self-write ledger.
        let day = self.day_utc.clone();
        if let Some((fc, lb, pb, th)) = self
            .read_conn()
            .query_row(
                "SELECT flush_count, logical_bytes, physical_bytes, throttled FROM self_write_daily WHERE day_utc = ?1",
                params![day],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?)),
            )
            .optional()?
        {
            self.flush_count_today = to_u64(fc);
            self.logical_bytes_today = to_u64(lb);
            self.physical_bytes_today = to_u64(pb);
            self.throttled = th != 0;
        }
        Ok(())
    }

    fn rotate_day_if_needed(&mut self, ts_ms: i64) {
        let today = day_utc_from_ms(ts_ms);
        if today != self.day_utc {
            self.day_utc = today;
            self.flush_count_today = 0;
            self.logical_bytes_today = 0;
            self.physical_bytes_today = 0;
            self.throttled = self.critical_warning_active;
        }
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Override runtime settings in memory (e.g. from CLI flags) without writing to SQLite.
    pub fn set_runtime_settings(&mut self, settings: Settings) {
        self.settings = settings;
    }

    pub fn is_memory_only(&self) -> bool {
        self.memory_only
    }

    pub fn effective_flush_interval_sec(&self) -> u64 {
        if self.throttled || self.critical_warning_active {
            self.settings.flush_interval_sec.saturating_mul(4).min(3600)
        } else {
            self.settings.flush_interval_sec
        }
    }

    pub fn should_flush(&self, now: i64) -> bool {
        if self.pending_count() == 0 {
            return false;
        }
        let interval_ms = (self.effective_flush_interval_sec() as i64).saturating_mul(1000);
        let anchor = self.last_flush_ms.unwrap_or(self.opened_at_ms);
        now.saturating_sub(anchor) >= interval_ms
    }

    pub fn pending_count(&self) -> usize {
        self.pending_1m.len()
            + self.pending_1h.len()
            + self.pending_1d.len()
            + self.pending_smart.len()
            + self.pending_daily_writers.len()
    }

    pub fn self_budget(&self, ts_ms: i64) -> SelfBudget {
        let (db_bytes, wal_bytes, _) = file_sizes(self.db_path.as_deref());
        let today = day_utc_from_ms(ts_ms);
        let same_day = today == self.day_utc;
        let phys = if same_day {
            self.physical_bytes_today
        } else {
            0
        };
        let logi = if same_day {
            self.logical_bytes_today
        } else {
            0
        };
        let fc = if same_day { self.flush_count_today } else { 0 };
        let budget = self.settings.daily_write_budget_bytes.max(1);
        let used_pct = round2((phys as f64 / budget as f64) * 100.0);
        SelfBudget {
            memory_only: self.memory_only,
            day_utc: today,
            budget_bytes: self.settings.daily_write_budget_bytes,
            physical_bytes_today: phys,
            logical_bytes_today: logi,
            proc_phys_written_bytes: self.proc_phys_written,
            proc_logical_written_bytes: self.proc_logical_written,
            db_bytes,
            wal_bytes,
            flush_count_today: fc,
            used_pct,
            throttled: !self.memory_only && (self.throttled || self.critical_warning_active),
            flush_interval_sec: self.effective_flush_interval_sec(),
            pending_rollups: self.pending_1m.len(),
            ring_len: self.ring.len(),
            ring_capacity: self.ring_capacity,
        }
    }

    /// Record a live `Snapshot` into Tier 0 RAM ring and in-RAM rollup accumulators.
    /// Performs ZERO disk writes.
    pub fn record_snapshot(&mut self, snap: &Snapshot, processes: &[ProcessItem]) {
        let ts = snap.captured_at_ms;
        self.rotate_day_if_needed(ts);
        self.critical_warning_active = snap.ssd.smart.critical_warning != 0;
        if self.critical_warning_active && !self.memory_only {
            self.throttled = true;
        }
        self.proc_phys_written = snap.self_budget.proc_phys_written_bytes;
        self.proc_logical_written = snap.self_budget.proc_logical_written_bytes;

        let cur_totals = PrevSampleTotals {
            swapout: snap.memory.swapouts_total_bytes,
            disk_read: snap.ssd.io.boot_read_bytes,
            disk_write: snap.ssd.io.boot_write_bytes,
            agy_write: snap.processes_summary.agy_phys_written_bytes,
            net_rx: snap.network.rx_total_bytes,
            net_tx: snap.network.tx_total_bytes,
        };
        let (d_swap, d_dr, d_dw, d_agy, d_rx, d_tx) = match self.prev_totals {
            Some(p) => (
                cur_totals.swapout.saturating_sub(p.swapout),
                cur_totals.disk_read.saturating_sub(p.disk_read),
                cur_totals.disk_write.saturating_sub(p.disk_write),
                cur_totals.agy_write.saturating_sub(p.agy_write),
                cur_totals.net_rx.saturating_sub(p.net_rx),
                cur_totals.net_tx.saturating_sub(p.net_tx),
            ),
            None => (0, 0, 0, 0, 0, 0),
        };
        self.prev_totals = Some(cur_totals);

        let pt = HistoryPoint {
            ts_ms: ts,
            sample_count: 1,
            cpu_avg_pct: snap.cpu.total_pct,
            cpu_max_pct: snap.cpu.total_pct,
            load_1m_avg: snap.cpu.load_1m,
            mem_used_avg_bytes: snap.memory.used_bytes,
            mem_used_max_bytes: snap.memory.used_bytes,
            mem_pressure_max: snap.memory.pressure_level,
            swap_used_max_bytes: snap.memory.swap_used_bytes,
            swapout_delta_bytes: d_swap,
            disk_read_delta_bytes: d_dr,
            disk_write_delta_bytes: d_dw,
            disk_write_max_bps: snap.ssd.io.write_bps,
            disk_read_max_bps: snap.ssd.io.read_bps,
            agy_write_delta_bytes: d_agy,
            agy_footprint_max_bytes: snap.processes_summary.agy_footprint_bytes,
            agy_cpu_avg_pct: snap.processes_summary.agy_cpu_pct,
            nvme_temp_max_c: snap.ssd.smart.temperature_c,
            battery_watts_avg: snap.battery.power_watts,
            net_rx_delta_bytes: d_rx,
            net_tx_delta_bytes: d_tx,
            open_fds_max: snap.fds.open_fds,
            health_score_min: snap.health.score,
        };

        if self.ring.len() >= self.ring_capacity {
            self.ring.pop_front();
        }
        self.ring.push_back(pt.clone());

        for (map, step) in [
            (&mut self.pending_1m, MIN_MS),
            (&mut self.pending_1h, HOUR_MS),
            (&mut self.pending_1d, DAY_MS),
        ] {
            let bucket = ts.div_euclid(step) * step;
            map.entry(bucket)
                .and_modify(|acc| acc.merge_point(&pt))
                .or_insert_with(|| RollupAcc::from_point(bucket, &pt));
        }

        // Delta-suppressed SMART snapshot
        if snap.ssd.available {
            self.maybe_queue_smart(&snap.ssd, ts);
        }

        // Daily per-app write attribution deltas
        let day = day_utc_from_ms(ts);
        let mut next_io = HashMap::with_capacity(processes.len());
        for p in processes {
            if let Some(&(ppw, plw, ppr, pstart)) = self.prev_proc_io.get(&p.pid) {
                if (pstart - p.start_time_ms).abs() < 5_000 {
                    let dpw = p.phys_written_bytes.saturating_sub(ppw);
                    let dlw = p.logical_written_bytes.saturating_sub(plw);
                    let dpr = p.phys_read_bytes.saturating_sub(ppr);
                    if dpw > 0 || dlw > 0 || dpr > 0 {
                        let key = (day.clone(), p.app_group.clone());
                        let entry =
                            self.pending_daily_writers
                                .entry(key)
                                .or_insert_with(|| DailyWriter {
                                    day_utc: day.clone(),
                                    app_group: p.app_group.clone(),
                                    category: p.category.clone(),
                                    updated_at_ms: ts,
                                    ..DailyWriter::default()
                                });
                        entry.phys_written_bytes = entry.phys_written_bytes.saturating_add(dpw);
                        entry.logical_written_bytes =
                            entry.logical_written_bytes.saturating_add(dlw);
                        entry.phys_read_bytes = entry.phys_read_bytes.saturating_add(dpr);
                        entry.peak_footprint_bytes =
                            entry.peak_footprint_bytes.max(p.footprint_bytes);
                        entry.peak_cpu_pct = entry.peak_cpu_pct.max(p.cpu_pct);
                        entry.updated_at_ms = ts;
                    }
                }
            }
            next_io.insert(
                p.pid,
                (
                    p.phys_written_bytes,
                    p.logical_written_bytes,
                    p.phys_read_bytes,
                    p.start_time_ms,
                ),
            );
        }
        self.prev_proc_io = next_io;
    }

    fn maybe_queue_smart(&mut self, ssd: &SsdInfo, ts_ms: i64) {
        let s = &ssd.smart;
        let cand = SmartSnapshot {
            device_id: if ssd.device_id.is_empty() {
                "disk0".to_string()
            } else {
                ssd.device_id.clone()
            },
            captured_at_ms: ts_ms,
            model_name: ssd.model_name.clone(),
            firmware_rev: ssd.firmware_rev.clone(),
            serial_masked: ssd.serial_masked.clone(),
            capacity_bytes: ssd.capacity_bytes,
            critical_warning: s.critical_warning,
            temperature_c: s.temperature_c,
            available_spare_pct: s.available_spare_pct,
            spare_threshold_pct: s.spare_threshold_pct,
            percentage_used: s.percentage_used,
            bytes_read_total: s.bytes_read_total,
            bytes_written_total: s.bytes_written_total,
            host_read_cmds: s.host_read_cmds,
            host_write_cmds: s.host_write_cmds,
            power_cycles: s.power_cycles,
            power_on_hours: s.power_on_hours,
            unsafe_shutdowns: s.unsafe_shutdowns,
            media_errors: s.media_errors,
            error_log_entries: s.error_log_entries,
            source_kind: ssd.source_kind.clone(),
        };
        let keep = match &self.last_smart {
            None => true,
            Some(prev) => {
                let write_delta = cand
                    .bytes_written_total
                    .unwrap_or(0)
                    .saturating_sub(prev.bytes_written_total.unwrap_or(0));
                cand.critical_warning != prev.critical_warning
                    || cand.percentage_used != prev.percentage_used
                    || cand.available_spare_pct != prev.available_spare_pct
                    || cand.media_errors != prev.media_errors
                    || cand.unsafe_shutdowns != prev.unsafe_shutdowns
                    || cand.power_cycles != prev.power_cycles
                    || write_delta >= SMART_MIN_WRITE_DELTA
                    || ts_ms.saturating_sub(prev.captured_at_ms) >= HOUR_MS
            }
        };
        if keep {
            self.last_smart = Some(cand.clone());
            self.pending_smart.push(cand);
        }
    }

    /// Flush all pending in-RAM rollups, SMART snapshots, and daily writers in a single transaction.
    pub fn flush(&mut self, force: bool, now: i64) -> Result<FlushReport, StoreError> {
        self.rotate_day_if_needed(now);
        if self.writer.is_none() {
            return Err(StoreError::ReadOnly);
        }
        if !force && !self.memory_only && self.critical_warning_active {
            return Ok(FlushReport {
                flushed: false,
                skipped_reason: Some("nvme_critical_warning_throttle".to_string()),
                throttled: true,
                ..FlushReport::default()
            });
        }
        if !force && !self.memory_only && self.throttled {
            let min_gap = (self.effective_flush_interval_sec() as i64).saturating_mul(1000);
            if self
                .last_flush_ms
                .is_some_and(|prev| now.saturating_sub(prev) < min_gap)
            {
                return Ok(FlushReport {
                    flushed: false,
                    skipped_reason: Some("self_write_budget_throttled".to_string()),
                    throttled: true,
                    ..FlushReport::default()
                });
            }
        }
        if self.pending_count() == 0 {
            return Ok(FlushReport {
                flushed: false,
                skipped_reason: Some("nothing_pending".to_string()),
                throttled: self.throttled,
                ..FlushReport::default()
            });
        }

        let (before_db, before_wal, _) = file_sizes(self.db_path.as_deref());
        let p1m = std::mem::take(&mut self.pending_1m);
        let p1h = std::mem::take(&mut self.pending_1h);
        let p1d = std::mem::take(&mut self.pending_1d);
        let psmart = std::mem::take(&mut self.pending_smart);
        let pdw = std::mem::take(&mut self.pending_daily_writers);

        let n1m = p1m.len();
        let n1h = p1h.len();
        let n1d = p1d.len();
        let nsmart = psmart.len();
        let ndw = pdw.len();
        let logical_est = ((n1m + n1h + n1d) * 200 + nsmart * 240 + ndw * 128) as u64;
        let pre_phys_delta = if self.memory_only {
            0
        } else {
            logical_est.div_ceil(4096).max(1).saturating_mul(4096)
        };
        let next_flush_count = self.flush_count_today.saturating_add(1);
        let next_logical = self.logical_bytes_today.saturating_add(logical_est);
        let next_phys_est = self.physical_bytes_today.saturating_add(pre_phys_delta);
        let budget_bytes = self.settings.daily_write_budget_bytes;
        let next_throttled_est =
            !self.memory_only && (next_phys_est >= budget_bytes || self.critical_warning_active);
        let day = self.day_utc.clone();
        let should_prune = now.saturating_sub(self.last_prune_ms) >= HOUR_MS;
        let ret_1m = self.settings.retention_1m_days;
        let ret_1h = self.settings.retention_1h_days;
        let ret_1d = self.settings.retention_1d_days;

        let res: Result<(), StoreError> = (|| {
            let conn = self.write_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            upsert_rollups(&tx, RollupTier::M1, &p1m)?;
            upsert_rollups(&tx, RollupTier::H1, &p1h)?;
            upsert_rollups(&tx, RollupTier::D1, &p1d)?;

            for s in &psmart {
                tx.execute(
                    "INSERT OR REPLACE INTO smart_snapshots (device_id, captured_at_ms, model_name, firmware_rev, serial_masked, capacity_bytes, critical_warning, temperature_c, available_spare_pct, spare_threshold_pct, percentage_used, bytes_read_total, bytes_written_total, host_read_cmds, host_write_cmds, power_cycles, power_on_hours, unsafe_shutdowns, media_errors, error_log_entries, source_kind)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
                    params![
                        s.device_id,
                        s.captured_at_ms,
                        s.model_name,
                        s.firmware_rev,
                        s.serial_masked,
                        to_i64(s.capacity_bytes),
                        i64::from(s.critical_warning),
                        s.temperature_c,
                        s.available_spare_pct.map(i64::from),
                        s.spare_threshold_pct.map(i64::from),
                        s.percentage_used.map(i64::from),
                        s.bytes_read_total.map(to_i64),
                        s.bytes_written_total.map(to_i64),
                        s.host_read_cmds.map(to_i64),
                        s.host_write_cmds.map(to_i64),
                        s.power_cycles.map(to_i64),
                        s.power_on_hours.map(to_i64),
                        s.unsafe_shutdowns.map(to_i64),
                        s.media_errors.map(to_i64),
                        s.error_log_entries.map(to_i64),
                        s.source_kind,
                    ],
                )?;
            }

            for dw in pdw.values() {
                tx.execute(
                    "INSERT INTO process_writes_daily (day_utc, app_group, category, phys_written_bytes, logical_written_bytes, phys_read_bytes, peak_footprint_bytes, peak_cpu_pct, updated_at_ms)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
                     ON CONFLICT(day_utc, app_group) DO UPDATE SET
                       category = excluded.category,
                       phys_written_bytes = process_writes_daily.phys_written_bytes + excluded.phys_written_bytes,
                       logical_written_bytes = process_writes_daily.logical_written_bytes + excluded.logical_written_bytes,
                       phys_read_bytes = process_writes_daily.phys_read_bytes + excluded.phys_read_bytes,
                       peak_footprint_bytes = MAX(process_writes_daily.peak_footprint_bytes, excluded.peak_footprint_bytes),
                       peak_cpu_pct = MAX(process_writes_daily.peak_cpu_pct, excluded.peak_cpu_pct),
                       updated_at_ms = excluded.updated_at_ms",
                    params![
                        dw.day_utc,
                        dw.app_group,
                        dw.category,
                        to_i64(dw.phys_written_bytes),
                        to_i64(dw.logical_written_bytes),
                        to_i64(dw.phys_read_bytes),
                        to_i64(dw.peak_footprint_bytes),
                        dw.peak_cpu_pct,
                        dw.updated_at_ms,
                    ],
                )?;
            }

            if should_prune {
                let _ = prune_retention_in_tx(&tx, ret_1m, ret_1h, ret_1d, now)?;
            }

            tx.execute(
                "INSERT OR REPLACE INTO self_write_daily (day_utc, flush_count, logical_bytes, physical_bytes, budget_bytes, throttled, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    day,
                    to_i64(next_flush_count),
                    to_i64(next_logical),
                    to_i64(next_phys_est),
                    to_i64(budget_bytes),
                    i64::from(next_throttled_est),
                    now,
                ],
            )?;

            tx.commit()?;
            Ok(())
        })();

        if let Err(e) = res {
            self.pending_1m = p1m;
            self.pending_1h = p1h;
            self.pending_1d = p1d;
            self.pending_smart = psmart;
            self.pending_daily_writers = pdw;
            return Err(e);
        }

        if let Some(ref p) = self.db_path {
            harden_db_permissions(p);
        }
        if should_prune {
            self.last_prune_ms = now;
        }
        let (after_db, after_wal, _) = file_sizes(self.db_path.as_deref());
        let phys_delta = if self.memory_only {
            0
        } else {
            let growth = after_db
                .saturating_sub(before_db)
                .saturating_add(after_wal.saturating_sub(before_wal));
            // At least the estimated 4 KiB-aligned page write; excess growth is
            // carried in memory and persisted on the next single-tx flush.
            growth.max(pre_phys_delta)
        };
        self.flush_count_today = next_flush_count;
        self.logical_bytes_today = next_logical;
        self.physical_bytes_today = self.physical_bytes_today.saturating_add(phys_delta);
        self.throttled = !self.memory_only
            && (self.physical_bytes_today >= self.settings.daily_write_budget_bytes
                || self.critical_warning_active);
        self.last_flush_ms = Some(now);

        Ok(FlushReport {
            flushed: true,
            skipped_reason: None,
            rollups_1m_written: n1m,
            rollups_1h_written: n1h,
            rollups_1d_written: n1d,
            smart_written: nsmart,
            daily_writers_written: ndw,
            logical_bytes_est: logical_est,
            physical_bytes_delta: phys_delta,
            throttled: self.throttled,
        })
    }

    /// Prune expired rollup rows according to retention settings.
    pub fn prune_retention(&mut self, now: i64) -> Result<usize, StoreError> {
        let r1m = self.settings.retention_1m_days;
        let r1h = self.settings.retention_1h_days;
        let r1d = self.settings.retention_1d_days;
        let conn = self.write_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let deleted = prune_retention_in_tx(&tx, r1m, r1h, r1d, now)?;
        tx.commit()?;
        self.last_prune_ms = now;
        Ok(deleted)
    }

    /// Prune expired rows, truncate WAL, and run bounded `incremental_vacuum(256)`.
    pub fn compact(&mut self, now: i64) -> Result<Value, StoreError> {
        let pruned = self.prune_retention(now)?;
        let mem = self.memory_only;
        let conn = self.write_conn()?;
        conn.execute_batch("PRAGMA incremental_vacuum(256);")?;
        let checkpoint = if !mem {
            let (busy, log, checkpointed): (i64, i64, i64) =
                conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            serde_json::json!([busy, log, checkpointed])
        } else {
            Value::Null
        };
        let (db_bytes, wal_bytes, _) = file_sizes(self.db_path.as_deref());
        Ok(serde_json::json!({
            "pruned_rows": pruned,
            "db_bytes": db_bytes,
            "wal_bytes": wal_bytes,
            "checkpoint": checkpoint,
        }))
    }

    /// Run `PRAGMA quick_check` on the read-only connection.
    pub fn integrity_check(&self) -> Result<String, StoreError> {
        let res: String = self
            .read_conn()
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        Ok(res)
    }

    /// Query multi-resolution telemetry history per `CONTRACT.md` section 9.
    pub fn query_history(&self, range: &str, now: i64) -> Result<HistoryResponse, StoreError> {
        let (tier_name, since_ms) = match range {
            "1m" => ("ring", now - MIN_MS),
            "5m" => ("ring", now - 5 * MIN_MS),
            "15m" => ("ring", now - 15 * MIN_MS),
            "1h" => ("ring", now - HOUR_MS),
            "6h" => ("1m", now - 6 * HOUR_MS),
            "24h" => ("1m", now - DAY_MS),
            "7d" => ("1m", now - 7 * DAY_MS),
            "30d" => ("1h", now - 30 * DAY_MS),
            "1y" => ("1h", now - 365 * DAY_MS),
            "all" => ("1d", 0),
            _ => {
                return Err(StoreError::InvalidInput(
                    "range must be one of 1m, 5m, 15m, 1h, 6h, 24h, 7d, 30d, 1y, all".to_string(),
                ));
            }
        };

        let points = match tier_name {
            "ring" => {
                let mut pts: Vec<HistoryPoint> = self
                    .ring
                    .iter()
                    .filter(|p| p.ts_ms >= since_ms)
                    .cloned()
                    .collect();
                if pts.is_empty() {
                    pts = self.read_merged_tier(RollupTier::M1, &self.pending_1m, since_ms)?;
                }
                pts
            }
            "1m" => self.read_merged_tier(RollupTier::M1, &self.pending_1m, since_ms)?,
            "1h" => self.read_merged_tier(RollupTier::H1, &self.pending_1h, since_ms)?,
            _ => self.read_merged_tier(RollupTier::D1, &self.pending_1d, since_ms)?,
        };

        let smart_points = self.list_smart_history(since_ms, 500)?;
        let daily_writers = self.list_daily_writers(100)?;
        Ok(HistoryResponse {
            range: range.to_string(),
            tier: tier_name.to_string(),
            points,
            smart_points,
            daily_writers,
        })
    }

    fn read_merged_tier(
        &self,
        tier: RollupTier,
        pending: &BTreeMap<i64, RollupAcc>,
        since_ms: i64,
    ) -> Result<Vec<HistoryPoint>, StoreError> {
        let mut map: BTreeMap<i64, RollupAcc> = BTreeMap::new();
        let mut stmt = self.read_conn().prepare(tier.select_since_sql())?;
        let rows = stmt.query_map(params![since_ms], row_to_history)?;
        for r in rows {
            let p = r?;
            map.insert(p.ts_ms, RollupAcc::from_point(p.ts_ms, &p));
        }
        for (&bk, acc) in pending {
            if bk >= since_ms {
                let pt = acc.to_point();
                map.entry(bk)
                    .and_modify(|existing| existing.merge_point(&pt))
                    .or_insert_with(|| acc.clone());
            }
        }
        Ok(map.into_values().map(|a| a.to_point()).collect())
    }

    pub fn list_smart_history(
        &self,
        since_ms: i64,
        limit: usize,
    ) -> Result<Vec<SmartSnapshot>, StoreError> {
        let mut stmt = self.read_conn().prepare(
            "SELECT device_id, captured_at_ms, model_name, firmware_rev, serial_masked, capacity_bytes, critical_warning, temperature_c, available_spare_pct, spare_threshold_pct, percentage_used, bytes_read_total, bytes_written_total, host_read_cmds, host_write_cmds, power_cycles, power_on_hours, unsafe_shutdowns, media_errors, error_log_entries, source_kind
             FROM smart_snapshots WHERE captured_at_ms >= ?1 ORDER BY captured_at_ms ASC LIMIT ?2",
        )?;
        let mut out: Vec<SmartSnapshot> = stmt
            .query_map(params![since_ms, limit.clamp(1, 2000) as i64], row_to_smart)?
            .collect::<Result<Vec<_>, _>>()?;
        for s in &self.pending_smart {
            if s.captured_at_ms >= since_ms {
                out.push(s.clone());
            }
        }
        Ok(out)
    }

    pub fn list_daily_writers(&self, limit: usize) -> Result<Vec<DailyWriter>, StoreError> {
        let mut map: BTreeMap<(String, String), DailyWriter> = BTreeMap::new();
        let mut stmt = self.read_conn().prepare(
            "SELECT day_utc, app_group, category, phys_written_bytes, logical_written_bytes, phys_read_bytes, peak_footprint_bytes, peak_cpu_pct, updated_at_ms
             FROM process_writes_daily ORDER BY day_utc DESC, phys_written_bytes DESC LIMIT ?1",
        )?;
        for r in stmt.query_map(params![limit.clamp(1, 500) as i64], row_to_daily_writer)? {
            let dw = r?;
            map.insert((dw.day_utc.clone(), dw.app_group.clone()), dw);
        }
        for (k, pd) in &self.pending_daily_writers {
            map.entry(k.clone())
                .and_modify(|e| {
                    e.phys_written_bytes =
                        e.phys_written_bytes.saturating_add(pd.phys_written_bytes);
                    e.logical_written_bytes = e
                        .logical_written_bytes
                        .saturating_add(pd.logical_written_bytes);
                    e.phys_read_bytes = e.phys_read_bytes.saturating_add(pd.phys_read_bytes);
                    e.peak_footprint_bytes = e.peak_footprint_bytes.max(pd.peak_footprint_bytes);
                    e.peak_cpu_pct = e.peak_cpu_pct.max(pd.peak_cpu_pct);
                    e.updated_at_ms = e.updated_at_ms.max(pd.updated_at_ms);
                })
                .or_insert_with(|| pd.clone());
        }
        let mut out: Vec<DailyWriter> = map.into_values().collect();
        out.sort_by(|a, b| {
            b.day_utc
                .cmp(&a.day_utc)
                .then(b.phys_written_bytes.cmp(&a.phys_written_bytes))
        });
        out.truncate(limit.clamp(1, 500));
        Ok(out)
    }

    // --- Alerts ---

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_alert(
        &mut self,
        fingerprint: &str,
        rule_id: &str,
        category: &str,
        severity: &str,
        title: &str,
        summary: &str,
        remediation_hint: &str,
        evidence: &Value,
        now: i64,
    ) -> Result<(AlertItem, bool), StoreError> {
        let alert_id = sha256_hex(fingerprint.as_bytes())[..16].to_string();
        let evidence_json = canonical_json_string(evidence);
        let conn = self.write_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<AlertItem> = tx
            .query_row(
                "SELECT alert_id, fingerprint, rule_id, category, severity, state, title, summary, remediation_hint, evidence_json, first_seen_ms, last_seen_ms, occurrence_count, muted_until_ms, resolved_at_ms FROM alerts WHERE alert_id = ?1",
                params![alert_id],
                row_to_alert,
            )
            .optional()?;

        let (item, is_new_or_reopened) = match existing {
            Some(mut ex) => {
                let mut reopened = false;
                if ex.state == "resolved" {
                    ex.state = "open".to_string();
                    ex.resolved_at_ms = None;
                    reopened = true;
                } else if ex.state == "muted" && ex.muted_until_ms.is_some_and(|until| now >= until)
                {
                    ex.state = "open".to_string();
                    ex.muted_until_ms = None;
                    reopened = true;
                }
                ex.severity = severity.to_string();
                ex.title = title.to_string();
                ex.summary = summary.to_string();
                ex.remediation_hint = remediation_hint.to_string();
                ex.evidence_json = evidence_json;
                ex.last_seen_ms = now;
                ex.occurrence_count = ex.occurrence_count.saturating_add(1);
                (ex, reopened)
            }
            None => (
                AlertItem {
                    alert_id,
                    fingerprint: fingerprint.to_string(),
                    rule_id: rule_id.to_string(),
                    category: category.to_string(),
                    severity: severity.to_string(),
                    state: "open".to_string(),
                    title: title.to_string(),
                    summary: summary.to_string(),
                    remediation_hint: remediation_hint.to_string(),
                    evidence_json,
                    first_seen_ms: now,
                    last_seen_ms: now,
                    occurrence_count: 1,
                    muted_until_ms: None,
                    resolved_at_ms: None,
                },
                true,
            ),
        };

        tx.execute(
            "INSERT OR REPLACE INTO alerts (alert_id, fingerprint, rule_id, category, severity, state, title, summary, remediation_hint, evidence_json, first_seen_ms, last_seen_ms, occurrence_count, muted_until_ms, resolved_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            params![
                item.alert_id,
                item.fingerprint,
                item.rule_id,
                item.category,
                item.severity,
                item.state,
                item.title,
                item.summary,
                item.remediation_hint,
                item.evidence_json,
                item.first_seen_ms,
                item.last_seen_ms,
                to_i64(item.occurrence_count),
                item.muted_until_ms,
                item.resolved_at_ms,
            ],
        )?;
        tx.commit()?;
        Ok((item, is_new_or_reopened))
    }

    pub fn list_alerts(
        &self,
        state: Option<&str>,
        severity: Option<&str>,
        category: Option<&str>,
        limit: usize,
    ) -> Result<AlertsResponse, StoreError> {
        let st = state.map(str::trim).filter(|s| !s.is_empty());
        let sev = severity.map(str::trim).filter(|s| !s.is_empty());
        let cat = category.map(str::trim).filter(|s| !s.is_empty());
        let mut stmt = self.read_conn().prepare(
            "SELECT alert_id, fingerprint, rule_id, category, severity, state, title, summary, remediation_hint, evidence_json, first_seen_ms, last_seen_ms, occurrence_count, muted_until_ms, resolved_at_ms
             FROM alerts
             WHERE (?1 IS NULL OR state = ?1)
               AND (?2 IS NULL OR severity = ?2)
               AND (?3 IS NULL OR category = ?3)
             ORDER BY last_seen_ms DESC
             LIMIT ?4",
        )?;
        let alerts = stmt
            .query_map(
                params![st, sev, cat, limit.clamp(1, 1000) as i64],
                row_to_alert,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let counts = self.alert_counts()?;
        Ok(AlertsResponse { alerts, counts })
    }

    pub fn alert_counts(&self) -> Result<AlertCounts, StoreError> {
        let mut counts = AlertCounts::default();
        let mut stmt = self
            .read_conn()
            .prepare("SELECT state, severity, COUNT(*) FROM alerts GROUP BY state, severity")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                to_u64(r.get::<_, i64>(2)?),
            ))
        })?;
        for row in rows {
            let (st, sev, n) = row?;
            match st.as_str() {
                "open" => {
                    counts.open_count += n;
                    if sev == "critical" {
                        counts.critical_open += n;
                    } else if sev == "warning" {
                        counts.warning_open += n;
                    }
                }
                "acknowledged" => counts.ack_count += n,
                "muted" => counts.muted_count += n,
                "resolved" => counts.resolved_count += n,
                _ => {}
            }
        }
        Ok(counts)
    }

    pub fn alerts_summary(&self) -> Result<AlertsSummary, StoreError> {
        let res = self.list_alerts(Some("open"), None, None, 5)?;
        Ok(AlertsSummary {
            open_count: res.counts.open_count,
            ack_count: res.counts.ack_count,
            muted_count: res.counts.muted_count,
            resolved_count: res.counts.resolved_count,
            critical_open: res.counts.critical_open,
            warning_open: res.counts.warning_open,
            top_open: res.alerts,
        })
    }

    pub fn set_alert_state(
        &mut self,
        alert_id: &str,
        new_state: &str,
        mute_minutes: Option<u64>,
        now: i64,
    ) -> Result<AlertItem, StoreError> {
        if !matches!(new_state, "open" | "acknowledged" | "muted" | "resolved") {
            return Err(StoreError::InvalidInput(
                "state must be open, acknowledged, muted, or resolved".to_string(),
            ));
        }
        if let Some(m) = mute_minutes {
            if !(1..=43_200).contains(&m) {
                return Err(StoreError::InvalidInput(
                    "mute_minutes must be between 1 and 43200".to_string(),
                ));
            }
        }
        let conn = self.write_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut item: AlertItem = tx
            .query_row(
                "SELECT alert_id, fingerprint, rule_id, category, severity, state, title, summary, remediation_hint, evidence_json, first_seen_ms, last_seen_ms, occurrence_count, muted_until_ms, resolved_at_ms FROM alerts WHERE alert_id = ?1",
                params![alert_id],
                row_to_alert,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound("Alert not found".to_string()))?;

        item.state = new_state.to_string();
        item.muted_until_ms = if new_state == "muted" {
            Some(now.saturating_add((mute_minutes.unwrap_or(60) as i64) * MIN_MS))
        } else {
            None
        };
        item.resolved_at_ms = if new_state == "resolved" {
            Some(now)
        } else {
            None
        };
        tx.execute(
            "UPDATE alerts SET state = ?1, muted_until_ms = ?2, resolved_at_ms = ?3 WHERE alert_id = ?4",
            params![item.state, item.muted_until_ms, item.resolved_at_ms, item.alert_id],
        )?;
        tx.commit()?;
        Ok(item)
    }

    // --- Policies & Settings (diff-only writes) ---

    pub fn list_policies(&self) -> Result<Vec<PolicyRule>, StoreError> {
        let mut stmt = self.read_conn().prepare(
            "SELECT rule_id, label, category, enabled, warn_threshold, crit_threshold, unit, action_mode, cooldown_sec, sustain_sec, updated_at_ms
             FROM policies ORDER BY rule_id ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_policy)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn update_policies(
        &mut self,
        patches: &[PolicyPatch],
        now: i64,
    ) -> Result<usize, StoreError> {
        let current: HashMap<String, PolicyRule> = self
            .list_policies()?
            .into_iter()
            .map(|p| (p.rule_id.clone(), p))
            .collect();
        let mut to_write = Vec::new();
        for patch in patches {
            let Some(orig) = current.get(&patch.rule_id) else {
                return Err(StoreError::InvalidInput(format!(
                    "Unknown policy rule: {}",
                    patch.rule_id
                )));
            };
            let mut next = orig.clone();
            if let Some(en) = patch.enabled {
                next.enabled = en;
            }
            if let Some(w) = patch.warn_threshold {
                if !w.is_finite() || w < 0.0 {
                    return Err(StoreError::InvalidInput(
                        "warn_threshold must be a non-negative finite number".to_string(),
                    ));
                }
                next.warn_threshold = w;
            }
            if let Some(c) = patch.crit_threshold {
                if !c.is_finite() || c < 0.0 {
                    return Err(StoreError::InvalidInput(
                        "crit_threshold must be a non-negative finite number".to_string(),
                    ));
                }
                next.crit_threshold = c;
            }
            if let Some(ref am) = patch.action_mode {
                if !VALID_ACTION_MODES.contains(&am.as_str()) {
                    return Err(StoreError::InvalidInput(
                        "action_mode must be observe, notify, renice, pause, or graceful_stop"
                            .to_string(),
                    ));
                }
                next.action_mode = am.clone();
            }
            if let Some(cd) = patch.cooldown_sec {
                if cd > 604_800 {
                    return Err(StoreError::InvalidInput(
                        "cooldown_sec must not exceed 604800".to_string(),
                    ));
                }
                next.cooldown_sec = cd;
            }
            if let Some(ss) = patch.sustain_sec {
                if ss > 3600 {
                    return Err(StoreError::InvalidInput(
                        "sustain_sec must not exceed 3600".to_string(),
                    ));
                }
                next.sustain_sec = ss;
            }
            if next.rule_id == "disk_free_pct" {
                if next.crit_threshold > next.warn_threshold {
                    return Err(StoreError::InvalidInput(
                        "For disk_free_pct, crit_threshold must be <= warn_threshold".to_string(),
                    ));
                }
            } else if next.crit_threshold < next.warn_threshold {
                return Err(StoreError::InvalidInput(format!(
                    "For {}, crit_threshold must be >= warn_threshold",
                    next.rule_id
                )));
            }
            if &next != orig {
                next.updated_at_ms = now;
                to_write.push(next);
            }
        }
        if to_write.is_empty() {
            return Ok(0);
        }
        let count = to_write.len();
        let conn = self.write_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for p in &to_write {
            tx.execute(
                "UPDATE policies SET enabled = ?1, warn_threshold = ?2, crit_threshold = ?3, action_mode = ?4, cooldown_sec = ?5, sustain_sec = ?6, updated_at_ms = ?7 WHERE rule_id = ?8",
                params![
                    i64::from(p.enabled),
                    p.warn_threshold,
                    p.crit_threshold,
                    p.action_mode,
                    to_i64(p.cooldown_sec),
                    to_i64(p.sustain_sec),
                    p.updated_at_ms,
                    p.rule_id,
                ],
            )?;
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn update_settings(
        &mut self,
        patch: &SettingsPatch,
        now: i64,
    ) -> Result<(Settings, Vec<String>), StoreError> {
        let next = apply_settings_patch(&self.settings, patch).map_err(StoreError::InvalidInput)?;
        let old_val = serde_json::to_value(&self.settings).unwrap_or(Value::Null);
        let new_val = serde_json::to_value(&next).unwrap_or(Value::Null);
        let mut changed = Vec::new();
        if let (Some(om), Some(nm)) = (old_val.as_object(), new_val.as_object()) {
            let mut diffs = Vec::new();
            for (k, nv) in nm {
                if om.get(k) != Some(nv) {
                    changed.push(k.clone());
                    diffs.push((k.clone(), canonical_json_string(nv)));
                }
            }
            if !diffs.is_empty() {
                let conn = self.write_conn()?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                for (k, vj) in diffs {
                    tx.execute(
                        "INSERT OR REPLACE INTO settings (setting_key, setting_json, updated_at_ms) VALUES (?1, ?2, ?3)",
                        params![k, vj, now],
                    )?;
                }
                tx.commit()?;
            }
        }
        self.settings = next.clone();
        if !self.memory_only {
            self.throttled = self.physical_bytes_today >= self.settings.daily_write_budget_bytes
                || self.critical_warning_active;
        }
        Ok((next, changed))
    }

    // --- Quarantine ---

    pub fn insert_quarantine_item(&mut self, item: &QuarantineItem) -> Result<(), StoreError> {
        self.write_conn()?.execute(
            "INSERT INTO quarantine_items (item_id, item_kind, original_path, archive_path, original_bytes, archive_bytes, sha256_hex, compressed, status, created_at_ms, updated_at_ms, reason)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                item.item_id,
                item.item_kind,
                item.original_path,
                item.archive_path,
                to_i64(item.original_bytes),
                to_i64(item.archive_bytes),
                item.sha256_hex,
                i64::from(item.compressed),
                item.status,
                item.created_at_ms,
                item.updated_at_ms,
                item.reason,
            ],
        )?;
        Ok(())
    }

    pub fn list_quarantine_items(&self) -> Result<Vec<QuarantineItem>, StoreError> {
        let mut stmt = self.read_conn().prepare(
            "SELECT item_id, item_kind, original_path, archive_path, original_bytes, archive_bytes, sha256_hex, compressed, status, created_at_ms, updated_at_ms, reason
             FROM quarantine_items ORDER BY created_at_ms DESC LIMIT 500",
        )?;
        let rows = stmt
            .query_map([], row_to_quarantine)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_quarantine_item(&self, item_id: &str) -> Result<Option<QuarantineItem>, StoreError> {
        let row = self
            .read_conn()
            .query_row(
                "SELECT item_id, item_kind, original_path, archive_path, original_bytes, archive_bytes, sha256_hex, compressed, status, created_at_ms, updated_at_ms, reason
                 FROM quarantine_items WHERE item_id = ?1",
                params![item_id],
                row_to_quarantine,
            )
            .optional()?;
        Ok(row)
    }

    pub fn delete_quarantine_item(&mut self, item_id: &str) -> Result<bool, StoreError> {
        let n = self.write_conn()?.execute(
            "DELETE FROM quarantine_items WHERE item_id = ?1",
            params![item_id],
        )?;
        Ok(n > 0)
    }

    pub fn update_quarantine_status(
        &mut self,
        item_id: &str,
        status: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        self.write_conn()?.execute(
            "UPDATE quarantine_items SET status = ?1, updated_at_ms = ?2 WHERE item_id = ?3",
            params![status, now, item_id],
        )?;
        Ok(())
    }

    // --- Audit hash chain ---

    pub fn append_audit(
        &mut self,
        actor: &str,
        action: &str,
        target: &str,
        outcome: &str,
        detail: &Value,
        now: i64,
    ) -> Result<AuditEntry, StoreError> {
        let actor_s = sanitize_audit_field(actor);
        let action_s = sanitize_audit_field(action);
        let target_s = sanitize_audit_field(target);
        let outcome_s = sanitize_audit_field(outcome);
        let detail_json = canonical_json_string(detail);

        let conn = self.write_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let last: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (seq, prev_hash) = match last {
            Some((s, h)) => (s + 1, h),
            None => (1, GENESIS_HASH.to_string()),
        };
        let entry_hash = canonical_audit_hash(
            seq,
            now,
            &actor_s,
            &action_s,
            &target_s,
            &outcome_s,
            &detail_json,
            &prev_hash,
        );
        tx.execute(
            "INSERT INTO audit_log (seq, created_at_ms, actor, action, target, outcome, detail_json, prev_hash, entry_hash)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                seq,
                now,
                actor_s,
                action_s,
                target_s,
                outcome_s,
                detail_json,
                prev_hash,
                entry_hash,
            ],
        )?;
        tx.commit()?;
        Ok(AuditEntry {
            seq,
            created_at_ms: now,
            actor: actor_s,
            action: action_s,
            target: target_s,
            outcome: outcome_s,
            detail_json,
            prev_hash,
            entry_hash,
        })
    }

    pub fn list_audit(&self, limit: usize, offset: usize) -> Result<AuditListResponse, StoreError> {
        let total: i64 = self
            .read_conn()
            .query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?;
        let mut stmt = self.read_conn().prepare(
            "SELECT seq, created_at_ms, actor, action, target, outcome, detail_json, prev_hash, entry_hash
             FROM audit_log ORDER BY seq DESC LIMIT ?1 OFFSET ?2",
        )?;
        let entries = stmt
            .query_map(
                params![limit.clamp(1, 1000) as i64, offset as i64],
                row_to_audit,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(AuditListResponse {
            entries,
            total_entries: to_u64(total),
        })
    }

    /// Verify every `audit_log` row in ascending `seq` order.
    pub fn verify_audit_chain(&self) -> Result<AuditVerifyResponse, StoreError> {
        let mut stmt = self.read_conn().prepare(
            "SELECT seq, created_at_ms, actor, action, target, outcome, detail_json, prev_hash, entry_hash
             FROM audit_log ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], row_to_audit)?;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut checked = 0u64;

        for (expected_seq, row) in (1i64..).zip(rows) {
            let e = row?;
            if e.seq != expected_seq {
                return Ok(AuditVerifyResponse {
                    valid: false,
                    checked_entries: checked,
                    head_hash: expected_prev,
                    broken_seq: Some(e.seq),
                    reason: Some(format!(
                        "Expected sequence {expected_seq}, found {}.",
                        e.seq
                    )),
                });
            }
            if has_audit_newline(&e.actor)
                || has_audit_newline(&e.action)
                || has_audit_newline(&e.target)
                || has_audit_newline(&e.outcome)
            {
                return Ok(AuditVerifyResponse {
                    valid: false,
                    checked_entries: checked,
                    head_hash: expected_prev,
                    broken_seq: Some(e.seq),
                    reason: Some(format!(
                        "Forbidden newline character in audit field at sequence {}.",
                        e.seq
                    )),
                });
            }
            if e.prev_hash != expected_prev {
                return Ok(AuditVerifyResponse {
                    valid: false,
                    checked_entries: checked,
                    head_hash: expected_prev,
                    broken_seq: Some(e.seq),
                    reason: Some(format!("prev_hash mismatch at sequence {}.", e.seq)),
                });
            }
            let recomputed = canonical_audit_hash(
                e.seq,
                e.created_at_ms,
                &e.actor,
                &e.action,
                &e.target,
                &e.outcome,
                &e.detail_json,
                &e.prev_hash,
            );
            if e.entry_hash != recomputed {
                return Ok(AuditVerifyResponse {
                    valid: false,
                    checked_entries: checked,
                    head_hash: expected_prev,
                    broken_seq: Some(e.seq),
                    reason: Some(format!("entry_hash mismatch at sequence {}.", e.seq)),
                });
            }
            checked += 1;
            expected_prev = e.entry_hash;
        }
        Ok(AuditVerifyResponse {
            valid: true,
            checked_entries: checked,
            head_hash: expected_prev,
            broken_seq: None,
            reason: None,
        })
    }

    /// Record a compact scan summary row in `scan_runs`.
    pub fn record_scan_run(&mut self, report: &AntigravityReport) -> Result<(), StoreError> {
        let summary = summarize_report(report, false);
        let summary_json = serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_string());
        self.write_conn()?.execute(
            "INSERT OR REPLACE INTO scan_runs (scan_id, started_at_ms, finished_at_ms, duration_ms, summary_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                report.scan_id,
                report.started_at_ms,
                report.finished_at_ms,
                to_i64(report.duration_ms),
                summary_json,
            ],
        )?;
        Ok(())
    }

    pub fn set_last_benchmark(&mut self, report: StorageBenchmarkReport) {
        self.last_benchmark = Some(report);
    }

    /// Collect storage PRAGMAs, file sizes, tier row counts, and self-write budget.
    pub fn storage_stats(&self, now: i64) -> Result<StorageStatsResponse, StoreError> {
        // Query writer pragmas when available so writer-specific settings (synchronous,
        // wal_autocheckpoint, journal_size_limit) are reported accurately.
        let pconn = self.writer.as_ref().unwrap_or_else(|| self.read_conn());
        let rconn = self.read_conn();
        let sqlite_version: String =
            rconn.query_row("SELECT sqlite_version()", [], |r| r.get(0))?;
        let schema_version: i64 = rconn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let page_size: i64 = pconn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let journal_mode: String = pconn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        let synchronous: i64 = pconn.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
        let temp_store: i64 = pconn.query_row("PRAGMA temp_store", [], |r| r.get(0))?;
        let wal_autocheckpoint: i64 =
            pconn.query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0))?;
        let journal_size_limit: i64 =
            pconn.query_row("PRAGMA journal_size_limit", [], |r| r.get(0))?;
        let auto_vacuum: i64 = pconn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
        let page_count = to_u64(rconn.query_row("PRAGMA page_count", [], |r| r.get(0))?);
        let freelist_count = to_u64(rconn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?);

        let count_sql = |sql: &str| -> Result<u64, StoreError> {
            let n: i64 = rconn.query_row(sql, [], |r| r.get(0))?;
            Ok(to_u64(n))
        };
        let (db_bytes, wal_bytes, shm_bytes) = file_sizes(self.db_path.as_deref());
        Ok(StorageStatsResponse {
            edition: EDITION.to_string(),
            sqlite_version,
            schema_version,
            db_path: self.db_path.as_ref().map_or_else(
                || ":memory:".to_string(),
                |p| p.to_string_lossy().into_owned(),
            ),
            memory_only: self.memory_only,
            pragmas: StoragePragmas {
                page_size,
                journal_mode,
                synchronous,
                temp_store,
                wal_autocheckpoint,
                journal_size_limit,
                auto_vacuum,
            },
            sizes: StorageSizes {
                db_bytes,
                wal_bytes,
                shm_bytes,
                page_count,
                freelist_count,
                freelist_bytes: freelist_count.saturating_mul(to_u64(page_size)),
            },
            tiers: StorageTiers {
                ring_len: self.ring.len(),
                ring_capacity: self.ring_capacity,
                pending_1m: self.pending_1m.len(),
                rollups_1m_count: count_sql("SELECT COUNT(*) FROM rollups_1m")?,
                rollups_1h_count: count_sql("SELECT COUNT(*) FROM rollups_1h")?,
                rollups_1d_count: count_sql("SELECT COUNT(*) FROM rollups_1d")?,
                smart_snapshots_count: count_sql("SELECT COUNT(*) FROM smart_snapshots")?,
                process_writes_daily_count: count_sql("SELECT COUNT(*) FROM process_writes_daily")?,
                alerts_count: count_sql("SELECT COUNT(*) FROM alerts")?,
                policies_count: count_sql("SELECT COUNT(*) FROM policies")?,
                quarantine_count: count_sql("SELECT COUNT(*) FROM quarantine_items")?,
                audit_count: count_sql("SELECT COUNT(*) FROM audit_log")?,
                scan_runs_count: count_sql("SELECT COUNT(*) FROM scan_runs")?,
            },
            self_budget: self.self_budget(now),
            last_flush_ms: self.last_flush_ms,
            last_benchmark: self.last_benchmark.clone(),
        })
    }
}

fn apply_writer_pragmas(conn: &Connection, memory_only: bool) -> Result<(), StoreError> {
    conn.execute_batch(
        "PRAGMA page_size = 4096;
         PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA temp_store = MEMORY;
         PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;
         PRAGMA cache_size = -4096;",
    )?;
    if !memory_only {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA wal_autocheckpoint = 256;
             PRAGMA journal_size_limit = 4194304;",
        )?;
    }
    Ok(())
}

fn prune_retention_in_tx(
    tx: &rusqlite::Transaction<'_>,
    retention_1m_days: u64,
    retention_1h_days: u64,
    retention_1d_days: u64,
    now: i64,
) -> Result<usize, StoreError> {
    let c1m = now.saturating_sub((retention_1m_days as i64).saturating_mul(DAY_MS));
    let c1h = now.saturating_sub((retention_1h_days as i64).saturating_mul(DAY_MS));
    let c1d = now.saturating_sub((retention_1d_days as i64).saturating_mul(DAY_MS));
    let mut deleted = 0usize;
    deleted += tx.execute(
        "DELETE FROM rollups_1m WHERE bucket_ts_ms < ?1",
        params![c1m],
    )?;
    deleted += tx.execute(
        "DELETE FROM rollups_1h WHERE bucket_ts_ms < ?1",
        params![c1h],
    )?;
    deleted += tx.execute(
        "DELETE FROM rollups_1d WHERE bucket_ts_ms < ?1",
        params![c1d],
    )?;
    deleted += tx.execute(
        "DELETE FROM smart_snapshots WHERE captured_at_ms < ?1",
        params![c1d],
    )?;
    Ok(deleted)
}

fn init_schema(conn: &mut Connection) -> Result<(), StoreError> {
    let user_version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if user_version >= 1 {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let uv: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if uv >= 1 {
        return Ok(());
    }
    tx.execute_batch(SCHEMA_SQL)?;
    let now = now_ms();
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (schema_version, applied_at_ms, applied_by, description)
         VALUES (1, ?1, 'agy-guard-rs', 'Initial canonical schema v1')",
        params![now],
    )?;
    for p in default_policy_rules(now) {
        tx.execute(
            "INSERT OR IGNORE INTO policies (rule_id, label, category, enabled, warn_threshold, crit_threshold, unit, action_mode, cooldown_sec, sustain_sec, updated_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                p.rule_id,
                p.label,
                p.category,
                i64::from(p.enabled),
                p.warn_threshold,
                p.crit_threshold,
                p.unit,
                p.action_mode,
                to_i64(p.cooldown_sec),
                to_i64(p.sustain_sec),
                p.updated_at_ms,
            ],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn upsert_rollups(
    tx: &rusqlite::Transaction<'_>,
    tier: RollupTier,
    pending: &BTreeMap<i64, RollupAcc>,
) -> Result<(), StoreError> {
    for (&bk, acc) in pending {
        let existing: Option<HistoryPoint> = tx
            .query_row(tier.select_one_sql(), params![bk], row_to_history)
            .optional()?;
        let pt = match existing {
            Some(ex) => {
                let mut merged = RollupAcc::from_point(bk, &ex);
                merged.merge_point(&acc.to_point());
                merged.to_point()
            }
            None => acc.to_point(),
        };
        tx.execute(
            tier.upsert_sql(),
            params![
                pt.ts_ms,
                to_i64(pt.sample_count),
                pt.cpu_avg_pct,
                pt.cpu_max_pct,
                pt.load_1m_avg,
                to_i64(pt.mem_used_avg_bytes),
                to_i64(pt.mem_used_max_bytes),
                i64::from(pt.mem_pressure_max),
                to_i64(pt.swap_used_max_bytes),
                to_i64(pt.swapout_delta_bytes),
                to_i64(pt.disk_read_delta_bytes),
                to_i64(pt.disk_write_delta_bytes),
                pt.disk_write_max_bps,
                pt.disk_read_max_bps,
                to_i64(pt.agy_write_delta_bytes),
                to_i64(pt.agy_footprint_max_bytes),
                pt.agy_cpu_avg_pct,
                pt.nvme_temp_max_c,
                pt.battery_watts_avg,
                to_i64(pt.net_rx_delta_bytes),
                to_i64(pt.net_tx_delta_bytes),
                to_i64(pt.open_fds_max),
                pt.health_score_min,
            ],
        )?;
    }
    Ok(())
}
