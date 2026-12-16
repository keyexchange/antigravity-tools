//! Wire and persistence data models matching `contracts/CONTRACT.md` v1.2.0.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorResponse {
    pub error_code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HealthzResponse {
    pub status: String,
    pub version: String,
    pub edition: String,
    pub uptime_sec: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthStatus {
    pub authenticated: bool,
    pub role: Option<String>,
    pub auth_mode: String,
    pub tls_enabled: bool,
    pub expires_at_ms: Option<i64>,
    pub csrf_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Snapshot {
    pub schema_version: String,
    pub edition: String,
    pub version: String,
    pub captured_at_ms: i64,
    pub sample_seq: u64,
    pub host: HostInfo,
    pub health: HealthInfo,
    pub cpu: CpuInfo,
    pub memory: MemoryInfo,
    pub ssd: SsdInfo,
    pub volumes: Vec<VolumeInfo>,
    pub thermal: ThermalInfo,
    pub battery: BatteryInfo,
    pub network: NetworkInfo,
    pub fds: FdInfo,
    pub processes_summary: ProcessesSummary,
    pub top_writers: Vec<ProcessItem>,
    pub top_memory: Vec<ProcessItem>,
    pub top_cpu: Vec<ProcessItem>,
    pub leak_suspects: Vec<ProcessItem>,
    pub agy_summary: AgySummary,
    pub self_budget: SelfBudget,
    pub alerts_summary: AlertsSummary,
    pub settings_summary: SettingsSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct HostInfo {
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub arch: String,
    pub cpu_brand: String,
    pub uptime_sec: u64,
    pub boot_time_ms: i64,
    pub username: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct HealthInfo {
    pub score: i32,
    pub grade: String,
    pub factors: Vec<HealthFactor>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct HealthFactor {
    pub id: String,
    pub label: String,
    pub category: String,
    pub penalty: i32,
    pub severity: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct CpuInfo {
    pub total_pct: f64,
    pub user_pct: f64,
    pub system_pct: f64,
    pub idle_pct: f64,
    pub nice_pct: f64,
    pub logical_cores: u32,
    pub perf_cores: u32,
    pub eff_cores: u32,
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
    pub cores: Vec<CpuCoreInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct CpuCoreInfo {
    pub core_index: u32,
    pub cluster: String,
    pub total_pct: f64,
    pub user_pct: f64,
    pub system_pct: f64,
    pub idle_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SwapFileInfo {
    pub name: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct MemoryInfo {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub free_bytes: u64,
    pub active_bytes: u64,
    pub inactive_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub compressor_stored_bytes: u64,
    pub compressor_ratio: Option<f64>,
    pub purgeable_bytes: u64,
    pub file_backed_bytes: u64,
    pub anonymous_bytes: u64,
    pub used_pct: f64,
    pub pressure_level: u32,
    pub pressure_label: String,
    pub pressure_free_pct: Option<f64>,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_free_bytes: u64,
    pub swap_encrypted: Option<bool>,
    pub swapfile_count: u32,
    pub swapfiles: Vec<SwapFileInfo>,
    pub combined_used_bytes: u64,
    pub combined_ratio_pct: f64,
    pub swapins_total_bytes: u64,
    pub swapouts_total_bytes: u64,
    pub swapout_bps: f64,
    pub swapin_bps: f64,
    pub pageins_total: u64,
    pub pageouts_total: u64,
    pub compressions_total: u64,
    pub decompressions_total: u64,
    pub page_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct SsdInfo {
    pub available: bool,
    pub source_kind: String,
    pub unavailable_reason: Option<String>,
    pub device_id: String,
    pub model_name: String,
    pub firmware_rev: String,
    pub serial_masked: String,
    pub capacity_bytes: u64,
    pub block_size_bytes: u64,
    pub trim_supported: Option<bool>,
    pub smart_status: String,
    pub nand_info: NandInfo,
    pub smart: NvmeSmart,
    pub io: SsdIoInfo,
    pub endurance: EnduranceInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct NandInfo {
    pub vendor: Option<String>,
    pub cell_type: Option<String>,
    pub bits_per_cell: Option<u32>,
    pub page_size_bytes: Option<u64>,
    pub chip_id: Option<String>,
    pub encryption: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct NvmeSmart {
    pub critical_warning: u8,
    pub warning_flags: Vec<String>,
    pub temperature_c: Option<f64>,
    pub available_spare_pct: Option<u8>,
    pub spare_threshold_pct: Option<u8>,
    pub percentage_used: Option<u8>,
    pub data_units_read: Option<u64>,
    pub data_units_written: Option<u64>,
    pub bytes_read_total: Option<u64>,
    pub bytes_written_total: Option<u64>,
    pub host_read_cmds: Option<u64>,
    pub host_write_cmds: Option<u64>,
    pub controller_busy_min: Option<u64>,
    pub power_cycles: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
    pub media_errors: Option<u64>,
    pub error_log_entries: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct SsdIoInfo {
    pub boot_read_bytes: u64,
    pub boot_write_bytes: u64,
    pub boot_read_ops: u64,
    pub boot_write_ops: u64,
    pub read_bps: f64,
    pub write_bps: f64,
    pub read_iops: f64,
    pub write_iops: f64,
    pub write_to_read_ratio: Option<f64>,
    pub read_errors: u64,
    pub write_errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct EnduranceInfo {
    pub rated_tbw: u64,
    pub rated_tbw_source: String,
    pub tbw_written: Option<f64>,
    pub tbw_used_pct: Option<f64>,
    pub controller_used_pct: Option<u8>,
    pub lifetime_gb_per_poh: Option<f64>,
    pub lifetime_gb_per_day: Option<f64>,
    pub boot_gb_per_day: Option<f64>,
    pub rolling_gb_per_day: Option<f64>,
    pub dwpd_lifetime: Option<f64>,
    pub dwpd_boot: Option<f64>,
    pub est_days_remaining_nominal: Option<f64>,
    pub est_days_remaining_controller: Option<f64>,
    pub free_space_waf_risk: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct VolumeInfo {
    pub mount_point: String,
    pub device: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub used_pct: f64,
    pub free_pct: f64,
    pub is_primary_data: bool,
    pub waf_risk: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ThermalZone {
    pub name: String,
    pub temp_c: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ThermalInfo {
    pub state: String,
    pub nvme_temp_c: Option<f64>,
    pub battery_temp_c: Option<f64>,
    pub zones: Vec<ThermalZone>,
    pub warning_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct BatteryInfo {
    pub present: bool,
    pub charge_pct: Option<f64>,
    pub is_charging: bool,
    pub external_connected: bool,
    pub cycle_count: Option<u32>,
    pub health_pct: Option<f64>,
    pub voltage_mv: Option<u32>,
    pub amperage_ma: Option<i64>,
    pub power_watts: Option<f64>,
    pub temperature_c: Option<f64>,
    pub time_remaining_min: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct NetworkInfo {
    pub rx_total_bytes: u64,
    pub tx_total_bytes: u64,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct FdInfo {
    pub open_fds: u64,
    pub max_fds: u64,
    pub max_fds_per_proc: u64,
    pub used_pct: f64,
    pub proc_count: u64,
    pub max_procs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct CategorySummary {
    pub category: String,
    pub label: String,
    pub proc_count: u32,
    pub cpu_pct: f64,
    pub footprint_bytes: u64,
    pub phys_written_bytes: u64,
    pub logical_written_bytes: u64,
    pub write_bps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ProcessGroup {
    pub app_group: String,
    pub category: String,
    pub proc_count: u32,
    pub cpu_pct: f64,
    pub footprint_bytes: u64,
    pub phys_written_bytes: u64,
    pub logical_written_bytes: u64,
    pub write_bps: f64,
    pub pids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ProcessesSummary {
    pub total_processes: u32,
    pub agy_process_count: u32,
    pub agy_cpu_pct: f64,
    pub agy_footprint_bytes: u64,
    pub agy_phys_written_bytes: u64,
    pub agy_logical_written_bytes: u64,
    pub agy_write_bps: f64,
    pub orphan_agy_count: u32,
    pub duplicate_ls_count: u32,
    pub leak_suspect_count: u32,
    pub indexing_loop_suspect_count: u32,
    pub by_category: Vec<CategorySummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ProcessItem {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub user: String,
    pub name: String,
    pub app_group: String,
    pub category: String,
    pub exe_path: String,
    pub cmdline_redacted: String,
    pub state: String,
    pub elapsed_sec: u64,
    pub start_time_ms: i64,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub rss_bytes: u64,
    pub vsz_bytes: u64,
    pub footprint_bytes: u64,
    pub peak_footprint_bytes: u64,
    pub phys_read_bytes: u64,
    pub phys_written_bytes: u64,
    pub logical_written_bytes: u64,
    pub read_bps: f64,
    pub write_bps: f64,
    pub logical_write_bps: f64,
    pub write_amp_ratio: Option<f64>,
    pub write_to_read_ratio: Option<f64>,
    pub pageins: u64,
    pub interrupt_wakeups: u64,
    pub idle_wakeups: u64,
    pub open_fds: Option<u32>,
    pub leak_slope_mib_per_min: Option<f64>,
    pub is_orphan: bool,
    pub is_stale_binary: bool,
    pub is_indexing_suspect: bool,
    pub is_leak_suspect: bool,
    pub is_protected: bool,
    pub protected_reason: Option<String>,
    pub io_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct AgySummary {
    pub last_scan_ms: Option<i64>,
    pub scan_in_progress: bool,
    pub total_profile_bytes: u64,
    pub task_log_count: u64,
    pub task_log_bytes: u64,
    pub oversized_log_count: u64,
    pub critical_log_count: u64,
    pub hot_log_count: u64,
    pub truncation_events: u64,
    pub sqlite_db_count: u64,
    pub sqlite_total_bytes: u64,
    pub sqlite_wal_bytes: u64,
    pub sqlite_freelist_bytes: u64,
    pub sqlite_32k_count: u64,
    pub max_wal_ratio: f64,
    pub live_daemon_count: u64,
    pub stale_daemon_count: u64,
    pub vulnerable_live_daemon_count: u64,
    pub vulnerable_install_count: u64,
    pub unannotated_backlog: u64,
    pub duplicate_bytes_est: u64,
    pub idle_churn_detected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct SelfBudget {
    pub memory_only: bool,
    pub day_utc: String,
    pub budget_bytes: u64,
    pub physical_bytes_today: u64,
    pub logical_bytes_today: u64,
    pub proc_phys_written_bytes: u64,
    pub proc_logical_written_bytes: u64,
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub flush_count_today: u64,
    pub used_pct: f64,
    pub throttled: bool,
    pub flush_interval_sec: u64,
    pub pending_rollups: usize,
    pub ring_len: usize,
    pub ring_capacity: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AlertCounts {
    pub open_count: u64,
    pub ack_count: u64,
    pub muted_count: u64,
    pub resolved_count: u64,
    pub critical_open: u64,
    pub warning_open: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AlertsSummary {
    pub open_count: u64,
    pub ack_count: u64,
    pub muted_count: u64,
    pub resolved_count: u64,
    pub critical_open: u64,
    pub warning_open: u64,
    pub top_open: Vec<AlertItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AlertItem {
    pub alert_id: String,
    pub fingerprint: String,
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub state: String,
    pub title: String,
    pub summary: String,
    pub remediation_hint: String,
    pub evidence_json: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub occurrence_count: u64,
    pub muted_until_ms: Option<i64>,
    pub resolved_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SettingsSummary {
    pub guard_mode: String,
    pub meeting_guard: bool,
    pub sample_interval_sec: u64,
    pub flush_interval_sec: u64,
    pub rated_tbw: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Settings {
    pub rated_tbw: u64,
    pub sample_interval_sec: u64,
    pub flush_interval_sec: u64,
    pub daily_write_budget_bytes: u64,
    pub guard_mode: String,
    pub meeting_guard: bool,
    pub gemini_roots: Vec<String>,
    pub workspace_roots: Vec<String>,
    pub quota_cache_path: Option<String>,
    pub protected_names: Vec<String>,
    pub retention_1m_days: u64,
    pub retention_1h_days: u64,
    pub retention_1d_days: u64,
    pub quarantine_dir: String,
}

impl Settings {
    pub fn summary(&self) -> SettingsSummary {
        SettingsSummary {
            guard_mode: self.guard_mode.clone(),
            meeting_guard: self.meeting_guard,
            sample_interval_sec: self.sample_interval_sec,
            flush_interval_sec: self.flush_interval_sec,
            rated_tbw: self.rated_tbw,
        }
    }
}

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::deserialize(deserializer)?))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SettingsPatch {
    pub rated_tbw: Option<u64>,
    pub sample_interval_sec: Option<u64>,
    pub flush_interval_sec: Option<u64>,
    pub daily_write_budget_bytes: Option<u64>,
    pub guard_mode: Option<String>,
    pub meeting_guard: Option<bool>,
    pub gemini_roots: Option<Vec<String>>,
    pub workspace_roots: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub quota_cache_path: Option<Option<String>>,
    pub protected_names: Option<Vec<String>>,
    pub retention_1m_days: Option<u64>,
    pub retention_1h_days: Option<u64>,
    pub retention_1d_days: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct PolicyRule {
    pub rule_id: String,
    pub label: String,
    pub category: String,
    pub enabled: bool,
    pub warn_threshold: f64,
    pub crit_threshold: f64,
    pub unit: String,
    pub action_mode: String,
    pub cooldown_sec: u64,
    pub sustain_sec: u64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyPatch {
    pub rule_id: String,
    pub enabled: Option<bool>,
    pub warn_threshold: Option<f64>,
    pub crit_threshold: Option<f64>,
    pub action_mode: Option<String>,
    pub cooldown_sec: Option<u64>,
    pub sustain_sec: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct HistoryPoint {
    pub ts_ms: i64,
    pub sample_count: u64,
    pub cpu_avg_pct: f64,
    pub cpu_max_pct: f64,
    pub load_1m_avg: f64,
    pub mem_used_avg_bytes: u64,
    pub mem_used_max_bytes: u64,
    pub mem_pressure_max: u32,
    pub swap_used_max_bytes: u64,
    pub swapout_delta_bytes: u64,
    pub disk_read_delta_bytes: u64,
    pub disk_write_delta_bytes: u64,
    pub disk_write_max_bps: f64,
    pub disk_read_max_bps: f64,
    pub agy_write_delta_bytes: u64,
    pub agy_footprint_max_bytes: u64,
    pub agy_cpu_avg_pct: f64,
    pub nvme_temp_max_c: Option<f64>,
    pub battery_watts_avg: Option<f64>,
    pub net_rx_delta_bytes: u64,
    pub net_tx_delta_bytes: u64,
    pub open_fds_max: u64,
    pub health_score_min: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct SmartSnapshot {
    pub device_id: String,
    pub captured_at_ms: i64,
    pub model_name: String,
    pub firmware_rev: String,
    pub serial_masked: String,
    pub capacity_bytes: u64,
    pub critical_warning: u8,
    pub temperature_c: Option<f64>,
    pub available_spare_pct: Option<u8>,
    pub spare_threshold_pct: Option<u8>,
    pub percentage_used: Option<u8>,
    pub bytes_read_total: Option<u64>,
    pub bytes_written_total: Option<u64>,
    pub host_read_cmds: Option<u64>,
    pub host_write_cmds: Option<u64>,
    pub power_cycles: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
    pub media_errors: Option<u64>,
    pub error_log_entries: Option<u64>,
    pub source_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct DailyWriter {
    pub day_utc: String,
    pub app_group: String,
    pub category: String,
    pub phys_written_bytes: u64,
    pub logical_written_bytes: u64,
    pub phys_read_bytes: u64,
    pub peak_footprint_bytes: u64,
    pub peak_cpu_pct: f64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: i64,
    pub created_at_ms: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditVerifyResponse {
    pub valid: bool,
    pub checked_entries: u64,
    pub head_hash: String,
    pub broken_seq: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct QuarantineItem {
    pub item_id: String,
    pub item_kind: String,
    pub original_path: String,
    pub archive_path: String,
    pub original_bytes: u64,
    pub archive_bytes: u64,
    pub sha256_hex: String,
    pub compressed: bool,
    pub status: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdvisoryCatalog {
    pub schema_version: String,
    pub updated_utc: String,
    pub advisories: Vec<Advisory>,
    pub nominal_tbw_presets: Vec<TbwPreset>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Advisory {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub category: String,
    pub summary: String,
    pub components: Vec<AdvisoryComponent>,
    pub remediation: String,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdvisoryComponent {
    pub component: String,
    pub display_name: String,
    pub fixed_version: Option<String>,
    pub affected_max_inclusive: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TbwPreset {
    pub label: String,
    pub capacity_gb: u64,
    pub rated_tbw: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct AntigravityReport {
    pub scan_id: String,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
    pub duration_ms: u64,
    pub roots_scanned: Vec<String>,
    pub versions: Vec<ComponentVersion>,
    pub advisories: Vec<Advisory>,
    pub daemons: Vec<DaemonInfo>,
    pub task_logs: TaskLogReport,
    pub sqlite_audit: SqliteAuditReport,
    pub profiles: Vec<ProfileInfo>,
    pub duplicates: DuplicateReport,
    pub idle_churn: IdleChurnInfo,
    pub quota_watch: QuotaWatchInfo,
    pub crash_logs: Vec<CrashLogItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ComponentVersion {
    pub component: String,
    pub display_name: String,
    pub installed: bool,
    pub version: Option<String>,
    pub path: Option<String>,
    pub fixed_version: Option<String>,
    pub status: String,
    pub installed_at_ms: Option<i64>,
    pub binary_mtime_ms: Option<i64>,
    pub binary_inode: Option<u64>,
    pub advisory_ids: Vec<String>,
}

/// Daemon descriptor info. Intentionally has NO `csrfToken` field so secret
/// tokens from `daemon/hub_*.json` can never be stored, logged, or serialized.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct DaemonInfo {
    pub descriptor_path: String,
    pub profile: String,
    pub pid: u32,
    pub http_port: Option<u16>,
    pub https_port: Option<u16>,
    pub ls_version: Option<String>,
    pub alive: bool,
    pub status: String,
    pub disk_version: Option<String>,
    pub started_before_update: bool,
    pub elapsed_sec: u64,
    pub footprint_bytes: u64,
    pub phys_written_bytes: u64,
    pub logical_written_bytes: u64,
    pub write_bps: f64,
    pub cpu_pct: f64,
    pub is_orphan: bool,
    pub mtime_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct TaskLogReport {
    pub total_count: u64,
    pub total_bytes: u64,
    pub oversized_count: u64,
    pub critical_count: u64,
    pub hot_count: u64,
    pub truncation_events: u64,
    pub items: Vec<TaskLogItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct TaskLogItem {
    pub path: String,
    pub profile: String,
    pub conversation_id: String,
    pub filename: String,
    pub size_bytes: u64,
    pub mtime_ms: i64,
    pub inode: u64,
    pub severity: String,
    pub is_hot: bool,
    pub is_duplicate: bool,
    pub truncation_count: u64,
    pub max_line_bytes_sampled: u64,
    pub single_line_hazard: bool,
    pub est_rewrite_gib_per_hr: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct SqliteAuditReport {
    pub total_count: u64,
    pub total_bytes: u64,
    pub total_wal_bytes: u64,
    pub total_freelist_bytes: u64,
    pub freelist_pct: f64,
    pub page_size_counts: BTreeMap<String, u64>,
    pub page_size_32k_count: u64,
    pub max_wal_ratio: f64,
    pub high_wal_count: u64,
    pub items: Vec<SqliteAuditItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct SqliteAuditItem {
    pub path: String,
    pub profile: String,
    pub filename: String,
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub shm_bytes: u64,
    pub page_size: u32,
    pub page_count: u32,
    pub freelist_count: u32,
    pub freelist_bytes: u64,
    pub freelist_pct: f64,
    pub change_counter: u32,
    pub wal_checkpoint_seq: Option<u32>,
    pub wal_salt: Option<String>,
    pub wal_to_db_ratio: f64,
    pub wal_delta_bytes: i64,
    pub mtime_ms: i64,
    pub is_summary_db: bool,
    pub is_clone_suspect: bool,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ProfileInfo {
    pub profile: String,
    pub path: String,
    pub exists: bool,
    pub total_bytes: u64,
    pub brain_bytes: u64,
    pub conversations_bytes: u64,
    pub log_bytes: u64,
    pub other_bytes: u64,
    pub brain_count: u64,
    pub annotation_count: u64,
    pub unannotated_gap: u64,
    pub db_count: u64,
    pub task_log_count: u64,
    pub size_estimated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DuplicateReport {
    pub duplicate_conversation_count: u64,
    pub duplicate_bytes_est: u64,
    pub items: Vec<DuplicateItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DuplicateItem {
    pub conversation_id: String,
    pub profiles: Vec<String>,
    pub db_bytes_each: u64,
    pub reclaimable_bytes_est: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct IdleChurnInfo {
    pub detected: bool,
    pub summary_db_mtime_ms: Option<i64>,
    pub summary_wal_bytes: u64,
    pub summary_wal_delta_bytes: i64,
    pub proto_mtime_ms: Option<i64>,
    pub proto_bytes: u64,
    pub recent_annotation_updates: u64,
    pub unannotated_backlog: u64,
    pub active_task_logs: u64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct QuotaWatchInfo {
    pub configured: bool,
    pub available: bool,
    pub source_path: Option<String>,
    pub last_updated_ms: Option<i64>,
    pub idle_drop_detected: bool,
    pub note: String,
    pub buckets: Vec<QuotaBucket>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct QuotaBucket {
    pub name: String,
    pub remaining_pct: f64,
    pub delta_pct: Option<f64>,
    pub reset_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CrashLogItem {
    pub path: String,
    pub profile: String,
    pub filename: String,
    pub size_bytes: u64,
    pub mtime_ms: i64,
    pub pid_hint: Option<u32>,
    pub pid_alive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RamdiskAdvice {
    pub platform: String,
    pub recommended: bool,
    pub available_ram_bytes: u64,
    pub suggested_size_mib: u64,
    pub reason: String,
    pub create_command: String,
    pub unmount_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct SsdDetailResponse {
    pub ssd: SsdInfo,
    pub volumes: Vec<VolumeInfo>,
    pub nominal_tbw_presets: Vec<TbwPreset>,
    pub by_category: Vec<CategorySummary>,
    pub top_writers: Vec<ProcessItem>,
    pub smart_history: Vec<SmartSnapshot>,
    pub daily_writers: Vec<DailyWriter>,
    pub ramdisk_advice: RamdiskAdvice,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ProcessListResponse {
    pub captured_at_ms: i64,
    pub total_processes: usize,
    pub returned_processes: usize,
    pub categories: Vec<CategorySummary>,
    pub groups: Vec<ProcessGroup>,
    pub processes: Vec<ProcessItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ProcessParentRef {
    pub pid: u32,
    pub name: String,
    pub app_group: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ProcessChildRef {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f64,
    pub footprint_bytes: u64,
    pub phys_written_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ProcessHistoryPoint {
    pub ts_ms: i64,
    pub cpu_pct: f64,
    pub footprint_bytes: u64,
    pub write_bps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ProcessDetailResponse {
    pub process: ProcessItem,
    pub parent_chain: Vec<ProcessParentRef>,
    pub children: Vec<ProcessChildRef>,
    pub allowed_actions: Vec<String>,
    pub history: Vec<ProcessHistoryPoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessActionResponse {
    pub ok: bool,
    pub pid: u32,
    pub action: String,
    pub dry_run: bool,
    pub outcome: String,
    pub message: String,
    pub audit_seq: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ProbeLogSample {
    pub elapsed_ms: u64,
    pub size_bytes: u64,
    pub inode: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ProbeLogReport {
    pub path: String,
    pub started_at_ms: i64,
    pub duration_ms: u64,
    pub interval_ms: u64,
    pub sample_count: usize,
    pub initial_bytes: u64,
    pub final_bytes: u64,
    pub net_delta_bytes: i64,
    pub initial_inode: u64,
    pub final_inode: u64,
    pub inode_changed: bool,
    pub truncation_count: u64,
    pub zero_drop_count: u64,
    pub agy_phys_write_delta_bytes: u64,
    pub agy_logical_write_delta_bytes: u64,
    pub empirical_waf: Option<f64>,
    pub verdict: String,
    pub summary: String,
    pub samples: Vec<ProbeLogSample>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateComponentRequest {
    pub component: String,
    #[serde(default = "default_true")]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct UpdateComponentResponse {
    pub ok: bool,
    pub component: String,
    pub display_name: String,
    pub installed: bool,
    pub installed_version: Option<String>,
    pub fixed_version: Option<String>,
    pub dry_run: bool,
    pub method: String,
    pub supported: bool,
    pub outcome: String,
    pub message: String,
    pub command_display: Option<Vec<String>>,
    pub manual_steps: Vec<String>,
    pub docs_url: Option<String>,
    pub warning: Option<String>,
    pub requires_restart_of_pids: Vec<u32>,
    pub exit_code: Option<i32>,
    pub output_excerpt: String,
    pub new_version: Option<String>,
    pub rescan_recommended: bool,
    pub audit_seq: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct IgnoreFileStatus {
    pub name: String,
    pub exists: bool,
    pub pattern_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct UnignoredDir {
    pub rel_path: String,
    pub kind: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct LargeSingleLineFile {
    pub rel_path: String,
    pub size_bytes: u64,
    pub max_line_bytes: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct WorkspaceAuditReport {
    pub path: String,
    pub scanned_at_ms: i64,
    pub exists: bool,
    pub ignore_files: Vec<IgnoreFileStatus>,
    pub has_vscode_watcher_exclude: bool,
    pub unignored_dirs: Vec<UnignoredDir>,
    pub large_single_line_files: Vec<LargeSingleLineFile>,
    pub missing_patterns: Vec<String>,
    pub risk_level: String,
    pub recommended_ignore_text: String,
    pub recommended_vscode_settings: serde_json::Value,
    pub skipped_entries: u64,
    pub capped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct WorkspaceApplyResponse {
    pub ok: bool,
    pub path: String,
    pub target: String,
    pub target_file: String,
    pub dry_run: bool,
    pub added_patterns: Vec<String>,
    pub backup_item_id: Option<String>,
    pub preview_text: String,
    pub message: String,
    pub audit_seq: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RemediateItemResult {
    pub path: String,
    pub ok: bool,
    pub outcome: String,
    pub message: String,
    pub item_id: Option<String>,
    pub original_bytes: u64,
    pub archive_bytes: u64,
    pub sha256_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RemediateResponse {
    pub kind: String,
    pub dry_run: bool,
    pub results: Vec<RemediateItemResult>,
    pub total_reclaimed_bytes: u64,
    pub audit_seq: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct RestoreResponse {
    pub ok: bool,
    pub item_id: String,
    pub dry_run: bool,
    pub original_path: String,
    pub sha256_verified: bool,
    pub message: String,
    pub audit_seq: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CyclePlan {
    pub pid: u32,
    pub name: String,
    pub app_group: String,
    pub alive: bool,
    pub eligible: bool,
    pub busy: bool,
    pub busy_reasons: Vec<String>,
    pub blocked_reason: Option<String>,
    pub cooldown_remaining_sec: u64,
    pub ls_version: Option<String>,
    pub footprint_bytes: u64,
    pub phys_written_bytes: u64,
    pub recommended_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CyclePreflightResponse {
    pub checked_at_ms: i64,
    pub active_hot_logs: u64,
    pub active_wal_bytes: u64,
    pub plans: Vec<CyclePlan>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CycleItemResult {
    pub pid: u32,
    pub ok: bool,
    pub outcome: String,
    pub message: String,
    pub audit_seq: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CycleExecuteResponse {
    pub dry_run: bool,
    pub results: Vec<CycleItemResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct StoragePragmas {
    pub page_size: i64,
    pub journal_mode: String,
    pub synchronous: i64,
    pub temp_store: i64,
    pub wal_autocheckpoint: i64,
    pub journal_size_limit: i64,
    pub auto_vacuum: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct StorageSizes {
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub shm_bytes: u64,
    pub page_count: u64,
    pub freelist_count: u64,
    pub freelist_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct StorageTiers {
    pub ring_len: usize,
    pub ring_capacity: usize,
    pub pending_1m: usize,
    pub rollups_1m_count: u64,
    pub rollups_1h_count: u64,
    pub rollups_1d_count: u64,
    pub smart_snapshots_count: u64,
    pub process_writes_daily_count: u64,
    pub alerts_count: u64,
    pub policies_count: u64,
    pub quarantine_count: u64,
    pub audit_count: u64,
    pub scan_runs_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct StorageStatsResponse {
    pub edition: String,
    pub sqlite_version: String,
    pub schema_version: i64,
    pub db_path: String,
    pub memory_only: bool,
    pub pragmas: StoragePragmas,
    pub sizes: StorageSizes,
    pub tiers: StorageTiers,
    pub self_budget: SelfBudget,
    pub last_flush_ms: Option<i64>,
    pub last_benchmark: Option<StorageBenchmarkReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct BenchmarkModeResult {
    pub mode: String,
    pub label: String,
    pub page_size: u32,
    pub transactions: u64,
    pub bytes_written_est: u64,
    pub final_file_bytes: u64,
    pub wal_peak_bytes: u64,
    pub elapsed_ms: f64,
    pub bytes_per_sample: f64,
    pub amp_vs_coalesced: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct StorageBenchmarkReport {
    pub sample_count: usize,
    pub flush_batch_size: usize,
    pub modes: Vec<BenchmarkModeResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct StorageActionResponse {
    pub ok: bool,
    pub action: String,
    pub message: String,
    pub detail: serde_json::Value,
    pub audit_seq: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct HistoryResponse {
    pub range: String,
    pub tier: String,
    pub points: Vec<HistoryPoint>,
    pub smart_points: Vec<SmartSnapshot>,
    pub daily_writers: Vec<DailyWriter>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AlertsResponse {
    pub alerts: Vec<AlertItem>,
    pub counts: AlertCounts,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AlertStateResponse {
    pub ok: bool,
    pub alert: AlertItem,
    pub audit_seq: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct PoliciesResponse {
    pub guard_mode: String,
    pub meeting_guard: bool,
    pub policies: Vec<PolicyRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AuditListResponse {
    pub entries: Vec<AuditEntry>,
    pub total_entries: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DoctorCheck {
    pub id: String,
    pub label: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct DoctorReport {
    pub ok: bool,
    pub edition: String,
    pub version: String,
    pub checked_at_ms: i64,
    pub checks: Vec<DoctorCheck>,
}
