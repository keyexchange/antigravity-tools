// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Shared wire-contract TypeScript types for Antigravity Guard v1.2.0.

export const APP_VERSION = "1.2.0";

export type Edition = "python" | "rust";
export type UserRole = "admin" | "viewer";
export type HealthGrade = "healthy" | "watch" | "degraded" | "critical";
export type Severity = "info" | "warning" | "critical";
export type GuardMode = "observe" | "dry_run" | "protect";
export type ActionMode = "observe" | "notify" | "renice" | "pause" | "graceful_stop";
export type ProcessAction = "renice" | "pause" | "resume" | "term" | "kill";
export type ProcessCategory =
  | "antigravity"
  | "agent_mcp"
  | "vm_container"
  | "browser"
  | "companion"
  | "build_index"
  | "system"
  | "other";
export type AlertState = "open" | "acknowledged" | "muted" | "resolved";
export type AuditOutcome = "ok" | "dry_run" | "denied" | "failed";
export type RemediateKind =
  | "quarantine_task_log"
  | "quarantine_stale_daemon"
  | "quarantine_crash_log";
export type ExclusionTarget = "antigravityignore" | "geminiignore" | "vscode_settings";
export type StorageAction = "flush" | "compact" | "integrity_check" | "benchmark";
export type ExportFormat = "json" | "csv" | "markdown";
export type TimeRange = "1m" | "5m" | "15m" | "1h" | "6h" | "24h" | "7d" | "30d" | "1y" | "all";
export type HistoryTier = "ring" | "1m" | "1h" | "1d";

export type ViewId =
  | "overview"
  | "ssd"
  | "antigravity"
  | "memory"
  | "cpu"
  | "processes"
  | "guardrails"
  | "alerts"
  | "storage";

export type AgySubTab = "versions" | "logs" | "sqlite" | "profiles" | "workspace";
export type ProcessViewMode = "flat" | "grouped" | "tree";
export type ThemeChoice = "obsidian" | "alabaster" | "contrast" | "system";
export type ResolvedTheme = "obsidian" | "alabaster" | "contrast";
export type Density = "comfortable" | "compact";
export type Tone = "neutral" | "good" | "warn" | "crit" | "info";
export type BindColor = "pass_rate" | "delta" | "lower_is_better";
export type StreamStatus = "connecting" | "live" | "paused" | "reconnecting" | "offline";

export const TIME_RANGES: readonly TimeRange[] = [
  "1m",
  "5m",
  "15m",
  "1h",
  "6h",
  "24h",
  "7d",
  "30d",
  "1y",
  "all",
];

export const SAMPLE_INTERVAL_OPTIONS: readonly number[] = [1, 2, 5, 10, 30];

export const DEFAULT_TBW_PRESETS: readonly TbwPreset[] = [
  { label: "256 GB TLC (nominal reference)", capacity_gb: 256, rated_tbw: 150 },
  { label: "512 GB TLC (nominal reference)", capacity_gb: 512, rated_tbw: 300 },
  { label: "1 TB TLC (nominal reference)", capacity_gb: 1000, rated_tbw: 600 },
  { label: "2 TB TLC (nominal reference)", capacity_gb: 2000, rated_tbw: 1200 },
  { label: "4 TB TLC (nominal reference)", capacity_gb: 4000, rated_tbw: 2400 },
  { label: "8 TB TLC (nominal reference)", capacity_gb: 8000, rated_tbw: 4800 },
];

export interface HealthzResponse {
  status: string;
  version: string;
  edition: Edition;
  uptime_sec: number;
}

export interface AuthStatus {
  authenticated: boolean;
  role: UserRole | null;
  auth_mode: string;
  tls_enabled: boolean;
  expires_at_ms?: number | null;
  csrf_token?: string | null;
}

export interface CsrfResponse {
  csrf_token: string;
}

export interface LoginResponse {
  authenticated: boolean;
  role: UserRole;
  csrf_token: string;
  expires_at_ms: number | null;
}

export interface HostInfo {
  hostname: string;
  os_name: string;
  os_version: string;
  kernel_version: string;
  arch: string;
  cpu_brand: string;
  uptime_sec: number;
  boot_time_ms: number;
  username: string;
}

export interface HealthFactor {
  id: string;
  label: string;
  category: string;
  penalty: number;
  severity: Severity;
  detail: string;
}

export interface HealthInfo {
  score: number;
  grade: HealthGrade;
  factors: HealthFactor[];
}

export interface CpuCore {
  core_index: number;
  cluster: string;
  total_pct: number;
  user_pct: number;
  system_pct: number;
  idle_pct: number;
}

export interface CpuInfo {
  total_pct: number;
  user_pct: number;
  system_pct: number;
  idle_pct: number;
  nice_pct: number;
  logical_cores: number;
  perf_cores: number;
  eff_cores: number;
  load_1m: number;
  load_5m: number;
  load_15m: number;
  cores: CpuCore[];
}

export interface SwapFileInfo {
  name: string;
  size_bytes: number;
}

export interface MemoryInfo {
  total_bytes: number;
  used_bytes: number;
  available_bytes: number;
  free_bytes: number;
  active_bytes: number;
  inactive_bytes: number;
  wired_bytes: number;
  compressed_bytes: number;
  compressor_stored_bytes: number;
  compressor_ratio: number | null;
  purgeable_bytes: number;
  file_backed_bytes: number;
  anonymous_bytes: number;
  used_pct: number;
  pressure_level: number;
  pressure_label: string;
  pressure_free_pct: number | null;
  swap_total_bytes: number;
  swap_used_bytes: number;
  swap_free_bytes: number;
  swap_encrypted: boolean | null;
  swapfile_count: number;
  swapfiles: SwapFileInfo[];
  combined_used_bytes: number;
  combined_ratio_pct: number;
  swapins_total_bytes: number;
  swapouts_total_bytes: number;
  swapout_bps: number;
  swapin_bps: number;
  pageins_total: number;
  pageouts_total: number;
  compressions_total: number;
  decompressions_total: number;
  page_size_bytes: number;
}

export interface NandInfo {
  vendor: string | null;
  cell_type: string | null;
  bits_per_cell: number | null;
  page_size_bytes: number | null;
  chip_id: string | null;
  encryption: string | null;
}

export interface NvmeSmart {
  critical_warning: number;
  warning_flags: string[];
  temperature_c: number | null;
  available_spare_pct: number | null;
  spare_threshold_pct: number | null;
  percentage_used: number | null;
  data_units_read: number | string | null;
  data_units_written: number | string | null;
  bytes_read_total: number | null;
  bytes_written_total: number | null;
  host_read_cmds: number | string | null;
  host_write_cmds: number | string | null;
  controller_busy_min: number | null;
  power_cycles: number | null;
  power_on_hours: number | null;
  unsafe_shutdowns: number | null;
  media_errors: number | null;
  error_log_entries: number | null;
}

export interface SsdIo {
  boot_read_bytes: number;
  boot_write_bytes: number;
  boot_read_ops: number;
  boot_write_ops: number;
  read_bps: number;
  write_bps: number;
  read_iops: number;
  write_iops: number;
  write_to_read_ratio: number | null;
  read_errors: number;
  write_errors: number;
}

export interface SsdEndurance {
  rated_tbw: number;
  rated_tbw_source: string;
  tbw_written: number | null;
  tbw_used_pct: number | null;
  controller_used_pct: number | null;
  lifetime_gb_per_poh: number | null;
  lifetime_gb_per_day: number | null;
  boot_gb_per_day: number | null;
  rolling_gb_per_day: number | null;
  dwpd_lifetime: number | null;
  dwpd_boot: number | null;
  est_days_remaining_nominal: number | null;
  est_days_remaining_controller: number | null;
  free_space_waf_risk: string;
}

export interface SsdInfo {
  available: boolean;
  source_kind: string;
  unavailable_reason: string | null;
  device_id: string;
  model_name: string;
  firmware_rev: string;
  serial_masked: string;
  capacity_bytes: number;
  block_size_bytes: number;
  trim_supported: boolean | null;
  smart_status: string;
  nand_info: NandInfo;
  smart: NvmeSmart;
  io: SsdIo;
  endurance: SsdEndurance;
}

export interface VolumeInfo {
  mount_point: string;
  device: string;
  fs_type: string;
  total_bytes: number;
  used_bytes: number;
  free_bytes: number;
  used_pct: number;
  free_pct: number;
  is_primary_data: boolean;
  waf_risk: string;
}

export interface ThermalZone {
  name: string;
  temp_c: number;
}

export interface ThermalInfo {
  state: string;
  nvme_temp_c: number | null;
  battery_temp_c: number | null;
  zones: ThermalZone[];
  warning_note: string | null;
}

export interface BatteryInfo {
  present: boolean;
  charge_pct: number | null;
  is_charging: boolean;
  external_connected: boolean;
  cycle_count: number | null;
  health_pct: number | null;
  voltage_mv: number | null;
  amperage_ma: number | null;
  power_watts: number | null;
  temperature_c: number | null;
  time_remaining_min: number | null;
}

export interface NetworkInfo {
  rx_total_bytes: number;
  tx_total_bytes: number;
  rx_bps: number;
  tx_bps: number;
  rx_errors: number;
  tx_errors: number;
}

export interface FdInfo {
  open_fds: number;
  max_fds: number;
  max_fds_per_proc: number;
  used_pct: number;
  proc_count: number;
  max_procs: number;
}

export interface CategorySummary {
  category: string;
  label: string;
  proc_count: number;
  cpu_pct: number;
  footprint_bytes: number;
  phys_written_bytes: number;
  logical_written_bytes: number;
  write_bps: number;
}

export interface AppGroupSummary {
  app_group: string;
  category: string;
  proc_count: number;
  cpu_pct: number;
  footprint_bytes: number;
  phys_written_bytes: number;
  logical_written_bytes: number;
  write_bps: number;
}

export interface ProcessesSummary {
  total_processes: number;
  agy_process_count: number;
  agy_cpu_pct: number;
  agy_footprint_bytes: number;
  agy_phys_written_bytes: number;
  agy_logical_written_bytes: number;
  agy_write_bps: number;
  orphan_agy_count: number;
  duplicate_ls_count: number;
  leak_suspect_count: number;
  indexing_loop_suspect_count: number;
  by_category: CategorySummary[];
}

export interface ProcessItem {
  pid: number;
  ppid: number;
  uid: number;
  user: string;
  name: string;
  app_group: string;
  category: ProcessCategory | string;
  exe_path: string;
  cmdline_redacted: string;
  state: string;
  elapsed_sec: number;
  start_time_ms: number;
  cpu_pct: number;
  mem_pct: number;
  rss_bytes: number;
  vsz_bytes: number;
  footprint_bytes: number;
  peak_footprint_bytes: number;
  phys_read_bytes: number;
  phys_written_bytes: number;
  logical_written_bytes: number;
  read_bps: number;
  write_bps: number;
  logical_write_bps: number;
  write_amp_ratio: number | null;
  write_to_read_ratio: number | null;
  pageins: number;
  interrupt_wakeups: number;
  idle_wakeups: number;
  open_fds: number | null;
  leak_slope_mib_per_min: number | null;
  is_orphan: boolean;
  is_stale_binary: boolean;
  is_indexing_suspect: boolean;
  is_leak_suspect: boolean;
  is_protected: boolean;
  protected_reason: string | null;
  io_available: boolean;
}

export interface AgySummary {
  last_scan_ms: number | null;
  scan_in_progress: boolean;
  total_profile_bytes: number;
  task_log_count: number;
  task_log_bytes: number;
  oversized_log_count: number;
  critical_log_count: number;
  hot_log_count: number;
  truncation_events: number;
  sqlite_db_count: number;
  sqlite_total_bytes: number;
  sqlite_wal_bytes: number;
  sqlite_freelist_bytes: number;
  sqlite_32k_count: number;
  max_wal_ratio: number;
  live_daemon_count: number;
  stale_daemon_count: number;
  vulnerable_live_daemon_count: number;
  vulnerable_install_count: number;
  unannotated_backlog: number;
  duplicate_bytes_est: number;
  idle_churn_detected: boolean;
}

export interface SelfBudget {
  memory_only: boolean;
  day_utc: string;
  budget_bytes: number;
  physical_bytes_today: number;
  logical_bytes_today: number;
  proc_phys_written_bytes: number;
  proc_logical_written_bytes: number;
  db_bytes: number;
  wal_bytes: number;
  flush_count_today: number;
  used_pct: number;
  throttled: boolean;
  flush_interval_sec: number;
  pending_rollups: number;
  ring_len: number;
  ring_capacity: number;
}

export interface AlertCounts {
  open_count: number;
  ack_count: number;
  muted_count: number;
  resolved_count: number;
  critical_open: number;
  warning_open: number;
}

export interface AlertItem {
  alert_id: string;
  fingerprint: string;
  rule_id: string;
  category: string;
  severity: Severity;
  state: AlertState;
  title: string;
  summary: string;
  remediation_hint: string;
  evidence_json: string | Record<string, unknown>;
  first_seen_ms: number;
  last_seen_ms: number;
  occurrence_count: number;
  muted_until_ms: number | null;
  resolved_at_ms: number | null;
}

export interface AlertsSummary extends AlertCounts {
  top_open: AlertItem[];
}

export interface SettingsSummary {
  guard_mode: GuardMode;
  meeting_guard: boolean;
  sample_interval_sec: number;
  flush_interval_sec: number;
  rated_tbw: number;
}

export interface Snapshot {
  schema_version: string;
  edition: Edition;
  version: string;
  captured_at_ms: number;
  sample_seq: number;
  host: HostInfo;
  health: HealthInfo;
  cpu: CpuInfo;
  memory: MemoryInfo;
  ssd: SsdInfo;
  volumes: VolumeInfo[];
  thermal: ThermalInfo;
  battery: BatteryInfo;
  network: NetworkInfo;
  fds: FdInfo;
  processes_summary: ProcessesSummary;
  top_writers: ProcessItem[];
  top_memory: ProcessItem[];
  top_cpu: ProcessItem[];
  leak_suspects: ProcessItem[];
  agy_summary: AgySummary;
  self_budget: SelfBudget;
  alerts_summary: AlertsSummary;
  settings_summary: SettingsSummary;
}

export interface HistoryPoint {
  ts_ms: number;
  sample_count: number;
  cpu_avg_pct: number;
  cpu_max_pct: number;
  load_1m_avg: number;
  mem_used_avg_bytes: number;
  mem_used_max_bytes: number;
  mem_pressure_max: number;
  swap_used_max_bytes: number;
  swapout_delta_bytes: number;
  disk_read_delta_bytes: number;
  disk_write_delta_bytes: number;
  disk_write_max_bps: number;
  disk_read_max_bps: number;
  agy_write_delta_bytes: number;
  agy_footprint_max_bytes: number;
  agy_cpu_avg_pct: number;
  nvme_temp_max_c: number | null;
  battery_watts_avg: number | null;
  net_rx_delta_bytes: number;
  net_tx_delta_bytes: number;
  open_fds_max: number;
  health_score_min: number;
}

export interface SmartSnapshot {
  device_id: string;
  captured_at_ms: number;
  model_name: string;
  firmware_rev: string;
  serial_masked: string;
  capacity_bytes: number;
  critical_warning: number;
  temperature_c: number | null;
  available_spare_pct: number | null;
  spare_threshold_pct: number | null;
  percentage_used: number | null;
  bytes_read_total: number | null;
  bytes_written_total: number | null;
  host_read_cmds: number | null;
  host_write_cmds: number | null;
  power_cycles: number | null;
  power_on_hours: number | null;
  unsafe_shutdowns: number | null;
  media_errors: number | null;
  error_log_entries: number | null;
  source_kind: string;
}

export interface DailyWriter {
  day_utc: string;
  app_group: string;
  category: string;
  phys_written_bytes: number;
  logical_written_bytes: number;
  phys_read_bytes: number;
  peak_footprint_bytes: number;
  peak_cpu_pct: number;
  updated_at_ms: number;
}

export interface HistoryResponse {
  range: TimeRange;
  tier: HistoryTier;
  points: HistoryPoint[];
  smart_points: SmartSnapshot[];
  daily_writers: DailyWriter[];
}

export interface TbwPreset {
  label: string;
  capacity_gb: number;
  rated_tbw: number;
}

export interface RamdiskAdvice {
  platform: string;
  recommended: boolean;
  available_ram_bytes: number;
  suggested_size_mib: number;
  reason: string;
  create_command: string;
  unmount_command: string;
}

export interface SsdDetailResponse {
  ssd: SsdInfo;
  volumes: VolumeInfo[];
  nominal_tbw_presets: TbwPreset[];
  by_category: CategorySummary[];
  top_writers: ProcessItem[];
  smart_history: SmartSnapshot[];
  daily_writers: DailyWriter[];
  ramdisk_advice: RamdiskAdvice;
}

export interface ProcessesResponse {
  captured_at_ms: number;
  total_processes: number;
  returned_processes: number;
  categories: CategorySummary[];
  groups: AppGroupSummary[];
  processes: ProcessItem[];
}

export interface ProcessLineageNode {
  pid: number;
  name: string;
  app_group: string;
}

export interface ProcessChildNode {
  pid: number;
  name: string;
  cpu_pct: number;
  footprint_bytes: number;
  phys_written_bytes: number;
}

export interface ProcessHistoryPoint {
  ts_ms: number;
  cpu_pct: number;
  footprint_bytes: number;
  write_bps: number;
}

export interface ProcessDetailResponse {
  process: ProcessItem;
  parent_chain: ProcessLineageNode[];
  children: ProcessChildNode[];
  allowed_actions: ProcessAction[];
  history: ProcessHistoryPoint[];
}

export interface ProcessActionResponse {
  ok: boolean;
  pid: number;
  action: ProcessAction;
  dry_run: boolean;
  outcome: AuditOutcome;
  message: string;
  audit_seq: number | null;
}

export interface VersionItem {
  component: string;
  display_name: string;
  installed: boolean;
  version: string | null;
  path: string | null;
  fixed_version: string | null;
  status: "patched" | "vulnerable" | "check_daemon" | "not_installed" | "unknown";
  installed_at_ms: number | null;
  binary_mtime_ms: number | null;
  binary_inode: number | null;
  advisory_ids: string[];
}

export interface AdvisoryComponent {
  component: string;
  display_name: string;
  fixed_version: string | null;
  affected_max_inclusive: string | null;
}

export interface AdvisoryItem {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  summary: string;
  components: AdvisoryComponent[];
  remediation: string;
  references: string[];
}

export interface DaemonItem {
  descriptor_path: string;
  profile: string;
  pid: number;
  http_port: number | null;
  https_port: number | null;
  ls_version: string | null;
  alive: boolean;
  status: "patched" | "vulnerable_live" | "stale_binary" | "dead_stale" | "unknown";
  disk_version: string | null;
  started_before_update: boolean;
  elapsed_sec: number | null;
  footprint_bytes: number | null;
  phys_written_bytes: number | null;
  logical_written_bytes: number | null;
  write_bps: number | null;
  cpu_pct: number | null;
  is_orphan: boolean;
  mtime_ms: number | null;
}

export interface TaskLogItem {
  path: string;
  profile: string;
  conversation_id: string;
  filename: string;
  size_bytes: number;
  mtime_ms: number;
  inode: number | null;
  severity: "ok" | "watch" | "warning" | "critical";
  is_hot: boolean;
  is_duplicate: boolean;
  truncation_count: number;
  max_line_bytes_sampled: number | null;
  single_line_hazard: boolean;
  est_rewrite_gib_per_hr: number | null;
}

export interface TaskLogsReport {
  total_count: number;
  total_bytes: number;
  oversized_count: number;
  critical_count: number;
  hot_count: number;
  truncation_events: number;
  items: TaskLogItem[];
}

export interface SqliteDbItem {
  path: string;
  profile: string;
  filename: string;
  db_bytes: number;
  wal_bytes: number;
  shm_bytes: number;
  page_size: number;
  page_count: number;
  freelist_count: number;
  freelist_bytes: number;
  freelist_pct: number;
  change_counter: number;
  wal_checkpoint_seq: number | null;
  wal_salt: string | null;
  wal_to_db_ratio: number;
  wal_delta_bytes: number | null;
  mtime_ms: number;
  is_summary_db: boolean;
  is_clone_suspect: boolean;
  severity: string;
}

export interface SqliteAuditReport {
  total_count: number;
  total_bytes: number;
  total_wal_bytes: number;
  total_freelist_bytes: number;
  freelist_pct: number;
  page_size_counts: Record<string, number>;
  page_size_32k_count: number;
  max_wal_ratio: number;
  high_wal_count: number;
  items: SqliteDbItem[];
}

export interface ProfileItem {
  profile: string;
  path: string;
  exists: boolean;
  total_bytes: number;
  brain_bytes: number;
  conversations_bytes: number;
  log_bytes: number;
  other_bytes: number;
  brain_count: number;
  annotation_count: number;
  unannotated_gap: number;
  db_count: number;
  task_log_count: number;
  size_estimated: boolean;
}

export interface DuplicateItem {
  conversation_id: string;
  profiles: string[];
  db_bytes_each: number;
  reclaimable_bytes_est: number;
}

export interface DuplicatesReport {
  duplicate_conversation_count: number;
  duplicate_bytes_est: number;
  items: DuplicateItem[];
}

export interface IdleChurnReport {
  detected: boolean;
  summary_db_mtime_ms: number | null;
  summary_wal_bytes: number;
  summary_wal_delta_bytes: number | null;
  proto_mtime_ms: number | null;
  proto_bytes: number;
  recent_annotation_updates: number;
  unannotated_backlog: number;
  active_task_logs: number;
  note: string | null;
}

export interface QuotaBucket {
  name: string;
  remaining_pct: number | null;
  delta_pct: number | null;
  reset_hint: string | null;
}

export interface QuotaWatchReport {
  configured: boolean;
  available: boolean;
  source_path: string | null;
  last_updated_ms: number | null;
  idle_drop_detected: boolean;
  note: string | null;
  buckets: QuotaBucket[];
}

export interface CrashLogItem {
  path: string;
  profile: string;
  filename: string;
  size_bytes: number;
  mtime_ms: number;
  pid_hint: number | null;
  pid_alive: boolean;
}

export type UpdateComponentId =
  | "antigravity_desktop"
  | "antigravity_ide"
  | "agy_cli"
  | "vscode_extension"
  | "language_server";

export type UpdateMethod =
  | "cli_update"
  | "vscode_cli"
  | "homebrew_cask"
  | "open_app"
  | "manual_only";

export type UpdateOutcome =
  | "dry_run"
  | "updated"
  | "up_to_date"
  | "opened_app"
  | "manual_required"
  | "failed"
  | "timeout";

export interface UpdateComponentRequest {
  component: string;
  dry_run?: boolean;
}

export interface UpdateComponentResponse {
  ok: boolean;
  component: string;
  display_name: string;
  installed: boolean;
  installed_version: string | null;
  fixed_version: string | null;
  dry_run: boolean;
  method: UpdateMethod;
  supported: boolean;
  outcome: UpdateOutcome;
  message: string;
  command_display: string[] | null;
  manual_steps: string[];
  docs_url: string | null;
  warning: string | null;
  requires_restart_of_pids: number[];
  exit_code: number | null;
  output_excerpt: string;
  new_version: string | null;
  rescan_recommended: boolean;
  audit_seq: number | null;
}

export interface AntigravityReport {
  scan_id: string;
  started_at_ms: number;
  finished_at_ms: number;
  duration_ms: number;
  roots_scanned: string[];
  versions: VersionItem[];
  advisories: AdvisoryItem[] | { advisories: AdvisoryItem[] };
  daemons: DaemonItem[];
  task_logs: TaskLogsReport;
  sqlite_audit: SqliteAuditReport;
  profiles: ProfileItem[];
  duplicates: DuplicatesReport;
  idle_churn: IdleChurnReport;
  quota_watch: QuotaWatchReport;
  crash_logs: CrashLogItem[];
}

export interface ProbeSample {
  elapsed_ms: number;
  size_bytes: number;
  inode: number | null;
  truncated: boolean;
}

export interface ProbeLogResponse {
  path: string;
  started_at_ms: number;
  duration_ms: number;
  interval_ms: number;
  sample_count: number;
  initial_bytes: number;
  final_bytes: number;
  net_delta_bytes: number;
  initial_inode: number | null;
  final_inode: number | null;
  inode_changed: boolean;
  truncation_count: number;
  zero_drop_count: number;
  agy_phys_write_delta_bytes: number | null;
  agy_logical_write_delta_bytes: number | null;
  empirical_waf: number | null;
  verdict: "clean" | "truncation_detected" | "high_amplification" | "idle";
  summary: string;
  samples: ProbeSample[];
}

export interface WorkspaceAuditResponse {
  path: string;
  scanned_at_ms: number;
  exists: boolean;
  ignore_files: Array<{ name: string; exists: boolean; pattern_count: number }>;
  has_vscode_watcher_exclude: boolean;
  unignored_dirs: Array<{ rel_path: string; kind: string; reason: string }>;
  large_single_line_files: Array<{
    rel_path: string;
    size_bytes: number;
    max_line_bytes: number;
    reason: string;
  }>;
  missing_patterns: string[];
  risk_level: "low" | "medium" | "high";
  recommended_ignore_text: string;
  recommended_vscode_settings: string | Record<string, unknown>;
  skipped_entries: number;
  capped: boolean;
}

export interface WorkspaceApplyResponse {
  ok: boolean;
  path: string;
  target: ExclusionTarget;
  target_file: string;
  dry_run: boolean;
  added_patterns: string[];
  backup_item_id: string | null;
  preview_text: string;
  message: string;
  audit_seq: number | null;
}

export interface RemediateResultItem {
  path: string;
  ok: boolean;
  outcome: AuditOutcome;
  message: string;
  item_id: string | null;
  original_bytes: number;
  archive_bytes: number;
  sha256_hex: string | null;
}

export interface RemediateResponse {
  kind: RemediateKind;
  dry_run: boolean;
  results: RemediateResultItem[];
  total_reclaimed_bytes: number;
  audit_seq: number | null;
}

export interface QuarantineItem {
  item_id: string;
  item_kind: "task_log" | "stale_daemon" | "crash_log" | "workspace_backup" | string;
  original_path: string;
  archive_path: string;
  original_bytes: number;
  archive_bytes: number;
  sha256_hex: string;
  compressed: boolean | number;
  status: "quarantined" | "restored" | "purged" | string;
  created_at_ms: number;
  updated_at_ms: number;
  reason: string;
}

export interface QuarantineResponse {
  items: QuarantineItem[];
}

export interface RestoreResponse {
  ok: boolean;
  item_id: string;
  dry_run: boolean;
  original_path: string;
  sha256_verified: boolean;
  message: string;
  audit_seq: number | null;
}

export interface CyclePlan {
  pid: number;
  name: string;
  app_group: string;
  alive: boolean;
  eligible: boolean;
  busy: boolean;
  busy_reasons: string[];
  blocked_reason: string | null;
  cooldown_remaining_sec: number;
  ls_version: string | null;
  footprint_bytes: number;
  phys_written_bytes: number;
  recommended_action: string;
}

export interface CyclePreflightResponse {
  checked_at_ms: number;
  active_hot_logs: number;
  active_wal_bytes: number;
  plans: CyclePlan[];
}

export interface CycleExecuteResponse {
  dry_run: boolean;
  results: Array<{
    pid: number;
    ok: boolean;
    outcome: AuditOutcome;
    message: string;
    audit_seq: number | null;
  }>;
}

export interface AlertsResponse {
  alerts: AlertItem[];
  counts: AlertCounts;
}

export interface AlertStateResponse {
  ok: boolean;
  alert: AlertItem;
  audit_seq: number | null;
}

export interface PolicyRule {
  rule_id: string;
  label: string;
  category: string;
  enabled: boolean | number;
  warn_threshold: number;
  crit_threshold: number;
  unit: string;
  action_mode: ActionMode;
  cooldown_sec: number;
  sustain_sec: number;
  updated_at_ms?: number;
}

export interface PolicyUpdateItem {
  rule_id: string;
  enabled: boolean;
  warn_threshold: number;
  crit_threshold: number;
  action_mode: ActionMode;
  cooldown_sec: number;
  sustain_sec: number;
}

export interface PoliciesResponse {
  guard_mode: GuardMode;
  meeting_guard: boolean;
  policies: PolicyRule[];
}

export interface AuditEntry {
  seq: number;
  created_at_ms: number;
  actor: string;
  action: string;
  target: string;
  outcome: AuditOutcome;
  detail_json: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditResponse {
  entries: AuditEntry[];
  total_entries: number;
}

export interface AuditVerifyResponse {
  valid: boolean;
  checked_entries: number;
  head_hash: string;
  broken_seq: number | null;
  reason: string | null;
}

export interface BenchmarkMode {
  mode: string;
  label: string;
  page_size: number | null;
  transactions: number;
  bytes_written_est: number;
  final_file_bytes: number;
  wal_peak_bytes: number;
  elapsed_ms: number;
  bytes_per_sample: number;
  amp_vs_coalesced: number;
}

export interface StorageBenchmarkDetail {
  sample_count: number;
  flush_batch_size: number;
  modes: BenchmarkMode[];
}

export interface StorageResponse {
  edition: Edition;
  sqlite_version: string;
  schema_version: number | string;
  db_path: string;
  memory_only: boolean;
  pragmas: {
    page_size: number | string;
    journal_mode: string;
    synchronous: number | string;
    temp_store: number | string;
    wal_autocheckpoint: number | string;
    journal_size_limit: number | string;
    auto_vacuum: number | string;
  };
  sizes: {
    db_bytes: number;
    wal_bytes: number;
    shm_bytes: number;
    page_count: number;
    freelist_count: number;
    freelist_bytes: number;
  };
  tiers: {
    ring_len: number;
    ring_capacity: number;
    pending_1m: number;
    rollups_1m_count: number;
    rollups_1h_count: number;
    rollups_1d_count: number;
    smart_snapshots_count: number;
    process_writes_daily_count: number;
    alerts_count: number;
    policies_count: number;
    quarantine_count: number;
    audit_count: number;
    scan_runs_count: number;
  };
  self_budget: SelfBudget;
  last_flush_ms: number | null;
  last_benchmark: StorageBenchmarkDetail | null;
}

export interface StorageActionResponse {
  ok: boolean;
  action: StorageAction;
  message: string;
  detail: StorageBenchmarkDetail | Record<string, unknown> | null;
  audit_seq: number | null;
}

export interface RuntimeSettings {
  rated_tbw: number;
  sample_interval_sec: number;
  flush_interval_sec: number;
  daily_write_budget_bytes: number;
  guard_mode: GuardMode;
  meeting_guard: boolean;
  gemini_roots: string[];
  workspace_roots: string[];
  quota_cache_path: string | null;
  protected_names: string[];
  retention_1m_days: number;
  retention_1h_days: number;
  retention_1d_days: number;
  quarantine_dir?: string;
}

export interface SettingsResponse {
  settings: RuntimeSettings;
}

export interface ExportResult {
  text: string;
  sha256: string | null;
  filename: string;
  contentType: string;
}

export interface UiPrefs {
  theme: ThemeChoice;
  density: Density;
  privacyMask: boolean;
  railCollapsed: boolean;
  notifications: boolean;
  alertChime: boolean;
  timeRange: TimeRange;
}

export interface Disposable {
  destroy(): void;
}
