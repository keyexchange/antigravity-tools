// SPDX-License-Identifier: Apache-2.0
// Author: Professor Ash (ash@keyexchange.org)
// Contract-accurate sample payloads strictly confined to web/tests/.

import { jsonResponse, textResponse } from "./dom_harness.mjs";

const NOW = 1_765_800_000_000;
const MIB = 1024 * 1024;
const GIB = 1024 * MIB;

export function makeProcess(overrides = {}) {
  return {
    pid: 4201,
    ppid: 1,
    uid: 501,
    user: "alex",
    name: "language_server",
    app_group: "Antigravity",
    category: "antigravity",
    exe_path: "/Users/example/.antigravity/bin/language_server",
    cmdline_redacted: "/Users/example/.antigravity/bin/language_server --token=[REDACTED] --host workstation-01",
    state: "S",
    elapsed_sec: 7320,
    start_time_ms: NOW - 7_320_000,
    cpu_pct: 18.4,
    mem_pct: 6.2,
    rss_bytes: 900 * MIB,
    vsz_bytes: 1.4 * 1024 * GIB,
    footprint_bytes: 1.8 * GIB,
    peak_footprint_bytes: 2.1 * GIB,
    phys_read_bytes: 4 * GIB,
    phys_written_bytes: 18 * GIB,
    logical_written_bytes: 32 * GIB,
    read_bps: 2 * MIB,
    write_bps: 12 * MIB,
    logical_write_bps: 20 * MIB,
    write_amp_ratio: 1.78,
    write_to_read_ratio: 4.5,
    pageins: 1200,
    interrupt_wakeups: 4400,
    idle_wakeups: 980,
    open_fds: 214,
    leak_slope_mib_per_min: 6.4,
    is_orphan: false,
    is_stale_binary: true,
    is_indexing_suspect: false,
    is_leak_suspect: true,
    is_protected: false,
    protected_reason: null,
    io_available: true,
    ...overrides,
  };
}

export function makeAlert(overrides = {}) {
  return {
    alert_id: "alrt-1",
    fingerprint: "fp-1",
    rule_id: "ssd_write_rate_mibs",
    category: "ssd_wear",
    severity: "critical",
    state: "open",
    title: "Sustained SSD write burst",
    summary: "Write rate reached 215 MiB/s on workstation-01 for /Users/example/.gemini.",
    remediation_hint: "Inspect task logs and restart stale daemons.",
    evidence_json: JSON.stringify({ write_mibs: 215, path: "/Users/example/.gemini/task-1.log" }),
    first_seen_ms: NOW - 600_000,
    last_seen_ms: NOW - 15_000,
    occurrence_count: 3,
    muted_until_ms: null,
    resolved_at_ms: null,
    ...overrides,
  };
}

export function makeSnapshot(overrides = {}) {
  const p1 = makeProcess();
  const p2 = makeProcess({
    pid: 4202,
    ppid: 4201,
    name: "agy-helper",
    cpu_pct: 82.5,
    phys_written_bytes: 6 * GIB,
    footprint_bytes: 900 * MIB,
    is_orphan: true,
    is_stale_binary: false,
    is_indexing_suspect: true,
    leak_slope_mib_per_min: 1.2,
  });
  const pSys = makeProcess({
    pid: 1,
    ppid: 0,
    uid: 0,
    user: "root",
    name: "launchd",
    app_group: "System",
    category: "system",
    is_protected: true,
    protected_reason: "PID 1 system supervisor cannot be signaled",
    is_stale_binary: false,
    is_leak_suspect: false,
    io_available: false,
    phys_written_bytes: 0,
    footprint_bytes: 40 * MIB,
    leak_slope_mib_per_min: null,
  });
  return {
    schema_version: "1.0.0",
    edition: "rust",
    version: "1.2.0",
    captured_at_ms: NOW,
    sample_seq: 42,
    host: {
      hostname: "workstation-01",
      os_name: "macOS",
      os_version: "15.4",
      kernel_version: "24.4.0",
      arch: "arm64",
      cpu_brand: "Apple M3 Max",
      uptime_sec: 172_800,
      boot_time_ms: NOW - 172_800_000,
      username: "alex",
    },
    health: {
      score: 72,
      grade: "watch",
      factors: [
        { id: "stale_vulnerable_daemons", label: "Vulnerable live daemon", category: "daemon_hygiene", penalty: 15, severity: "critical", detail: "PID 4201 running 2.39.0" },
        { id: "nvme_wear", label: "NVMe wear", category: "ssd", penalty: 8, severity: "warning", detail: "22% used" },
        { id: "oversized_task_logs", label: "Oversized task log", category: "ssd", penalty: 5, severity: "warning", detail: "1 log >= 5 MiB" },
      ],
    },
    cpu: {
      total_pct: 34.5,
      user_pct: 24.0,
      system_pct: 9.5,
      idle_pct: 65.5,
      nice_pct: 1.0,
      logical_cores: 4,
      perf_cores: 2,
      eff_cores: 2,
      load_1m: 2.4,
      load_5m: 1.9,
      load_15m: 1.5,
      cores: [
        { core_index: 0, cluster: "E", total_pct: 12, user_pct: 8, system_pct: 4, idle_pct: 88 },
        { core_index: 1, cluster: "E", total_pct: 18, user_pct: 12, system_pct: 6, idle_pct: 82 },
        { core_index: 2, cluster: "P", total_pct: 62, user_pct: 48, system_pct: 14, idle_pct: 38 },
        { core_index: 3, cluster: "U", total_pct: 46, user_pct: 28, system_pct: 18, idle_pct: 54 },
      ],
    },
    memory: {
      total_bytes: 32 * GIB,
      used_bytes: 22 * GIB,
      available_bytes: 10 * GIB,
      free_bytes: 2 * GIB,
      active_bytes: 11 * GIB,
      inactive_bytes: 6 * GIB,
      wired_bytes: 5 * GIB,
      compressed_bytes: 6 * GIB,
      compressor_stored_bytes: 12 * GIB,
      compressor_ratio: 2.0,
      purgeable_bytes: 2 * GIB,
      file_backed_bytes: 8 * GIB,
      anonymous_bytes: 14 * GIB,
      used_pct: 68.75,
      pressure_level: 1,
      pressure_label: "normal",
      pressure_free_pct: 42.0,
      swap_total_bytes: 8 * GIB,
      swap_used_bytes: 3 * GIB,
      swap_free_bytes: 5 * GIB,
      swap_encrypted: true,
      swapfile_count: 2,
      swapfiles: [
        { name: "swapfile0", size_bytes: 2 * GIB },
        { name: "swapfile1", size_bytes: 1 * GIB },
      ],
      combined_used_bytes: 25 * GIB,
      combined_ratio_pct: 78.1,
      swapins_total_bytes: 500 * MIB,
      swapouts_total_bytes: 4 * GIB,
      swapout_bps: 1.5 * MIB,
      swapin_bps: 0.2 * MIB,
      pageins_total: 45_000,
      pageouts_total: 12_000,
      compressions_total: 90_000,
      decompressions_total: 60_000,
      page_size_bytes: 16384,
    },
    ssd: {
      available: true,
      source_kind: "iokit_nvme_smart",
      unavailable_reason: null,
      device_id: "disk0",
      model_name: "APPLE SSD AP1024Z",
      firmware_rev: "418.100.1",
      serial_masked: "****4A9F",
      capacity_bytes: 1_000_000_000_000,
      block_size_bytes: 4096,
      trim_supported: true,
      smart_status: "Verified",
      nand_info: {
        vendor: "Kioxia",
        cell_type: "TLC",
        bits_per_cell: 3,
        page_size_bytes: 16384,
        chip_id: "S5E",
        encryption: "AES-XTS-256",
      },
      smart: {
        critical_warning: 0,
        warning_flags: [],
        temperature_c: 39.5,
        available_spare_pct: 100,
        spare_threshold_pct: 99,
        percentage_used: 22,
        data_units_read: 120_000_000,
        data_units_written: 240_000_000,
        bytes_read_total: 61_440_000_000_000,
        bytes_written_total: 122_880_000_000_000,
        host_read_cmds: 900_000_000,
        host_write_cmds: 1_200_000_000,
        controller_busy_min: 4120,
        power_cycles: 310,
        power_on_hours: 4800,
        unsafe_shutdowns: 12,
        media_errors: 0,
        error_log_entries: 0,
      },
      io: {
        boot_read_bytes: 80 * GIB,
        boot_write_bytes: 140 * GIB,
        boot_read_ops: 2_000_000,
        boot_write_ops: 3_500_000,
        read_bps: 4 * MIB,
        write_bps: 18 * MIB,
        read_iops: 320,
        write_iops: 840,
        write_to_read_ratio: 1.75,
        read_errors: 0,
        write_errors: 0,
      },
      endurance: {
        rated_tbw: 600,
        rated_tbw_source: "nominal_reference",
        tbw_written: 122.88,
        tbw_used_pct: 20.48,
        controller_used_pct: 22,
        lifetime_gb_per_poh: 25.6,
        lifetime_gb_per_day: 120.5,
        boot_gb_per_day: 75.2,
        rolling_gb_per_day: 95.0,
        dwpd_lifetime: 0.12,
        dwpd_boot: 0.075,
        est_days_remaining_nominal: 3960,
        est_days_remaining_controller: 2800,
        free_space_waf_risk: "low",
      },
    },
    volumes: [
      {
        mount_point: "/System/Volumes/Data",
        device: "/dev/disk3s5",
        fs_type: "apfs",
        total_bytes: 926 * GIB,
        used_bytes: 600 * GIB,
        free_bytes: 326 * GIB,
        used_pct: 64.8,
        free_pct: 35.2,
        is_primary_data: true,
        waf_risk: "low",
      },
    ],
    thermal: {
      state: "nominal",
      nvme_temp_c: 39.5,
      battery_temp_c: 31.2,
      zones: [{ name: "SoC", temp_c: 52.0 }, { name: "NAND", temp_c: 39.5 }],
      warning_note: null,
    },
    battery: {
      present: true,
      charge_pct: 84,
      is_charging: true,
      external_connected: true,
      cycle_count: 112,
      health_pct: 96,
      voltage_mv: 12400,
      amperage_ma: 1500,
      power_watts: 18.6,
      temperature_c: 31.2,
      time_remaining_min: 45,
    },
    network: {
      rx_total_bytes: 12 * GIB,
      tx_total_bytes: 3 * GIB,
      rx_bps: 1.2 * MIB,
      tx_bps: 0.4 * MIB,
      rx_errors: 0,
      tx_errors: 0,
    },
    fds: {
      open_fds: 8400,
      max_fds: 122880,
      max_fds_per_proc: 10240,
      used_pct: 6.8,
      proc_count: 410,
      max_procs: 4096,
    },
    processes_summary: {
      total_processes: 410,
      agy_process_count: 6,
      agy_cpu_pct: 28.0,
      agy_footprint_bytes: 2.7 * GIB,
      agy_phys_written_bytes: 24 * GIB,
      agy_logical_written_bytes: 40 * GIB,
      agy_write_bps: 12 * MIB,
      orphan_agy_count: 1,
      duplicate_ls_count: 1,
      leak_suspect_count: 1,
      indexing_loop_suspect_count: 1,
      by_category: [
        { category: "antigravity", label: "Antigravity", proc_count: 6, cpu_pct: 28, footprint_bytes: 2.7 * GIB, phys_written_bytes: 24 * GIB, logical_written_bytes: 40 * GIB, write_bps: 12 * MIB },
        { category: "browser", label: "Browsers", proc_count: 18, cpu_pct: 12, footprint_bytes: 4 * GIB, phys_written_bytes: 8 * GIB, logical_written_bytes: 10 * GIB, write_bps: 2 * MIB },
      ],
    },
    top_writers: [p1, p2, pSys],
    top_memory: [p1, p2, pSys],
    top_cpu: [p2, p1, pSys],
    leak_suspects: [p1, p2],
    agy_summary: {
      last_scan_ms: NOW - 30_000,
      scan_in_progress: false,
      total_profile_bytes: 4.5 * GIB,
      task_log_count: 12,
      task_log_bytes: 64 * MIB,
      oversized_log_count: 2,
      critical_log_count: 1,
      hot_log_count: 1,
      truncation_events: 1,
      sqlite_db_count: 8,
      sqlite_total_bytes: 420 * MIB,
      sqlite_wal_bytes: 90 * MIB,
      sqlite_freelist_bytes: 45 * MIB,
      sqlite_32k_count: 3,
      max_wal_ratio: 12.5,
      live_daemon_count: 2,
      stale_daemon_count: 1,
      vulnerable_live_daemon_count: 1,
      vulnerable_install_count: 1,
      unannotated_backlog: 62,
      duplicate_bytes_est: 120 * MIB,
      idle_churn_detected: true,
    },
    self_budget: {
      memory_only: false,
      day_utc: "2026-12-15",
      budget_bytes: 5 * MIB,
      physical_bytes_today: 262_144,
      logical_bytes_today: 180_000,
      proc_phys_written_bytes: 262_144,
      proc_logical_written_bytes: 180_000,
      db_bytes: 512_000,
      wal_bytes: 32_768,
      flush_count_today: 4,
      used_pct: 5.0,
      throttled: false,
      flush_interval_sec: 300,
      pending_rollups: 2,
      ring_len: 120,
      ring_capacity: 1800,
    },
    alerts_summary: {
      open_count: 2,
      ack_count: 1,
      muted_count: 0,
      resolved_count: 4,
      critical_open: 1,
      warning_open: 1,
      top_open: [makeAlert()],
    },
    settings_summary: {
      guard_mode: "observe",
      meeting_guard: false,
      sample_interval_sec: 2,
      flush_interval_sec: 300,
      rated_tbw: 600,
    },
    ...overrides,
  };
}

export function makeHistory(range = "1h", tier = "ring") {
  const points = [0, 1, 2, 3, 4].map((i) => ({
    ts_ms: NOW - (4 - i) * 60_000,
    sample_count: 30,
    cpu_avg_pct: 20 + i * 5,
    cpu_max_pct: 35 + i * 5,
    load_1m_avg: 1.5 + i * 0.2,
    mem_used_avg_bytes: (18 + i) * GIB,
    mem_used_max_bytes: (19 + i) * GIB,
    mem_pressure_max: 1,
    swap_used_max_bytes: (2 + i * 0.2) * GIB,
    swapout_delta_bytes: (i + 1) * 30 * MIB,
    disk_read_delta_bytes: 100 * MIB,
    disk_write_delta_bytes: 250 * MIB,
    disk_write_max_bps: (10 + i * 12) * MIB,
    disk_read_max_bps: (4 + i * 2) * MIB,
    agy_write_delta_bytes: 80 * MIB,
    agy_footprint_max_bytes: 2.5 * GIB,
    agy_cpu_avg_pct: 18,
    nvme_temp_max_c: 39 + i,
    battery_watts_avg: 18,
    net_rx_delta_bytes: 10 * MIB,
    net_tx_delta_bytes: 2 * MIB,
    open_fds_max: 8400,
    health_score_min: 72,
  }));
  return {
    range,
    tier,
    points,
    smart_points: [
      { device_id: "disk0", captured_at_ms: NOW - 86_400_000, bytes_written_total: 122_000_000_000_000, percentage_used: 22 },
      { device_id: "disk0", captured_at_ms: NOW, bytes_written_total: 122_880_000_000_000, percentage_used: 22 },
    ],
    daily_writers: [
      { day_utc: "2026-12-14", app_group: "Antigravity", category: "antigravity", phys_written_bytes: 10 * GIB, logical_written_bytes: 15 * GIB, phys_read_bytes: 2 * GIB, peak_footprint_bytes: 2 * GIB, peak_cpu_pct: 40, updated_at_ms: NOW },
      { day_utc: "2026-12-15", app_group: "Antigravity", category: "antigravity", phys_written_bytes: 18 * GIB, logical_written_bytes: 32 * GIB, phys_read_bytes: 4 * GIB, peak_footprint_bytes: 2.5 * GIB, peak_cpu_pct: 55, updated_at_ms: NOW },
    ],
  };
}

export function makeSsdDetail() {
  const snap = makeSnapshot();
  const hist = makeHistory();
  return {
    ssd: snap.ssd,
    volumes: snap.volumes,
    nominal_tbw_presets: [
      { label: "256 GB TLC", capacity_gb: 256, rated_tbw: 150 },
      { label: "512 GB TLC", capacity_gb: 512, rated_tbw: 300 },
      { label: "1 TB TLC", capacity_gb: 1000, rated_tbw: 600 },
      { label: "2 TB TLC", capacity_gb: 2000, rated_tbw: 1200 },
    ],
    by_category: snap.processes_summary.by_category,
    top_writers: snap.top_writers,
    smart_history: hist.smart_points,
    daily_writers: hist.daily_writers,
    ramdisk_advice: {
      platform: "macOS",
      recommended: true,
      available_ram_bytes: 10 * GIB,
      suggested_size_mib: 2048,
      reason: "Sufficient free RAM and low swap pressure.",
      create_command: "diskutil erasevolume APFS AgyScratch $(hdiutil attach -nomount ram://4194304)",
      unmount_command: "diskutil eject /Volumes/AgyScratch",
    },
  };
}

export function makeAntigravityReport() {
  return {
    scan_id: "scan-1",
    started_at_ms: NOW - 30_200,
    finished_at_ms: NOW - 30_000,
    duration_ms: 200,
    roots_scanned: ["/Users/example/.gemini"],
    versions: [
      { component: "antigravity_desktop", display_name: "Antigravity Desktop", installed: true, version: "2.40.1", path: "/Applications/Antigravity.app", fixed_version: "2.40.1", status: "patched", installed_at_ms: NOW - 86_400_000, binary_mtime_ms: NOW - 86_400_000, binary_inode: 111, advisory_ids: [] },
      { component: "agy_cli", display_name: "Antigravity CLI", installed: true, version: "1.5.29", path: "/Users/example/.local/bin/agy", fixed_version: "1.5.31", status: "vulnerable", installed_at_ms: NOW - 172_800_000, binary_mtime_ms: null, binary_inode: 222, advisory_ids: ["AGY-ADV-2026-001"] },
      { component: "vscode_extension", display_name: "VS Code Extension", installed: false, version: null, path: null, fixed_version: null, status: "not_installed", installed_at_ms: null, binary_mtime_ms: null, binary_inode: null, advisory_ids: [] },
    ],
    advisories: [
      {
        id: "AGY-ADV-2026-001",
        title: "Background task log full-file rewrite (O_TRUNC)",
        severity: "critical",
        category: "ssd_wear",
        summary: "Truncates and rewrites task logs on each tick.",
        components: [],
        remediation: "Upgrade to 2.40.1 and restart stale daemons.",
        references: ["https://github.com/google-antigravity/antigravity-cli/issues/1641", "javascript:void(0)"],
      },
    ],
    daemons: [
      { descriptor_path: "/Users/example/.gemini/daemon/hub_4201.json", profile: "default", pid: 4201, http_port: 9001, https_port: null, ls_version: "2.39.0", alive: true, status: "vulnerable_live", disk_version: "2.40.1", started_before_update: true, elapsed_sec: 7200, footprint_bytes: 1.8 * GIB, phys_written_bytes: 18 * GIB, logical_written_bytes: 32 * GIB, write_bps: 12 * MIB, cpu_pct: 18, is_orphan: false, mtime_ms: NOW - 7200_000 },
      { descriptor_path: "/Users/example/.gemini/daemon/hub_4203.json", profile: "default", pid: 4203, http_port: 9002, https_port: null, ls_version: "2.40.1", alive: true, status: "patched", disk_version: "2.40.1", started_before_update: false, elapsed_sec: 300, footprint_bytes: 400 * MIB, phys_written_bytes: 20 * MIB, logical_written_bytes: 30 * MIB, write_bps: 0, cpu_pct: 1, is_orphan: false, mtime_ms: NOW - 300_000 },
      { descriptor_path: "/Users/example/.gemini/daemon/hub_4204.json", profile: "work", pid: 4204, http_port: 9003, https_port: null, ls_version: "2.40.0", alive: true, status: "stale_binary", disk_version: "2.40.1", started_before_update: true, elapsed_sec: 900, footprint_bytes: 500 * MIB, phys_written_bytes: 50 * MIB, logical_written_bytes: 60 * MIB, write_bps: 0, cpu_pct: 2, is_orphan: false, mtime_ms: NOW - 900_000 },
      { descriptor_path: "/Users/example/.gemini/daemon/hub_9999.json", profile: "default", pid: 9999, http_port: null, https_port: null, ls_version: null, alive: false, status: "dead_stale", disk_version: null, started_before_update: false, elapsed_sec: null, footprint_bytes: null, phys_written_bytes: null, logical_written_bytes: null, write_bps: null, cpu_pct: null, is_orphan: false, mtime_ms: NOW - 90_000 },
      { descriptor_path: "/Users/example/.gemini/daemon/hub_4205.json", profile: "alt", pid: 4205, http_port: null, https_port: null, ls_version: null, alive: true, status: "unknown", disk_version: null, started_before_update: false, elapsed_sec: 50, footprint_bytes: null, phys_written_bytes: null, logical_written_bytes: null, write_bps: null, cpu_pct: null, is_orphan: false, mtime_ms: NOW - 50_000 },
    ],
    task_logs: {
      total_count: 2,
      total_bytes: 60 * MIB,
      oversized_count: 2,
      critical_count: 1,
      hot_count: 1,
      truncation_events: 1,
      items: [
        { path: "/Users/example/.gemini/antigravity/brain/c1/.system_generated/tasks/task-1.log", profile: "default", conversation_id: "c1", filename: "task-1.log", size_bytes: 52 * MIB, mtime_ms: NOW - 300_000, inode: 10, severity: "critical", is_hot: false, is_duplicate: true, truncation_count: 3, max_line_bytes_sampled: 400_000, single_line_hazard: true, est_rewrite_gib_per_hr: 180.5 },
        { path: "/Users/example/.gemini/antigravity/brain/c2/.system_generated/tasks/task-2.log", profile: "default", conversation_id: "c2", filename: "task-2.log", size_bytes: 8 * MIB, mtime_ms: NOW - 5_000, inode: 11, severity: "warning", is_hot: true, is_duplicate: false, truncation_count: 0, max_line_bytes_sampled: 1024, single_line_hazard: false, est_rewrite_gib_per_hr: null },
      ],
    },
    sqlite_audit: {
      total_count: 3,
      total_bytes: 420 * MIB,
      total_wal_bytes: 90 * MIB,
      total_freelist_bytes: 45 * MIB,
      freelist_pct: 10.7,
      page_size_counts: { "4096": 1, "8192": 1, "32768": 1 },
      page_size_32k_count: 1,
      max_wal_ratio: 12.5,
      high_wal_count: 1,
      items: [
        { path: "/Users/example/.gemini/antigravity/conversation_summaries.db", profile: "default", filename: "conversation_summaries.db", db_bytes: 4 * MIB, wal_bytes: 50 * MIB, shm_bytes: 32768, page_size: 32768, page_count: 128, freelist_count: 20, freelist_bytes: 655360, freelist_pct: 15.6, change_counter: 900, wal_checkpoint_seq: 4, wal_salt: "abcd", wal_to_db_ratio: 12.5, wal_delta_bytes: 4 * MIB, mtime_ms: NOW - 10_000, is_summary_db: true, is_clone_suspect: true, severity: "warning" },
        { path: "/Users/example/.gemini/antigravity/state.db", profile: "default", filename: "state.db", db_bytes: 20 * MIB, wal_bytes: 1 * MIB, shm_bytes: 32768, page_size: 4096, page_count: 5120, freelist_count: 0, freelist_bytes: 0, freelist_pct: 0, change_counter: 12, wal_checkpoint_seq: 1, wal_salt: "ef01", wal_to_db_ratio: 0.05, wal_delta_bytes: 0, mtime_ms: NOW - 100_000, is_summary_db: false, is_clone_suspect: false, severity: "ok" },
      ],
    },
    profiles: [
      { profile: "antigravity", path: "/Users/example/.gemini/antigravity", exists: true, total_bytes: 3 * GIB, brain_bytes: 2 * GIB, conversations_bytes: 800 * MIB, log_bytes: 60 * MIB, other_bytes: 140 * MIB, brain_count: 100, annotation_count: 38, unannotated_gap: 62, db_count: 5, task_log_count: 10, size_estimated: true },
      { profile: "antigravity-ide", path: "/Users/example/.gemini/antigravity-ide", exists: true, total_bytes: 1.5 * GIB, brain_bytes: 1 * GIB, conversations_bytes: 400 * MIB, log_bytes: 10 * MIB, other_bytes: 90 * MIB, brain_count: 40, annotation_count: 40, unannotated_gap: 0, db_count: 3, task_log_count: 2, size_estimated: false },
    ],
    duplicates: {
      duplicate_conversation_count: 1,
      duplicate_bytes_est: 120 * MIB,
      items: [{ conversation_id: "conv-dup-1", profiles: ["antigravity", "antigravity-ide"], db_bytes_each: 120 * MIB, reclaimable_bytes_est: 120 * MIB }],
    },
    idle_churn: {
      detected: true,
      summary_db_mtime_ms: NOW - 10_000,
      summary_wal_bytes: 50 * MIB,
      summary_wal_delta_bytes: 4 * MIB,
      proto_mtime_ms: NOW - 12_000,
      proto_bytes: 2 * MIB,
      recent_annotation_updates: 14,
      unannotated_backlog: 62,
      active_task_logs: 0,
      note: "Summary WAL grew while no task logs were active.",
    },
    quota_watch: {
      configured: true,
      available: true,
      source_path: "/Users/example/.gemini/quota.json",
      last_updated_ms: NOW - 20_000,
      idle_drop_detected: true,
      note: "Remaining quota dropped 1.5% while idle.",
      buckets: [
        { name: "default", remaining_pct: 82.5, delta_pct: -1.5, reset_hint: "in 4h" },
        { name: "fast", remaining_pct: 95.0, delta_pct: null, reset_hint: null },
      ],
    },
    crash_logs: [
      { path: "/Users/example/.gemini/crashes/crash_100.log", profile: "default", filename: "crash_100.log", size_bytes: 40960, mtime_ms: NOW - 500_000, pid_hint: 100, pid_alive: false },
      { path: "/Users/example/.gemini/crashes/crash_4201.log", profile: "default", filename: "crash_4201.log", size_bytes: 2048, mtime_ms: NOW - 5_000, pid_hint: 4201, pid_alive: true },
    ],
  };
}

export function makeProcessesResponse() {
  const snap = makeSnapshot();
  return {
    captured_at_ms: NOW,
    total_processes: 3,
    returned_processes: 3,
    categories: snap.processes_summary.by_category,
    groups: [
      { app_group: "Antigravity", category: "antigravity", proc_count: 2, cpu_pct: 100.9, footprint_bytes: 2.7 * GIB, phys_written_bytes: 24 * GIB, logical_written_bytes: 64 * GIB, write_bps: 24 * MIB },
      { app_group: "System", category: "system", proc_count: 1, cpu_pct: 1.0, footprint_bytes: 40 * MIB, phys_written_bytes: 0, logical_written_bytes: 0, write_bps: 0 },
    ],
    processes: snap.top_writers,
  };
}

export function makePoliciesResponse() {
  return {
    guard_mode: "observe",
    meeting_guard: false,
    policies: [
      { rule_id: "ssd_write_rate_mibs", label: "SSD write rate", category: "ssd", enabled: true, warn_threshold: 50, crit_threshold: 200, unit: "MiB/s", action_mode: "notify", cooldown_sec: 300, sustain_sec: 10 },
      { rule_id: "cpu_total_pct", label: "Total CPU utilization", category: "cpu", enabled: 1, warn_threshold: 75, crit_threshold: 90, unit: "%", action_mode: "renice", cooldown_sec: 300, sustain_sec: 30 },
    ],
  };
}

export function makeQuarantineResponse() {
  return {
    items: [
      { item_id: "q-1", item_kind: "task_log", original_path: "/Users/example/.gemini/task-9.log", archive_path: "/Users/example/.agy-guard/q/q-1.gz", original_bytes: 10 * MIB, archive_bytes: 1 * MIB, sha256_hex: "a".repeat(64), compressed: true, status: "quarantined", created_at_ms: NOW - 3600_000, updated_at_ms: NOW - 3600_000, reason: "oversized" },
      { item_id: "q-2", item_kind: "stale_daemon", original_path: "/Users/example/.gemini/hub_1.json", archive_path: "/Users/example/.agy-guard/q/q-2", original_bytes: 256, archive_bytes: 256, sha256_hex: "b".repeat(64), compressed: 0, status: "restored", created_at_ms: NOW - 7200_000, updated_at_ms: NOW - 1000, reason: "dead" },
    ],
  };
}

export function makeBenchmark() {
  return {
    sample_count: 120,
    flush_batch_size: 60,
    modes: [
      { mode: "naive_json_rewrite", label: "Naive JSON rewrite", page_size: null, transactions: 120, bytes_written_est: 2_400_000, final_file_bytes: 40_000, wal_peak_bytes: 0, elapsed_ms: 42.3, bytes_per_sample: 20_000, amp_vs_coalesced: 48.0 },
      { mode: "naive_sqlite_32k_full", label: "SQLite 32 KiB FULL", page_size: 32768, transactions: 120, bytes_written_est: 400_000, final_file_bytes: 65_536, wal_peak_bytes: 131_072, elapsed_ms: 19.5, bytes_per_sample: 3_333, amp_vs_coalesced: 8.0 },
      { mode: "coalesced_sqlite_4k_strict", label: "Coalesced 4 KiB STRICT", page_size: 4096, transactions: 2, bytes_written_est: 50_000, final_file_bytes: 24_576, wal_peak_bytes: 16_384, elapsed_ms: 2.1, bytes_per_sample: 416, amp_vs_coalesced: 1.0 },
    ],
  };
}

export function makeStorageResponse() {
  return {
    edition: "rust",
    sqlite_version: "3.46.1",
    schema_version: 1,
    db_path: "/Users/example/.local/share/agy-guard/guard.db",
    memory_only: false,
    pragmas: {
      page_size: 4096,
      journal_mode: "wal",
      synchronous: "NORMAL",
      temp_store: "MEMORY",
      wal_autocheckpoint: 256,
      journal_size_limit: 4194304,
      auto_vacuum: "INCREMENTAL",
    },
    sizes: { db_bytes: 512_000, wal_bytes: 32_768, shm_bytes: 32_768, page_count: 125, freelist_count: 2, freelist_bytes: 8192 },
    tiers: {
      ring_len: 120,
      ring_capacity: 1800,
      pending_1m: 2,
      rollups_1m_count: 420,
      rollups_1h_count: 48,
      rollups_1d_count: 14,
      smart_snapshots_count: 12,
      process_writes_daily_count: 30,
      alerts_count: 7,
      policies_count: 14,
      quarantine_count: 2,
      audit_count: 9,
      scan_runs_count: 5,
    },
    self_budget: makeSnapshot().self_budget,
    last_flush_ms: NOW - 120_000,
    last_benchmark: null,
  };
}

export function makeSettings() {
  return {
    rated_tbw: 600,
    sample_interval_sec: 2,
    flush_interval_sec: 300,
    daily_write_budget_bytes: 5 * MIB,
    guard_mode: "observe",
    meeting_guard: false,
    gemini_roots: ["/Users/example/.gemini"],
    workspace_roots: ["/Users/example/src"],
    quota_cache_path: null,
    protected_names: ["postgres"],
    retention_1m_days: 7,
    retention_1h_days: 365,
    retention_1d_days: 3650,
    quarantine_dir: "/Users/example/.local/share/agy-guard/quarantine",
  };
}

export function makeDefaultRouter(overrides = {}) {
  const state = {
    authenticated: overrides.authenticated ?? true,
    role: overrides.role ?? "admin",
    tls_enabled: overrides.tls_enabled ?? false,
    policies: makePoliciesResponse(),
    settings: makeSettings(),
  };
  return async (req) => {
    if (overrides.handle) {
      const custom = await overrides.handle(req, state);
      if (custom) return custom;
    }
    const u = new URL(req.url, "http://127.0.0.1:8765");
    const p = u.pathname;
    if (p === "/healthz") return jsonResponse({ status: "ok", version: "1.2.0", edition: "rust", uptime_sec: 120 });
    if (p === "/api/v1/auth/status") {
      return jsonResponse({
        authenticated: state.authenticated,
        role: state.authenticated ? state.role : null,
        auth_mode: "token",
        tls_enabled: state.tls_enabled,
        expires_at_ms: state.authenticated ? NOW + 28_800_000 : null,
        csrf_token: state.authenticated ? "csrf-session-1" : null,
      });
    }
    if (p === "/api/v1/auth/csrf") return jsonResponse({ csrf_token: "csrf-pre-1" });
    if (p === "/api/v1/auth/login") {
      const body = JSON.parse(req.body ?? "{}");
      if (body.token === "bad") return jsonResponse({ error_code: "unauthorized", message: "Invalid token" }, 401);
      state.authenticated = true;
      state.role = body.token === "viewer-tok" ? "viewer" : "admin";
      return jsonResponse({ authenticated: true, role: state.role, csrf_token: "csrf-session-2", expires_at_ms: NOW + 28_800_000 });
    }
    if (p === "/api/v1/auth/logout") {
      state.authenticated = false;
      return jsonResponse({ ok: true });
    }
    if (p === "/api/v1/snapshot") return jsonResponse(makeSnapshot());
    if (p === "/api/v1/history") return jsonResponse(makeHistory(u.searchParams.get("range") ?? "1h"));
    if (p === "/api/v1/ssd") return jsonResponse(makeSsdDetail());
    if (p === "/api/v1/antigravity" || p === "/api/v1/antigravity/scan") return jsonResponse(makeAntigravityReport());
    if (p === "/api/v1/antigravity/update-component") {
      return jsonResponse({
        ok: true,
        component: "agy_cli",
        display_name: "Antigravity CLI (agy)",
        installed: true,
        installed_version: "1.5.30",
        fixed_version: "1.5.31",
        dry_run: true,
        method: "cli_update",
        supported: true,
        outcome: "dry_run",
        message: "Dry run: ready to update Antigravity CLI (agy).",
        command_display: ["/Users/example/.gemini/bin/agy", "update"],
        manual_steps: ["Restart older daemons if prompted."],
        docs_url: "https://antigravity.google/docs/changelog/?tab=cli#rel-cli-1.5.31",
        warning: null,
        requires_restart_of_pids: [],
        exit_code: null,
        output_excerpt: "",
        new_version: null,
        rescan_recommended: false,
        audit_seq: 9,
      });
    }
    if (p === "/api/v1/antigravity/probe-log") {
      return jsonResponse({
        path: "/Users/example/.gemini/task-1.log",
        started_at_ms: NOW,
        duration_ms: 1000,
        interval_ms: 20,
        sample_count: 4,
        initial_bytes: 10000,
        final_bytes: 12000,
        net_delta_bytes: 2000,
        initial_inode: 10,
        final_inode: 11,
        inode_changed: true,
        truncation_count: 1,
        zero_drop_count: 1,
        agy_phys_write_delta_bytes: 40000,
        agy_logical_write_delta_bytes: 24000,
        empirical_waf: 20,
        verdict: "truncation_detected",
        summary: "File dropped to zero bytes during sampling.",
        samples: [
          { elapsed_ms: 0, size_bytes: 10000, inode: 10, truncated: false },
          { elapsed_ms: 20, size_bytes: 0, inode: 10, truncated: true },
          { elapsed_ms: 40, size_bytes: 6000, inode: 11, truncated: true },
          { elapsed_ms: 60, size_bytes: 12000, inode: 11, truncated: false },
        ],
      });
    }
    if (p === "/api/v1/workspace/audit") {
      return jsonResponse({
        path: "/Users/example/src/repo",
        scanned_at_ms: NOW,
        exists: true,
        ignore_files: [
          { name: ".antigravityignore", exists: true, pattern_count: 3 },
          { name: ".geminiignore", exists: false, pattern_count: 0 },
        ],
        has_vscode_watcher_exclude: false,
        unignored_dirs: [{ rel_path: "target", kind: "rust", reason: "Build artifacts" }],
        large_single_line_files: [{ rel_path: "bundle.min.js", size_bytes: 2 * MIB, max_line_bytes: 1 * MIB, reason: "Single line > 256 KiB" }],
        missing_patterns: ["target/", "node_modules/"],
        risk_level: "high",
        recommended_ignore_text: "target/\nnode_modules/\n",
        recommended_vscode_settings: { "files.watcherExclude": { "**/target/**": true } },
        skipped_entries: 2,
        capped: true,
      });
    }
    if (p === "/api/v1/workspace/apply-exclusions") {
      const body = JSON.parse(req.body ?? "{}");
      return jsonResponse({
        ok: true,
        path: body.path,
        target: body.target,
        target_file: `${body.path}/.antigravityignore`,
        dry_run: Boolean(body.dry_run),
        added_patterns: ["target/"],
        backup_item_id: body.dry_run ? null : "q-bak-1",
        preview_text: "+ target/\n",
        message: body.dry_run ? "Ready to merge 1 pattern." : "Merged 1 pattern.",
        audit_seq: 12,
      });
    }
    if (p === "/api/v1/remediate") {
      const body = JSON.parse(req.body ?? "{}");
      return jsonResponse({
        kind: body.kind,
        dry_run: Boolean(body.dry_run),
        results: body.paths.map((pth) => ({
          path: pth,
          ok: true,
          outcome: body.dry_run ? "dry_run" : "ok",
          message: body.dry_run ? "Eligible" : "Moved to quarantine",
          item_id: body.dry_run ? null : "q-new",
          original_bytes: 1024,
          archive_bytes: 256,
          sha256_hex: "c".repeat(64),
        })),
        total_reclaimed_bytes: 1024 * body.paths.length,
        audit_seq: 13,
      });
    }
    if (p === "/api/v1/quarantine") return jsonResponse(makeQuarantineResponse());
    if (p.startsWith("/api/v1/quarantine/") && p.endsWith("/restore")) {
      const body = JSON.parse(req.body ?? "{}");
      return jsonResponse({
        ok: true,
        item_id: "q-1",
        dry_run: Boolean(body.dry_run),
        original_path: "/Users/example/.gemini/task-9.log",
        sha256_verified: true,
        message: body.dry_run ? "Safe to restore" : "Restored cleanly",
        audit_seq: 14,
      });
    }
    if (p === "/api/v1/cycle/preflight") {
      return jsonResponse({
        checked_at_ms: NOW,
        active_hot_logs: 1,
        active_wal_bytes: 4 * MIB,
        plans: [
          { pid: 4201, name: "language_server", app_group: "Antigravity", alive: true, eligible: true, busy: true, busy_reasons: ["Hot log active"], blocked_reason: null, cooldown_remaining_sec: 0, ls_version: "2.39.0", footprint_bytes: GIB, phys_written_bytes: 18 * GIB, recommended_action: "Wait or force graceful stop" },
          { pid: 4203, name: "language_server", app_group: "Antigravity", alive: true, eligible: true, busy: false, busy_reasons: [], blocked_reason: null, cooldown_remaining_sec: 0, ls_version: null, footprint_bytes: 400 * MIB, phys_written_bytes: 10 * MIB, recommended_action: "Graceful SIGTERM" },
          { pid: 1, name: "launchd", app_group: "System", alive: true, eligible: false, busy: false, busy_reasons: [], blocked_reason: "Protected PID 1", cooldown_remaining_sec: 60, ls_version: null, footprint_bytes: 40 * MIB, phys_written_bytes: 0, recommended_action: "Skip" },
        ],
      });
    }
    if (p === "/api/v1/cycle/execute") {
      const body = JSON.parse(req.body ?? "{}");
      return jsonResponse({
        dry_run: Boolean(body.dry_run),
        results: body.pids.map((pid) => ({ pid, ok: true, outcome: body.dry_run ? "dry_run" : "ok", message: "SIGTERM sent", audit_seq: 15 })),
      });
    }
    if (p === "/api/v1/processes") return jsonResponse(makeProcessesResponse());
    if (/^\/api\/v1\/processes\/\d+\/action$/.test(p)) {
      const body = JSON.parse(req.body ?? "{}");
      return jsonResponse({ ok: true, pid: 4201, action: body.action, dry_run: Boolean(body.dry_run), outcome: body.dry_run ? "dry_run" : "ok", message: "Done", audit_seq: 16 });
    }
    if (/^\/api\/v1\/processes\/\d+$/.test(p)) {
      const pid = Number(p.split("/").pop());
      const proc = pid === 1 ? makeSnapshot().top_writers[2] : makeProcess({ pid });
      return jsonResponse({
        process: proc,
        parent_chain: pid === 1 ? [] : [{ pid: 1, name: "launchd", app_group: "System" }, { pid: 900, name: "Antigravity", app_group: "Antigravity" }],
        children: pid === 1 ? [] : [{ pid: 4202, name: "agy-helper", cpu_pct: 12, footprint_bytes: 200 * MIB, phys_written_bytes: 100 * MIB }],
        allowed_actions: pid === 1 ? [] : ["renice", "pause", "resume", "term"],
        history: [
          { ts_ms: NOW - 4000, cpu_pct: 10, footprint_bytes: GIB, write_bps: 2 * MIB },
          { ts_ms: NOW - 2000, cpu_pct: 20, footprint_bytes: 1.5 * GIB, write_bps: 8 * MIB },
        ],
      });
    }
    if (p === "/api/v1/policies") {
      if (req.method === "POST") {
        const body = JSON.parse(req.body ?? "{}");
        if (body.guard_mode) state.policies.guard_mode = body.guard_mode;
        if (typeof body.meeting_guard === "boolean") state.policies.meeting_guard = body.meeting_guard;
        if (Array.isArray(body.policies)) {
          for (const upd of body.policies) {
            const idx = state.policies.policies.findIndex((r) => r.rule_id === upd.rule_id);
            if (idx >= 0) state.policies.policies[idx] = { ...state.policies.policies[idx], ...upd };
          }
        }
      }
      return jsonResponse(structuredClone(state.policies));
    }
    if (p === "/api/v1/alerts") {
      return jsonResponse({
        alerts: [
          makeAlert(),
          makeAlert({ alert_id: "alrt-2", severity: "warning", state: "resolved", title: "Old warning", remediation_hint: "", evidence_json: { note: "ok" } }),
        ],
        counts: { open_count: 1, ack_count: 0, muted_count: 0, resolved_count: 1, critical_open: 1, warning_open: 0 },
      });
    }
    if (p.startsWith("/api/v1/alerts/") && p.endsWith("/state")) {
      const body = JSON.parse(req.body ?? "{}");
      return jsonResponse({ ok: true, alert: makeAlert({ state: body.state }), audit_seq: 17 });
    }
    if (p === "/api/v1/audit") {
      return jsonResponse({
        total_entries: 1,
        entries: [
          { seq: 1, created_at_ms: NOW - 5000, actor: "admin", action: "policy.update", target: "/Users/example/workstation-01", outcome: "ok", detail_json: '{"guard_mode":"observe"}', prev_hash: "0".repeat(64), entry_hash: "d".repeat(64) },
        ],
      });
    }
    if (p === "/api/v1/audit/verify") {
      return jsonResponse({ valid: true, checked_entries: 1, head_hash: "d".repeat(64), broken_seq: null, reason: null });
    }
    if (p === "/api/v1/storage") return jsonResponse(makeStorageResponse());
    if (p === "/api/v1/storage/action") {
      const body = JSON.parse(req.body ?? "{}");
      return jsonResponse({
        ok: true,
        action: body.action,
        message: `${body.action} succeeded`,
        detail: body.action === "benchmark" ? makeBenchmark() : { ok: true },
        audit_seq: 18,
      });
    }
    if (p === "/api/v1/settings") {
      if (req.method === "POST") {
        state.settings = { ...state.settings, ...JSON.parse(req.body ?? "{}") };
      }
      return jsonResponse({ settings: structuredClone(state.settings) });
    }
    if (p === "/api/v1/export") {
      const fmt = u.searchParams.get("format") ?? "json";
      const ext = fmt === "markdown" ? "md" : fmt;
      return textResponse(`# Report (${fmt})\n`, 200, {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Disposition": `attachment; filename="report.${ext}"`,
        "X-Report-SHA256": "e".repeat(64),
      });
    }
    return jsonResponse({ error_code: "not_found", message: "Not found" }, 404);
  };
}
