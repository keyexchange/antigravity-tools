//! Live telemetry collector with injectable `PlatformProbe`, real `LinuxProbe`
//! and `MacOsProbe`, strict binary allow-list (zero shell invocation), rolling
//! rate deltas, and anomaly detection (leaks, indexing loops, orphans, dup LS).
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use crate::config::{is_protected_process_name, mask_serial, now_ms, redact_cmdline};
use crate::models::{
    AgySummary, AlertsSummary, BatteryInfo, CategorySummary, FdInfo, HostInfo, MemoryInfo,
    NetworkInfo, NvmeSmart, ProcessChildRef, ProcessDetailResponse, ProcessGroup,
    ProcessHistoryPoint, ProcessItem, ProcessListResponse, ProcessParentRef, ProcessesSummary,
    SelfBudget, Settings, Snapshot, SsdInfo, SsdIoInfo, SwapFileInfo, ThermalInfo, ThermalZone,
    VolumeInfo,
};
use crate::parsers::{
    categorize_process, category_label, compute_cpu_info, compute_endurance, compute_health_score,
    linear_regression_slope_mib_per_min, mark_primary_volume, parse_df_output, parse_diskutil_info,
    parse_ioreg_battery, parse_ioreg_block_stats, parse_ioreg_cpu_clusters, parse_ioreg_nvme,
    parse_memory_pressure, parse_netstat_ib, parse_nvme_cli_json, parse_nvme_smart_log,
    parse_os_release, parse_passwd_users, parse_pmset_therm, parse_proc_cmdline,
    parse_proc_cpuinfo_brand, parse_proc_diskstats, parse_proc_file_nr, parse_proc_loadavg,
    parse_proc_meminfo, parse_proc_mounts, parse_proc_net_dev, parse_proc_pid_io,
    parse_proc_pid_stat, parse_proc_pid_status, parse_proc_stat, parse_proc_swaps,
    parse_proc_uptime, parse_proc_vmstat, parse_ps_output, parse_smartctl_json, parse_swapusage,
    parse_sysctl_boottime, parse_sysctl_loadavg, parse_vm_stat, pressure_label, round2,
    split_ps_command, waf_risk_for_free_pct, DiskIoCounters, NetCounters,
};
use crate::{EDITION, SCHEMA_VERSION, VERSION};
use agy_guard_darwin::{CpuTicks, ProcRusage, NVME_SMART_LOG_LEN};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Maximum wall-clock duration for a single allow-listed OS telemetry command.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_COMMAND_STDOUT_BYTES: u64 = 16 * 1024 * 1024;
const COMMAND_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Return `true` when a `smartctl` exit code still represents a readable report.
///
/// `smartctl` encodes status as a bitmask: bit 0 is command-line parse failure
/// and bit 1 is device-open failure; higher bits (2..=7) report SMART command,
/// health, prefail, or error-log flags that must still be parsed.
pub fn smartctl_exit_ok(code: i32) -> bool {
    code >= 0 && (code & 0x03) == 0
}

/// Strict hardcoded binary allow-list for external read-only telemetry commands.
/// Shell binaries (`sh`, `bash`, `zsh`) are strictly forbidden.
pub const ALLOWED_BINARIES: &[&str] = &[
    "/usr/sbin/ioreg",
    "/usr/sbin/sysctl",
    "/usr/bin/vm_stat",
    "/usr/bin/memory_pressure",
    "/usr/bin/pmset",
    "/usr/sbin/netstat",
    "/usr/sbin/diskutil",
    "/usr/bin/sw_vers",
    "/bin/ps",
    "/bin/df",
    "/usr/sbin/smartctl",
    "/usr/bin/smartctl",
    "/usr/sbin/nvme",
    "/usr/bin/nvme",
];

/// Abstraction over running allow-listed read-only OS commands without a shell.
pub trait CommandRunner: Send + Sync {
    fn run(&self, bin: &str, args: &[&str]) -> Option<String>;

    /// Run a command and return `(exit_code, stdout)` so callers like `smartctl`
    /// can inspect bitmask exit statuses.
    fn run_with_status(&self, bin: &str, args: &[&str]) -> Option<(i32, String)> {
        self.run(bin, args).map(|out| (0, out))
    }
}

fn run_command_with_timeout(bin: &str, args: &[&str], timeout: Duration) -> Option<(i32, String)> {
    let mut child = Command::new(bin)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take(MAX_COMMAND_STDOUT_BYTES).read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return None;
                }
                std::thread::sleep((deadline - now).min(COMMAND_POLL_INTERVAL));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    };

    let buf = reader.join().ok()?;
    let code = status.code()?;
    Some((code, String::from_utf8_lossy(&buf).into_owned()))
}

/// Production `CommandRunner` enforcing `ALLOWED_BINARIES`, locale isolation,
/// and a bounded timeout without ever invoking a shell.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowListedCommandRunner;

impl CommandRunner for AllowListedCommandRunner {
    fn run_with_status(&self, bin: &str, args: &[&str]) -> Option<(i32, String)> {
        if !ALLOWED_BINARIES.contains(&bin) {
            return None;
        }
        if args.iter().any(|a| a.contains('\0')) {
            return None;
        }
        run_command_with_timeout(bin, args, COMMAND_TIMEOUT)
    }

    fn run(&self, bin: &str, args: &[&str]) -> Option<String> {
        let (code, out) = self.run_with_status(bin, args)?;
        if bin.ends_with("/smartctl") {
            if !smartctl_exit_ok(code) || out.is_empty() {
                return None;
            }
        } else if code != 0 {
            return None;
        }
        Some(out)
    }
}

/// Abstraction over `agy-guard-darwin` native macOS calls.
pub trait DarwinBackend: Send + Sync {
    fn read_nvme_smart(&self) -> Result<[u8; NVME_SMART_LOG_LEN], String>;
    fn proc_rusage(&self, pid: i32) -> Result<ProcRusage, String>;
    fn proc_fd_count(&self, pid: i32) -> Result<u32, String>;
    fn cpu_ticks(&self) -> Result<Vec<CpuTicks>, String>;
}

/// Live `DarwinBackend` forwarding directly to `agy_guard_darwin`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealDarwinBackend;

impl DarwinBackend for RealDarwinBackend {
    fn read_nvme_smart(&self) -> Result<[u8; NVME_SMART_LOG_LEN], String> {
        agy_guard_darwin::read_nvme_smart()
    }
    fn proc_rusage(&self, pid: i32) -> Result<ProcRusage, String> {
        agy_guard_darwin::proc_rusage(pid)
    }
    fn proc_fd_count(&self, pid: i32) -> Result<u32, String> {
        agy_guard_darwin::proc_fd_count(pid)
    }
    fn cpu_ticks(&self) -> Result<Vec<CpuTicks>, String> {
        agy_guard_darwin::cpu_ticks()
    }
}

/// Raw process observation returned by a `PlatformProbe` prior to delta calculation.
#[derive(Debug, Clone, Default)]
pub struct RawProcess {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub user: String,
    pub name: String,
    pub exe_path: String,
    pub cmdline_raw: String,
    pub state: String,
    pub elapsed_sec: u64,
    pub start_time_ms: i64,
    pub cpu_pct_hint: Option<f64>,
    pub cpu_time_ticks: Option<u64>,
    pub mem_pct: f64,
    pub rss_bytes: u64,
    pub vsz_bytes: u64,
    pub footprint_bytes: u64,
    pub peak_footprint_bytes: u64,
    pub phys_read_bytes: u64,
    pub phys_written_bytes: u64,
    pub logical_written_bytes: u64,
    pub pageins: u64,
    pub interrupt_wakeups: u64,
    pub idle_wakeups: u64,
    pub open_fds: Option<u32>,
    pub io_available: bool,
}

/// Raw point-in-time platform reading produced by a `PlatformProbe`.
#[derive(Debug, Clone, Default)]
pub struct RawSample {
    pub captured_at_ms: i64,
    pub host: HostInfo,
    pub cpu_ticks: Vec<CpuTicks>,
    pub perf_cores: u32,
    pub eff_cores: u32,
    pub cpu_clusters: Vec<String>,
    pub load: (f64, f64, f64),
    pub memory: MemoryInfo,
    pub ssd: SsdInfo,
    pub disk_io: DiskIoCounters,
    pub volumes: Vec<VolumeInfo>,
    pub thermal: ThermalInfo,
    pub battery: BatteryInfo,
    pub net: NetCounters,
    pub fds: FdInfo,
    pub processes: Vec<RawProcess>,
}

/// Injectable platform telemetry probe.
pub trait PlatformProbe: Send + Sync {
    fn sample(&self, now_ms: i64) -> RawSample;
}

/// Construct the default live `PlatformProbe` for the current operating system.
pub fn default_probe() -> Box<dyn PlatformProbe> {
    #[cfg(target_os = "macos")]
    {
        Box::new(MacOsProbe::new(
            Box::new(AllowListedCommandRunner),
            Box::new(RealDarwinBackend),
        ))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Box::new(LinuxProbe::system())
    }
}

// --- LinuxProbe ---

/// Real Linux telemetry probe reading `/proc`, `/sys`, `/etc`, and optional `smartctl`/`nvme`.
pub struct LinuxProbe {
    pub proc_root: PathBuf,
    pub sys_root: PathBuf,
    pub etc_root: PathBuf,
    pub runner: Box<dyn CommandRunner>,
    pub use_statvfs: bool,
}

impl LinuxProbe {
    pub fn system() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            sys_root: PathBuf::from("/sys"),
            etc_root: PathBuf::from("/etc"),
            runner: Box::new(AllowListedCommandRunner),
            use_statvfs: true,
        }
    }

    pub fn with_roots(
        proc_root: PathBuf,
        sys_root: PathBuf,
        etc_root: PathBuf,
        runner: Box<dyn CommandRunner>,
        use_statvfs: bool,
    ) -> Self {
        Self {
            proc_root,
            sys_root,
            etc_root,
            runner,
            use_statvfs,
        }
    }

    fn read_str(&self, p: PathBuf) -> String {
        fs::read_to_string(p).unwrap_or_default()
    }

    fn probe_ssd(&self) -> SsdInfo {
        let nvme_class = self.sys_root.join("class/nvme");
        let mut dev_name = None;
        if let Ok(entries) = fs::read_dir(&nvme_class) {
            let mut names: Vec<String> = entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("nvme") && n.chars().all(|c| c.is_ascii_alphanumeric()))
                .collect();
            names.sort();
            dev_name = names.into_iter().next();
        }
        let Some(ctrl) = dev_name else {
            return SsdInfo {
                available: false,
                source_kind: "unavailable".to_string(),
                unavailable_reason: Some(
                    "No NVMe controller found under /sys/class/nvme (common in VMs and containers)."
                        .to_string(),
                ),
                serial_masked: "****".to_string(),
                smart_status: "Unavailable".to_string(),
                ..SsdInfo::default()
            };
        };
        let ctrl_dir = nvme_class.join(&ctrl);
        let model = self.read_str(ctrl_dir.join("model")).trim().to_string();
        let fw = self
            .read_str(ctrl_dir.join("firmware_rev"))
            .trim()
            .to_string();
        let serial_raw = self.read_str(ctrl_dir.join("serial"));
        let serial_masked = mask_serial(&serial_raw);
        let ns = format!("{ctrl}n1");
        let cap_sectors = self
            .read_str(self.sys_root.join("block").join(&ns).join("size"))
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        let block_size = self
            .read_str(
                self.sys_root
                    .join("block")
                    .join(&ns)
                    .join("queue/logical_block_size"),
            )
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        let discard_max = self
            .read_str(
                self.sys_root
                    .join("block")
                    .join(&ns)
                    .join("queue/discard_max_bytes"),
            )
            .trim()
            .parse::<u64>()
            .ok();

        let dev_path = format!("/dev/{ctrl}");
        let mut smart_opt: Option<(NvmeSmart, &str, Option<bool>)> = None;
        for bin in ["/usr/sbin/smartctl", "/usr/bin/smartctl"] {
            if let Some((code, out)) = self.runner.run_with_status(bin, &["-j", "-a", &dev_path]) {
                if smartctl_exit_ok(code) {
                    if let Some(parsed) = parse_smartctl_json(&out) {
                        smart_opt = Some((parsed.smart, "smartctl_json", parsed.smart_passed));
                        break;
                    }
                }
            }
        }
        if smart_opt.is_none() {
            for bin in ["/usr/sbin/nvme", "/usr/bin/nvme"] {
                if let Some(out) = self
                    .runner
                    .run(bin, &["smart-log", "-o", "json", &dev_path])
                {
                    if let Some(smart) = parse_nvme_cli_json(&out) {
                        smart_opt = Some((smart, "nvme_cli_json", None));
                        break;
                    }
                }
            }
        }

        match smart_opt {
            Some((smart, src, passed)) => SsdInfo {
                available: true,
                source_kind: src.to_string(),
                unavailable_reason: None,
                device_id: ns,
                model_name: model,
                firmware_rev: fw,
                serial_masked,
                capacity_bytes: cap_sectors.saturating_mul(512),
                block_size_bytes: block_size,
                trim_supported: discard_max.map(|d| d > 0),
                smart_status: match passed {
                    Some(true) => "Verified".to_string(),
                    Some(false) => "Failing".to_string(),
                    None if smart.critical_warning == 0 => "Verified".to_string(),
                    None => "Warning".to_string(),
                },
                smart,
                ..SsdInfo::default()
            },
            None => SsdInfo {
                available: false,
                source_kind: "sysfs_only".to_string(),
                unavailable_reason: Some(
                    "NVMe device detected, but SMART log requires smartctl or nvme-cli with read permission."
                        .to_string(),
                ),
                device_id: ns,
                model_name: model,
                firmware_rev: fw,
                serial_masked,
                capacity_bytes: cap_sectors.saturating_mul(512),
                block_size_bytes: block_size,
                trim_supported: discard_max.map(|d| d > 0),
                smart_status: "Unavailable".to_string(),
                ..SsdInfo::default()
            },
        }
    }

    fn probe_thermal(&self, nvme_temp_c: Option<f64>, battery_temp_c: Option<f64>) -> ThermalInfo {
        let mut zones = Vec::new();
        if let Ok(entries) = fs::read_dir(self.sys_root.join("class/thermal")) {
            let mut list: Vec<_> = entries.flatten().collect();
            list.sort_by_key(|e| e.file_name());
            for entry in list {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.starts_with("thermal_zone") {
                    continue;
                }
                let p = entry.path();
                if let Ok(mc) = self.read_str(p.join("temp")).trim().parse::<i64>() {
                    let label = self.read_str(p.join("type")).trim().to_string();
                    zones.push(ThermalZone {
                        name: if label.is_empty() { name } else { label },
                        temp_c: round2(mc as f64 / 1000.0),
                    });
                }
            }
        }
        let max_t = zones
            .iter()
            .map(|z| z.temp_c)
            .chain(nvme_temp_c)
            .fold(0.0f64, f64::max);
        let (state, warning_note) = if max_t >= 85.0 {
            (
                "critical".to_string(),
                Some(format!("Peak thermal sensor reached {max_t:.1} C.")),
            )
        } else if max_t >= 70.0 {
            (
                "warning".to_string(),
                Some(format!("Peak thermal sensor reached {max_t:.1} C.")),
            )
        } else {
            ("nominal".to_string(), None)
        };
        ThermalInfo {
            state,
            nvme_temp_c,
            battery_temp_c,
            zones,
            warning_note,
        }
    }

    fn probe_battery(&self) -> BatteryInfo {
        let ps_dir = self.sys_root.join("class/power_supply");
        let Ok(entries) = fs::read_dir(&ps_dir) else {
            return BatteryInfo::default();
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if self.read_str(p.join("type")).trim() != "Battery" {
                continue;
            }
            let status = self.read_str(p.join("status")).trim().to_string();
            let charge_pct = self
                .read_str(p.join("capacity"))
                .trim()
                .parse::<f64>()
                .ok()
                .map(round2);
            let cycle_count = self
                .read_str(p.join("cycle_count"))
                .trim()
                .parse::<u32>()
                .ok();
            let voltage_mv = self
                .read_str(p.join("voltage_now"))
                .trim()
                .parse::<u64>()
                .ok()
                .map(|uv| (uv / 1000) as u32);
            let current_ma = self
                .read_str(p.join("current_now"))
                .trim()
                .parse::<i64>()
                .ok()
                .map(|ua| ua / 1000);
            let is_charging = status == "Charging";
            let external_connected = is_charging || status == "Full" || status == "Not charging";
            let signed_ma = current_ma.map(|a| if status == "Discharging" { -a.abs() } else { a });
            let power_watts = self
                .read_str(p.join("power_now"))
                .trim()
                .parse::<f64>()
                .ok()
                .map(|uw| {
                    let w = uw / 1_000_000.0;
                    round2(if status == "Discharging" { -w.abs() } else { w })
                })
                .or_else(|| match (voltage_mv, signed_ma) {
                    (Some(v), Some(a)) => Some(round2(f64::from(v) * a as f64 / 1_000_000.0)),
                    _ => None,
                });
            let full = self
                .read_str(p.join("energy_full"))
                .trim()
                .parse::<f64>()
                .ok();
            let design = self
                .read_str(p.join("energy_full_design"))
                .trim()
                .parse::<f64>()
                .ok();
            let health_pct = match (full, design) {
                (Some(f), Some(d)) if d > 0.0 => Some(round2(((f / d) * 100.0).min(100.0))),
                _ => None,
            };
            let temperature_c = self
                .read_str(p.join("temp"))
                .trim()
                .parse::<f64>()
                .ok()
                .map(|t| round2(t / 10.0));
            return BatteryInfo {
                present: true,
                charge_pct,
                is_charging,
                external_connected,
                cycle_count,
                health_pct,
                voltage_mv,
                amperage_ma: signed_ma,
                power_watts,
                temperature_c,
                time_remaining_min: None,
            };
        }
        BatteryInfo::default()
    }
}

impl PlatformProbe for LinuxProbe {
    fn sample(&self, now_ms: i64) -> RawSample {
        let page_size = agy_guard_sys::page_size_bytes();
        let clk_tck = agy_guard_sys::clock_ticks_per_sec().max(1);
        let users = parse_passwd_users(&self.read_str(self.etc_root.join("passwd")));
        let cur_uid = agy_guard_sys::current_uid();
        let username = std::env::var("USER")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| users.get(&cur_uid).cloned())
            .unwrap_or_else(|| cur_uid.to_string());

        let (os_name, os_version) =
            parse_os_release(&self.read_str(self.etc_root.join("os-release")));
        let hostname = self
            .read_str(self.proc_root.join("sys/kernel/hostname"))
            .trim()
            .to_string();
        let kernel_version = self
            .read_str(self.proc_root.join("sys/kernel/osrelease"))
            .trim()
            .to_string();
        let cpu_brand = parse_proc_cpuinfo_brand(&self.read_str(self.proc_root.join("cpuinfo")))
            .unwrap_or_else(|| std::env::consts::ARCH.to_string());
        let uptime_sec = parse_proc_uptime(&self.read_str(self.proc_root.join("uptime")));
        let (cpu_ticks, btime_opt) = parse_proc_stat(&self.read_str(self.proc_root.join("stat")));
        let boot_time_ms = btime_opt
            .map(|s| (s as i64).saturating_mul(1000))
            .unwrap_or_else(|| now_ms.saturating_sub((uptime_sec as i64).saturating_mul(1000)));
        let load = parse_proc_loadavg(&self.read_str(self.proc_root.join("loadavg")));

        let mi = parse_proc_meminfo(&self.read_str(self.proc_root.join("meminfo")));
        let vm = parse_proc_vmstat(&self.read_str(self.proc_root.join("vmstat")));
        let swapfiles = parse_proc_swaps(&self.read_str(self.proc_root.join("swaps")));
        let total_bytes = mi.get("MemTotal").copied().unwrap_or(0);
        let free_bytes = mi.get("MemFree").copied().unwrap_or(0);
        let available_bytes = mi.get("MemAvailable").copied().unwrap_or(free_bytes);
        let used_bytes = total_bytes.saturating_sub(available_bytes);
        let active_bytes = mi.get("Active").copied().unwrap_or(0);
        let inactive_bytes = mi.get("Inactive").copied().unwrap_or(0);
        let wired_bytes = mi
            .get("Unevictable")
            .copied()
            .unwrap_or(0)
            .saturating_add(mi.get("SUnreclaim").copied().unwrap_or(0));
        let file_backed_bytes = mi.get("Cached").copied().unwrap_or(0);
        let anonymous_bytes = mi.get("AnonPages").copied().unwrap_or(0);
        let swap_total_bytes = mi.get("SwapTotal").copied().unwrap_or(0);
        let swap_free_bytes = mi.get("SwapFree").copied().unwrap_or(0);
        let swap_used_bytes = swap_total_bytes.saturating_sub(swap_free_bytes);
        let used_pct = if total_bytes > 0 {
            round2((used_bytes as f64 / total_bytes as f64) * 100.0)
        } else {
            0.0
        };
        let avail_pct = if total_bytes > 0 {
            (available_bytes as f64 / total_bytes as f64) * 100.0
        } else {
            100.0
        };
        let pressure_level = if avail_pct < 5.0 {
            4
        } else if avail_pct < 15.0 {
            2
        } else {
            1
        };
        let combined_used_bytes = used_bytes.saturating_add(swap_used_bytes);
        let combined_ratio_pct = if total_bytes > 0 {
            round2((combined_used_bytes as f64 / total_bytes as f64) * 100.0)
        } else {
            0.0
        };
        let pswpin = vm.get("pswpin").copied().unwrap_or(0);
        let pswpout = vm.get("pswpout").copied().unwrap_or(0);
        let memory = MemoryInfo {
            total_bytes,
            used_bytes,
            available_bytes,
            free_bytes,
            active_bytes,
            inactive_bytes,
            wired_bytes,
            compressed_bytes: 0,
            compressor_stored_bytes: 0,
            compressor_ratio: None,
            purgeable_bytes: mi.get("SReclaimable").copied().unwrap_or(0),
            file_backed_bytes,
            anonymous_bytes,
            used_pct,
            pressure_level,
            pressure_label: pressure_label(pressure_level).to_string(),
            pressure_free_pct: Some(round2(avail_pct)),
            swap_total_bytes,
            swap_used_bytes,
            swap_free_bytes,
            swap_encrypted: None,
            swapfile_count: swapfiles.len() as u32,
            swapfiles,
            combined_used_bytes,
            combined_ratio_pct,
            swapins_total_bytes: pswpin.saturating_mul(page_size),
            swapouts_total_bytes: pswpout.saturating_mul(page_size),
            swapout_bps: 0.0,
            swapin_bps: 0.0,
            pageins_total: vm.get("pgpgin").copied().unwrap_or(0),
            pageouts_total: vm.get("pgpgout").copied().unwrap_or(0),
            compressions_total: 0,
            decompressions_total: 0,
            page_size_bytes: page_size,
        };

        let disk_io = parse_proc_diskstats(&self.read_str(self.proc_root.join("diskstats")));
        let net = parse_proc_net_dev(&self.read_str(self.proc_root.join("net/dev")));

        let mut volumes = Vec::new();
        if self.use_statvfs {
            for (dev, mnt, fs_type) in
                parse_proc_mounts(&self.read_str(self.proc_root.join("mounts")))
            {
                if let Ok(u) = agy_guard_sys::statvfs_usage(Path::new(&mnt)) {
                    if u.total_bytes == 0 {
                        continue;
                    }
                    let free_pct = round2((u.free_bytes as f64 / u.total_bytes as f64) * 100.0);
                    let used_p = round2((100.0 - free_pct).clamp(0.0, 100.0));
                    volumes.push(VolumeInfo {
                        mount_point: mnt,
                        device: dev,
                        fs_type,
                        total_bytes: u.total_bytes,
                        used_bytes: u.used_bytes,
                        free_bytes: u.free_bytes,
                        used_pct: used_p,
                        free_pct,
                        is_primary_data: false,
                        waf_risk: waf_risk_for_free_pct(free_pct),
                    });
                }
            }
            mark_primary_volume(&mut volumes);
        }

        let ssd = self.probe_ssd();
        let battery = self.probe_battery();
        let thermal = self.probe_thermal(ssd.smart.temperature_c, battery.temperature_c);

        let mut processes = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.proc_root) {
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().into_owned();
                if fname.is_empty() || !fname.chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                let pdir = entry.path();
                let Some(st) = parse_proc_pid_stat(&self.read_str(pdir.join("stat"))) else {
                    continue;
                };
                let status = parse_proc_pid_status(&self.read_str(pdir.join("status")));
                let io_raw = fs::read_to_string(pdir.join("io")).ok();
                let io_available = io_raw.is_some();
                let io = io_raw.as_deref().map(parse_proc_pid_io).unwrap_or_default();
                let cmd_bytes = fs::read(pdir.join("cmdline")).unwrap_or_default();
                let (cmdline_raw, _) = parse_proc_cmdline(&cmd_bytes);
                let exe_path = fs::read_link(pdir.join("exe"))
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let open_fds = fs::read_dir(pdir.join("fd"))
                    .ok()
                    .map(|it| it.count() as u32);
                let rss_bytes = if status.vm_rss_bytes > 0 {
                    status.vm_rss_bytes
                } else {
                    st.rss_pages.saturating_mul(page_size)
                };
                let footprint_bytes = rss_bytes.saturating_add(status.vm_swap_bytes);
                let start_sec = st.starttime_ticks / clk_tck;
                let elapsed_sec = uptime_sec.saturating_sub(start_sec);
                let start_time_ms = boot_time_ms.saturating_add((start_sec as i64) * 1000);
                let mem_pct = if total_bytes > 0 {
                    round2((rss_bytes as f64 / total_bytes as f64) * 100.0)
                } else {
                    0.0
                };
                let user = users
                    .get(&status.uid)
                    .cloned()
                    .unwrap_or_else(|| status.uid.to_string());
                processes.push(RawProcess {
                    pid: st.pid,
                    ppid: st.ppid,
                    uid: status.uid,
                    user,
                    name: st.comm,
                    exe_path,
                    cmdline_raw,
                    state: st.state,
                    elapsed_sec,
                    start_time_ms,
                    cpu_pct_hint: None,
                    cpu_time_ticks: Some(st.utime_ticks.saturating_add(st.stime_ticks)),
                    mem_pct,
                    rss_bytes,
                    vsz_bytes: st.vsize_bytes,
                    footprint_bytes,
                    peak_footprint_bytes: status.vm_hwm_bytes.max(footprint_bytes),
                    phys_read_bytes: io.read_bytes,
                    phys_written_bytes: io.write_bytes,
                    logical_written_bytes: io.wchar,
                    pageins: st.majflt,
                    interrupt_wakeups: status.nonvoluntary_ctxt_switches,
                    idle_wakeups: status.voluntary_ctxt_switches,
                    open_fds,
                    io_available,
                });
            }
        }

        let (open_fds, max_fds) =
            parse_proc_file_nr(&self.read_str(self.proc_root.join("sys/fs/file-nr")));
        let max_procs = self
            .read_str(self.proc_root.join("sys/kernel/pid_max"))
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        let fd_used_pct = if max_fds > 0 {
            round2((open_fds as f64 / max_fds as f64) * 100.0)
        } else {
            0.0
        };
        let fds = FdInfo {
            open_fds,
            max_fds,
            max_fds_per_proc: agy_guard_sys::max_fds_per_proc(),
            used_pct: fd_used_pct,
            proc_count: processes.len() as u64,
            max_procs,
        };
        let logical = cpu_ticks.len() as u32;

        RawSample {
            captured_at_ms: now_ms,
            host: HostInfo {
                hostname: if hostname.is_empty() {
                    "localhost".to_string()
                } else {
                    hostname
                },
                os_name,
                os_version,
                kernel_version,
                arch: std::env::consts::ARCH.to_string(),
                cpu_brand,
                uptime_sec,
                boot_time_ms,
                username,
            },
            cpu_ticks,
            perf_cores: logical,
            eff_cores: 0,
            cpu_clusters: Vec::new(),
            load,
            memory,
            ssd,
            disk_io,
            volumes,
            thermal,
            battery,
            net,
            fds,
            processes,
        }
    }
}

// --- MacOsProbe ---

/// Real macOS telemetry probe combining `agy-guard-darwin` and allow-listed system tools.
pub struct MacOsProbe {
    runner: Box<dyn CommandRunner>,
    darwin: Box<dyn DarwinBackend>,
    swap_dir: PathBuf,
}

impl MacOsProbe {
    pub fn new(runner: Box<dyn CommandRunner>, darwin: Box<dyn DarwinBackend>) -> Self {
        Self {
            runner,
            darwin,
            swap_dir: PathBuf::from("/System/Volumes/VM"),
        }
    }

    pub fn with_swap_dir(mut self, dir: PathBuf) -> Self {
        self.swap_dir = dir;
        self
    }

    fn sysctl_n(&self, key: &str) -> String {
        self.runner
            .run("/usr/sbin/sysctl", &["-n", key])
            .unwrap_or_default()
            .trim()
            .to_string()
    }
}

impl PlatformProbe for MacOsProbe {
    fn sample(&self, now_ms: i64) -> RawSample {
        let hostname = self.sysctl_n("kern.hostname");
        let kernel_version = self.sysctl_n("kern.osrelease");
        let os_version = self
            .runner
            .run("/usr/bin/sw_vers", &["-productVersion"])
            .unwrap_or_default()
            .trim()
            .to_string();
        let cpu_brand = self.sysctl_n("machdep.cpu.brand_string");
        let boot_sec = parse_sysctl_boottime(&self.sysctl_n("kern.boottime")).unwrap_or(0);
        let boot_time_ms = (boot_sec as i64).saturating_mul(1000);
        let uptime_sec = if boot_sec > 0 {
            ((now_ms / 1000).max(0) as u64).saturating_sub(boot_sec)
        } else {
            0
        };
        let username = std::env::var("USER").unwrap_or_else(|_| "user".to_string());

        let perf_cores = self
            .sysctl_n("hw.perflevel0.logicalcpu")
            .parse::<u32>()
            .unwrap_or(0);
        let eff_cores = self
            .sysctl_n("hw.perflevel1.logicalcpu")
            .parse::<u32>()
            .unwrap_or(0);
        let cpu_ticks = self.darwin.cpu_ticks().unwrap_or_default();
        let cluster_text = self
            .runner
            .run(
                "/usr/sbin/ioreg",
                &["-p", "IODeviceTree", "-c", "IOPlatformDevice", "-d", "2"],
            )
            .unwrap_or_default();
        let cpu_clusters = parse_ioreg_cpu_clusters(&cluster_text);
        let load = parse_sysctl_loadavg(&self.sysctl_n("vm.loadavg"));

        let total_bytes = self.sysctl_n("hw.memsize").parse::<u64>().unwrap_or(0);
        let vms = parse_vm_stat(&self.runner.run("/usr/bin/vm_stat", &[]).unwrap_or_default());
        let ps = vms.page_size;
        let free_bytes = vms.free.saturating_add(vms.speculative).saturating_mul(ps);
        let active_bytes = vms.active.saturating_mul(ps);
        let inactive_bytes = vms.inactive.saturating_mul(ps);
        let wired_bytes = vms.wired.saturating_mul(ps);
        let compressed_bytes = vms.occupied_by_compressor.saturating_mul(ps);
        let compressor_stored_bytes = vms.stored_in_compressor.saturating_mul(ps);
        let compressor_ratio = if compressed_bytes > 0 {
            Some(round2(
                compressor_stored_bytes as f64 / compressed_bytes as f64,
            ))
        } else {
            None
        };
        let purgeable_bytes = vms.purgeable.saturating_mul(ps);
        let file_backed_bytes = vms.file_backed.saturating_mul(ps);
        let anonymous_bytes = vms.anonymous.saturating_mul(ps);
        let app_mem = anonymous_bytes.saturating_sub(purgeable_bytes);
        let used_bytes = app_mem
            .saturating_add(wired_bytes)
            .saturating_add(compressed_bytes)
            .min(if total_bytes > 0 {
                total_bytes
            } else {
                u64::MAX
            });
        let available_bytes = total_bytes.saturating_sub(used_bytes);
        let used_pct = if total_bytes > 0 {
            round2((used_bytes as f64 / total_bytes as f64) * 100.0)
        } else {
            0.0
        };
        let pressure_level = self
            .sysctl_n("kern.memorystatus_vm_pressure_level")
            .parse::<u32>()
            .unwrap_or(1);
        let pressure_free_pct = self
            .runner
            .run("/usr/bin/memory_pressure", &["-Q"])
            .and_then(|t| parse_memory_pressure(&t));
        let swap = parse_swapusage(&self.sysctl_n("vm.swapusage"));
        let mut swapfiles = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.swap_dir) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with("swapfile") {
                    if let Ok(m) = e.metadata() {
                        swapfiles.push(SwapFileInfo {
                            name,
                            size_bytes: m.len(),
                        });
                    }
                }
            }
            swapfiles.sort_by(|a, b| a.name.cmp(&b.name));
        }
        let combined_used_bytes = used_bytes.saturating_add(swap.used_bytes);
        let combined_ratio_pct = if total_bytes > 0 {
            round2((combined_used_bytes as f64 / total_bytes as f64) * 100.0)
        } else {
            0.0
        };
        let memory = MemoryInfo {
            total_bytes,
            used_bytes,
            available_bytes,
            free_bytes,
            active_bytes,
            inactive_bytes,
            wired_bytes,
            compressed_bytes,
            compressor_stored_bytes,
            compressor_ratio,
            purgeable_bytes,
            file_backed_bytes,
            anonymous_bytes,
            used_pct,
            pressure_level,
            pressure_label: pressure_label(pressure_level).to_string(),
            pressure_free_pct,
            swap_total_bytes: swap.total_bytes,
            swap_used_bytes: swap.used_bytes,
            swap_free_bytes: swap.free_bytes,
            swap_encrypted: swap.encrypted,
            swapfile_count: swapfiles.len() as u32,
            swapfiles,
            combined_used_bytes,
            combined_ratio_pct,
            swapins_total_bytes: vms.swapins.saturating_mul(ps),
            swapouts_total_bytes: vms.swapouts.saturating_mul(ps),
            swapout_bps: 0.0,
            swapin_bps: 0.0,
            pageins_total: vms.pageins,
            pageouts_total: vms.pageouts,
            compressions_total: vms.compressions,
            decompressions_total: vms.decompressions,
            page_size_bytes: ps,
        };

        let nvme_meta = parse_ioreg_nvme(
            &self
                .runner
                .run(
                    "/usr/sbin/ioreg",
                    &["-r", "-c", "IOBlockStorageDevice", "-d", "1"],
                )
                .unwrap_or_default(),
        );
        let du = parse_diskutil_info(
            &self
                .runner
                .run("/usr/sbin/diskutil", &["info", "disk0"])
                .unwrap_or_default(),
        );
        let ssd = match self
            .darwin
            .read_nvme_smart()
            .and_then(|raw| parse_nvme_smart_log(&raw))
        {
            Ok(smart) => SsdInfo {
                available: true,
                source_kind: "iokit_nvme_smart".to_string(),
                unavailable_reason: None,
                device_id: "disk0".to_string(),
                model_name: if !nvme_meta.model_name.is_empty() {
                    nvme_meta.model_name
                } else {
                    du.model_name.unwrap_or_default()
                },
                firmware_rev: nvme_meta.firmware_rev,
                serial_masked: nvme_meta.serial_masked,
                capacity_bytes: du.capacity_bytes,
                block_size_bytes: if nvme_meta.block_size_bytes > 0 {
                    nvme_meta.block_size_bytes
                } else {
                    du.block_size_bytes
                },
                trim_supported: nvme_meta.trim_supported,
                smart_status: du.smart_status.unwrap_or_else(|| "Unknown".to_string()),
                nand_info: nvme_meta.nand_info,
                smart,
                ..SsdInfo::default()
            },
            Err(reason) => SsdInfo {
                available: false,
                source_kind: "unavailable".to_string(),
                unavailable_reason: Some(reason),
                device_id: "disk0".to_string(),
                model_name: nvme_meta.model_name,
                firmware_rev: nvme_meta.firmware_rev,
                serial_masked: nvme_meta.serial_masked,
                capacity_bytes: du.capacity_bytes,
                block_size_bytes: nvme_meta.block_size_bytes,
                trim_supported: nvme_meta.trim_supported,
                smart_status: du.smart_status.unwrap_or_else(|| "Unavailable".to_string()),
                nand_info: nvme_meta.nand_info,
                ..SsdInfo::default()
            },
        };

        let disk_io = parse_ioreg_block_stats(
            &self
                .runner
                .run(
                    "/usr/sbin/ioreg",
                    &["-r", "-c", "IOBlockStorageDriver", "-d", "2"],
                )
                .unwrap_or_default(),
        );
        let volumes = parse_df_output(&self.runner.run("/bin/df", &["-kP"]).unwrap_or_default());
        let battery = parse_ioreg_battery(
            &self
                .runner
                .run(
                    "/usr/sbin/ioreg",
                    &["-r", "-c", "AppleSmartBattery", "-d", "1"],
                )
                .unwrap_or_default(),
        );
        let (therm_state, therm_note) = parse_pmset_therm(
            &self
                .runner
                .run("/usr/bin/pmset", &["-g", "therm"])
                .unwrap_or_default(),
        );
        let thermal = ThermalInfo {
            state: therm_state,
            nvme_temp_c: ssd.smart.temperature_c,
            battery_temp_c: battery.temperature_c,
            zones: Vec::new(),
            warning_note: therm_note,
        };
        let net = parse_netstat_ib(
            &self
                .runner
                .run("/usr/sbin/netstat", &["-ibn"])
                .unwrap_or_default(),
        );

        let ps_out = self
            .runner
            .run(
                "/bin/ps",
                &[
                    "-axo",
                    "pid=,ppid=,uid=,user=,state=,etime=,%cpu=,%mem=,rss=,vsz=,command=",
                ],
            )
            .unwrap_or_default();
        let mut processes = Vec::new();
        for row in parse_ps_output(&ps_out) {
            let (exe_path, name) = split_ps_command(&row.command);
            let ru = self.darwin.proc_rusage(row.pid as i32).ok();
            let open_fds = self.darwin.proc_fd_count(row.pid as i32).ok();
            let start_time_ms =
                now_ms.saturating_sub((row.elapsed_sec as i64).saturating_mul(1000));
            processes.push(RawProcess {
                pid: row.pid,
                ppid: row.ppid,
                uid: row.uid,
                user: row.user,
                name,
                exe_path,
                cmdline_raw: row.command,
                state: row.state,
                elapsed_sec: row.elapsed_sec,
                start_time_ms,
                cpu_pct_hint: Some(row.cpu_pct),
                cpu_time_ticks: None,
                mem_pct: row.mem_pct,
                rss_bytes: ru.map_or(row.rss_bytes, |r| r.resident_size.max(row.rss_bytes)),
                vsz_bytes: row.vsz_bytes,
                footprint_bytes: ru.map_or(row.rss_bytes, |r| r.phys_footprint),
                peak_footprint_bytes: ru.map_or(row.rss_bytes, |r| r.peak_phys_footprint),
                phys_read_bytes: ru.map_or(0, |r| r.diskio_bytes_read),
                phys_written_bytes: ru.map_or(0, |r| r.diskio_bytes_written),
                logical_written_bytes: ru.map_or(0, |r| r.logical_writes),
                pageins: ru.map_or(0, |r| r.pageins),
                interrupt_wakeups: ru.map_or(0, |r| r.interrupt_wakeups),
                idle_wakeups: ru.map_or(0, |r| r.pkg_idle_wakeups),
                open_fds,
                io_available: ru.is_some(),
            });
        }

        let open_fds = self.sysctl_n("kern.num_files").parse::<u64>().unwrap_or(0);
        let max_fds = self.sysctl_n("kern.maxfiles").parse::<u64>().unwrap_or(0);
        let max_fds_per_proc = self
            .sysctl_n("kern.maxfilesperproc")
            .parse::<u64>()
            .unwrap_or(0);
        let max_procs = self.sysctl_n("kern.maxproc").parse::<u64>().unwrap_or(0);
        let fd_used_pct = if max_fds > 0 {
            round2((open_fds as f64 / max_fds as f64) * 100.0)
        } else {
            0.0
        };

        RawSample {
            captured_at_ms: now_ms,
            host: HostInfo {
                hostname: if hostname.is_empty() {
                    "localhost".to_string()
                } else {
                    hostname
                },
                os_name: "macOS".to_string(),
                os_version,
                kernel_version,
                arch: std::env::consts::ARCH.to_string(),
                cpu_brand,
                uptime_sec,
                boot_time_ms,
                username,
            },
            cpu_ticks,
            perf_cores,
            eff_cores,
            cpu_clusters,
            load,
            memory,
            ssd,
            disk_io,
            volumes,
            thermal,
            battery,
            net,
            fds: FdInfo {
                open_fds,
                max_fds,
                max_fds_per_proc,
                used_pct: fd_used_pct,
                proc_count: processes.len() as u64,
                max_procs,
            },
            processes,
        }
    }
}

// --- Stateful Collector ---

#[derive(Debug, Clone, Copy)]
struct PrevProcCounters {
    phys_read: u64,
    phys_write: u64,
    logical_write: u64,
    cpu_ticks: Option<u64>,
    start_time_ms: i64,
}

/// Optional context supplied by the store/scanner when building a `Snapshot`.
pub struct CollectContext<'a> {
    pub settings: &'a Settings,
    pub agy_summary: AgySummary,
    pub has_high_wal_churn: bool,
    pub stale_pids: &'a HashSet<u32>,
    pub self_budget: SelfBudget,
    pub alerts_summary: AlertsSummary,
    pub write_warn_bps: f64,
    pub write_crit_bps: f64,
}

/// Stateful telemetry collector computing rolling deltas, process history, and `Snapshot`s.
pub struct Collector {
    probe: Box<dyn PlatformProbe>,
    sample_seq: u64,
    prev_ts_ms: Option<i64>,
    prev_cpu_ticks: Option<Vec<CpuTicks>>,
    prev_disk_io: Option<DiskIoCounters>,
    prev_net: Option<NetCounters>,
    prev_swap: Option<(u64, u64)>,
    prev_procs: HashMap<u32, PrevProcCounters>,
    proc_history: HashMap<u32, VecDeque<ProcessHistoryPoint>>,
    latest_processes: Vec<ProcessItem>,
    latest_captured_ms: i64,
    self_pid: u32,
    parent_pid: u32,
    self_uid: u32,
}

impl Collector {
    pub fn new(probe: Box<dyn PlatformProbe>) -> Self {
        Self {
            probe,
            sample_seq: 0,
            prev_ts_ms: None,
            prev_cpu_ticks: None,
            prev_disk_io: None,
            prev_net: None,
            prev_swap: None,
            prev_procs: HashMap::new(),
            proc_history: HashMap::new(),
            latest_processes: Vec::new(),
            latest_captured_ms: 0,
            self_pid: agy_guard_sys::current_pid(),
            parent_pid: agy_guard_sys::parent_pid(),
            self_uid: agy_guard_sys::current_uid(),
        }
    }

    pub fn with_identity(mut self, self_pid: u32, parent_pid: u32, self_uid: u32) -> Self {
        self.self_pid = self_pid;
        self.parent_pid = parent_pid;
        self.self_uid = self_uid;
        self
    }

    pub fn latest_processes(&self) -> &[ProcessItem] {
        &self.latest_processes
    }

    pub fn collect(&mut self, ctx: &CollectContext<'_>) -> Snapshot {
        self.collect_at(now_ms(), ctx)
    }

    pub fn collect_at(&mut self, ts_ms: i64, ctx: &CollectContext<'_>) -> Snapshot {
        let raw = self.probe.sample(ts_ms);
        self.sample_seq += 1;
        let dt_sec = self
            .prev_ts_ms
            .map(|p| ((raw.captured_at_ms - p).max(0) as f64) / 1000.0)
            .unwrap_or(0.0);
        let has_dt = dt_sec > 0.05;

        let cpu = compute_cpu_info(
            self.prev_cpu_ticks.as_deref(),
            &raw.cpu_ticks,
            raw.perf_cores,
            raw.eff_cores,
            &raw.cpu_clusters,
            raw.load,
        );
        self.prev_cpu_ticks = Some(raw.cpu_ticks);

        let mut memory = raw.memory;
        if let (true, Some((pi, po))) = (has_dt, self.prev_swap) {
            memory.swapin_bps =
                round2(memory.swapins_total_bytes.saturating_sub(pi) as f64 / dt_sec);
            memory.swapout_bps =
                round2(memory.swapouts_total_bytes.saturating_sub(po) as f64 / dt_sec);
        }
        self.prev_swap = Some((memory.swapins_total_bytes, memory.swapouts_total_bytes));

        let (read_bps, write_bps, read_iops, write_iops) = match (has_dt, self.prev_disk_io) {
            (true, Some(p)) => (
                round2(raw.disk_io.read_bytes.saturating_sub(p.read_bytes) as f64 / dt_sec),
                round2(raw.disk_io.write_bytes.saturating_sub(p.write_bytes) as f64 / dt_sec),
                round2(raw.disk_io.read_ops.saturating_sub(p.read_ops) as f64 / dt_sec),
                round2(raw.disk_io.write_ops.saturating_sub(p.write_ops) as f64 / dt_sec),
            ),
            _ => (0.0, 0.0, 0.0, 0.0),
        };
        self.prev_disk_io = Some(raw.disk_io);

        let (rx_bps, tx_bps) = match (has_dt, self.prev_net) {
            (true, Some(p)) => (
                round2(raw.net.rx_bytes.saturating_sub(p.rx_bytes) as f64 / dt_sec),
                round2(raw.net.tx_bytes.saturating_sub(p.tx_bytes) as f64 / dt_sec),
            ),
            _ => (0.0, 0.0),
        };
        self.prev_net = Some(raw.net);
        self.prev_ts_ms = Some(raw.captured_at_ms);

        let network = NetworkInfo {
            rx_total_bytes: raw.net.rx_bytes,
            tx_total_bytes: raw.net.tx_bytes,
            rx_bps,
            tx_bps,
            rx_errors: raw.net.rx_errors,
            tx_errors: raw.net.tx_errors,
        };

        let primary_free = raw
            .volumes
            .iter()
            .find(|v| v.is_primary_data)
            .or_else(|| raw.volumes.first())
            .map(|v| v.free_pct);
        let mut ssd = raw.ssd;
        ssd.io = SsdIoInfo {
            boot_read_bytes: raw.disk_io.read_bytes,
            boot_write_bytes: raw.disk_io.write_bytes,
            boot_read_ops: raw.disk_io.read_ops,
            boot_write_ops: raw.disk_io.write_ops,
            read_bps,
            write_bps,
            read_iops,
            write_iops,
            write_to_read_ratio: if raw.disk_io.read_bytes > 0 {
                Some(round2(
                    raw.disk_io.write_bytes as f64 / raw.disk_io.read_bytes as f64,
                ))
            } else {
                None
            },
            read_errors: raw.disk_io.read_errors,
            write_errors: raw.disk_io.write_errors,
        };
        ssd.endurance = compute_endurance(
            &ssd.smart,
            ssd.capacity_bytes,
            raw.disk_io.write_bytes,
            raw.host.uptime_sec,
            write_bps,
            ctx.settings.rated_tbw,
            primary_free,
        );

        let live_pids: HashSet<u32> = raw.processes.iter().map(|p| p.pid).collect();
        let clk_tck = agy_guard_sys::clock_ticks_per_sec().max(1) as f64;
        let mut next_prev_procs = HashMap::with_capacity(raw.processes.len());
        let mut items = Vec::with_capacity(raw.processes.len());
        let mut ls_count = 0u32;

        for rp in raw.processes {
            let cmdline_redacted = redact_cmdline(&rp.cmdline_raw);
            let (cat, app_group) =
                categorize_process(&rp.name, &rp.exe_path, &cmdline_redacted, rp.uid);
            let prev = self
                .prev_procs
                .get(&rp.pid)
                .filter(|p| (p.start_time_ms - rp.start_time_ms).abs() < 5_000);
            let (p_rbps, p_wbps, p_lwbps) = match (has_dt, prev) {
                (true, Some(p)) => (
                    round2(rp.phys_read_bytes.saturating_sub(p.phys_read) as f64 / dt_sec),
                    round2(rp.phys_written_bytes.saturating_sub(p.phys_write) as f64 / dt_sec),
                    round2(
                        rp.logical_written_bytes.saturating_sub(p.logical_write) as f64 / dt_sec,
                    ),
                ),
                _ => (0.0, 0.0, 0.0),
            };
            let cpu_pct = match rp.cpu_pct_hint {
                Some(c) => round2(c),
                None => match (has_dt, prev.and_then(|p| p.cpu_ticks), rp.cpu_time_ticks) {
                    (true, Some(pt), Some(ct)) => {
                        round2((ct.saturating_sub(pt) as f64 / clk_tck / dt_sec) * 100.0)
                    }
                    _ => 0.0,
                },
            };
            next_prev_procs.insert(
                rp.pid,
                PrevProcCounters {
                    phys_read: rp.phys_read_bytes,
                    phys_write: rp.phys_written_bytes,
                    logical_write: rp.logical_written_bytes,
                    cpu_ticks: rp.cpu_time_ticks,
                    start_time_ms: rp.start_time_ms,
                },
            );

            let hist = self.proc_history.entry(rp.pid).or_default();
            if hist.len() >= 60 {
                hist.pop_front();
            }
            hist.push_back(ProcessHistoryPoint {
                ts_ms: raw.captured_at_ms,
                cpu_pct,
                footprint_bytes: rp.footprint_bytes,
                write_bps: p_wbps,
            });
            let slope_pts: Vec<(i64, u64)> =
                hist.iter().map(|h| (h.ts_ms, h.footprint_bytes)).collect();
            let leak_slope = linear_regression_slope_mib_per_min(&slope_pts);
            let is_leak_suspect =
                leak_slope.is_some_and(|s| s >= 50.0) && rp.footprint_bytes >= 512 * 1024 * 1024;

            let name_lower = rp.name.to_ascii_lowercase();
            let is_ls = cat == "antigravity" && name_lower.contains("language_server");
            if is_ls {
                ls_count += 1;
            }
            let is_orphan = rp.pid > 1
                && (rp.ppid == 1 || (rp.ppid > 1 && !live_pids.contains(&rp.ppid)))
                && (cat == "antigravity" || cat == "agent_mcp")
                && (is_ls || name_lower.contains("helper") || name_lower.contains("mcp"));
            let is_indexing_suspect = (cat == "antigravity" || cat == "build_index")
                && cpu_pct >= 80.0
                && rp.elapsed_sec >= 120
                && (p_rbps >= 10.0 * 1024.0 * 1024.0 || p_wbps >= 10.0 * 1024.0 * 1024.0);
            let is_stale_binary =
                ctx.stale_pids.contains(&rp.pid) || rp.exe_path.ends_with(" (deleted)");

            let protected_reason = if rp.pid <= 1 {
                Some("Kernel or init process".to_string())
            } else if rp.pid == self.self_pid || rp.pid == self.parent_pid {
                Some("Antigravity Guard or its parent process".to_string())
            } else if self.self_uid != 0 && rp.uid != self.self_uid {
                Some("Owned by a different user".to_string())
            } else {
                is_protected_process_name(&rp.name, &ctx.settings.protected_names)
            };

            let write_amp_ratio = if rp.logical_written_bytes > 0 && rp.phys_written_bytes > 0 {
                Some(round2(
                    rp.phys_written_bytes as f64 / rp.logical_written_bytes as f64,
                ))
            } else {
                None
            };
            let write_to_read_ratio = if rp.phys_read_bytes > 0 {
                Some(round2(
                    rp.phys_written_bytes as f64 / rp.phys_read_bytes as f64,
                ))
            } else {
                None
            };

            items.push(ProcessItem {
                pid: rp.pid,
                ppid: rp.ppid,
                uid: rp.uid,
                user: rp.user,
                name: rp.name,
                app_group,
                category: cat.to_string(),
                exe_path: rp.exe_path,
                cmdline_redacted,
                state: rp.state,
                elapsed_sec: rp.elapsed_sec,
                start_time_ms: rp.start_time_ms,
                cpu_pct,
                mem_pct: rp.mem_pct,
                rss_bytes: rp.rss_bytes,
                vsz_bytes: rp.vsz_bytes,
                footprint_bytes: rp.footprint_bytes,
                peak_footprint_bytes: rp.peak_footprint_bytes,
                phys_read_bytes: rp.phys_read_bytes,
                phys_written_bytes: rp.phys_written_bytes,
                logical_written_bytes: rp.logical_written_bytes,
                read_bps: p_rbps,
                write_bps: p_wbps,
                logical_write_bps: p_lwbps,
                write_amp_ratio,
                write_to_read_ratio,
                pageins: rp.pageins,
                interrupt_wakeups: rp.interrupt_wakeups,
                idle_wakeups: rp.idle_wakeups,
                open_fds: rp.open_fds,
                leak_slope_mib_per_min: leak_slope,
                is_orphan,
                is_stale_binary,
                is_indexing_suspect,
                is_leak_suspect,
                is_protected: protected_reason.is_some(),
                protected_reason,
                io_available: rp.io_available,
            });
        }
        self.prev_procs = next_prev_procs;
        self.proc_history.retain(|pid, _| live_pids.contains(pid));

        let processes_summary = summarize_processes(&items, ls_count.saturating_sub(1));

        let mut top_writers = items.clone();
        top_writers.sort_by(|a, b| {
            b.phys_written_bytes
                .cmp(&a.phys_written_bytes)
                .then(b.write_bps.total_cmp(&a.write_bps))
        });
        top_writers.truncate(10);

        let mut top_memory = items.clone();
        top_memory.sort_by_key(|a| std::cmp::Reverse(a.footprint_bytes));
        top_memory.truncate(10);

        let mut top_cpu = items.clone();
        top_cpu.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));
        top_cpu.truncate(10);

        let leak_suspects: Vec<ProcessItem> = items
            .iter()
            .filter(|p| p.is_leak_suspect)
            .take(10)
            .cloned()
            .collect();

        let mut self_budget = ctx.self_budget.clone();
        if let Some(me) = items.iter().find(|p| p.pid == self.self_pid) {
            self_budget.proc_phys_written_bytes = me.phys_written_bytes;
            self_budget.proc_logical_written_bytes = me.logical_written_bytes;
        }

        let health = compute_health_score(&crate::parsers::HealthInput {
            ssd: &ssd,
            volumes: &raw.volumes,
            memory: &memory,
            cpu_total_pct: cpu.total_pct,
            fds: &raw.fds,
            agy: &ctx.agy_summary,
            has_high_wal_churn: ctx.has_high_wal_churn,
            rated_tbw: ctx.settings.rated_tbw,
            write_warn_bps: ctx.write_warn_bps,
            write_crit_bps: ctx.write_crit_bps,
            self_throttled: self_budget.throttled,
        });

        self.latest_captured_ms = raw.captured_at_ms;
        self.latest_processes = items;

        Snapshot {
            schema_version: SCHEMA_VERSION.to_string(),
            edition: EDITION.to_string(),
            version: VERSION.to_string(),
            captured_at_ms: raw.captured_at_ms,
            sample_seq: self.sample_seq,
            host: raw.host,
            health,
            cpu,
            memory,
            ssd,
            volumes: raw.volumes,
            thermal: raw.thermal,
            battery: raw.battery,
            network,
            fds: raw.fds,
            processes_summary,
            top_writers,
            top_memory,
            top_cpu,
            leak_suspects,
            agy_summary: ctx.agy_summary.clone(),
            self_budget,
            alerts_summary: ctx.alerts_summary.clone(),
            settings_summary: ctx.settings.summary(),
        }
    }

    /// Filter, group, and sort the latest captured process list.
    pub fn query_processes(
        &self,
        category: Option<&str>,
        q: Option<&str>,
        sort: &str,
        order: &str,
        limit: usize,
        orphans_only: bool,
    ) -> ProcessListResponse {
        let categories = build_category_summaries(&self.latest_processes);
        let q_lower = q
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let cat_filter = category
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all");

        let mut filtered: Vec<ProcessItem> = self
            .latest_processes
            .iter()
            .filter(|p| {
                if let Some(c) = cat_filter {
                    if p.category != c {
                        return false;
                    }
                }
                if orphans_only && !p.is_orphan {
                    return false;
                }
                if let Some(ref needle) = q_lower {
                    let hit = p.name.to_ascii_lowercase().contains(needle)
                        || p.app_group.to_ascii_lowercase().contains(needle)
                        || p.cmdline_redacted.to_ascii_lowercase().contains(needle)
                        || p.pid.to_string().contains(needle);
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        let groups = build_process_groups(&filtered);
        let desc = !order.eq_ignore_ascii_case("asc");
        filtered.sort_by(|a, b| {
            let ord = match sort {
                "pid" => a.pid.cmp(&b.pid),
                "name" => a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase()),
                "cpu_pct" | "cpu" => a.cpu_pct.total_cmp(&b.cpu_pct),
                "footprint_bytes" | "memory" | "rss_bytes" => {
                    a.footprint_bytes.cmp(&b.footprint_bytes)
                }
                "write_bps" => a.write_bps.total_cmp(&b.write_bps),
                "logical_written_bytes" => a.logical_written_bytes.cmp(&b.logical_written_bytes),
                "phys_read_bytes" => a.phys_read_bytes.cmp(&b.phys_read_bytes),
                "open_fds" => a.open_fds.unwrap_or(0).cmp(&b.open_fds.unwrap_or(0)),
                "elapsed_sec" => a.elapsed_sec.cmp(&b.elapsed_sec),
                _ => a.phys_written_bytes.cmp(&b.phys_written_bytes),
            };
            if desc {
                ord.reverse()
            } else {
                ord
            }
        });
        let total = self.latest_processes.len();
        filtered.truncate(limit.clamp(1, 1000));
        ProcessListResponse {
            captured_at_ms: self.latest_captured_ms,
            total_processes: total,
            returned_processes: filtered.len(),
            categories,
            groups,
            processes: filtered,
        }
    }

    /// Return detailed lineage, allowed actions, and rolling history for `pid`.
    pub fn process_detail(&self, pid: u32) -> Option<ProcessDetailResponse> {
        let by_pid: HashMap<u32, &ProcessItem> =
            self.latest_processes.iter().map(|p| (p.pid, p)).collect();
        let proc_item = (*by_pid.get(&pid)?).clone();

        let mut parent_chain = Vec::new();
        let mut cur = proc_item.ppid;
        let mut seen = HashSet::new();
        seen.insert(pid);
        while cur > 0 && seen.insert(cur) && parent_chain.len() < 16 {
            if let Some(parent) = by_pid.get(&cur) {
                parent_chain.push(ProcessParentRef {
                    pid: parent.pid,
                    name: parent.name.clone(),
                    app_group: parent.app_group.clone(),
                });
                cur = parent.ppid;
            } else {
                break;
            }
        }

        let mut children: Vec<ProcessChildRef> = self
            .latest_processes
            .iter()
            .filter(|p| p.ppid == pid && p.pid != pid)
            .map(|c| ProcessChildRef {
                pid: c.pid,
                name: c.name.clone(),
                cpu_pct: c.cpu_pct,
                footprint_bytes: c.footprint_bytes,
                phys_written_bytes: c.phys_written_bytes,
            })
            .collect();
        children.sort_by_key(|c| c.pid);

        let allowed_actions = if proc_item.is_protected {
            Vec::new()
        } else {
            crate::config::VALID_PROCESS_ACTIONS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        };
        let history = self
            .proc_history
            .get(&pid)
            .map(|d| d.iter().cloned().collect())
            .unwrap_or_default();

        Some(ProcessDetailResponse {
            process: proc_item,
            parent_chain,
            children,
            allowed_actions,
            history,
        })
    }
}

fn build_category_summaries(items: &[ProcessItem]) -> Vec<CategorySummary> {
    let mut map: BTreeMap<String, CategorySummary> = BTreeMap::new();
    for p in items {
        let e = map
            .entry(p.category.clone())
            .or_insert_with(|| CategorySummary {
                category: p.category.clone(),
                label: category_label(&p.category).to_string(),
                ..CategorySummary::default()
            });
        e.proc_count += 1;
        e.cpu_pct += p.cpu_pct;
        e.footprint_bytes = e.footprint_bytes.saturating_add(p.footprint_bytes);
        e.phys_written_bytes = e.phys_written_bytes.saturating_add(p.phys_written_bytes);
        e.logical_written_bytes = e
            .logical_written_bytes
            .saturating_add(p.logical_written_bytes);
        e.write_bps += p.write_bps;
    }
    let mut out: Vec<CategorySummary> = map
        .into_values()
        .map(|mut c| {
            c.cpu_pct = round2(c.cpu_pct);
            c.write_bps = round2(c.write_bps);
            c
        })
        .collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.phys_written_bytes));
    out
}

fn build_process_groups(items: &[ProcessItem]) -> Vec<ProcessGroup> {
    let mut map: BTreeMap<String, ProcessGroup> = BTreeMap::new();
    for p in items {
        let e = map
            .entry(p.app_group.clone())
            .or_insert_with(|| ProcessGroup {
                app_group: p.app_group.clone(),
                category: p.category.clone(),
                ..ProcessGroup::default()
            });
        e.proc_count += 1;
        e.cpu_pct += p.cpu_pct;
        e.footprint_bytes = e.footprint_bytes.saturating_add(p.footprint_bytes);
        e.phys_written_bytes = e.phys_written_bytes.saturating_add(p.phys_written_bytes);
        e.logical_written_bytes = e
            .logical_written_bytes
            .saturating_add(p.logical_written_bytes);
        e.write_bps += p.write_bps;
        e.pids.push(p.pid);
    }
    let mut out: Vec<ProcessGroup> = map
        .into_values()
        .map(|mut g| {
            g.cpu_pct = round2(g.cpu_pct);
            g.write_bps = round2(g.write_bps);
            g
        })
        .collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.phys_written_bytes));
    out.truncate(100);
    out
}

fn summarize_processes(items: &[ProcessItem], duplicate_ls_count: u32) -> ProcessesSummary {
    let mut agy_count = 0u32;
    let mut agy_cpu = 0.0;
    let mut agy_fp = 0u64;
    let mut agy_pw = 0u64;
    let mut agy_lw = 0u64;
    let mut agy_wbps = 0.0;
    let mut orphan_agy = 0u32;
    let mut leaks = 0u32;
    let mut indexing = 0u32;
    for p in items {
        if p.category == "antigravity" {
            agy_count += 1;
            agy_cpu += p.cpu_pct;
            agy_fp = agy_fp.saturating_add(p.footprint_bytes);
            agy_pw = agy_pw.saturating_add(p.phys_written_bytes);
            agy_lw = agy_lw.saturating_add(p.logical_written_bytes);
            agy_wbps += p.write_bps;
            if p.is_orphan {
                orphan_agy += 1;
            }
        }
        if p.is_leak_suspect {
            leaks += 1;
        }
        if p.is_indexing_suspect {
            indexing += 1;
        }
    }
    ProcessesSummary {
        total_processes: items.len() as u32,
        agy_process_count: agy_count,
        agy_cpu_pct: round2(agy_cpu),
        agy_footprint_bytes: agy_fp,
        agy_phys_written_bytes: agy_pw,
        agy_logical_written_bytes: agy_lw,
        agy_write_bps: round2(agy_wbps),
        orphan_agy_count: orphan_agy,
        duplicate_ls_count,
        leak_suspect_count: leaks,
        indexing_loop_suspect_count: indexing,
        by_category: build_category_summaries(items),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smartctl_bitmask_and_command_timeout_and_env() {
        for ok_code in [0, 4, 8, 16, 32, 64, 128, 0b1111_1100] {
            assert!(smartctl_exit_ok(ok_code), "expected {ok_code} allowed");
        }
        for bad_code in [-1, 1, 2, 3, 9, 10, 67] {
            assert!(!smartctl_exit_ok(bad_code), "expected {bad_code} rejected");
        }

        // Timeout kills a hanging child promptly and returns None.
        let started = Instant::now();
        let res = run_command_with_timeout("/bin/sleep", &["30"], Duration::from_millis(60));
        assert!(res.is_none());
        assert!(started.elapsed() < Duration::from_secs(3));

        // Environment is cleared and pinned to C locale + minimal PATH.
        if Path::new("/usr/bin/env").is_file() {
            let (code, out) =
                run_command_with_timeout("/usr/bin/env", &[], Duration::from_secs(2)).unwrap();
            assert_eq!(code, 0);
            let lines: HashSet<&str> = out.lines().collect();
            assert!(lines.contains("PATH=/usr/bin:/bin:/usr/sbin:/sbin"));
            assert!(lines.contains("LC_ALL=C"));
            assert!(lines.contains("LANG=C"));
            assert_eq!(lines.len(), 3, "unexpected inherited env: {out}");
        }

        // Allow-list rejects non-listed binaries and NUL args.
        let runner = AllowListedCommandRunner;
        assert!(runner.run("/usr/bin/env", &[]).is_none());
        assert!(runner.run("/bin/ps", &["bad\0arg"]).is_none());
    }
}
