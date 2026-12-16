//! Pure, deterministic parsers, endurance/health math, and OpenMetrics formatter.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use crate::config::{mask_serial, redact_cmdline};
use crate::models::{
    AgySummary, BatteryInfo, CpuCoreInfo, CpuInfo, EnduranceInfo, FdInfo, HealthFactor, HealthInfo,
    MemoryInfo, NandInfo, NvmeSmart, RamdiskAdvice, Snapshot, SsdInfo, SwapFileInfo, VolumeInfo,
};
use agy_guard_darwin::CpuTicks;
use serde_json::Value;
use std::collections::HashMap;
use std::fmt::Write as _;

const MIB: f64 = 1024.0 * 1024.0;
const GIB: u64 = 1024 * 1024 * 1024;
const NVME_DATA_UNIT_BYTES: u128 = 512_000;

/// Round a finite float to 2 decimal places (`0.0` if non-finite).
pub fn round2(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 100.0).round() / 100.0
}

/// Round a finite float to 3 decimal places (`0.0` if non-finite).
pub fn round3(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    (v * 1000.0).round() / 1000.0
}

/// Decode the 5 defined bits of the NVMe SMART `critical_warning` byte.
pub fn decode_nvme_critical_warning(cw: u8) -> Vec<String> {
    let mut flags = Vec::new();
    if cw & 0x01 != 0 {
        flags.push("spare_below_threshold".to_string());
    }
    if cw & 0x02 != 0 {
        flags.push("temperature_threshold".to_string());
    }
    if cw & 0x04 != 0 {
        flags.push("nvm_reliability_degraded".to_string());
    }
    if cw & 0x08 != 0 {
        flags.push("media_read_only".to_string());
    }
    if cw & 0x10 != 0 {
        flags.push("volatile_memory_backup_failed".to_string());
    }
    flags
}

fn read_u128_le(buf: &[u8], offset: usize) -> u128 {
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&buf[offset..offset + 16]);
    u128::from_le_bytes(arr)
}

fn clamp_u128_to_u64(v: u128) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

/// Parse a raw 512-byte NVMe SMART / Health Information Log Page (`0x02`).
pub fn parse_nvme_smart_log(buf: &[u8]) -> Result<NvmeSmart, String> {
    if buf.len() < 512 {
        return Err(format!(
            "NVMe SMART log page requires 512 bytes, got {}",
            buf.len()
        ));
    }
    let cw = buf[0];
    let temp_k = u16::from_le_bytes([buf[1], buf[2]]);
    let temperature_c = if temp_k > 0 {
        Some(round2(f64::from(temp_k) - 273.15))
    } else {
        None
    };
    let dur = read_u128_le(buf, 32);
    let duw = read_u128_le(buf, 48);
    let hrc = read_u128_le(buf, 64);
    let hwc = read_u128_le(buf, 80);
    let busy = read_u128_le(buf, 96);
    let cycles = read_u128_le(buf, 112);
    let poh = read_u128_le(buf, 128);
    let unsafe_sd = read_u128_le(buf, 144);
    let media_err = read_u128_le(buf, 160);
    let err_log = read_u128_le(buf, 176);

    Ok(NvmeSmart {
        critical_warning: cw,
        warning_flags: decode_nvme_critical_warning(cw),
        temperature_c,
        available_spare_pct: Some(buf[3]),
        spare_threshold_pct: Some(buf[4]),
        percentage_used: Some(buf[5]),
        data_units_read: Some(clamp_u128_to_u64(dur)),
        data_units_written: Some(clamp_u128_to_u64(duw)),
        bytes_read_total: Some(clamp_u128_to_u64(dur.saturating_mul(NVME_DATA_UNIT_BYTES))),
        bytes_written_total: Some(clamp_u128_to_u64(duw.saturating_mul(NVME_DATA_UNIT_BYTES))),
        host_read_cmds: Some(clamp_u128_to_u64(hrc)),
        host_write_cmds: Some(clamp_u128_to_u64(hwc)),
        controller_busy_min: Some(clamp_u128_to_u64(busy)),
        power_cycles: Some(clamp_u128_to_u64(cycles)),
        power_on_hours: Some(clamp_u128_to_u64(poh)),
        unsafe_shutdowns: Some(clamp_u128_to_u64(unsafe_sd)),
        media_errors: Some(clamp_u128_to_u64(media_err)),
        error_log_entries: Some(clamp_u128_to_u64(err_log)),
    })
}

/// Metadata and SMART counters extracted from `smartctl -j -a`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ParsedSmartctl {
    pub model_name: Option<String>,
    pub firmware_rev: Option<String>,
    pub serial_masked: Option<String>,
    pub capacity_bytes: Option<u64>,
    pub block_size_bytes: Option<u64>,
    pub smart_passed: Option<bool>,
    pub smart: NvmeSmart,
}

fn json_u64(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(|x| {
        x.as_u64()
            .or_else(|| x.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    })
}

/// Parse `smartctl -j -a` JSON output for an NVMe drive.
pub fn parse_smartctl_json(raw: &str) -> Option<ParsedSmartctl> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let log = v.get("nvme_smart_health_information_log")?;
    let cw = json_u64(log, "critical_warning").unwrap_or(0) as u8;
    let dur = json_u64(log, "data_units_read");
    let duw = json_u64(log, "data_units_written");
    let temp = log
        .get("temperature")
        .and_then(Value::as_f64)
        .or_else(|| v.pointer("/temperature/current").and_then(Value::as_f64))
        .map(round2);
    let smart = NvmeSmart {
        critical_warning: cw,
        warning_flags: decode_nvme_critical_warning(cw),
        temperature_c: temp,
        available_spare_pct: json_u64(log, "available_spare").map(|x| x.min(255) as u8),
        spare_threshold_pct: json_u64(log, "available_spare_threshold").map(|x| x.min(255) as u8),
        percentage_used: json_u64(log, "percentage_used").map(|x| x.min(255) as u8),
        data_units_read: dur,
        data_units_written: duw,
        bytes_read_total: dur.map(|u| u.saturating_mul(512_000)),
        bytes_written_total: duw.map(|u| u.saturating_mul(512_000)),
        host_read_cmds: json_u64(log, "host_reads"),
        host_write_cmds: json_u64(log, "host_writes"),
        controller_busy_min: json_u64(log, "controller_busy_time"),
        power_cycles: json_u64(log, "power_cycles"),
        power_on_hours: json_u64(log, "power_on_hours"),
        unsafe_shutdowns: json_u64(log, "unsafe_shutdowns"),
        media_errors: json_u64(log, "media_errors"),
        error_log_entries: json_u64(log, "num_err_log_entries"),
    };
    Some(ParsedSmartctl {
        model_name: v
            .get("model_name")
            .and_then(Value::as_str)
            .map(str::to_string),
        firmware_rev: v
            .get("firmware_version")
            .and_then(Value::as_str)
            .map(str::to_string),
        serial_masked: v
            .get("serial_number")
            .and_then(Value::as_str)
            .map(mask_serial),
        capacity_bytes: v.pointer("/user_capacity/bytes").and_then(Value::as_u64),
        block_size_bytes: v.get("logical_block_size").and_then(Value::as_u64),
        smart_passed: v.pointer("/smart_status/passed").and_then(Value::as_bool),
        smart,
    })
}

/// Parse `nvme smart-log -o json` output.
pub fn parse_nvme_cli_json(raw: &str) -> Option<NvmeSmart> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let obj = v.as_object()?;
    if !obj.contains_key("critical_warning") && !obj.contains_key("data_units_written") {
        return None;
    }
    let cw = json_u64(&v, "critical_warning").unwrap_or(0) as u8;
    let dur = json_u64(&v, "data_units_read");
    let duw = json_u64(&v, "data_units_written");
    // nvme-cli reports `temperature` in Kelvin (typically > 200).
    let temp = v.get("temperature").and_then(Value::as_f64).and_then(|t| {
        if t <= 0.0 {
            None
        } else if t > 180.0 {
            Some(round2(t - 273.15))
        } else {
            Some(round2(t))
        }
    });
    Some(NvmeSmart {
        critical_warning: cw,
        warning_flags: decode_nvme_critical_warning(cw),
        temperature_c: temp,
        available_spare_pct: json_u64(&v, "avail_spare")
            .or_else(|| json_u64(&v, "available_spare"))
            .map(|x| x.min(255) as u8),
        spare_threshold_pct: json_u64(&v, "spare_thresh")
            .or_else(|| json_u64(&v, "available_spare_threshold"))
            .map(|x| x.min(255) as u8),
        percentage_used: json_u64(&v, "percent_used")
            .or_else(|| json_u64(&v, "percentage_used"))
            .map(|x| x.min(255) as u8),
        data_units_read: dur,
        data_units_written: duw,
        bytes_read_total: dur.map(|u| u.saturating_mul(512_000)),
        bytes_written_total: duw.map(|u| u.saturating_mul(512_000)),
        host_read_cmds: json_u64(&v, "host_read_commands"),
        host_write_cmds: json_u64(&v, "host_write_commands"),
        controller_busy_min: json_u64(&v, "controller_busy_time"),
        power_cycles: json_u64(&v, "power_cycles"),
        power_on_hours: json_u64(&v, "power_on_hours"),
        unsafe_shutdowns: json_u64(&v, "unsafe_shutdowns"),
        media_errors: json_u64(&v, "media_errors"),
        error_log_entries: json_u64(&v, "num_err_log_entries"),
    })
}

fn extract_ioreg_str(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = text.find(&needle)?;
    let rest = text[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_ioreg_u64_line(text: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(after) = trimmed.strip_prefix(&needle) {
            let rest = after.trim_start().strip_prefix('=')?.trim();
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty() {
                return digits.parse::<u64>().ok();
            }
        }
    }
    None
}

fn extract_ioreg_u64_any(text: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let mut start = 0;
    while let Some(rel) = text[start..].find(&needle) {
        let after = text[start + rel + needle.len()..].trim_start();
        if let Some(rhs) = after.strip_prefix('=') {
            let rhs = rhs.trim_start();
            let digits: String = rhs.chars().take_while(char::is_ascii_digit).collect();
            if !digits.is_empty() {
                return digits.parse::<u64>().ok();
            }
        }
        start += rel + needle.len();
    }
    None
}

fn extract_ioreg_bool_line(text: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\"");
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(after) = trimmed.strip_prefix(&needle) {
            let rest = after.trim_start().strip_prefix('=')?.trim();
            if rest.starts_with("Yes") || rest.starts_with("true") {
                return Some(true);
            }
            if rest.starts_with("No") || rest.starts_with("false") {
                return Some(false);
            }
        }
    }
    None
}

/// NVMe metadata parsed from `ioreg -r -c IOEmbeddedNVMeBlockDevice` / `IOBlockStorageDevice`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IoregNvmeInfo {
    pub model_name: String,
    pub firmware_rev: String,
    pub serial_masked: String,
    pub block_size_bytes: u64,
    pub trim_supported: Option<bool>,
    pub nand_info: NandInfo,
}

/// Parse `ioreg` NVMe block device output; serial numbers are immediately masked.
pub fn parse_ioreg_nvme(text: &str) -> IoregNvmeInfo {
    // Prefer the block that declares `"NVMe SMART Capable" = Yes`.
    let section = text
        .split("+-o ")
        .find(|s| s.contains("\"NVMe SMART Capable\" = Yes"))
        .unwrap_or(text);

    let model_name = extract_ioreg_str(section, "Product Name").unwrap_or_default();
    let firmware_rev = extract_ioreg_str(section, "Product Revision Level").unwrap_or_default();
    let serial_masked = extract_ioreg_str(section, "Serial Number")
        .map(|s| mask_serial(&s))
        .unwrap_or_else(|| "****".to_string());
    let block_size_bytes = extract_ioreg_u64_line(section, "Logical Block Size")
        .or_else(|| extract_ioreg_u64_line(section, "Physical Block Size"))
        .unwrap_or(0);
    let trim_supported = if section.contains("\"Unmap\"=Yes") || section.contains("\"Unmap\" = Yes")
    {
        Some(true)
    } else if section.contains("\"Unmap\"=No") || section.contains("\"Unmap\" = No") {
        Some(false)
    } else {
        None
    };
    let vendor = extract_ioreg_str(section, "Vendor Name").filter(|s| !s.trim().is_empty());
    let encryption = extract_ioreg_bool_line(section, "Encryption")
        .map(|b| if b { "hardware" } else { "none" }.to_string());
    let bits_per_cell = extract_ioreg_u64_any(section, "BitsPerCell").map(|v| v as u32);
    let cell_type = bits_per_cell.and_then(|b| match b {
        1 => Some("SLC".to_string()),
        2 => Some("MLC".to_string()),
        3 => Some("TLC".to_string()),
        4 => Some("QLC".to_string()),
        _ => None,
    });
    let page_size_bytes = extract_ioreg_u64_any(section, "PageSize")
        .or_else(|| extract_ioreg_u64_line(section, "Physical Block Size"));
    let chip_id = extract_ioreg_str(section, "ChipID");

    IoregNvmeInfo {
        model_name,
        firmware_rev,
        serial_masked,
        block_size_bytes,
        trim_supported,
        nand_info: NandInfo {
            vendor,
            cell_type,
            bits_per_cell,
            page_size_bytes,
            chip_id,
            encryption,
        },
    }
}

/// Cumulative disk I/O counters since boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskIoCounters {
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub read_ops: u64,
    pub write_ops: u64,
    pub read_errors: u64,
    pub write_errors: u64,
}

/// Parse `ioreg -r -c IOBlockStorageDriver -d 2` and pick the internal boot NVMe
/// (`APPLE SSD`) block driver statistics, ignoring disk images, SDXC readers, and
/// higher-byte external USB/Thunderbolt drives when an internal Apple SSD is present.
pub fn parse_ioreg_block_stats(text: &str) -> DiskIoCounters {
    let parse_stats_line = |line: &str| DiskIoCounters {
        read_bytes: extract_ioreg_u64_any(line, "Bytes (Read)").unwrap_or(0),
        write_bytes: extract_ioreg_u64_any(line, "Bytes (Write)").unwrap_or(0),
        read_ops: extract_ioreg_u64_any(line, "Operations (Read)").unwrap_or(0),
        write_ops: extract_ioreg_u64_any(line, "Operations (Write)").unwrap_or(0),
        read_errors: extract_ioreg_u64_any(line, "Errors (Read)").unwrap_or(0),
        write_errors: extract_ioreg_u64_any(line, "Errors (Write)").unwrap_or(0),
    };

    if text.contains("+-o IOBlockStorageDriver") {
        let mut best = DiskIoCounters::default();
        let mut best_key = (0u8, 0u64);
        for section in text.split("+-o IOBlockStorageDriver").skip(1) {
            let sec_low = section.to_ascii_lowercase();
            let tier: u8 = if sec_low.contains("apple ssd") {
                3
            } else if sec_low.contains("disk image") || sec_low.contains("sdxc reader") {
                1
            } else {
                2
            };
            for line in section.lines() {
                if !line.contains("\"Statistics\"") {
                    continue;
                }
                let cur = parse_stats_line(line);
                let total = cur.read_bytes.saturating_add(cur.write_bytes);
                let key = (tier, total);
                if key >= best_key {
                    best_key = key;
                    best = cur;
                }
            }
        }
        return best;
    }

    let mut best = DiskIoCounters::default();
    let mut best_total = 0u64;
    for line in text.lines() {
        if !line.contains("\"Statistics\"") {
            continue;
        }
        let cur = parse_stats_line(line);
        let total = cur.read_bytes.saturating_add(cur.write_bytes);
        if total >= best_total {
            best_total = total;
            best = cur;
        }
    }
    best
}

/// Parse `ioreg -r -c AppleSmartBattery -d 1` output.
///
/// `Amperage` is printed by `ioreg` as an unsigned 64-bit two's complement
/// integer; casting `u64 as i64` recovers negative discharge current in mA.
/// `Temperature` is reported in `0.01 C` units (e.g. `3120` -> `31.2 C`).
pub fn parse_ioreg_battery(text: &str) -> BatteryInfo {
    if !text.contains("AppleSmartBattery") && !text.contains("\"CurrentCapacity\"") {
        return BatteryInfo::default();
    }
    let cur = extract_ioreg_u64_line(text, "CurrentCapacity");
    let max = extract_ioreg_u64_line(text, "MaxCapacity");
    let charge_pct = match (cur, max) {
        (Some(c), Some(m)) if m > 0 => Some(round2((c as f64 / m as f64) * 100.0)),
        _ => None,
    };
    let is_charging = extract_ioreg_bool_line(text, "IsCharging").unwrap_or(false);
    let external_connected = extract_ioreg_bool_line(text, "ExternalConnected").unwrap_or(false);
    let cycle_count = extract_ioreg_u64_line(text, "CycleCount").map(|v| v as u32);
    let design = extract_ioreg_u64_line(text, "DesignCapacity")
        .or_else(|| extract_ioreg_u64_any(text, "DesignCapacity"));
    let raw_max = extract_ioreg_u64_line(text, "NominalChargeCapacity")
        .or_else(|| extract_ioreg_u64_any(text, "NominalChargeCapacity"))
        .or_else(|| extract_ioreg_u64_any(text, "AppleRawMaxCapacity"));
    let health_pct = match (raw_max, design) {
        (Some(rm), Some(dc)) if dc > 0 => {
            Some(round2(((rm as f64 / dc as f64) * 100.0).min(100.0)))
        }
        _ => None,
    };
    let voltage_mv = extract_ioreg_u64_line(text, "Voltage").map(|v| v as u32);
    let amperage_ma = extract_ioreg_u64_line(text, "Amperage").map(|v| v as i64);
    let power_watts = match (voltage_mv, amperage_ma) {
        (Some(v), Some(a)) => Some(round2((f64::from(v) * (a as f64)) / 1_000_000.0)),
        _ => None,
    };
    let temperature_c = extract_ioreg_u64_line(text, "Temperature").and_then(|t| {
        if t == 0 {
            None
        } else {
            Some(round2(t as f64 * 0.01))
        }
    });
    let time_remaining_min = extract_ioreg_u64_line(text, "TimeRemaining")
        .filter(|&v| v < 65_535)
        .map(|v| v as u32);

    BatteryInfo {
        present: true,
        charge_pct,
        is_charging,
        external_connected,
        cycle_count,
        health_pct,
        voltage_mv,
        amperage_ma,
        power_watts,
        temperature_c,
        time_remaining_min,
    }
}

/// Parse Apple Silicon CPU cluster types (`E` / `P`) from `ioreg -p IODeviceTree -c IOPlatformDevice`.
pub fn parse_ioreg_cpu_clusters(text: &str) -> Vec<String> {
    let mut clusters = Vec::new();
    for line in text.lines() {
        if line.contains("\"cluster-type\"") {
            if let Some(val) = extract_ioreg_str(line, "cluster-type") {
                let u = val.trim().to_ascii_uppercase();
                if u.starts_with('E') {
                    clusters.push("E".to_string());
                } else if u.starts_with('P') {
                    clusters.push("P".to_string());
                }
            }
        }
    }
    clusters
}

/// Build per-core cluster labels (`E` first then `P` on Apple Silicon, or `P` when homogeneous).
pub fn build_cluster_labels(logical: usize, perf: u32, eff: u32, parsed: &[String]) -> Vec<String> {
    if parsed.len() == logical && logical > 0 {
        return parsed.to_vec();
    }
    let mut out = Vec::with_capacity(logical);
    for idx in 0..logical {
        if eff > 0 && perf > 0 {
            if (idx as u32) < eff {
                out.push("E".to_string());
            } else {
                out.push("P".to_string());
            }
        } else {
            out.push("P".to_string());
        }
    }
    out
}

/// Compute `CpuInfo` from current and optional previous per-core `CpuTicks`.
pub fn compute_cpu_info(
    prev: Option<&[CpuTicks]>,
    cur: &[CpuTicks],
    perf_cores: u32,
    eff_cores: u32,
    clusters: &[String],
    load: (f64, f64, f64),
) -> CpuInfo {
    let logical = cur.len();
    let labels = build_cluster_labels(logical, perf_cores, eff_cores, clusters);
    let mut cores = Vec::with_capacity(logical);
    let (mut sum_u, mut sum_s, mut sum_i, mut sum_n) = (0u64, 0u64, 0u64, 0u64);

    for (idx, c) in cur.iter().enumerate() {
        let (du, ds, di, dn) = match prev.and_then(|p| p.get(idx)) {
            Some(p) => (
                c.user.saturating_sub(p.user),
                c.system.saturating_sub(p.system),
                c.idle.saturating_sub(p.idle),
                c.nice.saturating_sub(p.nice),
            ),
            None => (c.user, c.system, c.idle, c.nice),
        };
        sum_u = sum_u.saturating_add(du);
        sum_s = sum_s.saturating_add(ds);
        sum_i = sum_i.saturating_add(di);
        sum_n = sum_n.saturating_add(dn);
        let active = du.saturating_add(ds).saturating_add(dn);
        let tot = active.saturating_add(di);
        let (u_pct, s_pct, i_pct, t_pct) = if tot > 0 {
            let tf = tot as f64;
            let u = round2((du as f64 / tf) * 100.0);
            let s = round2((ds as f64 / tf) * 100.0);
            let i = round2((di as f64 / tf) * 100.0);
            let t = round2((active as f64 / tf) * 100.0);
            (u, s, i, t)
        } else {
            (0.0, 0.0, 100.0, 0.0)
        };
        cores.push(CpuCoreInfo {
            core_index: idx as u32,
            cluster: labels.get(idx).cloned().unwrap_or_else(|| "P".to_string()),
            total_pct: t_pct,
            user_pct: u_pct,
            system_pct: s_pct,
            idle_pct: i_pct,
        });
    }

    let grand_active = sum_u.saturating_add(sum_s).saturating_add(sum_n);
    let grand = grand_active.saturating_add(sum_i);
    let (user_pct, system_pct, idle_pct, nice_pct, total_pct) = if grand > 0 {
        let gf = grand as f64;
        (
            round2((sum_u as f64 / gf) * 100.0),
            round2((sum_s as f64 / gf) * 100.0),
            round2((sum_i as f64 / gf) * 100.0),
            round2((sum_n as f64 / gf) * 100.0),
            round2((grand_active as f64 / gf) * 100.0),
        )
    } else {
        (0.0, 0.0, 100.0, 0.0, 0.0)
    };

    CpuInfo {
        total_pct,
        user_pct,
        system_pct,
        idle_pct,
        nice_pct,
        logical_cores: logical as u32,
        perf_cores,
        eff_cores,
        load_1m: round2(load.0),
        load_5m: round2(load.1),
        load_15m: round2(load.2),
        cores,
    }
}

/// Parsed macOS `vm_stat` counters (in pages, plus page size in bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VmStat {
    pub page_size: u64,
    pub free: u64,
    pub active: u64,
    pub inactive: u64,
    pub speculative: u64,
    pub wired: u64,
    pub purgeable: u64,
    pub file_backed: u64,
    pub anonymous: u64,
    pub stored_in_compressor: u64,
    pub occupied_by_compressor: u64,
    pub compressions: u64,
    pub decompressions: u64,
    pub pageins: u64,
    pub pageouts: u64,
    pub swapins: u64,
    pub swapouts: u64,
}

/// Parse macOS `vm_stat` output.
pub fn parse_vm_stat(text: &str) -> VmStat {
    let mut out = VmStat {
        page_size: 16_384,
        ..VmStat::default()
    };
    for line in text.lines() {
        if let Some(idx) = line.find("page size of ") {
            let rest = &line[idx + "page size of ".len()..];
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(ps) = digits.parse::<u64>() {
                if ps > 0 {
                    out.page_size = ps;
                }
            }
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().trim_matches('"');
        let val_str = v.trim().trim_end_matches('.');
        let Ok(val) = val_str.parse::<u64>() else {
            continue;
        };
        match key {
            "Pages free" => out.free = val,
            "Pages active" => out.active = val,
            "Pages inactive" => out.inactive = val,
            "Pages speculative" => out.speculative = val,
            "Pages wired down" => out.wired = val,
            "Pages purgeable" => out.purgeable = val,
            "File-backed pages" => out.file_backed = val,
            "Anonymous pages" => out.anonymous = val,
            "Pages stored in compressor" => out.stored_in_compressor = val,
            "Pages occupied by compressor" => out.occupied_by_compressor = val,
            "Compressions" => out.compressions = val,
            "Decompressions" => out.decompressions = val,
            "Pageins" => out.pageins = val,
            "Pageouts" => out.pageouts = val,
            "Swapins" => out.swapins = val,
            "Swapouts" => out.swapouts = val,
            _ => {}
        }
    }
    out
}

/// Parsed `sysctl -n vm.swapusage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwapUsage {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub encrypted: Option<bool>,
}

fn parse_size_token(tok: &str) -> Option<u64> {
    let t = tok.trim();
    if t.is_empty() {
        return None;
    }
    let last = t.chars().last()?;
    let (num_s, mult) = match last.to_ascii_uppercase() {
        'K' => (&t[..t.len() - 1], 1024.0),
        'M' => (&t[..t.len() - 1], 1024.0 * 1024.0),
        'G' => (&t[..t.len() - 1], 1024.0 * 1024.0 * 1024.0),
        'T' => (&t[..t.len() - 1], 1024.0 * 1024.0 * 1024.0 * 1024.0),
        'B' => (&t[..t.len() - 1], 1.0),
        _ => (t, 1.0),
    };
    let n = num_s.parse::<f64>().ok()?;
    if n < 0.0 || !n.is_finite() {
        return None;
    }
    Some((n * mult).round() as u64)
}

/// Parse `total = 10240.00M  used = 8957.88M  free = 1282.12M  (encrypted)`.
pub fn parse_swapusage(text: &str) -> SwapUsage {
    let mut out = SwapUsage::default();
    let tokens: Vec<&str> = text.split_whitespace().collect();
    for win in tokens.windows(3) {
        if win[1] == "=" {
            if let Some(bytes) = parse_size_token(win[2]) {
                match win[0] {
                    "total" => out.total_bytes = bytes,
                    "used" => out.used_bytes = bytes,
                    "free" => out.free_bytes = bytes,
                    _ => {}
                }
            }
        }
    }
    if text.contains("(encrypted)") {
        out.encrypted = Some(true);
    } else if !text.trim().is_empty() && out.total_bytes > 0 {
        out.encrypted = Some(false);
    }
    out
}

/// Parse `memory_pressure -Q` free percentage line.
pub fn parse_memory_pressure(text: &str) -> Option<f64> {
    for line in text.lines() {
        if line.contains("free percentage") {
            let rhs = line.split(':').nth(1)?.trim().trim_end_matches('%').trim();
            return rhs.parse::<f64>().ok().map(round2);
        }
    }
    None
}

/// Map numeric memory pressure level (`1`, `2`, `4`) to a plain label.
pub fn pressure_label(level: u32) -> &'static str {
    if level >= 4 {
        "critical"
    } else if level == 2 {
        "warning"
    } else {
        "normal"
    }
}

/// Parse `pmset -g therm` into `(state, warning_note)`.
pub fn parse_pmset_therm(text: &str) -> (String, Option<String>) {
    let lower = text.to_ascii_lowercase();
    if lower.contains("no thermal warning level") && lower.contains("no performance warning level")
    {
        return ("nominal".to_string(), None);
    }
    let mut speed_limit: Option<u64> = None;
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == "CPU_Speed_Limit" {
                speed_limit = v.trim().parse::<u64>().ok();
            }
        }
    }
    if let Some(limit) = speed_limit {
        if limit < 60 {
            return (
                "critical".to_string(),
                Some(format!("CPU speed limited to {limit}% by thermal policy")),
            );
        }
        if limit < 100 {
            return (
                "warning".to_string(),
                Some(format!("CPU speed limited to {limit}% by thermal policy")),
            );
        }
    }
    if lower.contains("thermal warning") && !lower.contains("no thermal warning") {
        return (
            "warning".to_string(),
            Some("macOS reported an active thermal warning".to_string()),
        );
    }
    ("nominal".to_string(), None)
}

/// Cumulative network interface byte and error counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

/// Parse macOS `netstat -ibn` output (summing `<Link#...>` rows, skipping loopback `lo*`).
pub fn parse_netstat_ib(text: &str) -> NetCounters {
    let mut out = NetCounters::default();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 || cols[0] == "Name" || cols[0].starts_with("lo") {
            continue;
        }
        if !cols[2].starts_with("<Link#") {
            continue;
        }
        // Standard columns: Name Mtu Network [Address] Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
        let has_addr = cols[3].contains(':');
        let base = if has_addr { 4 } else { 3 };
        if cols.len() <= base + 5 {
            continue;
        }
        let ierrs = cols[base + 1].parse::<u64>().unwrap_or(0);
        let ibytes = cols[base + 2].parse::<u64>().unwrap_or(0);
        let oerrs = cols[base + 4].parse::<u64>().unwrap_or(0);
        let obytes = cols[base + 5].parse::<u64>().unwrap_or(0);
        out.rx_errors = out.rx_errors.saturating_add(ierrs);
        out.rx_bytes = out.rx_bytes.saturating_add(ibytes);
        out.tx_errors = out.tx_errors.saturating_add(oerrs);
        out.tx_bytes = out.tx_bytes.saturating_add(obytes);
    }
    out
}

/// Parse `ps` `etime` format `[[dd-]hh:]mm:ss` into seconds.
pub fn parse_etime(raw: &str) -> u64 {
    let s = raw.trim();
    if s.is_empty() {
        return 0;
    }
    let (days, hms) = match s.split_once('-') {
        Some((d, rest)) => (d.parse::<u64>().unwrap_or(0), rest),
        None => (0, s),
    };
    let parts: Vec<u64> = hms
        .split(':')
        .filter_map(|p| p.parse::<u64>().ok())
        .collect();
    let secs = match parts.as_slice() {
        [h, m, sec] => h * 3600 + m * 60 + sec,
        [m, sec] => m * 60 + sec,
        [sec] => *sec,
        _ => 0,
    };
    days.saturating_mul(86_400).saturating_add(secs)
}

/// Raw process row parsed from `ps -axo pid=,ppid=,uid=,user=,state=,etime=,%cpu=,%mem=,rss=,vsz=,command=`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawPsEntry {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub user: String,
    pub state: String,
    pub elapsed_sec: u64,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub rss_bytes: u64,
    pub vsz_bytes: u64,
    pub command: String,
}

/// Parse `ps -axo pid=,ppid=,uid=,user=,state=,etime=,%cpu=,%mem=,rss=,vsz=,command=`.
pub fn parse_ps_output(text: &str) -> Vec<RawPsEntry> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let mut rest = line.trim_start();
        if rest.is_empty() {
            continue;
        }
        let mut fields = Vec::with_capacity(10);
        for _ in 0..10 {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            if end == 0 {
                break;
            }
            fields.push(&rest[..end]);
            rest = rest[end..].trim_start();
        }
        if fields.len() < 10 {
            continue;
        }
        let (Ok(pid), Ok(ppid), Ok(uid)) = (
            fields[0].parse::<u32>(),
            fields[1].parse::<u32>(),
            fields[2].parse::<u32>(),
        ) else {
            continue;
        };
        let rss_kb = fields[8].parse::<u64>().unwrap_or(0);
        let vsz_kb = fields[9].parse::<u64>().unwrap_or(0);
        rows.push(RawPsEntry {
            pid,
            ppid,
            uid,
            user: fields[3].to_string(),
            state: fields[4].to_string(),
            elapsed_sec: parse_etime(fields[5]),
            cpu_pct: round2(fields[6].parse::<f64>().unwrap_or(0.0)),
            mem_pct: round2(fields[7].parse::<f64>().unwrap_or(0.0)),
            rss_bytes: rss_kb.saturating_mul(1024),
            vsz_bytes: vsz_kb.saturating_mul(1024),
            command: rest.trim_end().to_string(),
        });
    }
    rows
}

/// Classify SSD write-amplification risk from free-space percentage.
pub fn waf_risk_for_free_pct(free_pct: f64) -> String {
    if free_pct < 10.0 {
        "critical".to_string()
    } else if free_pct < 20.0 {
        "high".to_string()
    } else if free_pct < 30.0 {
        "moderate".to_string()
    } else {
        "low".to_string()
    }
}

/// Parse `df -kP` (or `df -k -T`) output into `VolumeInfo` entries.
pub fn parse_df_output(text: &str) -> Vec<VolumeInfo> {
    let mut vols = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 && line.to_ascii_lowercase().starts_with("filesystem") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let device = cols[0];
        if !device.starts_with("/dev/") {
            continue;
        }
        let (Ok(total_kb), Ok(used_kb), Ok(avail_kb)) = (
            cols[1].parse::<u64>(),
            cols[2].parse::<u64>(),
            cols[3].parse::<u64>(),
        ) else {
            continue;
        };
        if total_kb == 0 {
            continue;
        }
        let mount_point = cols[5..].join(" ");
        if mount_point.starts_with("/System/Volumes/")
            && mount_point != "/System/Volumes/Data"
            && mount_point != "/System/Volumes/VM"
        {
            continue;
        }
        let total_bytes = total_kb.saturating_mul(1024);
        let used_bytes = used_kb.saturating_mul(1024);
        let free_bytes = avail_kb.saturating_mul(1024);
        let free_pct = round2((free_bytes as f64 / total_bytes as f64) * 100.0);
        let used_pct = round2((100.0 - free_pct).clamp(0.0, 100.0));
        vols.push(VolumeInfo {
            mount_point,
            device: device.to_string(),
            fs_type: "apfs".to_string(),
            total_bytes,
            used_bytes,
            free_bytes,
            used_pct,
            free_pct,
            is_primary_data: false,
            waf_risk: waf_risk_for_free_pct(free_pct),
        });
    }
    mark_primary_volume(&mut vols);
    vols
}

/// Mark the primary user-data volume (`/System/Volumes/Data`, else `/home`, else `/`, else first).
pub fn mark_primary_volume(vols: &mut [VolumeInfo]) {
    if vols.is_empty() {
        return;
    }
    for v in vols.iter_mut() {
        v.is_primary_data = false;
    }
    let idx = vols
        .iter()
        .position(|v| v.mount_point == "/System/Volumes/Data")
        .or_else(|| vols.iter().position(|v| v.mount_point == "/home"))
        .or_else(|| vols.iter().position(|v| v.mount_point == "/"))
        .unwrap_or(0);
    vols[idx].is_primary_data = true;
}

/// Parsed fields from `diskutil info disk0`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskutilInfo {
    pub capacity_bytes: u64,
    pub smart_status: Option<String>,
    pub model_name: Option<String>,
    pub block_size_bytes: u64,
}

/// Parse `diskutil info disk0` text output.
pub fn parse_diskutil_info(text: &str) -> DiskutilInfo {
    let mut out = DiskutilInfo::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "Disk Size" => {
                if let Some(open) = val.find('(') {
                    let inside = &val[open + 1..];
                    let digits: String = inside.chars().take_while(char::is_ascii_digit).collect();
                    out.capacity_bytes = digits.parse::<u64>().unwrap_or(0);
                }
            }
            "SMART Status" => out.smart_status = Some(val.to_string()),
            "Device / Media Name" => out.model_name = Some(val.to_string()),
            "Device Block Size" => {
                let digits: String = val.chars().take_while(char::is_ascii_digit).collect();
                out.block_size_bytes = digits.parse::<u64>().unwrap_or(0);
            }
            _ => {}
        }
    }
    out
}

/// Parse `sysctl -n kern.boottime` (`{ sec = 1700000000, usec = 123 } ...`) into epoch seconds.
pub fn parse_sysctl_boottime(text: &str) -> Option<u64> {
    let idx = text.find("sec =")?;
    let rest = text[idx + 5..].trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u64>().ok()
}

/// Parse `sysctl -n vm.loadavg` (`{ 1.23 2.34 3.45 }`).
pub fn parse_sysctl_loadavg(text: &str) -> (f64, f64, f64) {
    let cleaned = text.trim().trim_matches(|c| c == '{' || c == '}');
    parse_proc_loadavg(cleaned)
}

// --- Linux /proc parsers ---

/// Parse Linux `/proc/stat` into per-core `CpuTicks` (plus `btime` epoch seconds).
pub fn parse_proc_stat(text: &str) -> (Vec<CpuTicks>, Option<u64>) {
    let mut cores = Vec::new();
    let mut btime = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            btime = rest.trim().parse::<u64>().ok();
            continue;
        }
        if !line.starts_with("cpu") {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(tag) = parts.next() else {
            continue;
        };
        if tag == "cpu" || !tag[3..].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let nums: Vec<u64> = parts.filter_map(|p| p.parse::<u64>().ok()).collect();
        if nums.len() < 4 {
            continue;
        }
        let user = nums[0];
        let nice = nums[1];
        let system = nums[2]
            .saturating_add(nums.get(5).copied().unwrap_or(0))
            .saturating_add(nums.get(6).copied().unwrap_or(0));
        let idle = nums[3].saturating_add(nums.get(4).copied().unwrap_or(0));
        cores.push(CpuTicks {
            user,
            system,
            idle,
            nice,
        });
    }
    (cores, btime)
}

/// Parse Linux `/proc/meminfo` into a `key -> bytes` map.
pub fn parse_proc_meminfo(text: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let mut parts = v.split_whitespace();
        let Some(num_s) = parts.next() else {
            continue;
        };
        let Ok(num) = num_s.parse::<u64>() else {
            continue;
        };
        let mult = match parts.next() {
            Some("kB") | Some("KB") => 1024,
            _ => 1,
        };
        map.insert(k.trim().to_string(), num.saturating_mul(mult));
    }
    map
}

/// Parse Linux `/proc/vmstat` into a `key -> u64` map.
pub fn parse_proc_vmstat(text: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            if let Ok(n) = v.parse::<u64>() {
                map.insert(k.to_string(), n);
            }
        }
    }
    map
}

/// Parse Linux `/proc/swaps` into `SwapFileInfo` entries.
pub fn parse_proc_swaps(text: &str) -> Vec<SwapFileInfo> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 && line.starts_with("Filename") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 {
            if let Ok(size_kb) = cols[2].parse::<u64>() {
                out.push(SwapFileInfo {
                    name: cols[0].to_string(),
                    size_bytes: size_kb.saturating_mul(1024),
                });
            }
        }
    }
    out
}

/// Parse Linux `/proc/loadavg` (first 3 floats).
pub fn parse_proc_loadavg(text: &str) -> (f64, f64, f64) {
    let mut it = text.split_whitespace();
    let l1 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    let l5 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    let l15 = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
    (round2(l1), round2(l5), round2(l15))
}

/// Parse Linux `/proc/uptime` into uptime seconds.
pub fn parse_proc_uptime(text: &str) -> u64 {
    text.split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| *v >= 0.0 && v.is_finite())
        .map(|v| v as u64)
        .unwrap_or(0)
}

fn is_whole_linux_disk(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("nvme") {
        // nvme0n1 is a whole namespace; nvme0n1p1 is a partition.
        return rest.contains('n') && !rest.contains('p');
    }
    if (name.starts_with("sd") || name.starts_with("vd") || name.starts_with("xvd"))
        && name.chars().last().is_some_and(|c| c.is_ascii_alphabetic())
    {
        return true;
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return !rest.contains('p');
    }
    false
}

/// Parse Linux `/proc/diskstats`, summing whole physical disks (512-byte sectors).
pub fn parse_proc_diskstats(text: &str) -> DiskIoCounters {
    let mut out = DiskIoCounters::default();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let name = cols[2];
        if !is_whole_linux_disk(name) {
            continue;
        }
        let r_ops = cols[3].parse::<u64>().unwrap_or(0);
        let r_sec = cols[5].parse::<u64>().unwrap_or(0);
        let w_ops = cols[7].parse::<u64>().unwrap_or(0);
        let w_sec = cols[9].parse::<u64>().unwrap_or(0);
        out.read_ops = out.read_ops.saturating_add(r_ops);
        out.read_bytes = out.read_bytes.saturating_add(r_sec.saturating_mul(512));
        out.write_ops = out.write_ops.saturating_add(w_ops);
        out.write_bytes = out.write_bytes.saturating_add(w_sec.saturating_mul(512));
    }
    out
}

/// Parse Linux `/proc/net/dev` (skipping `lo`).
pub fn parse_proc_net_dev(text: &str) -> NetCounters {
    let mut out = NetCounters::default();
    for line in text.lines() {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 11 {
            continue;
        }
        out.rx_bytes = out.rx_bytes.saturating_add(cols[0].parse().unwrap_or(0));
        out.rx_errors = out.rx_errors.saturating_add(cols[2].parse().unwrap_or(0));
        out.tx_bytes = out.tx_bytes.saturating_add(cols[8].parse().unwrap_or(0));
        out.tx_errors = out.tx_errors.saturating_add(cols[10].parse().unwrap_or(0));
    }
    out
}

/// Parsed mount entry from `/proc/mounts`: `(device, mount_point, fs_type)`.
pub fn parse_proc_mounts(text: &str) -> Vec<(String, String, String)> {
    const REAL_FS: &[&str] = &[
        "ext4", "ext3", "xfs", "btrfs", "f2fs", "zfs", "apfs", "overlay", "vfat", "exfat",
        "virtiofs",
    ];
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let dev = cols[0];
        let mnt = cols[1].replace("\\040", " ");
        let fs = cols[2];
        let keep = (dev.starts_with("/dev/") && REAL_FS.contains(&fs))
            || (mnt == "/" && REAL_FS.contains(&fs));
        if keep && seen.insert(mnt.clone()) {
            out.push((dev.to_string(), mnt, fs.to_string()));
        }
    }
    out
}

/// Parse Linux `/proc/sys/fs/file-nr` -> `(allocated_open, max_fds)`.
pub fn parse_proc_file_nr(text: &str) -> (u64, u64) {
    let cols: Vec<&str> = text.split_whitespace().collect();
    if cols.len() < 3 {
        return (0, 0);
    }
    let open = cols[0].parse::<u64>().unwrap_or(0);
    let max = cols[2].parse::<u64>().unwrap_or(0);
    (open, max)
}

/// Parsed subset of Linux `/proc/<pid>/stat`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcPidStat {
    pub pid: u32,
    pub comm: String,
    pub state: String,
    pub ppid: u32,
    pub majflt: u64,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub starttime_ticks: u64,
    pub vsize_bytes: u64,
    pub rss_pages: u64,
}

/// Parse Linux `/proc/<pid>/stat` (handles spaces and parentheses inside `comm`).
pub fn parse_proc_pid_stat(text: &str) -> Option<ProcPidStat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid = text[..open].trim().parse::<u32>().ok()?;
    let comm = text[open + 1..close].to_string();
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // rest[0] = field 3 (state), rest[1] = field 4 (ppid), rest[9] = field 12 (majflt),
    // rest[11] = field 14 (utime), rest[12] = field 15 (stime), rest[19] = field 22 (starttime),
    // rest[20] = field 23 (vsize), rest[21] = field 24 (rss)
    if rest.len() < 22 {
        return None;
    }
    Some(ProcPidStat {
        pid,
        comm,
        state: rest[0].to_string(),
        ppid: rest[1].parse::<u32>().unwrap_or(0),
        majflt: rest[9].parse::<u64>().unwrap_or(0),
        utime_ticks: rest[11].parse::<u64>().unwrap_or(0),
        stime_ticks: rest[12].parse::<u64>().unwrap_or(0),
        starttime_ticks: rest[19].parse::<u64>().unwrap_or(0),
        vsize_bytes: rest[20].parse::<u64>().unwrap_or(0),
        rss_pages: rest[21].parse::<i64>().unwrap_or(0).max(0) as u64,
    })
}

/// Parsed subset of Linux `/proc/<pid>/status`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcPidStatus {
    pub uid: u32,
    pub vm_hwm_bytes: u64,
    pub vm_rss_bytes: u64,
    pub vm_swap_bytes: u64,
    pub voluntary_ctxt_switches: u64,
    pub nonvoluntary_ctxt_switches: u64,
}

/// Parse Linux `/proc/<pid>/status`.
pub fn parse_proc_pid_status(text: &str) -> ProcPidStatus {
    let mut out = ProcPidStatus::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let first = v.split_whitespace().next().unwrap_or("");
        match k.trim() {
            "Uid" => out.uid = first.parse::<u32>().unwrap_or(0),
            "VmHWM" => out.vm_hwm_bytes = first.parse::<u64>().unwrap_or(0).saturating_mul(1024),
            "VmRSS" => out.vm_rss_bytes = first.parse::<u64>().unwrap_or(0).saturating_mul(1024),
            "VmSwap" => out.vm_swap_bytes = first.parse::<u64>().unwrap_or(0).saturating_mul(1024),
            "voluntary_ctxt_switches" => {
                out.voluntary_ctxt_switches = first.parse::<u64>().unwrap_or(0);
            }
            "nonvoluntary_ctxt_switches" => {
                out.nonvoluntary_ctxt_switches = first.parse::<u64>().unwrap_or(0);
            }
            _ => {}
        }
    }
    out
}

/// Parsed subset of Linux `/proc/<pid>/io`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcPidIo {
    pub rchar: u64,
    pub wchar: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

/// Parse Linux `/proc/<pid>/io`.
pub fn parse_proc_pid_io(text: &str) -> ProcPidIo {
    let mut out = ProcPidIo::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let Ok(n) = v.trim().parse::<u64>() else {
            continue;
        };
        match k.trim() {
            "rchar" => out.rchar = n,
            "wchar" => out.wchar = n,
            "read_bytes" => out.read_bytes = n,
            "write_bytes" => out.write_bytes = n,
            _ => {}
        }
    }
    out
}

/// Parse NUL-separated `/proc/<pid>/cmdline` bytes and redact secret values.
pub fn parse_proc_cmdline(raw: &[u8]) -> (String, String) {
    let parts: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let joined = parts.join(" ");
    let redacted = redact_cmdline(&joined);
    (joined, redacted)
}

/// Parse `/etc/os-release` into `(name, version)`.
pub fn parse_os_release(text: &str) -> (String, String) {
    let mut name = "Linux".to_string();
    let mut version = String::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim().trim_matches('"').to_string();
            match k.trim() {
                "NAME" => name = val,
                "VERSION_ID" => version = val,
                _ => {}
            }
        }
    }
    (name, version)
}

/// Parse `/etc/passwd` into a `uid -> username` lookup table.
pub fn parse_passwd_users(text: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split(':');
        if let (Some(user), Some(_), Some(uid_s)) = (parts.next(), parts.next(), parts.next()) {
            if let Ok(uid) = uid_s.parse::<u32>() {
                map.insert(uid, user.to_string());
            }
        }
    }
    map
}

/// Extract a CPU brand string from Linux `/proc/cpuinfo`.
pub fn parse_proc_cpuinfo_brand(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            if key == "model name" || key == "hardware" || key == "processor model" {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

// --- SQLite 100-byte DB header & 32-byte WAL header (zero-lock reads) ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqliteHeader {
    pub page_size: u32,
    pub change_counter: u32,
    pub page_count: u32,
    pub freelist_count: u32,
}

/// Parse a 100-byte SQLite database file header without opening SQLite or taking locks.
pub fn parse_sqlite_header(buf: &[u8]) -> Option<SqliteHeader> {
    if buf.len() < 100 || &buf[..16] != b"SQLite format 3\0" {
        return None;
    }
    let raw_ps = u16::from_be_bytes([buf[16], buf[17]]);
    let page_size = if raw_ps == 1 {
        65_536
    } else {
        u32::from(raw_ps)
    };
    if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
        return None;
    }
    let change_counter = u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]);
    let page_count = u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]);
    let freelist_count = u32::from_be_bytes([buf[36], buf[37], buf[38], buf[39]]);
    Some(SqliteHeader {
        page_size,
        change_counter,
        page_count,
        freelist_count,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalHeader {
    pub page_size: u32,
    pub checkpoint_seq: u32,
    pub salt_hex: String,
}

/// Parse a 32-byte SQLite WAL header without opening SQLite or taking locks.
pub fn parse_wal_header(buf: &[u8]) -> Option<WalHeader> {
    if buf.len() < 32 {
        return None;
    }
    let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if magic != 0x377f_0682 && magic != 0x377f_0683 {
        return None;
    }
    let page_size = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let checkpoint_seq = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let salt1 = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let salt2 = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);
    Some(WalHeader {
        page_size,
        checkpoint_seq,
        salt_hex: format!("{salt1:08x}{salt2:08x}"),
    })
}

// --- Process categorization ---

/// Human-readable label for a process category.
pub fn category_label(cat: &str) -> &'static str {
    match cat {
        "antigravity" => "Antigravity",
        "agent_mcp" => "Agents & MCP",
        "vm_container" => "VMs & Containers",
        "browser" => "Browsers",
        "companion" => "Companion Apps",
        "build_index" => "Build & Indexing",
        "system" => "System",
        _ => "Other",
    }
}

/// Extract the executable basename and normalize an `app_group` and `category`.
pub fn categorize_process(
    name: &str,
    exe_path: &str,
    cmdline: &str,
    uid: u32,
) -> (&'static str, String) {
    let n = name.to_ascii_lowercase();
    let e = exe_path.to_ascii_lowercase();
    let c = cmdline.to_ascii_lowercase();
    let hay = format!("{n} {e} {c}");

    // Exclude agy-guard itself from being labeled as an Antigravity agent process.
    if n == "agy-guard" || n == "agy-guard-py" || n.starts_with("agy_guard") {
        return ("companion", "Antigravity Guard".to_string());
    }

    let app_group = extract_app_group(name, exe_path);

    if hay.contains("antigravity")
        || hay.contains("language_server_macos")
        || hay.contains("language_server_linux")
        || n == "agy"
        || e.ends_with("/agy")
    {
        return ("antigravity", app_group);
    }
    if hay.contains("mcp-server")
        || hay.contains("mcp_server")
        || hay.contains("claude")
        || hay.contains("codex")
        || hay.contains("gemini-cli")
        || hay.contains("cursor")
        || hay.contains("copilot")
        || hay.contains("ollama")
    {
        return ("agent_mcp", app_group);
    }
    if hay.contains("podman")
        || hay.contains("docker")
        || hay.contains("containerd")
        || hay.contains("virtualization")
        || hay.contains("qemu")
        || hay.contains("colima")
        || hay.contains("lima")
        || hay.contains("gvproxy")
        || hay.contains("vfkit")
    {
        return ("vm_container", app_group);
    }
    if hay.contains("google chrome")
        || n.starts_with("chrome")
        || n.starts_with("chromium")
        || hay.contains("safari")
        || hay.contains("firefox")
        || hay.contains("webkit")
        || hay.contains("brave browser")
        || hay.contains("arc.app")
    {
        return ("browser", app_group);
    }
    if n == "rustc"
        || n == "cargo"
        || n == "rust-analyzer"
        || n == "clang"
        || n == "gcc"
        || n == "ld"
        || n == "node"
        || n == "npm"
        || n == "esbuild"
        || n == "tsc"
        || n == "go"
        || n == "gopls"
        || n == "pyright"
        || n == "mds"
        || n == "mds_stores"
        || n.starts_with("mdworker")
        || n == "rg"
        || n == "git"
        || n == "jj"
        || n == "bazel"
    {
        return ("build_index", app_group);
    }
    if hay.contains("visual studio code")
        || hay.contains("code helper")
        || hay.contains("slack")
        || hay.contains("zoom.us")
        || hay.contains("iterm")
        || hay.contains("terminal.app")
        || hay.contains("ghostty")
        || hay.contains("wezterm")
        || hay.contains("obsidian")
    {
        return ("companion", app_group);
    }
    if uid == 0
        || crate::config::PROTECTED_PROCESS_NAMES.contains(&n.as_str())
        || e.starts_with("/system/")
        || e.starts_with("/usr/libexec/")
        || e.starts_with("/usr/sbin/")
    {
        return ("system", app_group);
    }
    ("other", app_group)
}

/// Extract a readable app group name (e.g. `Foo.app` -> `Foo`, else binary basename).
pub fn extract_app_group(name: &str, exe_path: &str) -> String {
    if let Some(idx) = exe_path.find(".app/") {
        let before = &exe_path[..idx];
        if let Some(app) = before.rsplit('/').next() {
            if !app.is_empty() {
                return app.to_string();
            }
        }
    }
    let trimmed = name.trim();
    if !trimmed.is_empty() {
        return trimmed.rsplit('/').next().unwrap_or(trimmed).to_string();
    }
    exe_path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

/// Extract `(exe_path, name)` from a `ps` command line (handles macOS `.app` paths with spaces).
pub fn split_ps_command(cmd: &str) -> (String, String) {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return (String::new(), "unknown".to_string());
    }
    if let Some(app_idx) = trimmed.find(".app/Contents/") {
        let after = &trimmed[app_idx + ".app/Contents/".len()..];
        let end_rel = after.find(" -").unwrap_or(after.len());
        let exe = trimmed[..app_idx + ".app/Contents/".len() + end_rel]
            .trim()
            .to_string();
        let name = exe.rsplit('/').next().unwrap_or(&exe).to_string();
        return (exe, name);
    }
    let first = trimmed.split_whitespace().next().unwrap_or(trimmed);
    let name = first
        .rsplit('/')
        .next()
        .unwrap_or(first)
        .trim_matches(|c| c == '(' || c == ')')
        .to_string();
    (first.to_string(), name)
}

// --- Endurance, RAM-disk advice, leak slope, health score ---

/// Compute SSD endurance, TBW, DWPD, and remaining-life projections.
pub fn compute_endurance(
    smart: &NvmeSmart,
    capacity_bytes: u64,
    boot_write_bytes: u64,
    uptime_sec: u64,
    rolling_write_bps: f64,
    rated_tbw: u64,
    primary_free_pct: Option<f64>,
) -> EnduranceInfo {
    let tbw_written = smart
        .bytes_written_total
        .map(|b| round3(b as f64 / 1_000_000_000_000.0));
    let tbw_used_pct = match (smart.bytes_written_total, rated_tbw) {
        (Some(b), r) if r > 0 => Some(round2((b as f64 / (r as f64 * 1e12)) * 100.0)),
        _ => None,
    };
    let lifetime_gb_per_poh = match (smart.bytes_written_total, smart.power_on_hours) {
        (Some(b), Some(poh)) if poh > 0 => Some(round2((b as f64 / 1e9) / poh as f64)),
        _ => None,
    };
    let lifetime_gb_per_day = lifetime_gb_per_poh.map(|g| round2(g * 24.0));
    let boot_gb_per_day = if uptime_sec >= 60 && boot_write_bytes > 0 {
        Some(round2(
            (boot_write_bytes as f64 / 1e9) / (uptime_sec as f64 / 86_400.0),
        ))
    } else {
        None
    };
    let rolling_gb_per_day = if rolling_write_bps > 0.0 && rolling_write_bps.is_finite() {
        Some(round2((rolling_write_bps * 86_400.0) / 1e9))
    } else {
        None
    };
    let cap_gb = capacity_bytes as f64 / 1e9;
    let dwpd_lifetime = if cap_gb > 0.0 {
        lifetime_gb_per_day.map(|g| round3(g / cap_gb))
    } else {
        None
    };
    let dwpd_boot = if cap_gb > 0.0 {
        boot_gb_per_day.map(|g| round3(g / cap_gb))
    } else {
        None
    };
    let rate_gb_day = boot_gb_per_day.or(lifetime_gb_per_day);
    let est_days_remaining_nominal = match (smart.bytes_written_total, rate_gb_day) {
        (Some(b), Some(rate)) if rated_tbw > 0 && rate > 0.01 => {
            let rem_gb = ((rated_tbw as f64 * 1000.0) - (b as f64 / 1e9)).max(0.0);
            Some(round2(rem_gb / rate))
        }
        _ => None,
    };
    let est_days_remaining_controller = match (smart.percentage_used, smart.power_on_hours) {
        (Some(pct), Some(poh)) if pct > 0 && pct < 100 && poh >= 24 => {
            let days_elapsed = poh as f64 / 24.0;
            let rem_pct = f64::from(100 - pct);
            Some(round2(days_elapsed * (rem_pct / f64::from(pct))))
        }
        (Some(pct), _) if pct >= 100 => Some(0.0),
        _ => None,
    };
    let free_space_waf_risk = primary_free_pct
        .map(waf_risk_for_free_pct)
        .unwrap_or_else(|| "low".to_string());

    EnduranceInfo {
        rated_tbw,
        rated_tbw_source: "nominal_reference".to_string(),
        tbw_written,
        tbw_used_pct,
        controller_used_pct: smart.percentage_used,
        lifetime_gb_per_poh,
        lifetime_gb_per_day,
        boot_gb_per_day,
        rolling_gb_per_day,
        dwpd_lifetime,
        dwpd_boot,
        est_days_remaining_nominal,
        est_days_remaining_controller,
        free_space_waf_risk,
    }
}

/// Generate safe RAM-disk advice (`CONTRACT.md` section 9: only recommend when
/// `available_ram_bytes >= 8 GiB`, `swap_used_bytes < 2 GiB`, and `pressure_level == 1`).
pub fn compute_ramdisk_advice(os_name: &str, mem: &MemoryInfo) -> RamdiskAdvice {
    let is_macos = os_name.eq_ignore_ascii_case("macos") || os_name.eq_ignore_ascii_case("darwin");
    let platform = if is_macos { "macos" } else { "linux" }.to_string();
    let recommended =
        mem.available_bytes >= 8 * GIB && mem.swap_used_bytes < 2 * GIB && mem.pressure_level == 1;
    let suggested_size_mib = if recommended {
        let quarter_mib = (mem.available_bytes / (4 * 1024 * 1024)).clamp(1024, 4096);
        (quarter_mib / 512) * 512
    } else {
        0
    };
    let reason = if recommended {
        format!(
            "Memory headroom is healthy ({:.1} GiB available, low swap). A {suggested_size_mib} MiB scratch RAM disk can absorb temporary build and log writes.",
            mem.available_bytes as f64 / GIB as f64
        )
    } else if mem.pressure_level != 1 {
        "Not recommended while memory pressure is elevated; a RAM disk would increase swapping."
            .to_string()
    } else if mem.swap_used_bytes >= 2 * GIB {
        "Not recommended while swap usage is at or above 2 GiB; a RAM disk would add SSD swap writes."
            .to_string()
    } else {
        "Not recommended because fewer than 8 GiB of RAM are currently available.".to_string()
    };
    let size_for_cmd = if suggested_size_mib > 0 {
        suggested_size_mib
    } else {
        2048
    };
    let (create_command, unmount_command) = if is_macos {
        let sectors = size_for_cmd * 2048;
        (
            format!(
                "diskutil erasevolume APFS AgyScratch $(hdiutil attach -nomount ram://{sectors})"
            ),
            "diskutil eject /Volumes/AgyScratch".to_string(),
        )
    } else {
        (
            format!(
                "sudo mount -t tmpfs -o size={size_for_cmd}M,noexec,nosuid tmpfs /mnt/agy-scratch"
            ),
            "sudo umount /mnt/agy-scratch".to_string(),
        )
    };
    RamdiskAdvice {
        platform,
        recommended,
        available_ram_bytes: mem.available_bytes,
        suggested_size_mib,
        reason,
        create_command,
        unmount_command,
    }
}

/// Ordinary least-squares linear regression slope in MiB/min over `(ts_ms, bytes)` points.
/// Requires at least 4 samples spanning at least 10 seconds.
pub fn linear_regression_slope_mib_per_min(points: &[(i64, u64)]) -> Option<f64> {
    if points.len() < 4 {
        return None;
    }
    let t0 = points.first()?.0;
    let t_last = points.last()?.0;
    if t_last - t0 < 10_000 {
        return None;
    }
    let n = points.len() as f64;
    let mut sum_x = 0.0;
    let mut sum_y = 0.0;
    for &(ts, bytes) in points {
        sum_x += (ts - t0) as f64 / 60_000.0;
        sum_y += bytes as f64 / MIB;
    }
    let mean_x = sum_x / n;
    let mean_y = sum_y / n;
    let mut num = 0.0;
    let mut den = 0.0;
    for &(ts, bytes) in points {
        let dx = ((ts - t0) as f64 / 60_000.0) - mean_x;
        let dy = (bytes as f64 / MIB) - mean_y;
        num += dx * dy;
        den += dx * dx;
    }
    if den <= 1e-12 {
        return None;
    }
    Some(round2(num / den))
}

/// Inputs for `compute_health_score` (`CONTRACT.md` section 3).
pub struct HealthInput<'a> {
    pub ssd: &'a SsdInfo,
    pub volumes: &'a [VolumeInfo],
    pub memory: &'a MemoryInfo,
    pub cpu_total_pct: f64,
    pub fds: &'a FdInfo,
    pub agy: &'a AgySummary,
    pub has_high_wal_churn: bool,
    pub rated_tbw: u64,
    pub write_warn_bps: f64,
    pub write_crit_bps: f64,
    pub self_throttled: bool,
}

fn push_factor(
    factors: &mut Vec<HealthFactor>,
    id: &str,
    label: &str,
    category: &str,
    penalty: i32,
    severity: &str,
    detail: String,
) {
    factors.push(HealthFactor {
        id: id.to_string(),
        label: label.to_string(),
        category: category.to_string(),
        penalty,
        severity: severity.to_string(),
        detail,
    });
}

/// Deterministic 0-100 health score matching `CONTRACT.md` section 3 exactly.
pub fn compute_health_score(input: &HealthInput<'_>) -> HealthInfo {
    let mut factors = Vec::new();
    let smart = &input.ssd.smart;

    if smart.critical_warning != 0 {
        push_factor(
            &mut factors,
            "nvme_critical_warning",
            "NVMe critical warning",
            "ssd",
            35,
            "critical",
            format!(
                "Controller warning bitmask is {:#04x}.",
                smart.critical_warning
            ),
        );
    }
    if let Some(me) = smart.media_errors {
        if me > 0 {
            push_factor(
                &mut factors,
                "nvme_media_errors",
                "NVMe media errors",
                "ssd",
                25,
                "critical",
                format!("{me} unrecovered media or data integrity error(s) reported."),
            );
        }
    }
    if let (Some(spare), Some(thr)) = (smart.available_spare_pct, smart.spare_threshold_pct) {
        if spare <= thr {
            push_factor(
                &mut factors,
                "nvme_spare",
                "NVMe available spare",
                "ssd",
                25,
                "critical",
                format!("Available spare {spare}% is at or below threshold {thr}%."),
            );
        }
    }
    if let Some(pct) = smart.percentage_used {
        let hit = if pct >= 80 {
            Some((25, "critical"))
        } else if pct >= 50 {
            Some((15, "warning"))
        } else if pct >= 20 {
            Some((8, "warning"))
        } else if pct >= 10 {
            Some((4, "info"))
        } else {
            None
        };
        if let Some((pen, sev)) = hit {
            push_factor(
                &mut factors,
                "nvme_wear",
                "NVMe wear used",
                "ssd",
                pen,
                sev,
                format!("Controller reports {pct}% of rated life used."),
            );
        }
    }
    if let Some(bw) = smart.bytes_written_total {
        if input.rated_tbw > 0 {
            let ratio = bw as f64 / (input.rated_tbw as f64 * 1e12);
            let hit = if ratio >= 0.8 {
                Some((15, "critical"))
            } else if ratio >= 0.5 {
                Some((8, "warning"))
            } else if ratio >= 0.3 {
                Some((4, "info"))
            } else {
                None
            };
            if let Some((pen, sev)) = hit {
                push_factor(
                    &mut factors,
                    "tbw_nominal",
                    "Nominal TBW used",
                    "ssd",
                    pen,
                    sev,
                    format!(
                        "{:.1}% of {} TB nominal endurance written.",
                        ratio * 100.0,
                        input.rated_tbw
                    ),
                );
            }
        }
    }
    if let Some(temp) = smart.temperature_c {
        if temp >= 70.0 {
            push_factor(
                &mut factors,
                "nvme_temp",
                "NVMe temperature",
                "thermal",
                15,
                "critical",
                format!("NVMe temperature is {temp:.1} C."),
            );
        } else if temp >= 55.0 {
            push_factor(
                &mut factors,
                "nvme_temp",
                "NVMe temperature",
                "thermal",
                6,
                "warning",
                format!("NVMe temperature is {temp:.1} C."),
            );
        }
    }
    if let Some(vol) = input
        .volumes
        .iter()
        .find(|v| v.is_primary_data)
        .or_else(|| input.volumes.first())
    {
        if vol.free_pct < 10.0 {
            push_factor(
                &mut factors,
                "disk_free",
                "Free disk space",
                "ssd",
                18,
                "critical",
                format!("{} has {:.1}% free space.", vol.mount_point, vol.free_pct),
            );
        } else if vol.free_pct < 20.0 {
            push_factor(
                &mut factors,
                "disk_free",
                "Free disk space",
                "ssd",
                10,
                "warning",
                format!("{} has {:.1}% free space.", vol.mount_point, vol.free_pct),
            );
        }
    }
    let wbps = input.ssd.io.write_bps;
    if wbps >= input.write_crit_bps {
        push_factor(
            &mut factors,
            "write_rate",
            "SSD write rate",
            "ssd",
            20,
            "critical",
            format!("Disk write rate is {:.1} MiB/s.", wbps / MIB),
        );
    } else if wbps >= input.write_warn_bps {
        push_factor(
            &mut factors,
            "write_rate",
            "SSD write rate",
            "ssd",
            8,
            "warning",
            format!("Disk write rate is {:.1} MiB/s.", wbps / MIB),
        );
    }
    if input.memory.pressure_level >= 4 {
        push_factor(
            &mut factors,
            "memory_pressure",
            "Memory pressure",
            "memory",
            20,
            "critical",
            "System memory pressure is critical.".to_string(),
        );
    } else if input.memory.pressure_level == 2 {
        push_factor(
            &mut factors,
            "memory_pressure",
            "Memory pressure",
            "memory",
            10,
            "warning",
            "System memory pressure is elevated.".to_string(),
        );
    }
    if input.memory.total_bytes > 0 {
        let ratio = (input
            .memory
            .used_bytes
            .saturating_add(input.memory.swap_used_bytes)) as f64
            / input.memory.total_bytes as f64;
        if ratio >= 2.0 {
            push_factor(
                &mut factors,
                "combined_mem_swap",
                "Combined RAM and swap",
                "memory",
                20,
                "critical",
                format!("Combined RAM and swap is {:.0}% of RAM.", ratio * 100.0),
            );
        } else if ratio >= 1.25 {
            push_factor(
                &mut factors,
                "combined_mem_swap",
                "Combined RAM and swap",
                "memory",
                10,
                "warning",
                format!("Combined RAM and swap is {:.0}% of RAM.", ratio * 100.0),
            );
        }
    }
    if input.memory.swap_used_bytes >= 16 * GIB {
        push_factor(
            &mut factors,
            "swap_used",
            "Swap space used",
            "memory",
            12,
            "critical",
            format!(
                "{:.1} GiB of swap is in use.",
                input.memory.swap_used_bytes as f64 / GIB as f64
            ),
        );
    } else if input.memory.swap_used_bytes >= 4 * GIB {
        push_factor(
            &mut factors,
            "swap_used",
            "Swap space used",
            "memory",
            6,
            "warning",
            format!(
                "{:.1} GiB of swap is in use.",
                input.memory.swap_used_bytes as f64 / GIB as f64
            ),
        );
    }
    if input.cpu_total_pct >= 90.0 {
        push_factor(
            &mut factors,
            "cpu_load",
            "CPU utilization",
            "cpu",
            12,
            "critical",
            format!("Total CPU utilization is {:.1}%.", input.cpu_total_pct),
        );
    } else if input.cpu_total_pct >= 75.0 {
        push_factor(
            &mut factors,
            "cpu_load",
            "CPU utilization",
            "cpu",
            5,
            "warning",
            format!("Total CPU utilization is {:.1}%.", input.cpu_total_pct),
        );
    }
    if input.agy.vulnerable_live_daemon_count > 0 {
        push_factor(
            &mut factors,
            "stale_vulnerable_daemons",
            "Vulnerable running daemon",
            "antigravity",
            15,
            "critical",
            format!(
                "{} running daemon(s) are older than 2.40.1.",
                input.agy.vulnerable_live_daemon_count
            ),
        );
    } else if input.agy.vulnerable_install_count > 0 {
        push_factor(
            &mut factors,
            "stale_vulnerable_daemons",
            "Vulnerable installed release",
            "antigravity",
            6,
            "warning",
            format!(
                "{} installed component(s) need an update.",
                input.agy.vulnerable_install_count
            ),
        );
    }
    if input.agy.truncation_events > 0 {
        push_factor(
            &mut factors,
            "oversized_task_logs",
            "Task log truncation detected",
            "antigravity",
            20,
            "critical",
            format!(
                "{} task log truncation event(s) detected.",
                input.agy.truncation_events
            ),
        );
    } else if input.agy.critical_log_count > 0 {
        push_factor(
            &mut factors,
            "oversized_task_logs",
            "Oversized task logs",
            "antigravity",
            10,
            "critical",
            format!(
                "{} task log(s) are 50 MiB or larger.",
                input.agy.critical_log_count
            ),
        );
    } else if input.agy.oversized_log_count > 0 {
        push_factor(
            &mut factors,
            "oversized_task_logs",
            "Large task logs",
            "antigravity",
            5,
            "warning",
            format!(
                "{} task log(s) are 5 MiB or larger.",
                input.agy.oversized_log_count
            ),
        );
    }
    if input.has_high_wal_churn {
        push_factor(
            &mut factors,
            "sqlite_wal_churn",
            "SQLite WAL churn",
            "antigravity",
            10,
            "warning",
            "At least one SQLite database has a WAL at least 50x its DB size and 10 MiB or larger."
                .to_string(),
        );
    } else if input.agy.sqlite_32k_count > 0 {
        push_factor(
            &mut factors,
            "sqlite_wal_churn",
            "SQLite 32 KiB page size",
            "antigravity",
            3,
            "info",
            format!(
                "{} SQLite database(s) use 32 KiB pages.",
                input.agy.sqlite_32k_count
            ),
        );
    }
    if input.fds.max_fds > 0 {
        let ratio = input.fds.open_fds as f64 / input.fds.max_fds as f64;
        if ratio >= 0.9 {
            push_factor(
                &mut factors,
                "fd_pressure",
                "Open file descriptors",
                "system",
                12,
                "critical",
                format!("{:.1}% of system file descriptors are open.", ratio * 100.0),
            );
        } else if ratio >= 0.75 {
            push_factor(
                &mut factors,
                "fd_pressure",
                "Open file descriptors",
                "system",
                5,
                "warning",
                format!("{:.1}% of system file descriptors are open.", ratio * 100.0),
            );
        }
    }
    if input.self_throttled {
        push_factor(
            &mut factors,
            "self_write_budget",
            "Monitor write budget throttled",
            "system",
            5,
            "warning",
            "Antigravity Guard reached its daily self-write budget and slowed disk flushes."
                .to_string(),
        );
    }

    let total_penalty: i32 = factors.iter().map(|f| f.penalty).sum();
    let score = (100 - total_penalty).clamp(0, 100);
    let grade = if score >= 85 {
        "healthy"
    } else if score >= 65 {
        "watch"
    } else if score >= 40 {
        "degraded"
    } else {
        "critical"
    }
    .to_string();

    HealthInfo {
        score,
        grade,
        factors,
    }
}

fn escape_prom_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn write_metric(out: &mut String, name: &str, kind: &str, help: &str, val: impl std::fmt::Display) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
    let _ = writeln!(out, "{name} {val}");
}

/// Format a `Snapshot` as Prometheus / OpenMetrics text (`text/plain; version=0.0.4`).
pub fn format_openmetrics(snap: &Snapshot) -> String {
    let mut out = String::with_capacity(2048);

    write_metric(
        &mut out,
        "agy_guard_health_score",
        "gauge",
        "Overall host and SSD health score (0-100).",
        snap.health.score,
    );
    write_metric(
        &mut out,
        "agy_guard_cpu_total_pct",
        "gauge",
        "Total CPU utilization percentage.",
        format_args!("{:.2}", snap.cpu.total_pct),
    );
    write_metric(
        &mut out,
        "agy_guard_memory_used_bytes",
        "gauge",
        "Used RAM in bytes.",
        snap.memory.used_bytes,
    );
    write_metric(
        &mut out,
        "agy_guard_memory_total_bytes",
        "gauge",
        "Total RAM in bytes.",
        snap.memory.total_bytes,
    );
    write_metric(
        &mut out,
        "agy_guard_swap_used_bytes",
        "gauge",
        "Used swap space in bytes.",
        snap.memory.swap_used_bytes,
    );
    write_metric(
        &mut out,
        "agy_guard_swapout_bytes_per_sec",
        "gauge",
        "Swap-out write rate in bytes per second.",
        format_args!("{:.2}", snap.memory.swapout_bps),
    );
    write_metric(
        &mut out,
        "agy_guard_disk_read_bytes_per_sec",
        "gauge",
        "Primary disk read rate in bytes per second.",
        format_args!("{:.2}", snap.ssd.io.read_bps),
    );
    write_metric(
        &mut out,
        "agy_guard_disk_write_bytes_per_sec",
        "gauge",
        "Primary disk write rate in bytes per second.",
        format_args!("{:.2}", snap.ssd.io.write_bps),
    );
    if snap.ssd.available {
        if let Some(v) = snap.ssd.smart.percentage_used {
            write_metric(
                &mut out,
                "agy_guard_nvme_percentage_used",
                "gauge",
                "NVMe controller percentage used.",
                v,
            );
        }
        if let Some(v) = snap.ssd.smart.temperature_c {
            write_metric(
                &mut out,
                "agy_guard_nvme_temperature_celsius",
                "gauge",
                "NVMe composite temperature in Celsius.",
                format_args!("{v:.2}"),
            );
        }
        if let Some(v) = snap.ssd.smart.available_spare_pct {
            write_metric(
                &mut out,
                "agy_guard_nvme_available_spare_pct",
                "gauge",
                "NVMe available spare percentage.",
                v,
            );
        }
        write_metric(
            &mut out,
            "agy_guard_nvme_critical_warning",
            "gauge",
            "NVMe critical warning bitmask.",
            snap.ssd.smart.critical_warning,
        );
        if let Some(v) = snap.ssd.smart.bytes_written_total {
            write_metric(
                &mut out,
                "agy_guard_nvme_bytes_written_total",
                "counter",
                "NVMe lifetime host bytes written.",
                v,
            );
        }
        if let Some(v) = snap.ssd.smart.bytes_read_total {
            write_metric(
                &mut out,
                "agy_guard_nvme_bytes_read_total",
                "counter",
                "NVMe lifetime host bytes read.",
                v,
            );
        }
        if let Some(v) = snap.ssd.smart.media_errors {
            write_metric(
                &mut out,
                "agy_guard_nvme_media_errors_total",
                "counter",
                "NVMe media and data integrity errors.",
                v,
            );
        }
    }

    if !snap.volumes.is_empty() {
        let _ = writeln!(
            out,
            "# HELP agy_guard_volume_free_pct Free space percentage by mount point."
        );
        let _ = writeln!(out, "# TYPE agy_guard_volume_free_pct gauge");
        for v in &snap.volumes {
            let _ = writeln!(
                out,
                "agy_guard_volume_free_pct{{mount=\"{}\"}} {:.2}",
                escape_prom_label(&v.mount_point),
                v.free_pct
            );
        }
    }

    write_metric(
        &mut out,
        "agy_guard_open_fds",
        "gauge",
        "System-wide open file descriptors.",
        snap.fds.open_fds,
    );
    write_metric(
        &mut out,
        "agy_guard_max_fds",
        "gauge",
        "System-wide maximum file descriptors.",
        snap.fds.max_fds,
    );
    write_metric(
        &mut out,
        "agy_guard_antigravity_processes",
        "gauge",
        "Running Antigravity process count.",
        snap.processes_summary.agy_process_count,
    );
    write_metric(
        &mut out,
        "agy_guard_antigravity_footprint_bytes",
        "gauge",
        "Total Antigravity memory footprint in bytes.",
        snap.processes_summary.agy_footprint_bytes,
    );
    write_metric(
        &mut out,
        "agy_guard_antigravity_write_bytes_per_sec",
        "gauge",
        "Total Antigravity disk write rate in bytes per second.",
        format_args!("{:.2}", snap.processes_summary.agy_write_bps),
    );
    write_metric(
        &mut out,
        "agy_guard_vulnerable_live_daemons",
        "gauge",
        "Running Antigravity daemons older than the fixed version.",
        snap.agy_summary.vulnerable_live_daemon_count,
    );
    write_metric(
        &mut out,
        "agy_guard_stale_daemons",
        "gauge",
        "Stale or dead Antigravity daemon descriptors.",
        snap.agy_summary.stale_daemon_count,
    );
    write_metric(
        &mut out,
        "agy_guard_task_log_bytes_total",
        "gauge",
        "Total bytes in Antigravity background task logs.",
        snap.agy_summary.task_log_bytes,
    );
    write_metric(
        &mut out,
        "agy_guard_task_log_oversized_count",
        "gauge",
        "Count of task logs at or above 5 MiB.",
        snap.agy_summary.oversized_log_count,
    );
    write_metric(
        &mut out,
        "agy_guard_sqlite_bytes_total",
        "gauge",
        "Total bytes in scanned Antigravity SQLite databases.",
        snap.agy_summary.sqlite_total_bytes,
    );
    write_metric(
        &mut out,
        "agy_guard_sqlite_32k_count",
        "gauge",
        "Count of scanned SQLite databases using 32 KiB pages.",
        snap.agy_summary.sqlite_32k_count,
    );
    write_metric(
        &mut out,
        "agy_guard_self_write_bytes_today",
        "gauge",
        "Estimated physical bytes written by Antigravity Guard today.",
        snap.self_budget.physical_bytes_today,
    );
    write_metric(
        &mut out,
        "agy_guard_self_write_throttled",
        "gauge",
        "1 when the self-write budget governor is throttling flushes, else 0.",
        if snap.self_budget.throttled { 1 } else { 0 },
    );

    let info_open = snap
        .alerts_summary
        .open_count
        .saturating_sub(snap.alerts_summary.critical_open)
        .saturating_sub(snap.alerts_summary.warning_open);
    let _ = writeln!(
        out,
        "# HELP agy_guard_alerts_open Open alerts grouped by severity."
    );
    let _ = writeln!(out, "# TYPE agy_guard_alerts_open gauge");
    let _ = writeln!(
        out,
        "agy_guard_alerts_open{{severity=\"critical\"}} {}",
        snap.alerts_summary.critical_open
    );
    let _ = writeln!(
        out,
        "agy_guard_alerts_open{{severity=\"warning\"}} {}",
        snap.alerts_summary.warning_open
    );
    let _ = writeln!(
        out,
        "agy_guard_alerts_open{{severity=\"info\"}} {info_open}"
    );
    out
}
