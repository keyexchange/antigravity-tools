//! Guardrail policy evaluator, process safety interlocks, graceful daemon
//! cycling, quarantine/restore with SHA-256 verification, workspace exclusion
//! application, and allow-listed component updates.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use crate::store::Store;
use agy_guard_core::config::{
    canonicalize_within_roots, expand_tilde_with, home_dir, is_protected_process_name,
    is_sensitive_path, redact_cmdline, system_time_to_ms, validate_gemini_path, FIXED_CLI_VERSION,
    FIXED_LS_VERSION, VALID_PROCESS_ACTIONS,
};
use agy_guard_core::models::{
    AlertItem, AntigravityReport, ComponentVersion, CycleExecuteResponse, CycleItemResult,
    CyclePlan, CyclePreflightResponse, ProcessActionResponse, ProcessItem, QuarantineItem,
    RemediateItemResult, RemediateResponse, RestoreResponse, Settings, Snapshot,
    UpdateComponentResponse, WorkspaceApplyResponse,
};
use agy_guard_core::scanner::{
    extract_crash_pid_hint, prepare_workspace_exclusions, read_hub_descriptor,
};
use agy_guard_sys::PosixSignal;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MIB_F: f64 = 1024.0 * 1024.0;
const GIB_F: f64 = 1024.0 * 1024.0 * 1024.0;
const HOT_LOG_WINDOW_MS: i64 = 60_000;
const CYCLE_COOLDOWN_SEC: u64 = 60;
const DEFAULT_NICE_DELTA: i32 = 10;
const MAX_QUARANTINE_FILE_BYTES: u64 = 512 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Structured error returned by quarantine restore operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreError {
    NotFound(String),
    Conflict(String),
    Forbidden(String),
    Invalid(String),
    Failed(String),
}

impl fmt::Display for RestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(m)
            | Self::Conflict(m)
            | Self::Forbidden(m)
            | Self::Invalid(m)
            | Self::Failed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for RestoreError {}

trait StoreAccess {
    fn with_store<R>(&mut self, f: impl FnOnce(&mut Store) -> R) -> R;
}

impl StoreAccess for &mut Store {
    fn with_store<R>(&mut self, f: impl FnOnce(&mut Store) -> R) -> R {
        f(self)
    }
}

impl StoreAccess for &Mutex<Store> {
    fn with_store<R>(&mut self, f: impl FnOnce(&mut Store) -> R) -> R {
        let mut guard = self.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn defuse(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Injectable POSIX process-control interface.
pub trait ProcessControl: Send + Sync {
    fn self_pid(&self) -> u32;
    fn parent_pid(&self) -> u32;
    fn current_uid(&self) -> u32;
    fn pid_alive(&self, pid: u32) -> bool;
    fn send_signal(&self, pid: u32, sig: PosixSignal) -> Result<(), String>;
    fn set_nice(&self, pid: u32, delta: i32) -> Result<i32, String>;
}

/// Live POSIX implementation backed by `agy-guard-sys`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PosixProcessControl;

impl ProcessControl for PosixProcessControl {
    fn self_pid(&self) -> u32 {
        agy_guard_sys::current_pid()
    }
    fn parent_pid(&self) -> u32 {
        agy_guard_sys::parent_pid()
    }
    fn current_uid(&self) -> u32 {
        agy_guard_sys::current_uid()
    }
    fn pid_alive(&self, pid: u32) -> bool {
        agy_guard_sys::pid_alive(pid)
    }
    fn send_signal(&self, pid: u32, sig: PosixSignal) -> Result<(), String> {
        agy_guard_sys::send_signal(pid, sig)
    }
    fn set_nice(&self, pid: u32, delta: i32) -> Result<i32, String> {
        agy_guard_sys::set_nice(pid, delta)
    }
}

fn random_id_hex() -> String {
    let mut b = [0u8; 12];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

/// Enforce all process safety interlocks from `CONTRACT.md` section 8.
pub fn check_process_interlock(
    pid: u32,
    proc_opt: Option<&ProcessItem>,
    action: &str,
    nice_delta: Option<i32>,
    protected_names: &[String],
    ctrl: &dyn ProcessControl,
) -> Result<(), String> {
    if !VALID_PROCESS_ACTIONS.contains(&action) {
        return Err(format!("Unsupported action '{action}'"));
    }
    if action == "renice" {
        let d = nice_delta.unwrap_or(DEFAULT_NICE_DELTA);
        if !(1..=20).contains(&d) {
            return Err("nice_delta must be between 1 and 20".to_string());
        }
    }
    if pid <= 1 {
        return Err("Refusing to act on kernel or init process (PID <= 1)".to_string());
    }
    if pid == ctrl.self_pid() || pid == ctrl.parent_pid() {
        return Err("Refusing to act on Antigravity Guard or its parent process".to_string());
    }
    let Some(p) = proc_opt else {
        return Err("Process metadata is unavailable; refusing unverified PID".to_string());
    };
    let my_uid = ctrl.current_uid();
    if my_uid != 0 && p.uid != my_uid {
        return Err("Refusing to act on a process owned by another user".to_string());
    }
    if let Some(reason) = is_protected_process_name(&p.name, protected_names) {
        return Err(reason);
    }
    Ok(())
}

/// Execute a single safety-interlocked process action and append an audit entry.
#[allow(clippy::too_many_arguments)]
pub fn execute_process_action(
    store: &mut Store,
    ctrl: &dyn ProcessControl,
    pid: u32,
    proc_opt: Option<&ProcessItem>,
    action: &str,
    nice_delta: Option<i32>,
    dry_run: bool,
    reason: Option<&str>,
    actor: &str,
    now: i64,
) -> ProcessActionResponse {
    let protected = store.settings().protected_names.clone();
    let reason_str = reason.unwrap_or("").trim();
    let target = format!("pid:{pid}");
    let proc_name = proc_opt.map_or("unknown", |p| p.name.as_str());

    if let Err(msg) = check_process_interlock(pid, proc_opt, action, nice_delta, &protected, ctrl) {
        let seq = store
            .append_audit(
                actor,
                &format!("process.{action}"),
                &target,
                "denied",
                &json!({"name": proc_name, "reason": reason_str, "denied_reason": msg, "dry_run": dry_run}),
                now,
            )
            .ok()
            .map(|e| e.seq);
        return ProcessActionResponse {
            ok: false,
            pid,
            action: action.to_string(),
            dry_run,
            outcome: "denied".to_string(),
            message: msg,
            audit_seq: seq,
            error_code: Some("interlock_denied".to_string()),
        };
    }

    if dry_run {
        let msg = format!("Dry run: would execute '{action}' on PID {pid} ({proc_name}).");
        let seq = store
            .append_audit(
                actor,
                &format!("process.{action}"),
                &target,
                "dry_run",
                &json!({"name": proc_name, "nice_delta": nice_delta, "reason": reason_str}),
                now,
            )
            .ok()
            .map(|e| e.seq);
        return ProcessActionResponse {
            ok: true,
            pid,
            action: action.to_string(),
            dry_run: true,
            outcome: "dry_run".to_string(),
            message: msg,
            audit_seq: seq,
            error_code: None,
        };
    }

    let exec_res = match action {
        "renice" => {
            let d = nice_delta.unwrap_or(DEFAULT_NICE_DELTA);
            ctrl.set_nice(pid, d)
                .map(|new_nice| format!("Lowered priority of PID {pid} to nice {new_nice}."))
        }
        "pause" => ctrl
            .send_signal(pid, PosixSignal::Stop)
            .map(|()| format!("Sent SIGSTOP to PID {pid}.")),
        "resume" => ctrl
            .send_signal(pid, PosixSignal::Cont)
            .map(|()| format!("Sent SIGCONT to PID {pid}.")),
        "term" => ctrl
            .send_signal(pid, PosixSignal::Term)
            .map(|()| format!("Sent SIGTERM to PID {pid}.")),
        "kill" => ctrl
            .send_signal(pid, PosixSignal::Kill)
            .map(|()| format!("Sent SIGKILL to PID {pid}.")),
        _ => Err("Unsupported action".to_string()),
    };

    match exec_res {
        Ok(msg) => {
            let seq = store
                .append_audit(
                    actor,
                    &format!("process.{action}"),
                    &target,
                    "ok",
                    &json!({"name": proc_name, "nice_delta": nice_delta, "reason": reason_str}),
                    now,
                )
                .ok()
                .map(|e| e.seq);
            ProcessActionResponse {
                ok: true,
                pid,
                action: action.to_string(),
                dry_run: false,
                outcome: "ok".to_string(),
                message: msg,
                audit_seq: seq,
                error_code: None,
            }
        }
        Err(err) => {
            let seq = store
                .append_audit(
                    actor,
                    &format!("process.{action}"),
                    &target,
                    "failed",
                    &json!({"name": proc_name, "error": err, "reason": reason_str}),
                    now,
                )
                .ok()
                .map(|e| e.seq);
            ProcessActionResponse {
                ok: false,
                pid,
                action: action.to_string(),
                dry_run: false,
                outcome: "failed".to_string(),
                message: format!("Could not apply '{action}' to PID {pid}: {err}"),
                audit_seq: seq,
                error_code: Some("action_failed".to_string()),
            }
        }
    }
}

/// Stateful guardrail policy evaluator (`sustain_sec`, `cooldown_sec`, `meeting_guard`).
#[derive(Debug, Default)]
pub struct PolicyEvaluator {
    first_breach_ms: HashMap<String, i64>,
    last_fired_ms: HashMap<String, i64>,
    pub cycle_cooldowns_ms: HashMap<u32, i64>,
}

fn meeting_guard_applies(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "cpu_total_pct"
            | "mem_swap_ratio_pct"
            | "swap_used_gib"
            | "swapout_rate_mibs"
            | "proc_footprint_gib"
            | "proc_write_rate_mibs"
    )
}

fn rule_value<'a>(
    rule_id: &str,
    snap: &Snapshot,
    processes: &'a [ProcessItem],
    report: Option<&AntigravityReport>,
) -> Option<(f64, Option<&'a ProcessItem>)> {
    match rule_id {
        "ssd_write_rate_mibs" => Some((snap.ssd.io.write_bps / MIB_F, None)),
        "ssd_daily_write_gib" => snap
            .ssd
            .endurance
            .boot_gb_per_day
            .map(|gb| (gb * (1e9 / GIB_F), None)),
        "ssd_wear_pct" => snap.ssd.smart.percentage_used.map(|v| (f64::from(v), None)),
        "ssd_temp_c" => snap.ssd.smart.temperature_c.map(|t| (t, None)),
        "disk_free_pct" => snap
            .volumes
            .iter()
            .find(|v| v.is_primary_data)
            .or_else(|| snap.volumes.first())
            .map(|v| (v.free_pct, None)),
        "mem_swap_ratio_pct" => Some((snap.memory.combined_ratio_pct, None)),
        "swap_used_gib" => Some((snap.memory.swap_used_bytes as f64 / GIB_F, None)),
        "swapout_rate_mibs" => Some((snap.memory.swapout_bps / MIB_F, None)),
        "proc_footprint_gib" => processes
            .iter()
            .filter(|p| !p.is_protected)
            .max_by_key(|p| p.footprint_bytes)
            .map(|p| (p.footprint_bytes as f64 / GIB_F, Some(p))),
        "proc_write_rate_mibs" => processes
            .iter()
            .filter(|p| !p.is_protected)
            .max_by(|a, b| a.write_bps.total_cmp(&b.write_bps))
            .map(|p| (p.write_bps / MIB_F, Some(p))),
        "cpu_total_pct" => Some((snap.cpu.total_pct, None)),
        "task_log_size_mib" => {
            let max_b = report
                .and_then(|r| r.task_logs.items.iter().map(|i| i.size_bytes).max())
                .unwrap_or(0);
            Some((max_b as f64 / MIB_F, None))
        }
        "wal_ratio" => Some((snap.agy_summary.max_wal_ratio, None)),
        "fd_used_pct" => Some((snap.fds.used_pct, None)),
        _ => None,
    }
}

impl PolicyEvaluator {
    /// Evaluate all enabled policies against `snap`, persisting alerts and executing
    /// configured actions when `guard_mode` is `dry_run` or `protect`.
    pub fn evaluate(
        &mut self,
        store: &mut Store,
        ctrl: &dyn ProcessControl,
        snap: &Snapshot,
        processes: &[ProcessItem],
        report: Option<&AntigravityReport>,
        now: i64,
    ) -> Vec<AlertItem> {
        let Ok(policies) = store.list_policies() else {
            return Vec::new();
        };
        let guard_mode = store.settings().guard_mode.clone();
        let meeting_guard = store.settings().meeting_guard;
        let mut emitted = Vec::new();

        for rule in policies {
            if !rule.enabled || rule.action_mode == "observe" {
                self.first_breach_ms.remove(&rule.rule_id);
                continue;
            }
            let Some((val, offender)) = rule_value(&rule.rule_id, snap, processes, report) else {
                self.first_breach_ms.remove(&rule.rule_id);
                continue;
            };
            let mult = if meeting_guard && meeting_guard_applies(&rule.rule_id) {
                0.75
            } else {
                1.0
            };
            let warn = rule.warn_threshold * mult;
            let crit = rule.crit_threshold * mult;

            let severity = if rule.rule_id == "disk_free_pct" {
                if val <= crit {
                    Some("critical")
                } else if val <= warn {
                    Some("warning")
                } else {
                    None
                }
            } else if val >= crit {
                Some("critical")
            } else if val >= warn {
                Some("warning")
            } else {
                None
            };

            let Some(sev) = severity else {
                self.first_breach_ms.remove(&rule.rule_id);
                continue;
            };

            let started = *self
                .first_breach_ms
                .entry(rule.rule_id.clone())
                .or_insert(now);
            let sustain_ms = (rule.sustain_sec as i64).saturating_mul(1000);
            if now.saturating_sub(started) < sustain_ms {
                continue;
            }
            let cooldown_ms = (rule.cooldown_sec as i64).saturating_mul(1000);
            if self
                .last_fired_ms
                .get(&rule.rule_id)
                .is_some_and(|&prev| now.saturating_sub(prev) < cooldown_ms)
            {
                continue;
            }
            self.last_fired_ms.insert(rule.rule_id.clone(), now);

            let fingerprint = match offender {
                Some(p) => format!("{}:{}", rule.rule_id, p.pid),
                None => rule.rule_id.clone(),
            };
            let title = format!("{} ({sev})", rule.label);
            let summary = match offender {
                Some(p) => format!(
                    "{} (PID {}) reached {val:.2} {} (warn {warn:.2}, crit {crit:.2}).",
                    p.name, p.pid, rule.unit
                ),
                None => format!(
                    "{} is {val:.2} {} (warn {warn:.2}, crit {crit:.2}).",
                    rule.label, rule.unit
                ),
            };
            let hint = match rule.rule_id.as_str() {
                "ssd_write_rate_mibs" => "Inspect top disk writers and check for active background task log rewrites.",
                "ssd_daily_write_gib" => "Review daily per-app write attribution and restart any outdated Antigravity daemons.",
                "ssd_wear_pct" => "Back up important data and reduce sustained write amplification.",
                "ssd_temp_c" => "Improve laptop airflow and pause sustained heavy disk or build workloads.",
                "disk_free_pct" => "Free disk space above 20% to reduce SSD garbage-collection write amplification.",
                "mem_swap_ratio_pct" => "Close heavy browser tabs, VMs, or unused agent sessions to lower swap pressure.",
                "swap_used_gib" => "Reduce memory footprint of top processes to avoid SSD wear from swapping.",
                "swapout_rate_mibs" => "Identify rapidly growing processes and pause or close idle workloads.",
                "proc_footprint_gib" => "Check the process for a memory leak and gracefully restart it when idle.",
                "proc_write_rate_mibs" => "Inspect the process command line and verify whether it is rewriting a large log.",
                "cpu_total_pct" => "Check top CPU consumers for runaway indexing loops or stalled builds.",
                "task_log_size_mib" => "Stop verbose background commands and quarantine inactive oversized task logs.",
                "wal_ratio" => "Check for uncheckpointed SQLite WAL growth and upgrade past 2.40.1.",
                "fd_used_pct" => "Inspect processes holding many open file descriptors and restart leaked helpers.",
                _ => "Review the top writers and active Antigravity tasks, then pause, renice, or cycle runaway processes if needed.",
            };
            let evidence = json!({
                "observed": (val * 100.0).round() / 100.0,
                "warn_threshold": warn,
                "crit_threshold": crit,
                "unit": rule.unit,
                "meeting_guard": meeting_guard,
                "pid": offender.map(|p| p.pid),
            });
            if let Ok((alert, is_new_or_reopened)) = store.upsert_alert(
                &fingerprint,
                &rule.rule_id,
                &rule.category,
                sev,
                &title,
                &summary,
                hint,
                &evidence,
                now,
            ) {
                if is_new_or_reopened {
                    emitted.push(alert);
                }
            }

            // Optional automated process action (never fires in `observe` mode).
            if let (Some(proc_item), "critical") = (offender, sev) {
                let mapped = match rule.action_mode.as_str() {
                    "renice" => Some("renice"),
                    "pause" => Some("pause"),
                    "graceful_stop" => Some("term"),
                    _ => None,
                };
                if let Some(act) = mapped {
                    match guard_mode.as_str() {
                        "dry_run" => {
                            let _ = execute_process_action(
                                store,
                                ctrl,
                                proc_item.pid,
                                Some(proc_item),
                                act,
                                Some(10),
                                true,
                                Some(&format!("policy:{}", rule.rule_id)),
                                "guardrail",
                                now,
                            );
                        }
                        "protect" => {
                            let _ = execute_process_action(
                                store,
                                ctrl,
                                proc_item.pid,
                                Some(proc_item),
                                act,
                                Some(10),
                                false,
                                Some(&format!("policy:{}", rule.rule_id)),
                                "guardrail",
                                now,
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
        emitted
    }
}

/// Evaluate safety and busyness before gracefully cycling one or more PIDs.
pub fn cycle_preflight(
    pids: &[u32],
    processes: &[ProcessItem],
    report: &AntigravityReport,
    settings: &Settings,
    ctrl: &dyn ProcessControl,
    cooldowns: &HashMap<u32, i64>,
    now: i64,
) -> CyclePreflightResponse {
    let by_pid: HashMap<u32, &ProcessItem> = processes.iter().map(|p| (p.pid, p)).collect();
    let daemon_by_pid: HashMap<u32, _> = report.daemons.iter().map(|d| (d.pid, d)).collect();
    let active_hot_logs = report.task_logs.hot_count;
    let active_wal_bytes = report.sqlite_audit.total_wal_bytes;

    let mut plans = Vec::with_capacity(pids.len());
    for &pid in pids {
        let proc_opt = by_pid.get(&pid).copied();
        let alive = proc_opt.is_some() || ctrl.pid_alive(pid);
        let daemon = daemon_by_pid.get(&pid).copied();
        let cooldown_remaining_sec = cooldowns
            .get(&pid)
            .map(|&last| {
                let elapsed = (now.saturating_sub(last) / 1000).max(0) as u64;
                CYCLE_COOLDOWN_SEC.saturating_sub(elapsed)
            })
            .unwrap_or(0);

        let mut blocked_reason = if !alive {
            Some("Process is not running".to_string())
        } else {
            check_process_interlock(pid, proc_opt, "term", None, &settings.protected_names, ctrl)
                .err()
        };
        if blocked_reason.is_none() && cooldown_remaining_sec > 0 {
            blocked_reason = Some(format!(
                "Cycle cooldown active ({cooldown_remaining_sec}s remaining)"
            ));
        }

        let mut busy_reasons = Vec::new();
        if active_hot_logs > 0 {
            busy_reasons.push(format!(
                "{active_hot_logs} task log(s) updated in the last 60s"
            ));
        }
        if active_wal_bytes >= 10 * 1024 * 1024 {
            busy_reasons.push(format!(
                "Active SQLite WAL size is {:.1} MiB",
                active_wal_bytes as f64 / MIB_F
            ));
        }
        if let Some(p) = proc_opt {
            if p.write_bps >= MIB_F {
                busy_reasons.push(format!(
                    "Process is actively writing at {:.1} MiB/s",
                    p.write_bps / MIB_F
                ));
            }
        }
        let busy = !busy_reasons.is_empty();
        let eligible = blocked_reason.is_none();
        let recommended_action = if !eligible {
            "none"
        } else if busy {
            "wait_or_force"
        } else {
            "term"
        }
        .to_string();

        plans.push(CyclePlan {
            pid,
            name: proc_opt.map_or_else(|| "unknown".to_string(), |p| p.name.clone()),
            app_group: proc_opt.map_or_else(|| "unknown".to_string(), |p| p.app_group.clone()),
            alive,
            eligible,
            busy,
            busy_reasons,
            blocked_reason,
            cooldown_remaining_sec,
            ls_version: daemon.and_then(|d| d.ls_version.clone()),
            footprint_bytes: proc_opt.map_or(0, |p| p.footprint_bytes),
            phys_written_bytes: proc_opt.map_or(0, |p| p.phys_written_bytes),
            recommended_action,
        });
    }

    CyclePreflightResponse {
        checked_at_ms: now,
        active_hot_logs,
        active_wal_bytes,
        plans,
    }
}

/// Gracefully cycle eligible PIDs using `SIGTERM` only (never `SIGKILL`).
#[allow(clippy::too_many_arguments)]
pub fn cycle_execute(
    store: &mut Store,
    ctrl: &dyn ProcessControl,
    pids: &[u32],
    processes: &[ProcessItem],
    report: &AntigravityReport,
    dry_run: bool,
    force_if_busy: bool,
    reason: Option<&str>,
    actor: &str,
    cooldowns: &mut HashMap<u32, i64>,
    now: i64,
) -> CycleExecuteResponse {
    let mut seen = HashSet::with_capacity(pids.len());
    let dedup_pids: Vec<u32> = pids.iter().copied().filter(|p| seen.insert(*p)).collect();
    let pre = cycle_preflight(
        &dedup_pids,
        processes,
        report,
        store.settings(),
        ctrl,
        cooldowns,
        now,
    );
    let by_pid: HashMap<u32, &ProcessItem> = processes.iter().map(|p| (p.pid, p)).collect();
    let mut results = Vec::with_capacity(pre.plans.len());

    for plan in pre.plans {
        if !plan.eligible {
            let msg = plan
                .blocked_reason
                .unwrap_or_else(|| "Process is not eligible for cycling".to_string());
            let seq = store
                .append_audit(
                    actor,
                    "cycle.term",
                    &format!("pid:{}", plan.pid),
                    "denied",
                    &json!({"reason": msg, "dry_run": dry_run}),
                    now,
                )
                .ok()
                .map(|e| e.seq);
            results.push(CycleItemResult {
                pid: plan.pid,
                ok: false,
                outcome: "denied".to_string(),
                message: msg,
                audit_seq: seq,
            });
            continue;
        }
        if plan.busy && !force_if_busy {
            let msg = format!(
                "Skipped busy process (pass force_if_busy to override): {}",
                plan.busy_reasons.join("; ")
            );
            let seq = store
                .append_audit(
                    actor,
                    "cycle.term",
                    &format!("pid:{}", plan.pid),
                    "denied",
                    &json!({"busy_reasons": plan.busy_reasons, "dry_run": dry_run}),
                    now,
                )
                .ok()
                .map(|e| e.seq);
            results.push(CycleItemResult {
                pid: plan.pid,
                ok: false,
                outcome: "denied".to_string(),
                message: msg,
                audit_seq: seq,
            });
            continue;
        }
        let resp = execute_process_action(
            store,
            ctrl,
            plan.pid,
            by_pid.get(&plan.pid).copied(),
            "term",
            None,
            dry_run,
            reason.or(Some("graceful cycle")),
            actor,
            now,
        );
        if resp.ok && !dry_run {
            cooldowns.insert(plan.pid, now);
        }
        results.push(CycleItemResult {
            pid: plan.pid,
            ok: resp.ok,
            outcome: resp.outcome,
            message: resp.message,
            audit_seq: resp.audit_seq,
        });
    }

    CycleExecuteResponse { dry_run, results }
}

#[derive(Debug)]
enum StreamError {
    TooLarge,
    Io(String),
}

fn open_nofollow_regular(path: &Path) -> Result<(File, fs::Metadata), String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(agy_guard_sys::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("Could not open file: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Could not inspect file: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("Target must be a regular file".to_string());
    }
    Ok((file, meta))
}

fn create_private_temp(path: &Path, mode: u32) -> Result<(File, TempFileGuard), String> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("Could not create temporary file: {e}"))?;
    Ok((file, TempFileGuard::new(path.to_path_buf())))
}

fn stream_hash_and_copy<R: Read, W: Write>(
    reader: R,
    mut writer: Option<&mut W>,
    max_bytes: u64,
) -> Result<(u64, String), StreamError> {
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > max_bytes {
                    return Err(StreamError::TooLarge);
                }
                hasher.update(&buf[..n]);
                if let Some(w) = writer.as_deref_mut() {
                    w.write_all(&buf[..n])
                        .map_err(|e| StreamError::Io(e.to_string()))?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StreamError::Io(e.to_string())),
        }
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn copy_to_quarantine(
    src: &Path,
    quarantine_dir: &Path,
    item_id: &str,
    compress: bool,
) -> Result<(PathBuf, u64, u64, String), String> {
    fs::create_dir_all(quarantine_dir)
        .map_err(|e| format!("Could not create quarantine directory: {e}"))?;
    let _ = fs::set_permissions(quarantine_dir, fs::Permissions::from_mode(0o700));

    let (src_file, src_meta) =
        open_nofollow_regular(src).map_err(|e| format!("Could not read source file: {e}"))?;
    if src_meta.len() > MAX_QUARANTINE_FILE_BYTES {
        return Err("Target exceeds the 512 MiB quarantine size cap".to_string());
    }

    let ext = if compress { "bin.gz" } else { "bin" };
    let archive_path = quarantine_dir.join(format!("{item_id}.{ext}"));
    let tmp_path = quarantine_dir.join(format!(".{item_id}.{}.tmp", random_id_hex()));
    let (tmp_file, mut guard) = create_private_temp(&tmp_path, 0o600)
        .map_err(|e| format!("Could not create archive: {e}"))?;

    let (original_bytes, digest) = if compress {
        let mut enc = GzEncoder::new(tmp_file, Compression::fast());
        let res = stream_hash_and_copy(src_file, Some(&mut enc), MAX_QUARANTINE_FILE_BYTES)
            .map_err(|e| match e {
                StreamError::TooLarge => {
                    "Target exceeds the 512 MiB quarantine size cap".to_string()
                }
                StreamError::Io(msg) => format!("Compression failed: {msg}"),
            })?;
        let mut finished = enc
            .finish()
            .map_err(|e| format!("Compression finish failed: {e}"))?;
        finished
            .flush()
            .map_err(|e| format!("Could not flush archive: {e}"))?;
        res
    } else {
        let mut out = tmp_file;
        let res = stream_hash_and_copy(src_file, Some(&mut out), MAX_QUARANTINE_FILE_BYTES)
            .map_err(|e| match e {
                StreamError::TooLarge => {
                    "Target exceeds the 512 MiB quarantine size cap".to_string()
                }
                StreamError::Io(msg) => format!("Could not write archive: {msg}"),
            })?;
        out.flush()
            .map_err(|e| format!("Could not flush archive: {e}"))?;
        res
    };

    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp_path, &archive_path).map_err(|e| format!("Could not finalize archive: {e}"))?;
    guard.defuse();
    let archive_bytes = fs::metadata(&archive_path).map_or(0, |m| m.len());
    Ok((archive_path, original_bytes, archive_bytes, digest))
}

fn validate_remediate_target(
    kind: &str,
    raw_path: &str,
    gemini_roots: &[String],
    ctrl: &dyn ProcessControl,
    now: i64,
) -> Result<(PathBuf, &'static str, u64), String> {
    let input = Path::new(raw_path);
    let sym = fs::symlink_metadata(input).map_err(|_| "Target file does not exist".to_string())?;
    if sym.file_type().is_symlink() {
        return Err("Refusing to quarantine a symlink".to_string());
    }
    let canon = validate_gemini_path(input, gemini_roots)?;
    let meta =
        fs::symlink_metadata(&canon).map_err(|_| "Target file cannot be inspected".to_string())?;
    if !meta.file_type().is_file() {
        return Err("Target must be a regular file".to_string());
    }
    if meta.len() > MAX_QUARANTINE_FILE_BYTES {
        return Err("Target exceeds the 512 MiB quarantine size cap".to_string());
    }
    let fname = canon
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let parent = canon.parent();
    let parent_name = parent
        .and_then(Path::file_name)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    match kind {
        "quarantine_task_log" => {
            let grand = parent
                .and_then(Path::parent)
                .and_then(Path::file_name)
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !(fname.starts_with("task-")
                && fname.ends_with(".log")
                && parent_name == "tasks"
                && grand == ".system_generated")
            {
                return Err(
                    "Path must be a task-*.log file inside .system_generated/tasks/".to_string(),
                );
            }
            let mtime_ms = meta.modified().ok().map(system_time_to_ms).unwrap_or(now);
            if now.saturating_sub(mtime_ms) < HOT_LOG_WINDOW_MS {
                return Err(
                    "Refusing to quarantine an active task log modified within the last 60 seconds"
                        .to_string(),
                );
            }
            Ok((canon, "task_log", meta.len()))
        }
        "quarantine_stale_daemon" => {
            if !(fname.starts_with("hub_") && fname.ends_with(".json") && parent_name == "daemon") {
                return Err("Path must be a hub_*.json file inside daemon/".to_string());
            }
            let desc = read_hub_descriptor(&canon)?;
            if desc.pid > 1 && ctrl.pid_alive(desc.pid) {
                return Err(format!(
                    "Refusing to quarantine descriptor for live PID {}",
                    desc.pid
                ));
            }
            Ok((canon, "stale_daemon", meta.len()))
        }
        "quarantine_crash_log" => {
            if !(fname.starts_with("crash_") && fname.ends_with(".log") && parent_name == "crashes")
            {
                return Err("Path must be a crash_*.log file inside crashes/".to_string());
            }
            if let Some(pid) = extract_crash_pid_hint(&fname) {
                if ctrl.pid_alive(pid) {
                    return Err(format!(
                        "Refusing to quarantine crash log for live PID {pid}"
                    ));
                }
            }
            Ok((canon, "crash_log", meta.len()))
        }
        _ => Err("Unsupported remediation kind".to_string()),
    }
}

/// Dry-run or quarantine inactive task logs, dead daemon descriptors, or dead crash logs.
#[allow(clippy::too_many_arguments)]
pub fn remediate_paths(
    store: &mut Store,
    ctrl: &dyn ProcessControl,
    kind: &str,
    paths: &[String],
    compress: bool,
    dry_run: bool,
    reason: Option<&str>,
    actor: &str,
    now: i64,
) -> Result<RemediateResponse, String> {
    remediate_paths_impl(
        store,
        ctrl,
        kind,
        paths,
        compress,
        dry_run,
        reason,
        actor,
        now,
        &|p| fs::remove_file(p),
    )
}

/// Same as [`remediate_paths`], locking `store` only for brief DB reads/writes
/// so streaming file I/O never runs while holding the mutex.
#[allow(clippy::too_many_arguments)]
pub fn remediate_paths_locked(
    store: &Mutex<Store>,
    ctrl: &dyn ProcessControl,
    kind: &str,
    paths: &[String],
    compress: bool,
    dry_run: bool,
    reason: Option<&str>,
    actor: &str,
    now: i64,
) -> Result<RemediateResponse, String> {
    remediate_paths_impl(
        store,
        ctrl,
        kind,
        paths,
        compress,
        dry_run,
        reason,
        actor,
        now,
        &|p| fs::remove_file(p),
    )
}

#[allow(clippy::too_many_arguments)]
fn remediate_paths_impl<S: StoreAccess>(
    mut store: S,
    ctrl: &dyn ProcessControl,
    kind: &str,
    paths: &[String],
    compress: bool,
    dry_run: bool,
    reason: Option<&str>,
    actor: &str,
    now: i64,
    unlink: &dyn Fn(&Path) -> io::Result<()>,
) -> Result<RemediateResponse, String> {
    if !matches!(
        kind,
        "quarantine_task_log" | "quarantine_stale_daemon" | "quarantine_crash_log"
    ) {
        return Err(
            "kind must be quarantine_task_log, quarantine_stale_daemon, or quarantine_crash_log"
                .to_string(),
        );
    }
    if paths.is_empty() || paths.len() > 100 {
        return Err("paths must contain between 1 and 100 entries".to_string());
    }
    let (gemini_roots, quarantine_dir) = store.with_store(|s| {
        (
            s.settings().gemini_roots.clone(),
            PathBuf::from(&s.settings().quarantine_dir),
        )
    });
    let reason_str = reason.unwrap_or("manual remediation").trim().to_string();

    let mut results = Vec::with_capacity(paths.len());
    let mut total_reclaimed = 0u64;

    for raw in paths {
        let (canon, item_kind, orig_len) =
            match validate_remediate_target(kind, raw, &gemini_roots, ctrl, now) {
                Ok(v) => v,
                Err(msg) => {
                    results.push(RemediateItemResult {
                        path: raw.clone(),
                        ok: false,
                        outcome: "denied".to_string(),
                        message: msg,
                        ..RemediateItemResult::default()
                    });
                    continue;
                }
            };

        if dry_run {
            total_reclaimed = total_reclaimed.saturating_add(orig_len);
            results.push(RemediateItemResult {
                path: canon.to_string_lossy().into_owned(),
                ok: true,
                outcome: "dry_run".to_string(),
                message: format!("Dry run: eligible to quarantine ({orig_len} bytes)."),
                original_bytes: orig_len,
                ..RemediateItemResult::default()
            });
            continue;
        }

        let item_id = format!("q_{}", random_id_hex());
        match copy_to_quarantine(&canon, &quarantine_dir, &item_id, compress) {
            Ok((archive_path, original_bytes, archive_bytes, digest)) => {
                let qitem = QuarantineItem {
                    item_id: item_id.clone(),
                    item_kind: item_kind.to_string(),
                    original_path: canon.to_string_lossy().into_owned(),
                    archive_path: archive_path.to_string_lossy().into_owned(),
                    original_bytes,
                    archive_bytes,
                    sha256_hex: digest.clone(),
                    compressed: compress,
                    status: "quarantined".to_string(),
                    created_at_ms: now,
                    updated_at_ms: now,
                    reason: reason_str.clone(),
                };
                // Record the ledger row BEFORE unlinking the original so a DB failure
                // never orphans or deletes user data.
                if let Err(e) = store.with_store(|s| s.insert_quarantine_item(&qitem)) {
                    let _ = fs::remove_file(&archive_path);
                    results.push(RemediateItemResult {
                        path: qitem.original_path,
                        ok: false,
                        outcome: "failed".to_string(),
                        message: format!("Failed to record quarantine metadata: {e}"),
                        ..RemediateItemResult::default()
                    });
                    continue;
                }
                if let Err(e) = unlink(&canon) {
                    let _ = store.with_store(|s| s.delete_quarantine_item(&item_id));
                    let _ = fs::remove_file(&archive_path);
                    results.push(RemediateItemResult {
                        path: qitem.original_path,
                        ok: false,
                        outcome: "failed".to_string(),
                        message: format!("Could not remove original file: {e}"),
                        ..RemediateItemResult::default()
                    });
                    continue;
                }
                total_reclaimed =
                    total_reclaimed.saturating_add(original_bytes.saturating_sub(archive_bytes));
                results.push(RemediateItemResult {
                    path: qitem.original_path,
                    ok: true,
                    outcome: "ok".to_string(),
                    message: "Moved file to quarantine with SHA-256 receipt.".to_string(),
                    item_id: Some(item_id),
                    original_bytes,
                    archive_bytes,
                    sha256_hex: Some(digest),
                });
            }
            Err(msg) => results.push(RemediateItemResult {
                path: canon.to_string_lossy().into_owned(),
                ok: false,
                outcome: "failed".to_string(),
                message: msg,
                ..RemediateItemResult::default()
            }),
        }
    }

    let ok_count = results.iter().filter(|r| r.ok).count();
    let outcome = if dry_run {
        "dry_run"
    } else if ok_count > 0 {
        "ok"
    } else {
        "denied"
    };
    let audit_seq = store
        .with_store(|s| {
            s.append_audit(
                actor,
                &format!("remediate.{kind}"),
                &format!("{} path(s)", paths.len()),
                outcome,
                &json!({
                    "dry_run": dry_run,
                    "compress": compress,
                    "ok_count": ok_count,
                    "total_reclaimed_bytes": total_reclaimed,
                    "reason": reason_str,
                }),
                now,
            )
        })
        .ok()
        .map(|e| e.seq);

    Ok(RemediateResponse {
        kind: kind.to_string(),
        dry_run,
        results,
        total_reclaimed_bytes: total_reclaimed,
        audit_seq,
    })
}

/// Verify SHA-256 and restore a quarantined file to its original path (refusing overwrite).
pub fn restore_quarantine_item(
    store: &mut Store,
    item_id: &str,
    dry_run: bool,
    actor: &str,
    now: i64,
) -> Result<RestoreResponse, RestoreError> {
    restore_quarantine_item_impl(store, item_id, dry_run, actor, now)
}

/// Same as [`restore_quarantine_item`], locking `store` only for brief DB reads/writes
/// so streaming decompression and hashing never hold the mutex.
pub fn restore_quarantine_item_locked(
    store: &Mutex<Store>,
    item_id: &str,
    dry_run: bool,
    actor: &str,
    now: i64,
) -> Result<RestoreResponse, RestoreError> {
    restore_quarantine_item_impl(store, item_id, dry_run, actor, now)
}

fn restore_quarantine_item_impl<S: StoreAccess>(
    mut store: S,
    item_id: &str,
    dry_run: bool,
    actor: &str,
    now: i64,
) -> Result<RestoreResponse, RestoreError> {
    let (item_res, settings) =
        store.with_store(|s| (s.get_quarantine_item(item_id), s.settings().clone()));
    let item = item_res
        .map_err(|_| RestoreError::Failed("Failed to read quarantine record".to_string()))?
        .ok_or_else(|| RestoreError::NotFound("Quarantine item not found".to_string()))?;
    if item.status != "quarantined" {
        return Err(RestoreError::Conflict(format!(
            "Item is already {}",
            item.status
        )));
    }
    if item.original_bytes > MAX_QUARANTINE_FILE_BYTES {
        return Err(RestoreError::Invalid(
            "Quarantine item exceeds the 512 MiB restore size cap".to_string(),
        ));
    }

    let qdir = vec![settings.quarantine_dir.clone()];
    let canon_archive = canonicalize_within_roots(Path::new(&item.archive_path), &qdir, false)
        .map_err(|_| {
            RestoreError::Invalid(
                "Archive file is missing or outside the quarantine directory".to_string(),
            )
        })?;

    let allowed_roots: &[String] = match item.item_kind.as_str() {
        "task_log" | "stale_daemon" | "crash_log" => &settings.gemini_roots,
        "workspace_backup" => &settings.workspace_roots,
        _ => {
            return Err(RestoreError::Forbidden(
                "Unsupported quarantine item kind".to_string(),
            ));
        }
    };

    let orig = PathBuf::from(&item.original_path);
    let parent = orig
        .parent()
        .ok_or_else(|| RestoreError::Invalid("Invalid original path".to_string()))?;
    let canon_parent = canonicalize_within_roots(parent, allowed_roots, true).map_err(|_| {
        RestoreError::Forbidden("Original parent directory is outside allowed roots".to_string())
    })?;
    let fname = orig
        .file_name()
        .ok_or_else(|| RestoreError::Invalid("Invalid original filename".to_string()))?;
    let dest = canon_parent.join(fname);
    let home = home_dir();
    if is_sensitive_path(&dest, home.as_deref()) {
        return Err(RestoreError::Forbidden(
            "Refusing to restore into a sensitive directory".to_string(),
        ));
    }
    if fs::symlink_metadata(&dest).is_ok() {
        return Err(RestoreError::Conflict(
            "Refusing to overwrite an existing file at the original path".to_string(),
        ));
    }

    // Stream in 64 KiB chunks with strict size bound and incremental SHA-256.
    let (arch_file, arch_meta) = open_nofollow_regular(&canon_archive)
        .map_err(|_| RestoreError::Invalid("Could not open archive".to_string()))?;
    if !item.compressed && arch_meta.len() > MAX_QUARANTINE_FILE_BYTES {
        return Err(RestoreError::Invalid(
            "Archive exceeds the 512 MiB restore size cap".to_string(),
        ));
    }

    let max_bytes = item.original_bytes.min(MAX_QUARANTINE_FILE_BYTES);
    let mut tmp_state = if dry_run {
        None
    } else {
        let tmp = canon_parent.join(format!(".restore_{}.tmp", random_id_hex()));
        let (f, guard) = create_private_temp(&tmp, 0o600)
            .map_err(|_| RestoreError::Failed("Could not write restored file".to_string()))?;
        Some((tmp, f, guard))
    };

    let stream_res = {
        let writer = tmp_state.as_mut().map(|(_, f, _)| f);
        if item.compressed {
            let dec = GzDecoder::new(arch_file);
            stream_hash_and_copy(dec, writer, max_bytes).map_err(|e| match e {
                StreamError::TooLarge => RestoreError::Invalid(
                    "Decompressed archive exceeded recorded original size".to_string(),
                ),
                StreamError::Io(_) => {
                    RestoreError::Invalid("Could not decompress archive".to_string())
                }
            })
        } else {
            stream_hash_and_copy(arch_file, writer, max_bytes).map_err(|e| match e {
                StreamError::TooLarge => {
                    RestoreError::Invalid("Archive exceeded recorded original size".to_string())
                }
                StreamError::Io(_) => RestoreError::Invalid("Could not read archive".to_string()),
            })
        }
    };
    let (_read_bytes, actual_hash) = stream_res?;

    if let Some((_, ref mut f, _)) = tmp_state {
        f.flush()
            .map_err(|_| RestoreError::Failed("Could not write restored file".to_string()))?;
    }

    if actual_hash != item.sha256_hex {
        drop(tmp_state);
        let _ = store.with_store(|s| {
            s.append_audit(
                actor,
                "quarantine.restore",
                item_id,
                "failed",
                &json!({"reason": "sha256_mismatch"}),
                now,
            )
        });
        return Err(RestoreError::Conflict(
            "SHA-256 verification failed; archive may be corrupted".to_string(),
        ));
    }

    if dry_run {
        let seq = store
            .with_store(|s| {
                s.append_audit(
                    actor,
                    "quarantine.restore",
                    item_id,
                    "dry_run",
                    &json!({"original_path": item.original_path, "sha256_verified": true}),
                    now,
                )
            })
            .ok()
            .map(|e| e.seq);
        return Ok(RestoreResponse {
            ok: true,
            item_id: item_id.to_string(),
            dry_run: true,
            original_path: dest.to_string_lossy().into_owned(),
            sha256_verified: true,
            message: "Dry run: SHA-256 verified and destination is clear.".to_string(),
            audit_seq: seq,
        });
    }

    if let Some((tmp, file, mut guard)) = tmp_state {
        drop(file);
        match fs::hard_link(&tmp, &dest) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                guard.defuse();
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(RestoreError::Conflict(
                    "Refusing to overwrite an existing file at the original path".to_string(),
                ));
            }
            Err(_) => {
                return Err(RestoreError::Failed(
                    "Could not move restored file into place".to_string(),
                ));
            }
        }
    }

    let seq = store.with_store(|s| {
        let _ = s.update_quarantine_status(item_id, "restored", now);
        s.append_audit(
            actor,
            "quarantine.restore",
            item_id,
            "ok",
            &json!({"original_path": dest.to_string_lossy(), "sha256_verified": true}),
            now,
        )
        .ok()
        .map(|e| e.seq)
    });

    Ok(RestoreResponse {
        ok: true,
        item_id: item_id.to_string(),
        dry_run: false,
        original_path: dest.to_string_lossy().into_owned(),
        sha256_verified: true,
        message: "Restored file after verifying SHA-256.".to_string(),
        audit_seq: seq,
    })
}

/// Preview or apply workspace exclusion patterns, backing up any existing file into quarantine.
pub fn apply_workspace_exclusions(
    store: &mut Store,
    canon_root: &Path,
    target: &str,
    dry_run: bool,
    actor: &str,
    now: i64,
) -> Result<WorkspaceApplyResponse, String> {
    let (target_file, added_patterns, preview_text) =
        prepare_workspace_exclusions(canon_root, target)?;
    let target_str = target_file.to_string_lossy().into_owned();
    let root_str = canon_root.to_string_lossy().into_owned();

    if dry_run {
        let seq = store
            .append_audit(
                actor,
                "workspace.apply_exclusions",
                &target_str,
                "dry_run",
                &json!({"target": target, "added_count": added_patterns.len()}),
                now,
            )
            .ok()
            .map(|e| e.seq);
        return Ok(WorkspaceApplyResponse {
            ok: true,
            path: root_str,
            target: target.to_string(),
            target_file: target_str,
            dry_run: true,
            message: format!(
                "Dry run: {} pattern(s) would be added.",
                added_patterns.len()
            ),
            added_patterns,
            backup_item_id: None,
            preview_text,
            audit_seq: seq,
        });
    }

    let existing_mode = fs::symlink_metadata(&target_file)
        .ok()
        .filter(|m| m.file_type().is_file())
        .map(|m| m.permissions().mode() & 0o777);
    let mut backup_item_id = None;
    if existing_mode.is_some() && !added_patterns.is_empty() {
        let qdir = PathBuf::from(&store.settings().quarantine_dir);
        let id = format!("wb_{}", random_id_hex());
        let (archive_path, orig_bytes, arch_bytes, digest) =
            copy_to_quarantine(&target_file, &qdir, &id, false)?;
        let qitem = QuarantineItem {
            item_id: id.clone(),
            item_kind: "workspace_backup".to_string(),
            original_path: target_str.clone(),
            archive_path: archive_path.to_string_lossy().into_owned(),
            original_bytes: orig_bytes,
            archive_bytes: arch_bytes,
            sha256_hex: digest,
            compressed: false,
            status: "quarantined".to_string(),
            created_at_ms: now,
            updated_at_ms: now,
            reason: format!("Backup before updating {target}"),
        };
        if store.insert_quarantine_item(&qitem).is_err() {
            let _ = fs::remove_file(&archive_path);
            return Err("Could not record backup in quarantine ledger".to_string());
        }
        backup_item_id = Some(id);
    }

    if !added_patterns.is_empty() || !target_file.exists() {
        let parent = target_file.parent().unwrap_or(canon_root);
        fs::create_dir_all(parent).map_err(|_| "Could not create parent directory".to_string())?;
        let mode = existing_mode.unwrap_or(0o644);
        let tmp = parent.join(format!(".agy_excl_{}.tmp", random_id_hex()));
        let (mut f, mut guard) = create_private_temp(&tmp, mode)
            .map_err(|_| "Could not write exclusion file".to_string())?;
        f.write_all(preview_text.as_bytes())
            .and_then(|()| f.flush())
            .map_err(|_| "Could not write exclusion file".to_string())?;
        drop(f);
        if let Some(m) = existing_mode {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(m));
        }
        fs::rename(&tmp, &target_file).map_err(|_| "Could not write exclusion file".to_string())?;
        guard.defuse();
    }

    let seq = store
        .append_audit(
            actor,
            "workspace.apply_exclusions",
            &target_str,
            "ok",
            &json!({
                "target": target,
                "added_count": added_patterns.len(),
                "backup_item_id": backup_item_id,
            }),
            now,
        )
        .ok()
        .map(|e| e.seq);

    Ok(WorkspaceApplyResponse {
        ok: true,
        path: root_str,
        target: target.to_string(),
        target_file: target_str,
        dry_run: false,
        message: format!("Applied {} exclusion pattern(s).", added_patterns.len()),
        added_patterns,
        backup_item_id,
        preview_text,
        audit_seq: seq,
    })
}

/// Allow-listed component identifiers accepted by `POST /api/v1/antigravity/update-component`.
pub const ALLOWED_UPDATE_COMPONENTS: [&str; 5] = [
    "antigravity_desktop",
    "antigravity_ide",
    "agy_cli",
    "vscode_extension",
    "language_server",
];

/// Hard-coded Visual Studio Code extension identifier for the allow-listed updater.
pub const ALLOWED_VSCODE_EXTENSION_ID: &str = "google.google-antigravity";

/// Maximum captured and returned updater output size in bytes (16 KiB).
pub const UPDATE_OUTPUT_MAX_BYTES: usize = 16 * 1024;

/// Maximum wall-clock runtime for CLI and Homebrew cask updaters.
pub const UPDATE_CLI_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum wall-clock runtime for launching a macOS application bundle via `open -a`.
pub const UPDATE_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

const UPDATER_SAFE_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
const UPDATER_POLL_INTERVAL: Duration = Duration::from_millis(10);
const TRUNCATED_SUFFIX: &str = "\n... [truncated]";

/// Raw output captured from an updater command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdaterOutput {
    pub exit_code: Option<i32>,
    pub output: String,
    pub timed_out: bool,
}

/// Injectable command runner used to execute allow-listed updaters without a shell.
pub trait UpdaterRunner: Send + Sync {
    fn run(&self, argv: &[String], timeout: Duration, home_dir: &Path) -> UpdaterOutput;
}

#[derive(Default)]
struct BoundedCapture {
    buf: Vec<u8>,
    truncated: bool,
}

impl BoundedCapture {
    fn push(&mut self, chunk: &[u8]) {
        let remaining = UPDATE_OUTPUT_MAX_BYTES.saturating_sub(self.buf.len());
        if remaining > 0 {
            let take = remaining.min(chunk.len());
            self.buf.extend_from_slice(&chunk[..take]);
        }
        if chunk.len() > remaining {
            self.truncated = true;
        }
    }

    fn into_string(self) -> String {
        let text = String::from_utf8_lossy(&self.buf);
        if self.truncated {
            format!("{}{TRUNCATED_SUFFIX}", text.trim_end())
        } else {
            text.into_owned()
        }
    }
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    mut reader: R,
    capture: Arc<Mutex<BoundedCapture>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    capture
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(&buf[..n]);
                }
            }
        }
    })
}

fn build_updater_env(home_dir: &Path) -> Vec<(String, std::ffi::OsString)> {
    let tmpdir = std::env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/tmp".into());
    let mut env = vec![
        ("PATH".to_string(), UPDATER_SAFE_PATH.into()),
        ("HOME".to_string(), home_dir.as_os_str().to_os_string()),
        ("TMPDIR".to_string(), tmpdir),
        ("LANG".to_string(), "C.UTF-8".into()),
        ("LC_ALL".to_string(), "C".into()),
        ("NO_COLOR".to_string(), "1".into()),
        ("HOMEBREW_NO_AUTO_UPDATE".to_string(), "1".into()),
        ("HOMEBREW_NO_ANALYTICS".to_string(), "1".into()),
    ];
    for key in ["USER", "LOGNAME"] {
        if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            env.push((key.to_string(), val));
        }
    }
    env
}

/// Live updater runner backed by `std::process::Command` with a sanitized environment,
/// no shell, bounded stdout/stderr capture, and strict wall-clock timeout enforcement.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemUpdaterRunner;

impl UpdaterRunner for SystemUpdaterRunner {
    fn run(&self, argv: &[String], timeout: Duration, home_dir: &Path) -> UpdaterOutput {
        let Some((program, args)) = argv.split_first() else {
            return UpdaterOutput {
                exit_code: None,
                output: "Updater command is empty.".to_string(),
                timed_out: false,
            };
        };
        let mut child = match Command::new(program)
            .args(args)
            .env_clear()
            .envs(build_updater_env(home_dir))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                return UpdaterOutput {
                    exit_code: None,
                    output: e.to_string(),
                    timed_out: false,
                };
            }
        };

        let capture = Arc::new(Mutex::new(BoundedCapture::default()));
        let stdout_h = child
            .stdout
            .take()
            .map(|r| spawn_pipe_reader(r, Arc::clone(&capture)));
        let stderr_h = child
            .stderr
            .take()
            .map(|r| spawn_pipe_reader(r, Arc::clone(&capture)));

        let start = Instant::now();
        let (exit_code, timed_out) = loop {
            match child.try_wait() {
                Ok(Some(status)) => break (status.code(), false),
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        break (None, true);
                    }
                    let remaining = timeout.saturating_sub(start.elapsed());
                    thread::sleep(remaining.min(UPDATER_POLL_INTERVAL));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break (None, false);
                }
            }
        };

        if let Some(h) = stdout_h {
            let _ = h.join();
        }
        if let Some(h) = stderr_h {
            let _ = h.join();
        }
        let output =
            std::mem::take(&mut *capture.lock().unwrap_or_else(|e| e.into_inner())).into_string();

        UpdaterOutput {
            exit_code,
            output,
            timed_out,
        }
    }
}

/// Injectable filesystem search locations for discovering allow-listed updaters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdaterSearchConfig {
    pub is_macos: bool,
    pub open_bin: PathBuf,
    pub code_candidates: Vec<PathBuf>,
    pub agy_system_candidates: Vec<PathBuf>,
    pub brew_pairs: Vec<(PathBuf, PathBuf)>,
    pub app_dirs: Vec<PathBuf>,
}

impl UpdaterSearchConfig {
    /// Construct standard system search paths for the given home directory.
    pub fn system_defaults(home: &Path) -> Self {
        Self {
            is_macos: cfg!(target_os = "macos"),
            open_bin: PathBuf::from("/usr/bin/open"),
            code_candidates: [
                "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
                "/opt/homebrew/bin/code",
                "/usr/local/bin/code",
                "/usr/bin/code",
                "/snap/bin/code",
                "/usr/share/code/bin/code",
            ]
            .into_iter()
            .map(PathBuf::from)
            .collect(),
            agy_system_candidates: [
                "/opt/homebrew/bin/agy",
                "/usr/local/bin/agy",
                "/usr/bin/agy",
            ]
            .into_iter()
            .map(PathBuf::from)
            .collect(),
            brew_pairs: vec![
                (
                    PathBuf::from("/opt/homebrew/bin/brew"),
                    PathBuf::from("/opt/homebrew/Caskroom"),
                ),
                (
                    PathBuf::from("/usr/local/bin/brew"),
                    PathBuf::from("/usr/local/Caskroom"),
                ),
            ],
            app_dirs: vec![PathBuf::from("/Applications"), home.join("Applications")],
        }
    }
}

impl Default for UpdaterSearchConfig {
    fn default() -> Self {
        let home = home_dir().unwrap_or_else(|| PathBuf::from("/"));
        Self::system_defaults(&home)
    }
}

/// Return `true` when `path` resolves to a regular, non-world-writable executable
/// owned by the effective user or root.
pub fn is_safe_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let mode = meta.permissions().mode();
    if !meta.file_type().is_file() || (mode & 0o111) == 0 || (mode & 0o002) != 0 {
        return false;
    }
    let uid = agy_guard_sys::current_uid();
    meta.uid() == 0 || meta.uid() == uid
}

fn strip_ansi_csi(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut chunk_start = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            let mut j = i + 2;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b';') {
                j += 1;
            }
            if j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                out.push_str(&raw[chunk_start..i]);
                i = j + 1;
                chunk_start = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&raw[chunk_start..]);
    out
}

/// Strip ANSI CSI escapes, redact secret tokens line by line, and cap output to 16 KiB.
pub fn sanitize_update_output(raw: &str) -> String {
    let (body, pre_truncated) = match raw.strip_suffix(TRUNCATED_SUFFIX) {
        Some(prefix) => (prefix, true),
        None => (raw, false),
    };
    let stripped = strip_ansi_csi(body);
    let redacted = stripped
        .lines()
        .map(redact_cmdline)
        .collect::<Vec<_>>()
        .join("\n");
    if pre_truncated || redacted.len() > UPDATE_OUTPUT_MAX_BYTES {
        let end = redacted.floor_char_boundary(UPDATE_OUTPUT_MAX_BYTES.min(redacted.len()));
        let clipped = redacted[..end].trim_end();
        return format!("{clipped}{TRUNCATED_SUFFIX}");
    }
    redacted.trim().to_string()
}

fn component_meta(component: &str) -> Option<(&'static str, Option<&'static str>, &'static str)> {
    match component {
        "antigravity_desktop" => Some((
            "Antigravity Desktop",
            Some(FIXED_LS_VERSION),
            "https://antigravity.google/",
        )),
        "antigravity_ide" => Some(("Antigravity IDE", None, "https://antigravity.google/")),
        "agy_cli" => Some((
            "Antigravity CLI (agy)",
            Some(FIXED_CLI_VERSION),
            "https://antigravity.google/docs/changelog/?tab=cli#rel-cli-1.5.31",
        )),
        "vscode_extension" => Some((
            "Antigravity VS Code Extension",
            None,
            "https://antigravity.google/",
        )),
        "language_server" => Some((
            "Antigravity Language Server",
            Some(FIXED_LS_VERSION),
            "https://antigravity.google/",
        )),
        _ => None,
    }
}

fn stale_daemon_pids(report: &AntigravityReport, component: &str) -> Vec<u32> {
    if component == "vscode_extension" {
        return Vec::new();
    }
    let pids: BTreeSet<u32> = report
        .daemons
        .iter()
        .filter(|d| d.alive && matches!(d.status.as_str(), "vulnerable_live" | "stale_binary"))
        .map(|d| d.pid)
        .collect();
    pids.into_iter().collect()
}

fn find_version_item<'a>(
    report: &'a AntigravityReport,
    component: &str,
) -> Option<&'a ComponentVersion> {
    report.versions.iter().find(|v| v.component == component)
}

struct UpdatePlan {
    method: &'static str,
    argv: Option<Vec<String>>,
    manual_steps: Vec<String>,
    warning: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn plan_component_update(
    component: &str,
    display_name: &str,
    installed: bool,
    fixed_version: Option<&str>,
    detected_path: Option<&str>,
    gemini_roots: &[String],
    home: &Path,
    search: &UpdaterSearchConfig,
) -> UpdatePlan {
    match component {
        "agy_cli" => {
            let expanded_roots: Vec<String> = gemini_roots
                .iter()
                .map(|r| expand_tilde_with(r, Some(home)))
                .collect();
            let mut candidates: Vec<PathBuf> = Vec::new();
            if installed {
                if let Some(raw) = detected_path {
                    if let Ok(resolved) =
                        canonicalize_within_roots(Path::new(raw), &expanded_roots, false)
                    {
                        if resolved.file_name() == Some(OsStr::new("agy")) {
                            candidates.push(resolved);
                        }
                    }
                }
            }
            for root in &expanded_roots {
                let candidate = Path::new(root).join("bin").join("agy");
                if let Ok(resolved) = canonicalize_within_roots(&candidate, &expanded_roots, false)
                {
                    if !candidates.contains(&resolved) {
                        candidates.push(resolved);
                    }
                }
            }
            for cand in &search.agy_system_candidates {
                if !candidates.contains(cand) {
                    candidates.push(cand.clone());
                }
            }
            for cand in candidates {
                if is_safe_executable(&cand) {
                    return UpdatePlan {
                        method: "cli_update",
                        argv: Some(vec![
                            cand.to_string_lossy().into_owned(),
                            "update".to_string(),
                        ]),
                        manual_steps: vec![
                            "Wait for the update command to finish and inspect the output below."
                                .to_string(),
                            "Restart any running older language server or agy sessions listed for restart."
                                .to_string(),
                        ],
                        warning: None,
                    };
                }
            }
            UpdatePlan {
                method: "manual_only",
                argv: None,
                manual_steps: vec![
                    "No executable agy binary was found in the configured Gemini roots or standard system paths."
                        .to_string(),
                    "Install or update agy from https://antigravity.google/, then click Rescan."
                        .to_string(),
                ],
                warning: None,
            }
        }
        "vscode_extension" => {
            let warning = (installed && fixed_version.is_none()).then(|| {
                "No fixed version is listed in the bundled advisory catalog yet. Updating installs \
                 the latest available release only if a newer one has been published."
                    .to_string()
            });
            for cand in &search.code_candidates {
                if is_safe_executable(cand) {
                    return UpdatePlan {
                        method: "vscode_cli",
                        argv: Some(vec![
                            cand.to_string_lossy().into_owned(),
                            "--install-extension".to_string(),
                            ALLOWED_VSCODE_EXTENSION_ID.to_string(),
                            "--force".to_string(),
                        ]),
                        manual_steps: vec![
                            "After the extension updates, reload Visual Studio Code windows so the new version activates."
                                .to_string(),
                            format!(
                                "If Visual Studio Code is managed separately, open Extensions and update {ALLOWED_VSCODE_EXTENSION_ID} there."
                            ),
                        ],
                        warning,
                    };
                }
            }
            UpdatePlan {
                method: "manual_only",
                argv: None,
                manual_steps: vec![
                    "Visual Studio Code CLI (code) was not found in standard installation paths."
                        .to_string(),
                    format!(
                        "Open Visual Studio Code, go to Extensions, search for {ALLOWED_VSCODE_EXTENSION_ID}, and click Update."
                    ),
                    "Reload Visual Studio Code, then return here and click Rescan.".to_string(),
                ],
                warning,
            }
        }
        "antigravity_desktop" | "antigravity_ide" => {
            let (bundle_name, cask_name) = if component == "antigravity_desktop" {
                ("Antigravity.app", "antigravity")
            } else {
                ("Antigravity IDE.app", "antigravity-ide")
            };
            for (brew_bin, caskroom) in &search.brew_pairs {
                if caskroom.join(cask_name).is_dir() && is_safe_executable(brew_bin) {
                    return UpdatePlan {
                        method: "homebrew_cask",
                        argv: Some(vec![
                            brew_bin.to_string_lossy().into_owned(),
                            "upgrade".to_string(),
                            "--cask".to_string(),
                            cask_name.to_string(),
                        ]),
                        manual_steps: vec![
                            format!(
                                "Quit {display_name} before or after the upgrade if prompted, then relaunch it."
                            ),
                            "Restart any older running daemon PIDs once the new release is installed."
                                .to_string(),
                        ],
                        warning: None,
                    };
                }
            }
            if search.is_macos && is_safe_executable(&search.open_bin) {
                for adir in &search.app_dirs {
                    let bundle = adir.join(bundle_name);
                    if bundle.join("Contents").join("Info.plist").is_file() {
                        return UpdatePlan {
                            method: "open_app",
                            argv: Some(vec![
                                search.open_bin.to_string_lossy().into_owned(),
                                "-a".to_string(),
                                bundle.to_string_lossy().into_owned(),
                            ]),
                            manual_steps: vec![
                                format!(
                                    "In the {display_name} menu bar, open Check for Updates (or allow the built-in updater to finish downloading)."
                                ),
                                format!(
                                    "Quit and relaunch {display_name} so the new bundle replaces the old one."
                                ),
                                "Return here and click Rescan to verify the updated version, then restart any older running daemons."
                                    .to_string(),
                            ],
                            warning: Some(format!(
                                "{display_name} uses an in-app updater (Squirrel) with no standalone headless CLI. \
                                 Running this action opens the app so you can complete its built-in update."
                            )),
                        };
                    }
                }
            }
            UpdatePlan {
                method: "manual_only",
                argv: None,
                manual_steps: vec![
                    format!(
                        "No automated package-manager or macOS app-bundle updater was found for {display_name}."
                    ),
                    format!(
                        "Update {display_name} through your OS package manager or download the latest release from https://antigravity.google/."
                    ),
                    format!(
                        "Quit and relaunch {display_name}, then return here and click Rescan."
                    ),
                ],
                warning: None,
            }
        }
        _ => UpdatePlan {
            method: "manual_only",
            argv: None,
            manual_steps: vec![
                "The language server ships inside Antigravity Desktop, Antigravity IDE, and the agy CLI."
                    .to_string(),
                "Update the parent application first, then restart any older running daemon PIDs below."
                    .to_string(),
            ],
            warning: None,
        },
    }
}

/// Preview or run a server-constructed, allow-listed updater for one Antigravity component.
///
/// Locks `store` only for brief reads and audit-log writes so executing the updater
/// subprocess and running `rescan_fn` never hold the database mutex.
#[allow(clippy::too_many_arguments)]
pub fn update_component_locked(
    store: &Mutex<Store>,
    component: &str,
    dry_run: bool,
    report: &AntigravityReport,
    actor: &str,
    home: &Path,
    runner: &dyn UpdaterRunner,
    search: Option<&UpdaterSearchConfig>,
    rescan_fn: Option<&dyn Fn() -> AntigravityReport>,
    now: i64,
) -> Result<UpdateComponentResponse, String> {
    let Some((default_name, default_fixed, docs_url)) = component_meta(component) else {
        return Err(
            "Unknown component; expected one of the supported Antigravity components.".to_string(),
        );
    };

    let gemini_roots = store
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .settings()
        .gemini_roots
        .clone();

    let item = find_version_item(report, component);
    let display_name = item
        .map(|v| v.display_name.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name)
        .to_string();
    let installed = item.is_some_and(|v| v.installed);
    let installed_version = item.and_then(|v| v.version.clone().filter(|s| !s.is_empty()));
    let fixed_version = match item {
        Some(v) => v.fixed_version.clone().filter(|s| !s.is_empty()),
        None => default_fixed.map(str::to_string),
    };
    let detected_path = item.and_then(|v| v.path.as_deref().filter(|s| !s.is_empty()));
    let restart_pids = stale_daemon_pids(report, component);

    let default_search;
    let search_cfg = match search {
        Some(cfg) => cfg,
        None => {
            default_search = UpdaterSearchConfig::system_defaults(home);
            &default_search
        }
    };

    let plan = plan_component_update(
        component,
        &display_name,
        installed,
        fixed_version.as_deref(),
        detected_path,
        &gemini_roots,
        home,
        search_cfg,
    );
    let supported = plan.method != "manual_only";

    let finish = |ok: bool,
                  outcome: &str,
                  message: String,
                  audit_outcome: &str,
                  exit_code: Option<i32>,
                  output_excerpt: String,
                  new_version: Option<String>,
                  rescan_recommended: bool,
                  pids: Vec<u32>| {
        let audit_seq = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .append_audit(
                actor,
                "component.update",
                component,
                audit_outcome,
                &json!({
                    "dry_run": dry_run,
                    "method": plan.method,
                    "result": outcome,
                    "exit_code": exit_code,
                    "installed_version": installed_version,
                    "new_version": new_version,
                }),
                now,
            )
            .ok()
            .map(|e| e.seq);
        UpdateComponentResponse {
            ok,
            component: component.to_string(),
            display_name: display_name.clone(),
            installed,
            installed_version: installed_version.clone(),
            fixed_version: fixed_version.clone(),
            dry_run,
            method: plan.method.to_string(),
            supported,
            outcome: outcome.to_string(),
            message,
            command_display: plan.argv.clone(),
            manual_steps: plan.manual_steps.clone(),
            docs_url: Some(docs_url.to_string()),
            warning: plan.warning.clone(),
            requires_restart_of_pids: pids,
            exit_code,
            output_excerpt,
            new_version,
            rescan_recommended,
            audit_seq,
        }
    };

    if dry_run {
        let msg = if plan.method == "open_app" {
            format!("Dry run: ready to open {display_name} so you can run its in-app updater.")
        } else if supported {
            format!("Dry run: ready to update {display_name} using the command shown below.")
        } else {
            format!(
                "Dry run: no automated updater was found for {display_name}; manual steps are listed below."
            )
        };
        return Ok(finish(
            true,
            "dry_run",
            msg,
            "dry_run",
            None,
            String::new(),
            None,
            false,
            restart_pids,
        ));
    }

    let Some(ref argv) = plan.argv else {
        return Ok(finish(
            true,
            "manual_required",
            format!(
                "No automated updater was found for {display_name} on this host. Follow the manual steps below, then click Rescan."
            ),
            "ok",
            None,
            String::new(),
            None,
            true,
            restart_pids,
        ));
    };

    let timeout = if plan.method == "open_app" {
        UPDATE_OPEN_TIMEOUT
    } else {
        UPDATE_CLI_TIMEOUT
    };
    let out = runner.run(argv, timeout, home);
    let excerpt = sanitize_update_output(&out.output);

    if out.timed_out {
        return Ok(finish(
            false,
            "timeout",
            format!(
                "Update command for {display_name} timed out after {} seconds.",
                timeout.as_secs()
            ),
            "failed",
            None,
            excerpt,
            None,
            true,
            restart_pids,
        ));
    }
    if out.exit_code != Some(0) {
        let code_label = match out.exit_code {
            Some(code) => format!("exit status {code}"),
            None => "a launch error".to_string(),
        };
        return Ok(finish(
            false,
            "failed",
            format!("Update command for {display_name} failed with {code_label}."),
            "failed",
            out.exit_code,
            excerpt,
            None,
            false,
            restart_pids,
        ));
    }
    if plan.method == "open_app" {
        return Ok(finish(
            true,
            "opened_app",
            format!(
                "Opened {display_name}. Complete the update inside the app (Check for Updates, then quit and relaunch), and click Rescan to verify."
            ),
            "ok",
            Some(0),
            excerpt,
            None,
            true,
            restart_pids,
        ));
    }

    let (new_version, new_pids) = match rescan_fn {
        Some(rescan) => {
            let refreshed = rescan();
            let ver = find_version_item(&refreshed, component)
                .and_then(|v| v.version.clone().filter(|s| !s.is_empty()));
            let pids = stale_daemon_pids(&refreshed, component);
            (ver, pids)
        }
        None => (None, restart_pids),
    };

    if let Some(ref new_ver) = new_version {
        if installed_version.as_deref() != Some(new_ver.as_str()) {
            let old_label = installed_version.as_deref().unwrap_or("not installed");
            return Ok(finish(
                true,
                "updated",
                format!("Updated {display_name} from {old_label} to {new_ver}."),
                "ok",
                Some(0),
                excerpt,
                Some(new_ver.clone()),
                false,
                new_pids,
            ));
        }
        return Ok(finish(
            true,
            "up_to_date",
            format!(
                "Updater exited cleanly; {display_name} remains at {new_ver} (no newer release installed)."
            ),
            "ok",
            Some(0),
            excerpt,
            Some(new_ver.clone()),
            false,
            new_pids,
        ));
    }

    Ok(finish(
        true,
        "up_to_date",
        format!(
            "Updater exited cleanly (status 0), but the installed version of {display_name} could not be re-read automatically. Click Rescan to confirm."
        ),
        "ok",
        Some(0),
        excerpt,
        None,
        true,
        new_pids,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_guard_core::config::{default_settings, now_ms};
    use tempfile::TempDir;

    #[test]
    fn remediate_unlink_failure_rolls_back_db_row_and_archive() {
        let td = TempDir::new().unwrap();
        let gem = td.path().join("gemini");
        let tasks = gem.join(".system_generated/tasks");
        let qdir = td.path().join("quarantine");
        fs::create_dir_all(&tasks).unwrap();
        let log = tasks.join("task-rollback.log");
        fs::write(&log, b"hello rollback").unwrap();

        let mut settings = default_settings();
        settings.gemini_roots = vec![gem.to_string_lossy().into_owned()];
        settings.quarantine_dir = qdir.to_string_lossy().into_owned();
        let mut store = Store::open_memory(Some(settings)).unwrap();

        let future = now_ms() + 120_000;
        let resp = remediate_paths_impl(
            &mut store,
            &PosixProcessControl,
            "quarantine_task_log",
            &[log.to_string_lossy().into_owned()],
            true,
            false,
            Some("test unlink failure"),
            "admin",
            future,
            &|_| Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked")),
        )
        .unwrap();
        assert_eq!(resp.results.len(), 1);
        assert!(!resp.results[0].ok);
        assert_eq!(resp.results[0].outcome, "failed");
        assert!(log.is_file(), "original file must remain");
        assert!(
            store.list_quarantine_items().unwrap().is_empty(),
            "DB row must be deleted on unlink failure"
        );
        let remaining: Vec<_> = fs::read_dir(&qdir).unwrap().collect();
        assert!(remaining.is_empty(), "archive file must be removed");
    }

    #[test]
    fn stream_hash_and_copy_enforces_limit_and_temp_guard_cleans_up() {
        let td = TempDir::new().unwrap();
        let tmp = td.path().join("leak.tmp");
        {
            let (_f, _guard) = create_private_temp(&tmp, 0o600).unwrap();
            assert!(tmp.exists());
            let mode = fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(!tmp.exists(), "TempFileGuard must remove file on drop");

        let data = vec![b'a'; 100];
        let mut out = Vec::new();
        assert!(matches!(
            stream_hash_and_copy(data.as_slice(), Some(&mut out), 99),
            Err(StreamError::TooLarge)
        ));
        out.clear();
        let (n, digest) = stream_hash_and_copy(data.as_slice(), Some(&mut out), 100).unwrap();
        assert_eq!(n, 100);
        assert_eq!(out, data);
        assert_eq!(digest, agy_guard_core::config::sha256_hex(&data));
    }
}
