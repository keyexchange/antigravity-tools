//! Redacted diagnostic export (JSON, CSV, Markdown) with SHA-256 receipts
//! and the `doctor` environment diagnostic.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use crate::config::{home_dir, now_ms, sha256_hex};
use crate::models::{
    AlertItem, AntigravityReport, AuditVerifyResponse, DoctorCheck, DoctorReport, Snapshot,
    StorageStatsResponse,
};
use crate::{EDITION, SCHEMA_VERSION, VERSION};
use serde_json::json;
use std::fmt::Write as _;
use std::path::Path;

/// Exported diagnostic bundle plus HTTP headers metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportBundle {
    pub content_type: &'static str,
    pub filename: String,
    pub body: String,
    pub sha256_hex: String,
}

/// Redact home directory prefix, hostname, and username from exported text.
pub fn redact_text(input: &str, home: Option<&str>, hostname: &str, username: &str) -> String {
    let mut out = input.to_string();
    if let Some(h) = home.filter(|s| !s.is_empty() && *s != "/") {
        let trimmed = h.trim_end_matches('/');
        if !trimmed.is_empty() {
            out = out.replace(trimmed, "~");
        }
    }
    if !hostname.is_empty() && hostname != "localhost" && hostname != "host-redacted" {
        out = out.replace(hostname, "host-redacted");
    }
    if !username.is_empty()
        && username.len() >= 3
        && username != "root"
        && username != "user-redacted"
    {
        out = out.replace(username, "user-redacted");
    }
    out
}

fn redact_json_value(
    val: &mut serde_json::Value,
    home: Option<&str>,
    hostname: &str,
    username: &str,
) {
    match val {
        serde_json::Value::String(s) => {
            *s = redact_text(s, home, hostname, username);
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                redact_json_value(item, home, hostname, username);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                redact_json_value(v, home, hostname, username);
            }
        }
        _ => {}
    }
}

/// Neutralize CSV formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`) and quote per RFC 4180.
/// Finite negative numbers (such as `-12.5`) are left unprefixed.
pub fn csv_cell(raw: &str) -> String {
    let mut s = raw.to_string();
    let is_finite_neg = s.starts_with('-') && s.parse::<f64>().is_ok_and(f64::is_finite);
    if !is_finite_neg && s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        s.insert(0, '\'');
    }
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Build a diagnostic export in `json`, `csv`, or `markdown` format.
pub fn build_export(
    format: &str,
    redact: bool,
    snapshot: &Snapshot,
    report: Option<&AntigravityReport>,
    alerts: &[AlertItem],
    storage: Option<&StorageStatsResponse>,
    audit_verify: Option<&AuditVerifyResponse>,
) -> Result<ExportBundle, String> {
    let home_owned = home_dir().map(|p| p.to_string_lossy().into_owned());
    let hostname = snapshot.host.hostname.clone();
    let username = snapshot.host.username.clone();

    let fmt = format.trim().to_ascii_lowercase();
    let (content_type, ext, raw_body) = match fmt.as_str() {
        "json" => {
            let mut snap = snapshot.clone();
            if redact {
                snap.host.hostname = "host-redacted".to_string();
                snap.host.username = "user-redacted".to_string();
            }
            let mut payload = json!({
                "schema_version": SCHEMA_VERSION,
                "edition": EDITION,
                "version": VERSION,
                "exported_at_ms": now_ms(),
                "redacted": redact,
                "snapshot": snap,
                "antigravity": report,
                "alerts": alerts,
                "storage": storage,
                "audit_verify": audit_verify,
            });
            if redact {
                redact_json_value(&mut payload, home_owned.as_deref(), &hostname, &username);
            }
            let text = serde_json::to_string_pretty(&payload)
                .map_err(|_| "Failed to serialize export JSON".to_string())?;
            ("application/json; charset=utf-8", "json", text)
        }
        "csv" => {
            let mut s = String::new();
            let _ = writeln!(s, "section,metric,reading,unit");
            let mut row = |sec: &str, k: &str, v: &str, u: &str| {
                let _ = writeln!(
                    s,
                    "{},{},{},{}",
                    csv_cell(sec),
                    csv_cell(k),
                    csv_cell(v),
                    csv_cell(u)
                );
            };
            row("meta", "edition", EDITION, "");
            row("meta", "version", VERSION, "");
            row(
                "meta",
                "captured_at_ms",
                &snapshot.captured_at_ms.to_string(),
                "ms",
            );
            row("host", "os_name", &snapshot.host.os_name, "");
            row("host", "arch", &snapshot.host.arch, "");
            row(
                "health",
                "score",
                &snapshot.health.score.to_string(),
                "points",
            );
            row("health", "grade", &snapshot.health.grade, "");
            row(
                "cpu",
                "total_pct",
                &format!("{:.2}", snapshot.cpu.total_pct),
                "%",
            );
            row(
                "memory",
                "used_bytes",
                &snapshot.memory.used_bytes.to_string(),
                "bytes",
            );
            row(
                "memory",
                "total_bytes",
                &snapshot.memory.total_bytes.to_string(),
                "bytes",
            );
            row(
                "memory",
                "swap_used_bytes",
                &snapshot.memory.swap_used_bytes.to_string(),
                "bytes",
            );
            row("ssd", "model_name", &snapshot.ssd.model_name, "");
            row("ssd", "serial_masked", &snapshot.ssd.serial_masked, "");
            row(
                "ssd",
                "percentage_used",
                &snapshot
                    .ssd
                    .smart
                    .percentage_used
                    .map_or_else(|| "unavailable".to_string(), |v| v.to_string()),
                "%",
            );
            row(
                "ssd",
                "bytes_written_total",
                &snapshot
                    .ssd
                    .smart
                    .bytes_written_total
                    .map_or_else(|| "unavailable".to_string(), |v| v.to_string()),
                "bytes",
            );
            row(
                "ssd",
                "write_bps",
                &format!("{:.2}", snapshot.ssd.io.write_bps),
                "B/s",
            );
            for v in &snapshot.volumes {
                row(
                    "volume_free_pct",
                    &v.mount_point,
                    &format!("{:.2}", v.free_pct),
                    "%",
                );
            }
            for p in &snapshot.top_writers {
                row(
                    "top_writer",
                    &format!("{} (pid {})", p.name, p.pid),
                    &p.phys_written_bytes.to_string(),
                    "bytes",
                );
            }
            for a in alerts {
                row(
                    "alert",
                    &a.rule_id,
                    &format!("{}: {}", a.severity, a.title),
                    &a.state,
                );
            }
            ("text/csv; charset=utf-8", "csv", s)
        }
        "markdown" => {
            let mut s = String::new();
            let host_disp = if redact {
                "host-redacted"
            } else {
                &snapshot.host.hostname
            };
            let _ = writeln!(s, "# Antigravity Guard Diagnostic Report");
            let _ = writeln!(s);
            let _ = writeln!(
                s,
                "- Edition: {EDITION} v{VERSION} (schema {SCHEMA_VERSION})"
            );
            let _ = writeln!(
                s,
                "- Host: {host_disp} ({} {}, {})",
                snapshot.host.os_name, snapshot.host.os_version, snapshot.host.arch
            );
            let _ = writeln!(
                s,
                "- Health: {}/100 ({})",
                snapshot.health.score, snapshot.health.grade
            );
            let _ = writeln!(s, "- Redacted: {redact}");
            let _ = writeln!(s);
            let _ = writeln!(s, "## Health Factors");
            if snapshot.health.factors.is_empty() {
                let _ = writeln!(s, "No active health penalties.");
            } else {
                let _ = writeln!(s, "| Factor | Severity | Penalty | Detail |");
                let _ = writeln!(s, "| :--- | :--- | ---: | :--- |");
                for f in &snapshot.health.factors {
                    let _ = writeln!(
                        s,
                        "| {} | {} | -{} | {} |",
                        f.label, f.severity, f.penalty, f.detail
                    );
                }
            }
            let _ = writeln!(s);
            let _ = writeln!(s, "## SSD and Storage");
            if snapshot.ssd.available {
                let _ = writeln!(
                    s,
                    "- Device: {} ({}, serial {})",
                    snapshot.ssd.model_name, snapshot.ssd.device_id, snapshot.ssd.serial_masked
                );
                let _ = writeln!(
                    s,
                    "- Wear used: {}",
                    snapshot
                        .ssd
                        .smart
                        .percentage_used
                        .map_or_else(|| "Unavailable".to_string(), |v| format!("{v}%"))
                );
                let _ = writeln!(
                    s,
                    "- Written: {}",
                    snapshot
                        .ssd
                        .endurance
                        .tbw_written
                        .map_or_else(|| "Unavailable".to_string(), |v| format!("{v:.3} TB"))
                );
            } else {
                let reason = snapshot
                    .ssd
                    .unavailable_reason
                    .as_deref()
                    .unwrap_or("No NVMe SMART sensor available");
                let _ = writeln!(s, "- SMART status: Unavailable ({reason})");
            }
            let _ = writeln!(s);
            let _ = writeln!(s, "## Memory and CPU");
            let _ = writeln!(
                s,
                "- CPU: {:.1}% ({} logical cores)",
                snapshot.cpu.total_pct, snapshot.cpu.logical_cores
            );
            let _ = writeln!(
                s,
                "- RAM used: {:.2} / {:.2} GiB (pressure: {})",
                snapshot.memory.used_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                snapshot.memory.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                snapshot.memory.pressure_label
            );
            let _ = writeln!(
                s,
                "- Swap used: {:.2} GiB",
                snapshot.memory.swap_used_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
            );
            if let Some(av) = audit_verify {
                let _ = writeln!(s);
                let _ = writeln!(s, "## Audit Chain");
                let _ = writeln!(
                    s,
                    "- Valid: {} ({} entries checked, head `{}`)",
                    av.valid, av.checked_entries, av.head_hash
                );
            }
            ("text/markdown; charset=utf-8", "md", s)
        }
        _ => return Err("format must be json, csv, or markdown".to_string()),
    };

    let body = if redact && fmt != "json" {
        redact_text(&raw_body, home_owned.as_deref(), &hostname, &username)
    } else {
        raw_body
    };
    let digest = sha256_hex(body.as_bytes());
    Ok(ExportBundle {
        content_type,
        filename: format!("agy-guard-report-{}.{ext}", snapshot.captured_at_ms),
        body,
        sha256_hex: digest,
    })
}

/// Run environment readiness checks for `agy-guard doctor`.
pub fn run_doctor(
    snapshot: &Snapshot,
    gemini_roots: &[String],
    db_path: Option<&Path>,
    db_integrity: Option<Result<String, String>>,
    audit_verify: Option<&AuditVerifyResponse>,
) -> DoctorReport {
    let mut checks = Vec::new();

    checks.push(DoctorCheck {
        id: "platform".to_string(),
        label: "Operating system telemetry".to_string(),
        status: if snapshot.memory.total_bytes > 0 {
            "ok"
        } else {
            "warn"
        }
        .to_string(),
        detail: format!(
            "{} {} ({}), {} logical cores",
            snapshot.host.os_name,
            snapshot.host.os_version,
            snapshot.host.arch,
            snapshot.cpu.logical_cores
        ),
    });

    checks.push(DoctorCheck {
        id: "nvme_smart".to_string(),
        label: "NVMe SMART sensor".to_string(),
        status: if snapshot.ssd.available { "ok" } else { "warn" }.to_string(),
        detail: if snapshot.ssd.available {
            format!(
                "Readable via {} ({})",
                snapshot.ssd.source_kind, snapshot.ssd.device_id
            )
        } else {
            snapshot
                .ssd
                .unavailable_reason
                .clone()
                .unwrap_or_else(|| "NVMe SMART unavailable on this host".to_string())
        },
    });

    let existing_roots: Vec<&String> = gemini_roots
        .iter()
        .filter(|r| Path::new(r).is_dir())
        .collect();
    checks.push(DoctorCheck {
        id: "gemini_roots".to_string(),
        label: "Antigravity data roots".to_string(),
        status: if existing_roots.is_empty() {
            "warn"
        } else {
            "ok"
        }
        .to_string(),
        detail: if existing_roots.is_empty() {
            "No configured Antigravity data directory exists yet.".to_string()
        } else {
            format!(
                "{} of {} root(s) present.",
                existing_roots.len(),
                gemini_roots.len()
            )
        },
    });

    if let Some(p) = db_path {
        let (status, detail) = match db_integrity {
            Some(Ok(msg)) if msg == "ok" => {
                ("ok", format!("SQLite quick_check passed ({})", p.display()))
            }
            Some(Ok(msg)) => ("fail", format!("SQLite quick_check reported: {msg}")),
            Some(Err(e)) => ("fail", format!("Database check failed: {e}")),
            None => (
                "info",
                format!("Database file does not exist yet ({})", p.display()),
            ),
        };
        checks.push(DoctorCheck {
            id: "database".to_string(),
            label: "SQLite database".to_string(),
            status: status.to_string(),
            detail,
        });
    }

    if let Some(av) = audit_verify {
        checks.push(DoctorCheck {
            id: "audit_chain".to_string(),
            label: "Audit log hash chain".to_string(),
            status: if av.valid { "ok" } else { "fail" }.to_string(),
            detail: if av.valid {
                format!("Verified {} audit entries.", av.checked_entries)
            } else {
                av.reason
                    .clone()
                    .unwrap_or_else(|| "Audit hash chain verification failed.".to_string())
            },
        });
    }

    let ok = checks.iter().all(|c| c.status != "fail");
    DoctorReport {
        ok,
        edition: EDITION.to_string(),
        version: VERSION.to_string(),
        checked_at_ms: now_ms(),
        checks,
    }
}
