//! Read-only Antigravity forensic scanner, live `O_TRUNC` task-log probe, and
//! workspace exclusion auditor.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use crate::config::{
    compare_semver, expand_tilde, home_dir, is_sensitive_path, load_advisories, now_ms,
    resolve_path_for_check, sha256_hex, system_time_to_ms, FIXED_CLI_VERSION, FIXED_IDE_VERSION,
    FIXED_LS_VERSION, HEAVY_BUILD_DIRS, RECOMMENDED_IGNORE_PATTERNS,
};
use crate::models::{
    AgySummary, AntigravityReport, ComponentVersion, CrashLogItem, DaemonInfo, DuplicateItem,
    DuplicateReport, IdleChurnInfo, IgnoreFileStatus, LargeSingleLineFile, ProbeLogReport,
    ProbeLogSample, ProcessItem, ProfileInfo, QuotaBucket, QuotaWatchInfo, SqliteAuditItem,
    SqliteAuditReport, TaskLogItem, TaskLogReport, UnignoredDir, WorkspaceAuditReport,
};
use crate::parsers::{parse_sqlite_header, parse_wal_header, round2};
use serde::Deserialize;
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MIB: u64 = 1024 * 1024;
const GIB_F: f64 = 1024.0 * 1024.0 * 1024.0;
const HOT_LOG_WINDOW_MS: i64 = 60_000;
const IDLE_CHURN_WINDOW_MS: i64 = 120_000;
const SINGLE_LINE_HAZARD_BYTES: u64 = 256 * 1024;
const TASK_LOG_SAMPLE_BYTES: usize = 512 * 1024;
const WORKSPACE_MAX_DEPTH: usize = 4;
const WORKSPACE_MAX_ENTRIES: usize = 5_000;
const WORKSPACE_FILE_SAMPLE_BYTES: usize = 4 * 1024 * 1024;

/// Strictly allow-listed fields from `daemon/hub_*.json`.
/// `csrfToken` is intentionally omitted so it is never deserialized or retained.
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
pub struct HubDescriptor {
    #[serde(default)]
    pub pid: u32,
    #[serde(rename = "httpPort", default)]
    pub http_port: Option<u16>,
    #[serde(rename = "httpsPort", default)]
    pub https_port: Option<u16>,
    #[serde(rename = "lsVersion", default)]
    pub ls_version: Option<String>,
}

/// Read and parse a `daemon/hub_*.json` descriptor, dropping `csrfToken` and all unknown keys.
pub fn read_hub_descriptor(path: &Path) -> Result<HubDescriptor, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat failed: {e}"))?;
    if !meta.file_type().is_file() || meta.len() > 65_536 {
        return Err("Descriptor is not a bounded regular file".to_string());
    }
    let bytes = fs::read(path).map_err(|e| format!("read failed: {e}"))?;
    serde_json::from_slice::<HubDescriptor>(&bytes)
        .map_err(|_| "Invalid daemon descriptor JSON".to_string())
}

/// Stateful deltas preserved across consecutive forensic scans.
#[derive(Debug, Clone, Default)]
pub struct ScannerState {
    pub prev_log_sizes: HashMap<String, (u64, u64)>, // path -> (inode, size_bytes)
    pub log_truncations: HashMap<String, u64>,
    pub prev_wal_sizes: HashMap<String, u64>,
    pub prev_quota_pct: HashMap<String, f64>,
}

/// Optional override paths for version detection (defaults to OS-standard locations).
#[derive(Debug, Clone, Default)]
pub struct VersionSearchPaths {
    pub desktop_manifests: Vec<PathBuf>,
    pub ls_binaries: Vec<PathBuf>,
    pub cli_binaries: Vec<PathBuf>,
    pub vscode_ext_dirs: Vec<PathBuf>,
    pub cli_version_override: Option<String>,
}

impl VersionSearchPaths {
    pub fn system_defaults() -> Self {
        let mut desktop = vec![
            PathBuf::from("/Applications/Antigravity.app/Contents/Info.plist"),
            PathBuf::from("/Applications/Antigravity IDE.app/Contents/Info.plist"),
            PathBuf::from("/usr/share/antigravity/resources/app/package.json"),
            PathBuf::from("/opt/Antigravity/resources/app/package.json"),
        ];
        let mut ls = vec![
            PathBuf::from("/Applications/Antigravity.app/Contents/Resources/bin/language_server"),
            PathBuf::from(
                "/Applications/Antigravity.app/Contents/Resources/app/extensions/antigravity/bin/language_server_macos_arm",
            ),
            PathBuf::from(
                "/Applications/Antigravity.app/Contents/Resources/app/extensions/antigravity/bin/language_server_macos_x64",
            ),
            PathBuf::from(
                "/Applications/Antigravity IDE.app/Contents/Resources/bin/language_server",
            ),
            PathBuf::from(
                "/Applications/Antigravity IDE.app/Contents/Resources/app/extensions/antigravity/bin/language_server_macos_arm",
            ),
            PathBuf::from(
                "/usr/share/antigravity/resources/app/extensions/antigravity/bin/language_server_linux_x64",
            ),
        ];
        let mut cli = vec![
            PathBuf::from("/opt/homebrew/bin/agy"),
            PathBuf::from("/usr/local/bin/agy"),
            PathBuf::from("/usr/bin/agy"),
        ];
        let mut ext = Vec::new();
        if let Some(h) = home_dir() {
            desktop.push(h.join("Applications/Antigravity.app/Contents/Info.plist"));
            desktop.push(h.join("Applications/Antigravity IDE.app/Contents/Info.plist"));
            ls.push(h.join(".antigravity/bin/language_server"));
            cli.insert(0, h.join(".gemini/bin/agy"));
            cli.insert(1, h.join(".local/bin/agy"));
            cli.push(h.join(".antigravity/bin/agy"));
            ext.push(h.join(".vscode/extensions"));
            ext.push(h.join(".vscode-insiders/extensions"));
        }
        Self {
            desktop_manifests: desktop,
            ls_binaries: ls,
            cli_binaries: cli,
            vscode_ext_dirs: ext,
            cli_version_override: None,
        }
    }
}

/// Options controlling `scan_antigravity`.
pub struct ScanOptions<'a> {
    pub roots: &'a [String],
    pub include_deep_sizes: bool,
    pub quota_cache_path: Option<&'a str>,
    pub processes: &'a [ProcessItem],
    pub version_paths: Option<&'a VersionSearchPaths>,
    pub now_ms: i64,
}

/// Build an empty initial `AntigravityReport` with embedded advisories.
pub fn empty_report() -> AntigravityReport {
    let catalog = load_advisories();
    AntigravityReport {
        advisories: catalog.advisories,
        idle_churn: IdleChurnInfo {
            note: "No scan completed yet.".to_string(),
            ..IdleChurnInfo::default()
        },
        quota_watch: QuotaWatchInfo {
            note: "Quota cache path is not configured.".to_string(),
            ..QuotaWatchInfo::default()
        },
        ..AntigravityReport::default()
    }
}

/// Summarize an `AntigravityReport` into the compact `Snapshot.agy_summary`.
pub fn summarize_report(report: &AntigravityReport, scan_in_progress: bool) -> AgySummary {
    let total_profile_bytes = report.profiles.iter().map(|p| p.total_bytes).sum();
    let live_daemon_count = report.daemons.iter().filter(|d| d.alive).count() as u64;
    let stale_daemon_count = report
        .daemons
        .iter()
        .filter(|d| d.status == "dead_stale" || d.status == "stale_binary")
        .count() as u64;
    let vulnerable_live_daemon_count = report
        .daemons
        .iter()
        .filter(|d| d.status == "vulnerable_live")
        .count() as u64;
    let vulnerable_install_count = report
        .versions
        .iter()
        .filter(|v| v.installed && v.status == "vulnerable")
        .count() as u64;
    AgySummary {
        last_scan_ms: if report.finished_at_ms > 0 {
            Some(report.finished_at_ms)
        } else {
            None
        },
        scan_in_progress,
        total_profile_bytes,
        task_log_count: report.task_logs.total_count,
        task_log_bytes: report.task_logs.total_bytes,
        oversized_log_count: report.task_logs.oversized_count,
        critical_log_count: report.task_logs.critical_count,
        hot_log_count: report.task_logs.hot_count,
        truncation_events: report.task_logs.truncation_events,
        sqlite_db_count: report.sqlite_audit.total_count,
        sqlite_total_bytes: report.sqlite_audit.total_bytes,
        sqlite_wal_bytes: report.sqlite_audit.total_wal_bytes,
        sqlite_freelist_bytes: report.sqlite_audit.total_freelist_bytes,
        sqlite_32k_count: report.sqlite_audit.page_size_32k_count,
        max_wal_ratio: report.sqlite_audit.max_wal_ratio,
        live_daemon_count,
        stale_daemon_count,
        vulnerable_live_daemon_count,
        vulnerable_install_count,
        unannotated_backlog: report.idle_churn.unannotated_backlog,
        duplicate_bytes_est: report.duplicates.duplicate_bytes_est,
        idle_churn_detected: report.idle_churn.detected,
    }
}

/// Return `true` if any scanned SQLite DB meets the `CONTRACT.md` §3 WAL-churn threshold
/// (`wal_to_db_ratio >= 50` and `wal_bytes >= 10 MiB`).
pub fn has_high_wal_churn(report: &AntigravityReport) -> bool {
    report.sqlite_audit.high_wal_count > 0
}

fn read_plist_version(text: &str) -> Option<String> {
    // Simple non-DTD string lookup for CFBundleShortVersionString in XML Info.plist.
    let key = "<key>CFBundleShortVersionString</key>";
    let idx = text.find(key)?;
    let rest = &text[idx + key.len()..];
    let s_open = rest.find("<string>")? + "<string>".len();
    let s_close = rest[s_open..].find("</string>")?;
    let val = rest[s_open..s_open + s_close].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn read_manifest_version(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > 256 * 1024 {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    if path.extension().and_then(|e| e.to_str()) == Some("plist") {
        read_plist_version(&text)
    } else {
        let v: Value = serde_json::from_str(&text).ok()?;
        v.get("version").and_then(Value::as_str).map(str::to_string)
    }
}

fn version_status(ver: Option<&str>, fixed: Option<&str>, affected_max: Option<&str>) -> String {
    let Some(v) = ver else {
        return "unknown".to_string();
    };
    if let Some(f) = fixed {
        return match compare_semver(v, f) {
            Some(Ordering::Less) => "vulnerable".to_string(),
            Some(_) => "patched".to_string(),
            None => "unknown".to_string(),
        };
    }
    if let Some(max_v) = affected_max {
        return match compare_semver(v, max_v) {
            Some(Ordering::Less | Ordering::Equal) => "vulnerable".to_string(),
            Some(Ordering::Greater) => "check_daemon".to_string(),
            None => "unknown".to_string(),
        };
    }
    "check_daemon".to_string()
}

fn desktop_fixed_version_for_path(path: &Path) -> &'static str {
    let s = path.to_string_lossy();
    if s.contains("Antigravity IDE.app") {
        FIXED_IDE_VERSION
    } else {
        FIXED_LS_VERSION
    }
}

fn bundle_manifest_for_binary(bin_path: &Path) -> Option<PathBuf> {
    for anc in bin_path.ancestors() {
        if anc.extension().and_then(|e| e.to_str()) == Some("app") {
            let plist = anc.join("Contents").join("Info.plist");
            if plist.is_file() {
                return Some(plist);
            }
        }
    }
    None
}

fn detect_versions(paths: &VersionSearchPaths, roots: &[String]) -> Vec<ComponentVersion> {
    let mut out = Vec::new();

    // 1. Antigravity Desktop / IDE — evaluate each bundle against its own release track
    // (`Antigravity.app` hub >= 2.40.1 vs `Antigravity IDE.app` ide >= 2.10.0), preferring
    // to surface any vulnerable install if multiple bundles coexist.
    let installed_desktops: Vec<&PathBuf> = paths
        .desktop_manifests
        .iter()
        .filter(|p| p.is_file())
        .collect();
    let desktop_hit = installed_desktops
        .iter()
        .copied()
        .find(|p| {
            let v = read_manifest_version(p);
            let fixed = desktop_fixed_version_for_path(p);
            version_status(v.as_deref(), Some(fixed), None) == "vulnerable"
        })
        .or_else(|| installed_desktops.first().copied());
    let desktop_fixed = desktop_hit
        .map(|p| desktop_fixed_version_for_path(p))
        .unwrap_or(FIXED_LS_VERSION);
    let desktop_ver = desktop_hit.and_then(|p| read_manifest_version(p));
    let desktop_meta = desktop_hit.and_then(|p| fs::metadata(p).ok());
    let desktop_status = if desktop_hit.is_some() {
        version_status(desktop_ver.as_deref(), Some(desktop_fixed), None)
    } else {
        "not_installed".to_string()
    };
    out.push(ComponentVersion {
        component: "antigravity_desktop".to_string(),
        display_name: "Antigravity Desktop".to_string(),
        installed: desktop_hit.is_some(),
        version: desktop_ver.clone(),
        path: desktop_hit.map(|p| p.to_string_lossy().into_owned()),
        fixed_version: Some(desktop_fixed.to_string()),
        advisory_ids: if desktop_status == "vulnerable" {
            vec![
                "AGY-ADV-2026-001".to_string(),
                "AGY-ADV-2026-002".to_string(),
            ]
        } else {
            Vec::new()
        },
        status: desktop_status,
        installed_at_ms: desktop_meta
            .as_ref()
            .and_then(|m| m.created().ok())
            .map(system_time_to_ms),
        binary_mtime_ms: desktop_meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .map(system_time_to_ms),
        binary_inode: desktop_meta.as_ref().map(MetadataExt::ino),
    });

    // 2. Language Server binary (read version from its enclosing .app bundle when possible)
    let ls_hit = paths.ls_binaries.iter().find(|p| p.is_file());
    let ls_meta = ls_hit.and_then(|p| fs::metadata(p).ok());
    let ls_bundle_plist = ls_hit.and_then(|p| bundle_manifest_for_binary(p));
    let ls_fixed = ls_bundle_plist
        .as_deref()
        .map(desktop_fixed_version_for_path)
        .unwrap_or(desktop_fixed);
    let ls_ver = if ls_hit.is_some() {
        ls_bundle_plist
            .as_deref()
            .and_then(read_manifest_version)
            .or_else(|| desktop_ver.clone())
    } else {
        None
    };
    let ls_status = if ls_hit.is_some() {
        if ls_ver.is_some() {
            version_status(ls_ver.as_deref(), Some(ls_fixed), None)
        } else {
            "check_daemon".to_string()
        }
    } else {
        "not_installed".to_string()
    };
    out.push(ComponentVersion {
        component: "language_server".to_string(),
        display_name: "Antigravity Language Server".to_string(),
        installed: ls_hit.is_some(),
        version: ls_ver,
        path: ls_hit.map(|p| p.to_string_lossy().into_owned()),
        fixed_version: Some(ls_fixed.to_string()),
        advisory_ids: if ls_status == "vulnerable" {
            vec![
                "AGY-ADV-2026-001".to_string(),
                "AGY-ADV-2026-002".to_string(),
            ]
        } else {
            Vec::new()
        },
        status: ls_status,
        installed_at_ms: ls_meta
            .as_ref()
            .and_then(|m| m.created().ok())
            .map(system_time_to_ms),
        binary_mtime_ms: ls_meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .map(system_time_to_ms),
        binary_inode: ls_meta.as_ref().map(MetadataExt::ino),
    });

    // 3. Antigravity CLI (agy) — metadata + agy.version.json / VERSION sidecar (no untrusted exec).
    let cli_hit = paths.cli_binaries.iter().find(|p| p.is_file());
    let root_ver_json = roots
        .iter()
        .map(|r| Path::new(r).join("bin").join("agy.version.json"))
        .find(|p| p.is_file());
    let cli_meta = cli_hit
        .or(root_ver_json.as_ref())
        .and_then(|p| fs::metadata(p).ok());
    let cli_installed = cli_hit.is_some() || root_ver_json.is_some();
    let cli_ver = if cli_installed {
        paths
            .cli_version_override
            .clone()
            .or_else(|| {
                root_ver_json
                    .as_ref()
                    .and_then(|p| read_manifest_version(p))
            })
            .or_else(|| {
                let p = cli_hit?;
                let parent = p.parent()?;
                read_manifest_version(&parent.join("agy.version.json")).or_else(|| {
                    fs::read_to_string(parent.join("VERSION"))
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
            })
    } else {
        None
    };
    let cli_status = if cli_installed {
        version_status(cli_ver.as_deref(), Some(FIXED_CLI_VERSION), None)
    } else {
        "not_installed".to_string()
    };
    out.push(ComponentVersion {
        component: "agy_cli".to_string(),
        display_name: "Antigravity CLI (agy)".to_string(),
        installed: cli_installed,
        version: cli_ver,
        path: cli_hit
            .or(root_ver_json.as_ref())
            .map(|p| p.to_string_lossy().into_owned()),
        fixed_version: Some(FIXED_CLI_VERSION.to_string()),
        advisory_ids: if cli_status == "vulnerable" {
            vec!["AGY-ADV-2026-001".to_string()]
        } else {
            Vec::new()
        },
        status: cli_status,
        installed_at_ms: cli_meta
            .as_ref()
            .and_then(|m| m.created().ok())
            .map(system_time_to_ms),
        binary_mtime_ms: cli_meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .map(system_time_to_ms),
        binary_inode: cli_meta.as_ref().map(MetadataExt::ino),
    });

    // 4. VS Code extension
    let mut ext_hit: Option<(PathBuf, Option<String>)> = None;
    for dir in &paths.vscode_ext_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.to_ascii_lowercase().contains("antigravity") && entry.path().is_dir() {
                let pkg = entry.path().join("package.json");
                let ver = read_manifest_version(&pkg).or_else(|| {
                    name.rsplit('-')
                        .next()
                        .filter(|s| s.chars().next().is_some_and(|c| c.is_ascii_digit()))
                        .map(str::to_string)
                });
                ext_hit = Some((entry.path(), ver));
                break;
            }
        }
        if ext_hit.is_some() {
            break;
        }
    }
    let ext_meta = ext_hit.as_ref().and_then(|(p, _)| fs::metadata(p).ok());
    let ext_ver = ext_hit.as_ref().and_then(|(_, v)| v.clone());
    let ext_status = if ext_hit.is_some() {
        version_status(ext_ver.as_deref(), None, Some("1.13.0"))
    } else {
        "not_installed".to_string()
    };
    out.push(ComponentVersion {
        component: "vscode_extension".to_string(),
        display_name: "Antigravity VS Code Extension".to_string(),
        installed: ext_hit.is_some(),
        version: ext_ver,
        path: ext_hit.map(|(p, _)| p.to_string_lossy().into_owned()),
        fixed_version: None,
        advisory_ids: if ext_status == "vulnerable" {
            vec!["AGY-ADV-2026-001".to_string()]
        } else {
            Vec::new()
        },
        status: ext_status,
        installed_at_ms: ext_meta
            .as_ref()
            .and_then(|m| m.created().ok())
            .map(system_time_to_ms),
        binary_mtime_ms: ext_meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .map(system_time_to_ms),
        binary_inode: ext_meta.as_ref().map(MetadataExt::ino),
    });

    out
}

fn read_prefix(path: &Path, max_len: usize) -> Option<Vec<u8>> {
    let mut f = File::open(path).ok()?;
    let mut buf = vec![0u8; max_len];
    let mut total = 0;
    while total < max_len {
        match f.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => return None,
        }
    }
    buf.truncate(total);
    Some(buf)
}

/// Sample up to `max_bytes` from a file and return the longest run without `\n`.
pub fn sample_max_line_bytes(path: &Path, max_bytes: usize) -> u64 {
    let Ok(mut f) = File::open(path) else {
        return 0;
    };
    let mut buf = [0u8; 32 * 1024];
    let mut remaining = max_bytes;
    let mut cur = 0u64;
    let mut best = 0u64;
    while remaining > 0 {
        let want = remaining.min(buf.len());
        let Ok(n) = f.read(&mut buf[..want]) else {
            break;
        };
        if n == 0 {
            break;
        }
        remaining -= n;
        for &b in &buf[..n] {
            if b == b'\n' {
                if cur > best {
                    best = cur;
                }
                cur = 0;
            } else {
                cur += 1;
            }
        }
    }
    best.max(cur)
}

fn dir_size_bounded(path: &Path, max_depth: usize, max_entries: &mut usize) -> u64 {
    if max_depth == 0 || *max_entries == 0 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        if *max_entries == 0 {
            break;
        }
        *max_entries -= 1;
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_file() {
            total = total.saturating_add(meta.len());
        } else if ft.is_dir() {
            total =
                total.saturating_add(dir_size_bounded(&entry.path(), max_depth - 1, max_entries));
        }
    }
    total
}

fn looks_like_profile_dir(path: &Path, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("antigravity") {
        return true;
    }
    path.join("brain").is_dir()
        || path.join("conversations").is_dir()
        || path.join("daemon").is_dir()
        || path.join("annotations").is_dir()
        || path.join("crashes").is_dir()
        || path.join("conversation_summaries.db").is_file()
}

fn discover_profiles(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    if !root.is_dir() {
        return out;
    }
    if root.join("brain").is_dir()
        || root.join("conversations").is_dir()
        || root.join("daemon").is_dir()
        || root.join("crashes").is_dir()
    {
        let name = root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "root".to_string());
        out.push((name, root.to_path_buf()));
    }
    if let Ok(entries) = fs::read_dir(root) {
        let mut children: Vec<_> = entries.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if !meta.file_type().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if matches!(
                name.as_str(),
                "brain" | "conversations" | "daemon" | "annotations" | "crashes" | "config"
            ) {
                continue;
            }
            if looks_like_profile_dir(&p, &name) {
                out.push((name, p));
            }
        }
    }
    out
}

/// Extract an optional PID hint from a crash log filename (`crash_<pid>.log` or `crash_<pid>_*.log`).
pub fn extract_crash_pid_hint(filename: &str) -> Option<u32> {
    let stem = filename.strip_prefix("crash_")?.strip_suffix(".log")?;
    let first = stem.split(['_', '-']).next()?;
    let pid = first.parse::<u32>().ok()?;
    if pid > 1 && pid < 10_000_000 {
        Some(pid)
    } else {
        None
    }
}

fn is_sqlite_filename(name: &str) -> bool {
    name.ends_with(".db")
        || name.ends_with(".sqlite")
        || name.ends_with(".sqlite3")
        || name.ends_with(".vscdb")
}

fn inspect_sqlite_file(
    path: &Path,
    profile: &str,
    state: &mut ScannerState,
) -> Option<SqliteAuditItem> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let header_bytes = read_prefix(path, 100)?;
    let hdr = parse_sqlite_header(&header_bytes)?;
    let db_bytes = meta.len();
    let mtime_ms = meta.modified().ok().map(system_time_to_ms).unwrap_or(0);
    let path_str = path.to_string_lossy().into_owned();
    let filename = path.file_name()?.to_string_lossy().into_owned();

    let wal_path = PathBuf::from(format!("{path_str}-wal"));
    let shm_path = PathBuf::from(format!("{path_str}-shm"));
    let wal_meta = fs::symlink_metadata(&wal_path)
        .ok()
        .filter(|m| m.file_type().is_file());
    let wal_bytes = wal_meta.as_ref().map_or(0, fs::Metadata::len);
    let shm_bytes = fs::symlink_metadata(&shm_path)
        .ok()
        .filter(|m| m.file_type().is_file())
        .map_or(0, |m| m.len());
    let wal_hdr = if wal_bytes >= 32 {
        read_prefix(&wal_path, 32).and_then(|b| parse_wal_header(&b))
    } else {
        None
    };
    let prev_wal = state.prev_wal_sizes.insert(path_str.clone(), wal_bytes);
    let wal_delta_bytes = match prev_wal {
        Some(prev) => (wal_bytes as i64).saturating_sub(prev as i64),
        None => 0,
    };
    let freelist_bytes = u64::from(hdr.freelist_count).saturating_mul(u64::from(hdr.page_size));
    let freelist_pct = if db_bytes > 0 {
        round2(((freelist_bytes as f64 / db_bytes as f64) * 100.0).min(100.0))
    } else {
        0.0
    };
    let wal_to_db_ratio = if db_bytes > 0 {
        round2(wal_bytes as f64 / db_bytes as f64)
    } else {
        0.0
    };
    let is_summary_db = filename.to_ascii_lowercase().contains("summar");
    let severity = if wal_to_db_ratio >= 100.0 && wal_bytes >= MIB {
        "critical"
    } else if (wal_to_db_ratio >= 10.0 && wal_bytes >= MIB) || freelist_pct >= 50.0 {
        "warning"
    } else if hdr.page_size >= 32_768 {
        "info"
    } else {
        "ok"
    }
    .to_string();

    Some(SqliteAuditItem {
        path: path_str,
        profile: profile.to_string(),
        filename,
        db_bytes,
        wal_bytes,
        shm_bytes,
        page_size: hdr.page_size,
        page_count: hdr.page_count,
        freelist_count: hdr.freelist_count,
        freelist_bytes,
        freelist_pct,
        change_counter: hdr.change_counter,
        wal_checkpoint_seq: wal_hdr.as_ref().map(|w| w.checkpoint_seq),
        wal_salt: wal_hdr.map(|w| w.salt_hex),
        wal_to_db_ratio,
        wal_delta_bytes,
        mtime_ms,
        is_summary_db,
        is_clone_suspect: false,
        severity,
    })
}

fn read_quota_watch(
    path_opt: Option<&str>,
    active_task_logs: u64,
    state: &mut ScannerState,
) -> QuotaWatchInfo {
    let Some(raw_path) = path_opt.filter(|s| !s.trim().is_empty()) else {
        return QuotaWatchInfo {
            configured: false,
            available: false,
            note: "Quota cache path is not configured.".to_string(),
            ..QuotaWatchInfo::default()
        };
    };
    let expanded = expand_tilde(raw_path);
    let path = Path::new(&expanded);
    let home = home_dir();
    let unavailable = |note: &str, last_updated_ms: Option<i64>| QuotaWatchInfo {
        configured: true,
        available: false,
        source_path: Some(raw_path.to_string()),
        last_updated_ms,
        note: note.to_string(),
        ..QuotaWatchInfo::default()
    };
    if is_sensitive_path(path, home.as_deref())
        || is_sensitive_path(&resolve_path_for_check(path), home.as_deref())
    {
        return unavailable("Quota cache path points to a restricted directory.", None);
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return unavailable("Configured quota cache file does not exist.", None);
    };
    if !meta.file_type().is_file() {
        return unavailable(
            "Quota cache path must be a regular file (not a symlink, directory, or FIFO).",
            None,
        );
    }
    const MAX_QUOTA_BYTES: u64 = 2 * MIB;
    if meta.len() > MAX_QUOTA_BYTES {
        return unavailable("Quota cache file exceeds the 2 MiB safety cap.", None);
    }
    let last_updated_ms = meta.modified().ok().map(system_time_to_ms);
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(agy_guard_sys::O_NOFOLLOW)
        .open(path)
    else {
        return unavailable("Could not read quota cache file.", last_updated_ms);
    };
    if !file.metadata().is_ok_and(|m| m.file_type().is_file()) {
        return unavailable(
            "Quota cache path must be a regular file (not a symlink, directory, or FIFO).",
            last_updated_ms,
        );
    }
    let mut buf = Vec::new();
    if file
        .take(MAX_QUOTA_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return unavailable("Could not read quota cache file.", last_updated_ms);
    }
    if buf.len() as u64 > MAX_QUOTA_BYTES {
        return unavailable(
            "Quota cache file exceeds the 2 MiB safety cap.",
            last_updated_ms,
        );
    }
    let Ok(text) = String::from_utf8(buf) else {
        return unavailable("Could not read quota cache file.", last_updated_ms);
    };
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        return QuotaWatchInfo {
            configured: true,
            available: false,
            source_path: Some(raw_path.to_string()),
            last_updated_ms,
            note: "Quota cache file is not valid JSON.".to_string(),
            ..QuotaWatchInfo::default()
        };
    };

    let mut raw_buckets: Vec<(String, f64, Option<String>)> = Vec::new();
    if let Some(arr) = val.get("buckets").and_then(Value::as_array) {
        for item in arr {
            if let (Some(name), Some(pct)) = (
                item.get("name").and_then(Value::as_str),
                item.get("remaining_pct").and_then(Value::as_f64),
            ) {
                let reset = item
                    .get("reset_hint")
                    .or_else(|| item.get("reset_time"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                raw_buckets.push((name.to_string(), round2(pct), reset));
            }
        }
    } else if let Some(obj) = val.get("models").and_then(Value::as_object) {
        for (k, v) in obj {
            let pct = v.get("remaining_pct").and_then(Value::as_f64).or_else(|| {
                v.get("remaining_fraction")
                    .and_then(Value::as_f64)
                    .map(|f| f * 100.0)
            });
            if let Some(p) = pct {
                let reset = v
                    .get("reset_time")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                raw_buckets.push((k.clone(), round2(p), reset));
            }
        }
    } else if let Some(pct) = val.get("remaining_pct").and_then(Value::as_f64) {
        raw_buckets.push(("default".to_string(), round2(pct), None));
    }

    let mut idle_drop = false;
    let mut buckets = Vec::with_capacity(raw_buckets.len());
    for (name, pct, reset_hint) in raw_buckets {
        let prev = state.prev_quota_pct.insert(name.clone(), pct);
        let delta_pct = prev.map(|p| round2(pct - p));
        if active_task_logs == 0 && delta_pct.is_some_and(|d| d <= -0.5) {
            idle_drop = true;
        }
        buckets.push(QuotaBucket {
            name,
            remaining_pct: pct,
            delta_pct,
            reset_hint,
        });
    }
    let note = if idle_drop {
        "Quota dropped while no background task logs were active.".to_string()
    } else if buckets.is_empty() {
        "Quota cache read succeeded, but no recognized quota buckets were found.".to_string()
    } else {
        format!("Tracking {} quota bucket(s).", buckets.len())
    };
    QuotaWatchInfo {
        configured: true,
        available: true,
        source_path: Some(raw_path.to_string()),
        last_updated_ms,
        idle_drop_detected: idle_drop,
        note,
        buckets,
    }
}

/// Run a read-only Antigravity forensic scan across `opts.roots`.
pub fn scan_antigravity(
    opts: &ScanOptions<'_>,
    state: &mut ScannerState,
    pid_alive_fn: &dyn Fn(u32) -> bool,
) -> AntigravityReport {
    let t_start = Instant::now();
    let started_at_ms = opts.now_ms;
    let catalog = load_advisories();
    let default_vp;
    let vp = match opts.version_paths {
        Some(v) => v,
        None => {
            default_vp = VersionSearchPaths::system_defaults();
            &default_vp
        }
    };
    let versions = detect_versions(vp, opts.roots);
    let disk_ls_ver = versions
        .iter()
        .find(|v| v.component == "language_server" && v.version.is_some())
        .or_else(|| {
            versions
                .iter()
                .find(|v| v.component == "antigravity_desktop")
        })
        .and_then(|v| v.version.clone());
    let disk_ls_mtime = versions
        .iter()
        .find(|v| v.component == "language_server")
        .and_then(|v| v.binary_mtime_ms);

    let proc_map: HashMap<u32, &ProcessItem> = opts.processes.iter().map(|p| (p.pid, p)).collect();

    let mut profiles = Vec::new();
    let mut daemons = Vec::new();
    let mut all_logs = Vec::new();
    let mut all_dbs = Vec::new();
    let mut crash_logs = Vec::new();
    let mut conv_profiles: BTreeMap<String, Vec<(String, u64)>> = BTreeMap::new();
    let mut seen_profiles: HashSet<PathBuf> = HashSet::new();
    let mut summary_db_mtime_ms: Option<i64> = None;
    let mut summary_wal_bytes = 0u64;
    let mut summary_wal_delta_bytes = 0i64;
    let mut proto_mtime_ms: Option<i64> = None;
    let mut proto_bytes = 0u64;
    let mut recent_annotation_updates = 0u64;
    let mut total_unannotated = 0u64;
    let mut log_inode_seen: HashSet<(u64, u64)> = HashSet::new();

    for root_str in opts.roots {
        let root = Path::new(root_str);
        if !root.is_dir() {
            profiles.push(ProfileInfo {
                profile: root
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| root_str.clone()),
                path: root_str.clone(),
                exists: false,
                ..ProfileInfo::default()
            });
            continue;
        }
        let found = discover_profiles(root);
        for (prof_name, prof_path) in found {
            let canon = fs::canonicalize(&prof_path).unwrap_or_else(|_| prof_path.clone());
            if !seen_profiles.insert(canon) {
                continue;
            }
            let mut pinfo = ProfileInfo {
                profile: prof_name.clone(),
                path: prof_path.to_string_lossy().into_owned(),
                exists: true,
                size_estimated: !opts.include_deep_sizes,
                ..ProfileInfo::default()
            };

            // Top-level files in profile (e.g., conversation_summaries.db, *.pb)
            if let Ok(entries) = fs::read_dir(&prof_path) {
                for entry in entries.flatten() {
                    let ep = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&ep) else {
                        continue;
                    };
                    if !meta.file_type().is_file() {
                        continue;
                    }
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    pinfo.other_bytes = pinfo.other_bytes.saturating_add(meta.len());
                    if is_sqlite_filename(&fname) {
                        if let Some(db) = inspect_sqlite_file(&ep, &prof_name, state) {
                            if db.is_summary_db {
                                summary_db_mtime_ms = Some(
                                    summary_db_mtime_ms.map_or(db.mtime_ms, |m| m.max(db.mtime_ms)),
                                );
                                summary_wal_bytes = summary_wal_bytes.saturating_add(db.wal_bytes);
                                summary_wal_delta_bytes =
                                    summary_wal_delta_bytes.saturating_add(db.wal_delta_bytes);
                            }
                            pinfo.db_count += 1;
                            all_dbs.push(db);
                        }
                    } else if fname.ends_with(".pb") {
                        let mt = meta.modified().ok().map(system_time_to_ms).unwrap_or(0);
                        proto_mtime_ms = Some(proto_mtime_ms.map_or(mt, |m| m.max(mt)));
                        proto_bytes = proto_bytes.saturating_add(meta.len());
                    }
                }
            }

            // daemon/hub_*.json
            let daemon_dir = prof_path.join("daemon");
            if let Ok(entries) = fs::read_dir(&daemon_dir) {
                for entry in entries.flatten() {
                    let ep = entry.path();
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    if !(fname.starts_with("hub_") && fname.ends_with(".json")) {
                        continue;
                    }
                    let Ok(meta) = fs::symlink_metadata(&ep) else {
                        continue;
                    };
                    let Ok(desc) = read_hub_descriptor(&ep) else {
                        continue;
                    };
                    let mtime_ms = meta.modified().ok().map(system_time_to_ms).unwrap_or(0);
                    let proc_opt = proc_map.get(&desc.pid).copied();
                    let alive = desc.pid > 1 && (proc_opt.is_some() || pid_alive_fn(desc.pid));
                    let started_before_update = match (proc_opt, disk_ls_mtime) {
                        (Some(p), Some(bm)) if p.start_time_ms > 0 => p.start_time_ms < bm,
                        _ => false,
                    };
                    let status = if !alive {
                        "dead_stale"
                    } else if let Some(ref lv) = desc.ls_version {
                        match compare_semver(lv, FIXED_LS_VERSION) {
                            Some(Ordering::Less) => "vulnerable_live",
                            Some(_) => {
                                if started_before_update
                                    || disk_ls_ver.as_deref().and_then(|dv| compare_semver(lv, dv))
                                        == Some(Ordering::Less)
                                {
                                    "stale_binary"
                                } else {
                                    "patched"
                                }
                            }
                            None => "unknown",
                        }
                    } else if started_before_update {
                        "stale_binary"
                    } else {
                        "unknown"
                    }
                    .to_string();

                    daemons.push(DaemonInfo {
                        descriptor_path: ep.to_string_lossy().into_owned(),
                        profile: prof_name.clone(),
                        pid: desc.pid,
                        http_port: desc.http_port,
                        https_port: desc.https_port,
                        ls_version: desc.ls_version,
                        alive,
                        status,
                        disk_version: disk_ls_ver.clone(),
                        started_before_update,
                        elapsed_sec: proc_opt.map_or(0, |p| p.elapsed_sec),
                        footprint_bytes: proc_opt.map_or(0, |p| p.footprint_bytes),
                        phys_written_bytes: proc_opt.map_or(0, |p| p.phys_written_bytes),
                        logical_written_bytes: proc_opt.map_or(0, |p| p.logical_written_bytes),
                        write_bps: proc_opt.map_or(0.0, |p| p.write_bps),
                        cpu_pct: proc_opt.map_or(0.0, |p| p.cpu_pct),
                        is_orphan: proc_opt.is_some_and(|p| p.is_orphan),
                        mtime_ms,
                    });
                }
            }

            // conversations/
            let conv_dir = prof_path.join("conversations");
            if let Ok(entries) = fs::read_dir(&conv_dir) {
                for entry in entries.flatten() {
                    let ep = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&ep) else {
                        continue;
                    };
                    if !meta.file_type().is_file() {
                        continue;
                    }
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    pinfo.conversations_bytes =
                        pinfo.conversations_bytes.saturating_add(meta.len());
                    if is_sqlite_filename(&fname) {
                        if let Some(db) = inspect_sqlite_file(&ep, &prof_name, state) {
                            pinfo.db_count += 1;
                            all_dbs.push(db);
                        }
                        if let Some(stem) = ep.file_stem().map(|s| s.to_string_lossy().into_owned())
                        {
                            conv_profiles
                                .entry(stem)
                                .or_default()
                                .push((prof_name.clone(), meta.len()));
                        }
                    } else if let Some(stem) = fname.strip_suffix(".pb") {
                        conv_profiles
                            .entry(stem.to_string())
                            .or_default()
                            .push((prof_name.clone(), meta.len()));
                    }
                }
            }

            // annotations/
            let ann_dir = prof_path.join("annotations");
            if let Ok(entries) = fs::read_dir(&ann_dir) {
                for entry in entries.flatten() {
                    let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                        continue;
                    };
                    if meta.file_type().is_file() {
                        pinfo.annotation_count += 1;
                        pinfo.other_bytes = pinfo.other_bytes.saturating_add(meta.len());
                        let mt = meta.modified().ok().map(system_time_to_ms).unwrap_or(0);
                        if started_at_ms.saturating_sub(mt) <= IDLE_CHURN_WINDOW_MS {
                            recent_annotation_updates += 1;
                        }
                    }
                }
            }

            // brain/<cid>/.system_generated/tasks/task-*.log
            let brain_dir = prof_path.join("brain");
            let mut deep_budget = 25_000usize;
            if let Ok(entries) = fs::read_dir(&brain_dir) {
                for entry in entries.flatten() {
                    let cid_path = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&cid_path) else {
                        continue;
                    };
                    if !meta.file_type().is_dir() {
                        continue;
                    }
                    let cid = entry.file_name().to_string_lossy().into_owned();
                    pinfo.brain_count += 1;
                    if opts.include_deep_sizes {
                        pinfo.brain_bytes = pinfo.brain_bytes.saturating_add(dir_size_bounded(
                            &cid_path,
                            5,
                            &mut deep_budget,
                        ));
                    }
                    let tasks_dir = cid_path.join(".system_generated").join("tasks");
                    if let Ok(t_entries) = fs::read_dir(&tasks_dir) {
                        for te in t_entries.flatten() {
                            let tp = te.path();
                            let fname = te.file_name().to_string_lossy().into_owned();
                            if !(fname.starts_with("task-") && fname.ends_with(".log")) {
                                continue;
                            }
                            let Ok(tmeta) = fs::symlink_metadata(&tp) else {
                                continue;
                            };
                            if !tmeta.file_type().is_file() {
                                continue;
                            }
                            let size_bytes = tmeta.len();
                            let inode = tmeta.ino();
                            let mtime_ms =
                                tmeta.modified().ok().map(system_time_to_ms).unwrap_or(0);
                            let path_str = tp.to_string_lossy().into_owned();
                            let is_hot =
                                started_at_ms.saturating_sub(mtime_ms) <= HOT_LOG_WINDOW_MS;
                            let is_duplicate = !log_inode_seen.insert((tmeta.dev(), inode));
                            if let Some((prev_ino, prev_sz)) = state
                                .prev_log_sizes
                                .insert(path_str.clone(), (inode, size_bytes))
                            {
                                if prev_ino == inode && size_bytes < prev_sz {
                                    *state.log_truncations.entry(path_str.clone()).or_insert(0) +=
                                        1;
                                }
                            }
                            let truncation_count =
                                state.log_truncations.get(&path_str).copied().unwrap_or(0);
                            let severity = if size_bytes >= 50 * MIB || truncation_count > 0 {
                                "critical"
                            } else if size_bytes >= 5 * MIB {
                                "warning"
                            } else if size_bytes >= MIB {
                                "watch"
                            } else {
                                "ok"
                            }
                            .to_string();
                            let max_line_bytes_sampled = if size_bytes >= 256 * 1024 {
                                sample_max_line_bytes(&tp, TASK_LOG_SAMPLE_BYTES)
                            } else {
                                0
                            };
                            let single_line_hazard =
                                max_line_bytes_sampled > SINGLE_LINE_HAZARD_BYTES;
                            let est_rewrite_gib_per_hr =
                                if is_hot && (truncation_count > 0 || size_bytes >= MIB) {
                                    round2((size_bytes as f64 * 3600.0) / GIB_F)
                                } else {
                                    0.0
                                };
                            pinfo.task_log_count += 1;
                            pinfo.log_bytes = pinfo.log_bytes.saturating_add(size_bytes);
                            if !opts.include_deep_sizes {
                                pinfo.brain_bytes = pinfo.brain_bytes.saturating_add(size_bytes);
                            }
                            all_logs.push(TaskLogItem {
                                path: path_str,
                                profile: prof_name.clone(),
                                conversation_id: cid.clone(),
                                filename: fname,
                                size_bytes,
                                mtime_ms,
                                inode,
                                severity,
                                is_hot,
                                is_duplicate,
                                truncation_count,
                                max_line_bytes_sampled,
                                single_line_hazard,
                                est_rewrite_gib_per_hr,
                            });
                        }
                    }
                }
            }

            // crashes/crash_*.log
            let crash_dir = prof_path.join("crashes");
            if let Ok(entries) = fs::read_dir(&crash_dir) {
                for entry in entries.flatten() {
                    let cp = entry.path();
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    if !(fname.starts_with("crash_") && fname.ends_with(".log")) {
                        continue;
                    }
                    let Ok(cmeta) = fs::symlink_metadata(&cp) else {
                        continue;
                    };
                    if !cmeta.file_type().is_file() {
                        continue;
                    }
                    let pid_hint = extract_crash_pid_hint(&fname);
                    let pid_alive = pid_hint.is_some_and(pid_alive_fn);
                    pinfo.log_bytes = pinfo.log_bytes.saturating_add(cmeta.len());
                    crash_logs.push(CrashLogItem {
                        path: cp.to_string_lossy().into_owned(),
                        profile: prof_name.clone(),
                        filename: fname,
                        size_bytes: cmeta.len(),
                        mtime_ms: cmeta.modified().ok().map(system_time_to_ms).unwrap_or(0),
                        pid_hint,
                        pid_alive,
                    });
                }
            }

            pinfo.unannotated_gap = pinfo.brain_count.saturating_sub(pinfo.annotation_count);
            total_unannotated = total_unannotated.saturating_add(pinfo.unannotated_gap);
            pinfo.total_bytes = pinfo
                .brain_bytes
                .saturating_add(pinfo.conversations_bytes)
                .saturating_add(pinfo.other_bytes);
            if opts.include_deep_sizes && deep_budget == 0 {
                pinfo.size_estimated = true;
            }
            profiles.push(pinfo);
        }
    }

    // Mark SQLite clone suspects (identical filename + size + change_counter across >=2 paths).
    let mut sig_counts: HashMap<(String, u64, u32), usize> = HashMap::new();
    for db in &all_dbs {
        *sig_counts
            .entry((db.filename.clone(), db.db_bytes, db.change_counter))
            .or_insert(0) += 1;
    }
    for db in &mut all_dbs {
        if sig_counts
            .get(&(db.filename.clone(), db.db_bytes, db.change_counter))
            .copied()
            .unwrap_or(0)
            > 1
        {
            db.is_clone_suspect = true;
        }
    }

    // Build task_logs report (top 100 by size + all hot/truncated).
    let total_log_count = all_logs.len() as u64;
    let total_log_bytes: u64 = all_logs.iter().map(|l| l.size_bytes).sum();
    let oversized_count = all_logs.iter().filter(|l| l.size_bytes >= 5 * MIB).count() as u64;
    let critical_count = all_logs.iter().filter(|l| l.size_bytes >= 50 * MIB).count() as u64;
    let hot_count = all_logs.iter().filter(|l| l.is_hot).count() as u64;
    let truncation_events: u64 = all_logs.iter().map(|l| l.truncation_count).sum();
    all_logs.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then(a.path.cmp(&b.path)));
    let kept_logs: Vec<TaskLogItem> = all_logs
        .into_iter()
        .enumerate()
        .filter(|(i, l)| *i < 100 || l.is_hot || l.truncation_count > 0)
        .map(|(_, l)| l)
        .collect();

    // Build sqlite_audit report (top 100 by db+wal + all summary DBs).
    let mut page_size_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut total_db_bytes = 0u64;
    let mut total_wal_bytes = 0u64;
    let mut total_freelist_bytes = 0u64;
    let mut page_size_32k_count = 0u64;
    let mut max_wal_ratio = 0.0f64;
    let mut high_wal_count = 0u64;
    for db in &all_dbs {
        total_db_bytes = total_db_bytes.saturating_add(db.db_bytes);
        total_wal_bytes = total_wal_bytes.saturating_add(db.wal_bytes);
        total_freelist_bytes = total_freelist_bytes.saturating_add(db.freelist_bytes);
        *page_size_counts
            .entry(db.page_size.to_string())
            .or_insert(0) += 1;
        if db.page_size == 32_768 {
            page_size_32k_count += 1;
        }
        if db.wal_to_db_ratio > max_wal_ratio {
            max_wal_ratio = db.wal_to_db_ratio;
        }
        if db.wal_to_db_ratio >= 50.0 && db.wal_bytes >= 10 * MIB {
            high_wal_count += 1;
        }
    }
    let total_db_count = all_dbs.len() as u64;
    let freelist_pct = if total_db_bytes > 0 {
        round2(((total_freelist_bytes as f64 / total_db_bytes as f64) * 100.0).min(100.0))
    } else {
        0.0
    };
    all_dbs.sort_by(|a, b| {
        (b.db_bytes + b.wal_bytes)
            .cmp(&(a.db_bytes + a.wal_bytes))
            .then(a.path.cmp(&b.path))
    });
    let kept_dbs: Vec<SqliteAuditItem> = all_dbs
        .into_iter()
        .enumerate()
        .filter(|(i, d)| *i < 100 || d.is_summary_db)
        .map(|(_, d)| d)
        .collect();

    // Cross-profile duplicates
    let mut dup_items = Vec::new();
    let mut dup_bytes_est = 0u64;
    for (cid, entries) in conv_profiles {
        let mut uniq: BTreeMap<String, u64> = BTreeMap::new();
        for (p, sz) in entries {
            let e = uniq.entry(p).or_insert(0);
            *e = (*e).max(sz);
        }
        if uniq.len() > 1 {
            let min_sz = uniq.values().copied().min().unwrap_or(0);
            let reclaim = min_sz.saturating_mul((uniq.len() - 1) as u64);
            dup_bytes_est = dup_bytes_est.saturating_add(reclaim);
            dup_items.push(DuplicateItem {
                conversation_id: cid,
                profiles: uniq.into_keys().collect(),
                db_bytes_each: min_sz,
                reclaimable_bytes_est: reclaim,
            });
        }
    }
    dup_items.sort_by_key(|a| std::cmp::Reverse(a.reclaimable_bytes_est));
    let dup_count = dup_items.len() as u64;
    dup_items.truncate(100);

    // Idle churn
    let recent_summary = summary_db_mtime_ms
        .is_some_and(|mt| started_at_ms.saturating_sub(mt) <= IDLE_CHURN_WINDOW_MS);
    let idle_detected = hot_count == 0
        && (summary_wal_delta_bytes > 0
            || recent_annotation_updates > 0
            || (recent_summary && total_unannotated > 0));
    let idle_note = if idle_detected {
        "Summary database or annotation files changed while no background task logs were active."
            .to_string()
    } else if hot_count > 0 {
        format!("{hot_count} active task log(s); host is not idle.")
    } else {
        "No idle summary or annotation churn detected.".to_string()
    };

    let quota_watch = read_quota_watch(opts.quota_cache_path, hot_count, state);
    daemons.sort_by(|a, b| b.alive.cmp(&a.alive).then(a.pid.cmp(&b.pid)));
    crash_logs.sort_by_key(|a| std::cmp::Reverse(a.mtime_ms));

    let duration_ms = t_start.elapsed().as_millis() as u64;
    let finished_at_ms = started_at_ms.saturating_add(duration_ms as i64);
    let scan_id = sha256_hex(
        format!(
            "{started_at_ms}:{}:{total_log_count}:{total_db_count}",
            opts.roots.join(",")
        )
        .as_bytes(),
    )[..16]
        .to_string();

    AntigravityReport {
        scan_id,
        started_at_ms,
        finished_at_ms,
        duration_ms,
        roots_scanned: opts.roots.to_vec(),
        versions,
        advisories: catalog.advisories,
        daemons,
        task_logs: TaskLogReport {
            total_count: total_log_count,
            total_bytes: total_log_bytes,
            oversized_count,
            critical_count,
            hot_count,
            truncation_events,
            items: kept_logs,
        },
        sqlite_audit: SqliteAuditReport {
            total_count: total_db_count,
            total_bytes: total_db_bytes,
            total_wal_bytes,
            total_freelist_bytes,
            freelist_pct,
            page_size_counts,
            page_size_32k_count,
            max_wal_ratio,
            high_wal_count,
            items: kept_dbs,
        },
        profiles,
        duplicates: DuplicateReport {
            duplicate_conversation_count: dup_count,
            duplicate_bytes_est: dup_bytes_est,
            items: dup_items,
        },
        idle_churn: IdleChurnInfo {
            detected: idle_detected,
            summary_db_mtime_ms,
            summary_wal_bytes,
            summary_wal_delta_bytes,
            proto_mtime_ms,
            proto_bytes,
            recent_annotation_updates,
            unannotated_backlog: total_unannotated,
            active_task_logs: hot_count,
            note: idle_note,
        },
        quota_watch,
        crash_logs,
    }
}

/// Probe a canonicalized task log file for `O_TRUNC` shrink events and write amplification.
pub fn probe_task_log(
    canon_path: &Path,
    duration_ms: u64,
    interval_ms: u64,
    io_sampler: Option<&dyn Fn() -> (u64, u64)>,
) -> Result<ProbeLogReport, String> {
    if !(200..=10_000).contains(&duration_ms) {
        return Err("duration_ms must be between 200 and 10000".to_string());
    }
    if !(5..=200).contains(&interval_ms) {
        return Err("interval_ms must be between 5 and 200".to_string());
    }
    let init_meta = fs::symlink_metadata(canon_path)
        .map_err(|_| "Target log file does not exist".to_string())?;
    if !init_meta.file_type().is_file() {
        return Err("Target path must be a regular file".to_string());
    }

    let started_at_ms = now_ms();
    let start = Instant::now();
    let (io_phys_0, io_log_0) = io_sampler.map_or((0, 0), |f| f());

    let initial_bytes = init_meta.len();
    let initial_inode = init_meta.ino();
    let mut prev_bytes = initial_bytes;
    let mut prev_inode = initial_inode;
    let mut truncation_count = 0u64;
    let mut zero_drop_count = 0u64;
    let mut inode_changed = false;
    let mut samples = vec![ProbeLogSample {
        elapsed_ms: 0,
        size_bytes: initial_bytes,
        inode: initial_inode,
        truncated: false,
    }];

    let deadline = Duration::from_millis(duration_ms);
    let step = Duration::from_millis(interval_ms);
    while start.elapsed() < deadline {
        let rem = deadline.saturating_sub(start.elapsed());
        std::thread::sleep(step.min(rem));
        let elapsed_ms = start.elapsed().as_millis() as u64;
        let Ok(m) = fs::symlink_metadata(canon_path) else {
            continue;
        };
        let sz = m.len();
        let ino = m.ino();
        if ino != prev_inode {
            inode_changed = true;
        }
        let truncated = ino == prev_inode && sz < prev_bytes;
        if truncated {
            truncation_count += 1;
            if sz == 0 && prev_bytes > 0 {
                zero_drop_count += 1;
            }
        }
        prev_bytes = sz;
        prev_inode = ino;
        if samples.len() < 500 || truncated {
            samples.push(ProbeLogSample {
                elapsed_ms,
                size_bytes: sz,
                inode: ino,
                truncated,
            });
        }
    }

    let (io_phys_1, io_log_1) = io_sampler.map_or((0, 0), |f| f());
    let phys_delta = io_phys_1.saturating_sub(io_phys_0);
    let log_delta = io_log_1.saturating_sub(io_log_0);
    let net_delta_bytes = (prev_bytes as i64).saturating_sub(initial_bytes as i64);
    let empirical_waf = if net_delta_bytes > 0 && (phys_delta > 0 || log_delta > 0) {
        let written = phys_delta.max(log_delta) as f64;
        Some(round2(written / net_delta_bytes as f64))
    } else {
        None
    };

    let (verdict, summary) = if truncation_count > 0 {
        (
            "truncation_detected",
            format!(
                "Detected {truncation_count} file shrink event(s) ({zero_drop_count} drop(s) to zero bytes), matching O_TRUNC rewrite behavior."
            ),
        )
    } else if empirical_waf.is_some_and(|w| w >= 10.0) && phys_delta.max(log_delta) >= MIB {
        (
            "high_amplification",
            format!(
                "Observed {:.1}x write amplification relative to net log growth.",
                empirical_waf.unwrap_or(0.0)
            ),
        )
    } else if net_delta_bytes == 0 && !inode_changed {
        (
            "idle",
            "File size did not change during the probe window.".to_string(),
        )
    } else {
        (
            "clean",
            format!("File grew monotonically by {net_delta_bytes} bytes with no truncation."),
        )
    };

    Ok(ProbeLogReport {
        path: canon_path.to_string_lossy().into_owned(),
        started_at_ms,
        duration_ms,
        interval_ms,
        sample_count: samples.len(),
        initial_bytes,
        final_bytes: prev_bytes,
        net_delta_bytes,
        initial_inode,
        final_inode: prev_inode,
        inode_changed,
        truncation_count,
        zero_drop_count,
        agy_phys_write_delta_bytes: phys_delta,
        agy_logical_write_delta_bytes: log_delta,
        empirical_waf,
        verdict: verdict.to_string(),
        summary,
        samples,
    })
}

fn read_ignore_patterns(path: &Path) -> (bool, Vec<String>) {
    let Ok(text) = fs::read_to_string(path) else {
        return (false, Vec::new());
    };
    let pats = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect();
    (true, pats)
}

fn pattern_matches_dir(patterns: &HashSet<String>, dir_name: &str, rel: &str) -> bool {
    let candidates = [
        dir_name.to_string(),
        format!("{dir_name}/"),
        format!("**/{dir_name}"),
        format!("**/{dir_name}/"),
        format!("**/{dir_name}/**"),
        rel.to_string(),
        format!("{rel}/"),
        format!("/{rel}"),
        format!("/{rel}/"),
    ];
    candidates.iter().any(|c| patterns.contains(c))
}

/// Audit a validated workspace directory for missing exclusions and giant single-line files.
/// Bounded to depth 4 and 5,000 entries; never follows symlinks.
pub fn audit_workspace(canon_root: &Path) -> WorkspaceAuditReport {
    let scanned_at_ms = now_ms();
    let ignore_names = [".antigravityignore", ".geminiignore", ".gitignore"];
    let mut ignore_files = Vec::new();
    let mut all_patterns: HashSet<String> = HashSet::new();
    let mut agy_patterns: HashSet<String> = HashSet::new();

    for name in ignore_names {
        let (exists, pats) = read_ignore_patterns(&canon_root.join(name));
        ignore_files.push(IgnoreFileStatus {
            name: name.to_string(),
            exists,
            pattern_count: pats.len(),
        });
        for p in pats {
            if name != ".gitignore" {
                agy_patterns.insert(p.clone());
            }
            all_patterns.insert(p);
        }
    }

    let vscode_path = canon_root.join(".vscode").join("settings.json");
    let has_vscode_watcher_exclude = fs::read_to_string(&vscode_path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| {
            v.get("files.watcherExclude")
                .and_then(Value::as_object)
                .map(|o| !o.is_empty())
        })
        .unwrap_or(false);

    let mut unignored_dirs = Vec::new();
    let mut large_single_line_files = Vec::new();
    let mut skipped_entries = 0u64;
    let mut visited = 0usize;
    let mut capped = false;
    let home = home_dir();

    let mut stack: Vec<(PathBuf, usize)> = vec![(canon_root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth >= WORKSPACE_MAX_DEPTH {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            skipped_entries += 1;
            continue;
        };
        let mut list: Vec<_> = entries.flatten().collect();
        list.sort_by_key(|e| e.file_name());
        for entry in list {
            if visited >= WORKSPACE_MAX_ENTRIES {
                capped = true;
                break;
            }
            visited += 1;
            let ep = entry.path();
            let Ok(meta) = fs::symlink_metadata(&ep) else {
                skipped_entries += 1;
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                skipped_entries += 1;
                continue;
            }
            if is_sensitive_path(&ep, home.as_deref()) {
                skipped_entries += 1;
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = ep
                .strip_prefix(canon_root)
                .unwrap_or(&ep)
                .to_string_lossy()
                .replace('\\', "/");

            if ft.is_dir() {
                if name == ".git" || name == ".jj" {
                    continue;
                }
                if let Some((_, kind)) = HEAVY_BUILD_DIRS.iter().find(|(d, _)| *d == name) {
                    if !pattern_matches_dir(&all_patterns, &name, &rel) {
                        unignored_dirs.push(UnignoredDir {
                            rel_path: rel,
                            kind: (*kind).to_string(),
                            reason: format!(
                                "Directory '{name}' is not listed in an ignore file and can trigger heavy indexing and watcher churn."
                            ),
                        });
                    }
                    // Do not descend into heavy build/dependency directories.
                    continue;
                }
                stack.push((ep, depth + 1));
            } else if ft.is_file() && meta.len() >= MIB {
                let max_line = sample_max_line_bytes(&ep, WORKSPACE_FILE_SAMPLE_BYTES);
                if max_line > SINGLE_LINE_HAZARD_BYTES {
                    large_single_line_files.push(LargeSingleLineFile {
                        rel_path: rel,
                        size_bytes: meta.len(),
                        max_line_bytes: max_line,
                        reason: "Contains a single line longer than 256 KiB, which can spike indexer memory and log writes.".to_string(),
                    });
                }
            }
        }
        if capped {
            break;
        }
    }

    let missing_patterns: Vec<String> = RECOMMENDED_IGNORE_PATTERNS
        .iter()
        .filter(|p| {
            let trimmed = p.trim_end_matches('/');
            !agy_patterns.contains(**p) && !agy_patterns.contains(trimmed)
        })
        .map(|p| (*p).to_string())
        .collect();

    let risk_level = if !large_single_line_files.is_empty() || unignored_dirs.len() >= 3 {
        "high"
    } else if !unignored_dirs.is_empty() || !has_vscode_watcher_exclude {
        "medium"
    } else {
        "low"
    }
    .to_string();

    let mut ignore_text = String::from("# Recommended exclusions for Antigravity Guard\n");
    for p in RECOMMENDED_IGNORE_PATTERNS {
        ignore_text.push_str(p);
        ignore_text.push('\n');
    }

    let mut watcher_map = serde_json::Map::new();
    for p in RECOMMENDED_IGNORE_PATTERNS {
        watcher_map.insert(pattern_to_vscode_glob(p), Value::Bool(true));
    }
    let recommended_vscode_settings = json!({
        "files.watcherExclude": watcher_map,
        "search.exclude": {
            "**/node_modules": true,
            "**/target": true,
            "**/.venv": true,
            "**/dist": true,
            "**/build": true
        }
    });

    WorkspaceAuditReport {
        path: canon_root.to_string_lossy().into_owned(),
        scanned_at_ms,
        exists: true,
        ignore_files,
        has_vscode_watcher_exclude,
        unignored_dirs,
        large_single_line_files,
        missing_patterns,
        risk_level,
        recommended_ignore_text: ignore_text,
        recommended_vscode_settings,
        skipped_entries,
        capped,
    }
}

/// Convert an ignore-file pattern (such as `target/` or `*.log`) to a VS Code watcher glob.
pub fn pattern_to_vscode_glob(pat: &str) -> String {
    if let Some(dir) = pat.strip_suffix('/') {
        format!("**/{dir}/**")
    } else {
        format!("**/{pat}")
    }
}

/// Compute the target file path, added patterns, and merged content for workspace exclusions.
pub fn prepare_workspace_exclusions(
    canon_root: &Path,
    target: &str,
) -> Result<(PathBuf, Vec<String>, String), String> {
    match target {
        "antigravityignore" | "geminiignore" => {
            let fname = if target == "antigravityignore" {
                ".antigravityignore"
            } else {
                ".geminiignore"
            };
            let target_file = canon_root.join(fname);
            if fs::symlink_metadata(&target_file).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err("Refusing to modify a symlinked ignore file".to_string());
            }
            let existing = fs::read_to_string(&target_file).unwrap_or_default();
            let existing_set: HashSet<String> = existing
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string)
                .collect();
            let mut added = Vec::new();
            for pat in RECOMMENDED_IGNORE_PATTERNS {
                let bare = pat.trim_end_matches('/');
                if !existing_set.contains(*pat) && !existing_set.contains(bare) {
                    added.push((*pat).to_string());
                }
            }
            let mut merged = existing;
            if !added.is_empty() {
                if !merged.is_empty() && !merged.ends_with('\n') {
                    merged.push('\n');
                }
                if !merged.is_empty() {
                    merged.push('\n');
                }
                merged.push_str("# Added by Antigravity Guard\n");
                for p in &added {
                    merged.push_str(p);
                    merged.push('\n');
                }
            }
            Ok((target_file, added, merged))
        }
        "vscode_settings" => {
            let vscode_dir = canon_root.join(".vscode");
            if fs::symlink_metadata(&vscode_dir).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err("Refusing to write inside a symlinked .vscode directory".to_string());
            }
            let target_file = vscode_dir.join("settings.json");
            if fs::symlink_metadata(&target_file).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err("Refusing to modify a symlinked settings.json".to_string());
            }
            let mut root_obj = if target_file.exists() {
                let raw = fs::read_to_string(&target_file)
                    .map_err(|_| "Could not read existing settings.json".to_string())?;
                let parsed: Value = serde_json::from_str(&raw)
                    .map_err(|_| "Existing settings.json is not valid JSON".to_string())?;
                parsed
                    .as_object()
                    .cloned()
                    .ok_or_else(|| "Existing settings.json must be a JSON object".to_string())?
            } else {
                serde_json::Map::new()
            };
            let watcher_entry = root_obj
                .entry("files.watcherExclude".to_string())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            let watcher = watcher_entry
                .as_object_mut()
                .ok_or_else(|| "files.watcherExclude must be a JSON object".to_string())?;
            let mut added = Vec::new();
            for pat in RECOMMENDED_IGNORE_PATTERNS {
                let glob = pattern_to_vscode_glob(pat);
                if !watcher.contains_key(&glob) {
                    watcher.insert(glob.clone(), Value::Bool(true));
                    added.push(glob);
                }
            }
            let mut text = serde_json::to_string_pretty(&Value::Object(root_obj))
                .map_err(|_| "Failed to serialize settings.json".to_string())?;
            text.push('\n');
            Ok((target_file, added, text))
        }
        _ => Err("target must be antigravityignore, geminiignore, or vscode_settings".to_string()),
    }
}
