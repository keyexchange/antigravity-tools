//! CLI implementation for `agy-guard` matching `contracts/CONTRACT.md` section 7.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

#![forbid(unsafe_code)]

use agy_guard_core::collector::{default_probe, CollectContext, Collector};
use agy_guard_core::config::{
    default_db_path, default_settings, expand_tilde, home_dir, is_sensitive_path, now_ms,
    validate_gemini_path,
};
use agy_guard_core::exporter::{build_export, run_doctor};
use agy_guard_core::models::{
    AgySummary, AlertsSummary, ProcessItem, SelfBudget, Settings, Snapshot,
};
use agy_guard_core::scanner::{
    audit_workspace, has_high_wal_churn, probe_task_log, scan_antigravity, summarize_report,
    ScanOptions, ScannerState,
};
use agy_guard_core::{EDITION, SCHEMA_VERSION, VERSION};
use agy_guard_server::auth::{
    format_bind_addr, format_display_url, normalize_bind_host, resolve_tokens_from_env, AuthManager,
};
use agy_guard_server::tls::load_tls_config;
use agy_guard_server::{serve_with_listener_and_tls, validate_bind_policy, AppState, ServerConfig};
use agy_guard_store::{
    apply_workspace_exclusions, remediate_paths, run_storage_benchmark, PosixProcessControl, Store,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(
    name = "agy-guard",
    version = VERSION,
    about = "Antigravity Guard — local SSD wear, memory, and daemon telemetry (Rust edition)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start the local HTTP/TLS/SSE server and background sampler.
    Serve(Box<ServeArgs>),
    /// Run a one-shot health check (exit 0 healthy, 1 watch, 2 degraded/critical).
    Check(CheckArgs),
    /// Read live NVMe SMART counters and endurance projections.
    Smart(SmartArgs),
    /// Run a read-only Antigravity forensic scan.
    Scan(ScanArgs),
    /// Probe a task log file for O_TRUNC rewrites and write amplification.
    ProbeLog(ProbeLogArgs),
    /// Audit a workspace for missing ignore patterns and giant single-line files.
    AuditWorkspace(AuditWorkspaceArgs),
    /// Check platform sensors, data roots, database integrity, and audit chain.
    Doctor(DoctorArgs),
    /// Dry-run or quarantine inactive task logs, stale daemons, or crash logs.
    Remediate(RemediateArgs),
    /// Export a diagnostic bundle (JSON, CSV, or Markdown).
    Export(ExportArgs),
    /// Inspect or maintain the local SQLite database.
    Db(DbArgs),
    /// Run the bounded temporary-directory storage write-amplification benchmark.
    BenchStorage(BenchStorageArgs),
    /// Print version, edition, and contract schema version.
    Version(VersionArgs),
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    #[arg(long, default_value_t = 8765)]
    pub port: u16,
    #[arg(long, conflicts_with = "memory")]
    pub db: Option<PathBuf>,
    #[arg(long)]
    pub memory: bool,
    #[arg(long)]
    pub web_dir: Option<PathBuf>,
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    #[arg(long)]
    pub viewer_token_file: Option<PathBuf>,
    #[arg(long)]
    pub require_token: bool,
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,
    #[arg(long)]
    pub tls_key: Option<PathBuf>,
    #[arg(long)]
    pub allow_remote: bool,
    #[arg(long)]
    pub allow_insecure_remote: bool,
    #[arg(long = "allowed-hosts", value_delimiter = ',')]
    pub allowed_hosts: Vec<String>,
    #[arg(long = "allowed-origins", value_delimiter = ',')]
    pub allowed_origins: Vec<String>,
    #[arg(long)]
    pub sample_interval: Option<u64>,
    #[arg(long)]
    pub flush_interval: Option<u64>,
    #[arg(long = "gemini-root")]
    pub gemini_root: Vec<String>,
    #[arg(long = "workspace-root")]
    pub workspace_root: Vec<String>,
    #[arg(long, env = "AGY_GUARD_RATE_LIMIT", default_value_t = 120)]
    pub rate_limit: u32,
    #[arg(long, env = "AGY_GUARD_LOGIN_RATE_LIMIT", default_value_t = 10)]
    pub login_rate_limit: u32,
    #[arg(long)]
    pub open: bool,
    #[arg(long)]
    pub no_initial_scan: bool,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    #[arg(long)]
    pub json: bool,
    #[arg(long = "gemini-root")]
    pub gemini_root: Vec<String>,
    #[arg(long)]
    pub rated_tbw: Option<u64>,
}

#[derive(Debug, Args)]
pub struct SmartArgs {
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub rated_tbw: Option<u64>,
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    #[arg(long)]
    pub json: bool,
    #[arg(long = "gemini-root")]
    pub gemini_root: Vec<String>,
    #[arg(long)]
    pub deep: bool,
}

#[derive(Debug, Args)]
pub struct ProbeLogArgs {
    pub path: PathBuf,
    #[arg(long = "gemini-root")]
    pub gemini_root: Vec<String>,
    #[arg(long, default_value_t = 3000)]
    pub duration_ms: u64,
    #[arg(long, default_value_t = 20)]
    pub interval_ms: u64,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ApplyTarget {
    #[value(name = "antigravityignore")]
    Antigravityignore,
    #[value(name = "geminiignore")]
    Geminiignore,
    #[value(name = "vscode_settings")]
    VscodeSettings,
}

impl ApplyTarget {
    fn as_str(self) -> &'static str {
        match self {
            Self::Antigravityignore => "antigravityignore",
            Self::Geminiignore => "geminiignore",
            Self::VscodeSettings => "vscode_settings",
        }
    }
}

#[derive(Debug, Args)]
pub struct AuditWorkspaceArgs {
    pub path: PathBuf,
    #[arg(long)]
    pub json: bool,
    #[arg(long, value_enum)]
    pub apply: Option<ApplyTarget>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long = "gemini-root")]
    pub gemini_root: Vec<String>,
}

#[derive(Debug, Args)]
pub struct RemediateArgs {
    #[arg(long)]
    pub kind: String,
    #[arg(long = "path", required = true)]
    pub paths: Vec<String>,
    #[arg(long)]
    pub apply: bool,
    #[arg(long)]
    pub no_compress: bool,
    #[arg(long)]
    pub db: Option<PathBuf>,
    #[arg(long = "gemini-root")]
    pub gemini_root: Vec<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    #[arg(long, default_value = "json")]
    pub format: String,
    #[arg(long)]
    pub no_redact: bool,
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long)]
    pub db: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, Subcommand)]
pub enum DbAction {
    /// Show SQLite PRAGMAs, sizes, tier row counts, and self-write budget.
    Stats,
    /// Verify the SHA-256 audit log hash chain.
    VerifyAudit,
    /// Prune expired rollups and run incremental vacuum + WAL truncate.
    Compact,
    /// Run SQLite quick_check.
    Integrity,
    /// Create or migrate the SQLite schema to the current version.
    Migrate,
}

#[derive(Debug, Args)]
pub struct DbArgs {
    #[command(subcommand)]
    pub action: DbAction,
    #[arg(long, global = true)]
    pub db: Option<PathBuf>,
    #[arg(long, global = true)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BenchStorageArgs {
    #[arg(long, default_value_t = 300)]
    pub samples: usize,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct VersionArgs {
    #[arg(long)]
    pub json: bool,
}

/// Format `SsdInfo` in plain human-readable lines for `agy-guard smart`.
pub fn format_smart_human(ssd: &agy_guard_core::models::SsdInfo) -> String {
    if ssd.available {
        let wear = ssd
            .smart
            .percentage_used
            .map_or_else(|| "Unavailable".to_string(), |v| format!("{v}%"));
        let temp = ssd
            .smart
            .temperature_c
            .map_or_else(|| "Unavailable".to_string(), |v| format!("{v:.1} C"));
        let tbw = ssd
            .endurance
            .tbw_written
            .map_or_else(|| "Unavailable".to_string(), |v| format!("{v:.3} TB"));
        format!(
            "Device: {} ({}, serial {})\nWear: {wear} | Temp: {temp} | Written: {tbw}",
            ssd.model_name, ssd.device_id, ssd.serial_masked
        )
    } else {
        format!(
            "NVMe SMART unavailable: {}",
            ssd.unavailable_reason
                .as_deref()
                .unwrap_or("No sensor available")
        )
    }
}

/// Map a health grade to `CONTRACT.md` §7 `check` exit code.
pub fn exit_code_for_grade(grade: &str) -> i32 {
    match grade {
        "healthy" => 0,
        "watch" => 1,
        _ => 2,
    }
}

fn expand_roots(roots: Vec<String>) -> Vec<String> {
    roots.into_iter().map(|r| expand_tilde(&r)).collect()
}

fn collect_with(
    col: &mut Collector,
    settings: &Settings,
    agy_summary: AgySummary,
    high_wal: bool,
    stale_pids: &HashSet<u32>,
) -> Snapshot {
    let mib = 1024.0 * 1024.0;
    let ctx = CollectContext {
        settings,
        agy_summary,
        has_high_wal_churn: high_wal,
        stale_pids,
        self_budget: SelfBudget::default(),
        alerts_summary: AlertsSummary::default(),
        write_warn_bps: 50.0 * mib,
        write_crit_bps: 200.0 * mib,
    };
    col.collect(&ctx)
}

fn collect_once(
    settings: &Settings,
    agy_summary: AgySummary,
    high_wal: bool,
    stale_pids: &HashSet<u32>,
) -> Snapshot {
    let mut col = Collector::new(default_probe());
    collect_with(&mut col, settings, agy_summary, high_wal, stale_pids)
}

fn collect_processes_first(settings: &Settings) -> (Collector, Vec<ProcessItem>) {
    let mut col = Collector::new(default_probe());
    let _ = collect_with(
        &mut col,
        settings,
        AgySummary::default(),
        false,
        &HashSet::new(),
    );
    let procs = col.latest_processes().to_vec();
    (col, procs)
}

fn default_web_dir() -> Option<PathBuf> {
    let mut candidates = vec![PathBuf::from("dist"), PathBuf::from("rust/dist")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            candidates.push(exe_dir.join("dist"));
            candidates.push(exe_dir.join("../../dist"));
        }
    }
    candidates
        .into_iter()
        .find(|p| p.join("index.html").is_file())
}

fn open_browser<W: Write>(url: &str, stderr: &mut W) {
    let candidates: &[&str] = if cfg!(target_os = "macos") {
        &["/usr/bin/open"]
    } else {
        &["/usr/bin/xdg-open", "xdg-open"]
    };
    let mut last_err = None;
    for opener in candidates {
        match std::process::Command::new(opener)
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(_) => return,
            Err(e) => last_err = Some(e),
        }
    }
    if let Some(e) = last_err {
        let _ = writeln!(stderr, "Warning: could not open browser for {url}: {e}");
    }
}

fn write_json<W: Write, T: serde::Serialize>(out: &mut W, val: &T) {
    if let Ok(s) = serde_json::to_string_pretty(val) {
        let _ = writeln!(out, "{s}");
    }
}

async fn default_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

/// Entrypoint invoked by `src/main.rs`.
pub fn run_env() -> i32 {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .try_init();
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    run_cli(std::env::args_os(), &mut stdout, &mut stderr, None)
}

/// Parse and execute CLI arguments with injectable stdout/stderr and optional shutdown future.
pub fn run_cli<I, S, W1, W2>(
    args: I,
    stdout: &mut W1,
    stderr: &mut W2,
    shutdown: Option<Pin<Box<dyn Future<Output = ()> + Send + 'static>>>,
) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<OsString> + Clone,
    W1: Write,
    W2: Write,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = e.exit_code();
            if code == 0 {
                let _ = write!(stdout, "{e}");
            } else {
                let _ = write!(stderr, "{e}");
            }
            return code;
        }
    };

    match cli.command {
        Commands::Version(a) => {
            if a.json {
                write_json(
                    stdout,
                    &json!({
                        "name": "agy-guard",
                        "edition": EDITION,
                        "version": VERSION,
                        "schema_version": SCHEMA_VERSION,
                    }),
                );
            } else {
                let _ = writeln!(
                    stdout,
                    "agy-guard {VERSION} (edition: {EDITION}, schema: {SCHEMA_VERSION})"
                );
            }
            0
        }
        Commands::Check(a) => {
            let mut settings = default_settings();
            if !a.gemini_root.is_empty() {
                settings.gemini_roots = expand_roots(a.gemini_root);
            }
            if let Some(tbw) = a.rated_tbw {
                settings.rated_tbw = tbw;
            }
            let (mut col, procs) = collect_processes_first(&settings);
            let mut sc = ScannerState::default();
            let report = scan_antigravity(
                &ScanOptions {
                    roots: &settings.gemini_roots,
                    include_deep_sizes: false,
                    quota_cache_path: settings.quota_cache_path.as_deref(),
                    processes: &procs,
                    version_paths: None,
                    now_ms: now_ms(),
                },
                &mut sc,
                &agy_guard_sys::pid_alive,
            );
            let stale: HashSet<u32> = report
                .daemons
                .iter()
                .filter(|d| {
                    d.alive && (d.status == "stale_binary" || d.status == "vulnerable_live")
                })
                .map(|d| d.pid)
                .collect();
            let snap = collect_with(
                &mut col,
                &settings,
                summarize_report(&report, false),
                has_high_wal_churn(&report),
                &stale,
            );
            let code = exit_code_for_grade(&snap.health.grade);
            if a.json {
                write_json(
                    stdout,
                    &json!({
                        "edition": EDITION,
                        "version": VERSION,
                        "health": snap.health,
                        "ssd_available": snap.ssd.available,
                        "ssd_unavailable_reason": snap.ssd.unavailable_reason,
                        "cpu_total_pct": snap.cpu.total_pct,
                        "memory_used_pct": snap.memory.used_pct,
                        "swap_used_bytes": snap.memory.swap_used_bytes,
                        "agy_summary": snap.agy_summary,
                    }),
                );
            } else {
                let _ = writeln!(
                    stdout,
                    "Health: {}/100 ({})",
                    snap.health.score, snap.health.grade
                );
                for f in &snap.health.factors {
                    let _ = writeln!(
                        stdout,
                        "  [{}] -{} {}: {}",
                        f.severity, f.penalty, f.label, f.detail
                    );
                }
            }
            code
        }
        Commands::Smart(a) => {
            let mut settings = default_settings();
            if let Some(tbw) = a.rated_tbw {
                settings.rated_tbw = tbw;
            }
            let snap = collect_once(&settings, AgySummary::default(), false, &HashSet::new());
            if a.json {
                write_json(stdout, &snap.ssd);
            } else {
                let _ = writeln!(stdout, "{}", format_smart_human(&snap.ssd));
            }
            0
        }
        Commands::Scan(a) => {
            let mut settings = default_settings();
            if !a.gemini_root.is_empty() {
                settings.gemini_roots = expand_roots(a.gemini_root);
            }
            let (_col, procs) = collect_processes_first(&settings);
            let mut sc = ScannerState::default();
            let report = scan_antigravity(
                &ScanOptions {
                    roots: &settings.gemini_roots,
                    include_deep_sizes: a.deep,
                    quota_cache_path: settings.quota_cache_path.as_deref(),
                    processes: &procs,
                    version_paths: None,
                    now_ms: now_ms(),
                },
                &mut sc,
                &agy_guard_sys::pid_alive,
            );
            if a.json {
                write_json(stdout, &report);
            } else {
                let _ = writeln!(
                    stdout,
                    "Scan {} ({} ms): {} profile(s), {} daemon(s), {} task log(s), {} SQLite DB(s)",
                    report.scan_id,
                    report.duration_ms,
                    report.profiles.len(),
                    report.daemons.len(),
                    report.task_logs.total_count,
                    report.sqlite_audit.total_count
                );
            }
            0
        }
        Commands::ProbeLog(a) => {
            let roots = if a.gemini_root.is_empty() {
                default_settings().gemini_roots
            } else {
                expand_roots(a.gemini_root)
            };
            let expanded = PathBuf::from(expand_tilde(&a.path.to_string_lossy()));
            let canon = match validate_gemini_path(&expanded, &roots) {
                Ok(p) => p,
                Err(msg) => {
                    let _ = writeln!(stderr, "Error: {msg}");
                    return 2;
                }
            };
            match probe_task_log(&canon, a.duration_ms, a.interval_ms, None) {
                Ok(rep) => {
                    if a.json {
                        write_json(stdout, &rep);
                    } else {
                        let _ = writeln!(stdout, "Verdict: {} — {}", rep.verdict, rep.summary);
                    }
                    0
                }
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    2
                }
            }
        }
        Commands::AuditWorkspace(a) => {
            let expanded = PathBuf::from(expand_tilde(&a.path.to_string_lossy()));
            let canon = match fs::canonicalize(&expanded) {
                Ok(p) if p.is_dir() => p,
                _ => {
                    let _ = writeln!(
                        stderr,
                        "Error: workspace path must be an existing directory."
                    );
                    return 2;
                }
            };
            let home = home_dir();
            if is_sensitive_path(&canon, home.as_deref()) {
                let _ = writeln!(
                    stderr,
                    "Error: refusing to audit a sensitive credential directory."
                );
                return 2;
            }
            let audit = audit_workspace(&canon);
            let apply_res = if let Some(target) = a.apply {
                let db_path = a.db.unwrap_or_else(default_db_path);
                let mut initial = default_settings();
                if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    initial.quarantine_dir =
                        parent.join("quarantine").to_string_lossy().into_owned();
                }
                let mut store = match Store::open_file(&db_path, Some(initial)) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(stderr, "Error opening database: {e}");
                        return 1;
                    }
                };
                match apply_workspace_exclusions(
                    &mut store,
                    &canon,
                    target.as_str(),
                    false,
                    "cli",
                    now_ms(),
                ) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        return 1;
                    }
                }
            } else {
                None
            };
            if a.json {
                if let Some(ar) = apply_res {
                    write_json(stdout, &json!({ "audit": audit, "applied": ar }));
                } else {
                    write_json(stdout, &audit);
                }
            } else {
                let _ = writeln!(
                    stdout,
                    "Workspace risk: {} ({} unignored dir(s), {} large single-line file(s))",
                    audit.risk_level,
                    audit.unignored_dirs.len(),
                    audit.large_single_line_files.len()
                );
                if let Some(ar) = apply_res {
                    let _ = writeln!(stdout, "{}", ar.message);
                }
            }
            0
        }
        Commands::Doctor(a) => {
            let mut settings = default_settings();
            if !a.gemini_root.is_empty() {
                settings.gemini_roots = expand_roots(a.gemini_root);
            }
            let db_path = a.db.unwrap_or_else(default_db_path);
            let snap = collect_once(&settings, AgySummary::default(), false, &HashSet::new());
            let (db_integrity, audit_verify) = if db_path.is_file() {
                match Store::open_readonly(&db_path) {
                    Ok(st) => (
                        Some(st.integrity_check().map_err(|e| e.to_string())),
                        st.verify_audit_chain().ok(),
                    ),
                    Err(e) => (Some(Err(e.to_string())), None),
                }
            } else {
                (None, None)
            };
            let rep = run_doctor(
                &snap,
                &settings.gemini_roots,
                Some(&db_path),
                db_integrity,
                audit_verify.as_ref(),
            );
            if a.json {
                write_json(stdout, &rep);
            } else {
                for c in &rep.checks {
                    let _ = writeln!(stdout, "[{}] {}: {}", c.status, c.label, c.detail);
                }
            }
            if rep.ok {
                0
            } else {
                1
            }
        }
        Commands::Remediate(a) => {
            let mut settings = default_settings();
            if !a.gemini_root.is_empty() {
                settings.gemini_roots = expand_roots(a.gemini_root);
            }
            let mut store = if !a.apply && a.db.is_none() {
                match Store::open_memory(Some(settings)) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(stderr, "Error opening in-memory store: {e}");
                        return 1;
                    }
                }
            } else {
                let db_path = a.db.unwrap_or_else(default_db_path);
                if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    settings.quarantine_dir =
                        parent.join("quarantine").to_string_lossy().into_owned();
                }
                match Store::open_file(&db_path, Some(settings.clone())) {
                    Ok(mut s) => {
                        s.set_runtime_settings(settings);
                        s
                    }
                    Err(e) => {
                        let _ = writeln!(stderr, "Error opening database: {e}");
                        return 1;
                    }
                }
            };
            let paths = expand_roots(a.paths);
            let ctrl = PosixProcessControl;
            match remediate_paths(
                &mut store,
                &ctrl,
                &a.kind,
                &paths,
                !a.no_compress,
                !a.apply,
                Some("cli remediate"),
                "cli",
                now_ms(),
            ) {
                Ok(resp) => {
                    let any_bad = resp
                        .results
                        .iter()
                        .any(|r| r.outcome == "denied" || r.outcome == "failed");
                    if a.json {
                        write_json(stdout, &resp);
                    } else {
                        for r in &resp.results {
                            let _ = writeln!(stdout, "[{}] {}: {}", r.outcome, r.path, r.message);
                        }
                    }
                    if any_bad {
                        1
                    } else {
                        0
                    }
                }
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    2
                }
            }
        }
        Commands::Export(a) => {
            let settings = default_settings();
            let snap = collect_once(&settings, AgySummary::default(), false, &HashSet::new());
            let db_path = a.db.unwrap_or_else(default_db_path);
            let (alerts, storage, audit_verify) = if db_path.is_file() {
                match Store::open_readonly(&db_path) {
                    Ok(st) => (
                        st.list_alerts(None, None, None, 200)
                            .map(|r| r.alerts)
                            .unwrap_or_default(),
                        st.storage_stats(now_ms()).ok(),
                        st.verify_audit_chain().ok(),
                    ),
                    Err(_) => (Vec::new(), None, None),
                }
            } else {
                (Vec::new(), None, None)
            };
            let bundle = match build_export(
                &a.format,
                !a.no_redact,
                &snap,
                None,
                &alerts,
                storage.as_ref(),
                audit_verify.as_ref(),
            ) {
                Ok(b) => b,
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    return 2;
                }
            };
            if let Some(out_path) = a.out {
                if let Err(e) = fs::write(&out_path, bundle.body.as_bytes()) {
                    let _ = writeln!(stderr, "Error writing export: {e}");
                    return 1;
                }
                let _ = writeln!(
                    stdout,
                    "Wrote {} (sha256: {})",
                    out_path.display(),
                    bundle.sha256_hex
                );
            } else {
                let _ = write!(stdout, "{}", bundle.body);
            }
            0
        }
        Commands::Db(a) => run_db_cmd(a, stdout, stderr),
        Commands::BenchStorage(a) => match run_storage_benchmark(a.samples) {
            Ok(rep) => {
                if a.json {
                    write_json(stdout, &rep);
                } else {
                    let _ = writeln!(
                        stdout,
                        "Storage benchmark ({} samples, batch {}):",
                        rep.sample_count, rep.flush_batch_size
                    );
                    for m in &rep.modes {
                        let _ = writeln!(
                            stdout,
                            "  {:<28} {:>10} B written ({:.1}x vs coalesced, {} tx, {:.1} ms)",
                            m.mode,
                            m.bytes_written_est,
                            m.amp_vs_coalesced,
                            m.transactions,
                            m.elapsed_ms
                        );
                    }
                }
                0
            }
            Err(e) => {
                let _ = writeln!(stderr, "Error: {e}");
                2
            }
        },
        Commands::Serve(a) => run_serve_cmd(*a, stdout, stderr, shutdown),
    }
}

fn run_db_cmd<W1: Write, W2: Write>(a: DbArgs, stdout: &mut W1, stderr: &mut W2) -> i32 {
    let path = a.db.unwrap_or_else(default_db_path);
    let now = now_ms();
    match a.action {
        DbAction::Migrate => match Store::open_file(&path, None) {
            Ok(st) => {
                let ver = st.storage_stats(now).map_or(1, |s| s.schema_version);
                if a.json {
                    write_json(
                        stdout,
                        &json!({"ok": true, "db_path": path, "schema_version": ver}),
                    );
                } else {
                    let _ = writeln!(
                        stdout,
                        "Database ready at {} (schema v{ver}).",
                        path.display()
                    );
                }
                0
            }
            Err(e) => {
                let _ = writeln!(stderr, "Error: {e}");
                1
            }
        },
        DbAction::Stats => {
            let st = match open_existing_ro(&path, stderr) {
                Ok(s) => s,
                Err(code) => return code,
            };
            match st.storage_stats(now) {
                Ok(stats) => {
                    if a.json {
                        write_json(stdout, &stats);
                    } else {
                        let _ = writeln!(
                            stdout,
                            "SQLite {} (schema v{}, page_size {}, journal {}) — db {} B, wal {} B",
                            stats.sqlite_version,
                            stats.schema_version,
                            stats.pragmas.page_size,
                            stats.pragmas.journal_mode,
                            stats.sizes.db_bytes,
                            stats.sizes.wal_bytes
                        );
                    }
                    0
                }
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    1
                }
            }
        }
        DbAction::VerifyAudit => {
            let st = match open_existing_ro(&path, stderr) {
                Ok(s) => s,
                Err(code) => return code,
            };
            match st.verify_audit_chain() {
                Ok(v) => {
                    let ok = v.valid;
                    if a.json {
                        write_json(stdout, &v);
                    } else {
                        let _ = writeln!(
                            stdout,
                            "Audit chain valid={} checked={} head={}",
                            v.valid, v.checked_entries, v.head_hash
                        );
                    }
                    if ok {
                        0
                    } else {
                        1
                    }
                }
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    1
                }
            }
        }
        DbAction::Integrity => {
            let st = match open_existing_ro(&path, stderr) {
                Ok(s) => s,
                Err(code) => return code,
            };
            match st.integrity_check() {
                Ok(msg) => {
                    let ok = msg == "ok";
                    if a.json {
                        write_json(stdout, &json!({"ok": ok, "quick_check": msg}));
                    } else {
                        let _ = writeln!(stdout, "quick_check: {msg}");
                    }
                    if ok {
                        0
                    } else {
                        1
                    }
                }
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    1
                }
            }
        }
        DbAction::Compact => {
            if !path.is_file() {
                let _ = writeln!(
                    stderr,
                    "Error: database file does not exist: {}",
                    path.display()
                );
                return 2;
            }
            match Store::open_file(&path, None) {
                Ok(mut st) => match st.compact(now) {
                    Ok(detail) => {
                        if a.json {
                            write_json(stdout, &json!({"ok": true, "detail": detail}));
                        } else {
                            let _ = writeln!(stdout, "Compacted {}: {detail}", path.display());
                        }
                        0
                    }
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        1
                    }
                },
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    1
                }
            }
        }
    }
}

fn open_existing_ro<W: Write>(path: &Path, stderr: &mut W) -> Result<Store, i32> {
    if !path.is_file() {
        let _ = writeln!(
            stderr,
            "Error: database file does not exist: {}",
            path.display()
        );
        return Err(2);
    }
    Store::open_readonly(path).map_err(|e| {
        let _ = writeln!(stderr, "Error opening database: {e}");
        1
    })
}

fn run_serve_cmd<W1: Write, W2: Write>(
    a: ServeArgs,
    _stdout: &mut W1,
    stderr: &mut W2,
    shutdown: Option<Pin<Box<dyn Future<Output = ()> + Send + 'static>>>,
) -> i32 {
    let bind_host = normalize_bind_host(&a.host);
    if let Err(msg) = validate_bind_policy(
        &bind_host,
        a.allow_remote,
        a.tls_cert.as_ref(),
        a.tls_key.as_ref(),
        a.allow_insecure_remote,
    ) {
        let _ = writeln!(stderr, "Error: {msg}");
        return 2;
    }

    let tokens = match resolve_tokens_from_env(
        a.token_file.as_deref(),
        a.viewer_token_file.as_deref(),
        a.require_token,
    ) {
        Ok(t) => t,
        Err(msg) => {
            let _ = writeln!(stderr, "Error: {msg}");
            return 2;
        }
    };
    for w in &tokens.warnings {
        let _ = writeln!(stderr, "Warning: {w}");
    }
    if tokens.ephemeral {
        let _ = writeln!(
            stderr,
            "Ephemeral admin token (printed once, instance-isolated): {}",
            tokens.admin_token
        );
    }

    let mut store = if a.memory {
        match Store::open_memory(None) {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(stderr, "Error: {e}");
                return 1;
            }
        }
    } else {
        let db_path = a.db.unwrap_or_else(default_db_path);
        let mut initial = default_settings();
        if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            initial.quarantine_dir = parent.join("quarantine").to_string_lossy().into_owned();
        }
        match Store::open_file(&db_path, Some(initial)) {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(stderr, "Error: {e}");
                return 1;
            }
        }
    };

    let mut settings = store.settings().clone();
    if let Some(si) = a.sample_interval {
        if !(1..=60).contains(&si) {
            let _ = writeln!(stderr, "Error: --sample-interval must be between 1 and 60.");
            return 2;
        }
        settings.sample_interval_sec = si;
    }
    if let Some(fi) = a.flush_interval {
        if !(10..=86_400).contains(&fi) {
            let _ = writeln!(
                stderr,
                "Error: --flush-interval must be between 10 and 86400."
            );
            return 2;
        }
        settings.flush_interval_sec = fi;
    }
    if !a.gemini_root.is_empty() {
        settings.gemini_roots = expand_roots(a.gemini_root);
    }
    if !a.workspace_root.is_empty() {
        settings.workspace_roots = expand_roots(a.workspace_root);
    }
    store.set_runtime_settings(settings);

    let cfg = ServerConfig {
        host: bind_host.clone(),
        port: a.port,
        web_dir: a.web_dir.or_else(default_web_dir),
        allowed_hosts: a.allowed_hosts,
        allowed_origins: a.allowed_origins,
        tls_cert: a.tls_cert,
        tls_key: a.tls_key,
        api_rate_per_min: a.rate_limit,
        api_rate_burst: (a.rate_limit / 2).max(1),
        login_rate_per_min: a.login_rate_limit,
        login_rate_burst: (a.login_rate_limit / 2).max(1),
        initial_scan: !a.no_initial_scan,
        ..ServerConfig::default()
    };
    let tls_enabled = cfg.tls_enabled();
    let tls_cfg = if let (Some(ref cert), Some(ref key)) = (&cfg.tls_cert, &cfg.tls_key) {
        match load_tls_config(cert, key) {
            Ok(c) => Some(c),
            Err(e) => {
                let _ = writeln!(stderr, "Error: {e}");
                return 1;
            }
        }
    } else {
        None
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(stderr, "Error starting runtime: {e}");
            return 1;
        }
    };

    let bind_addr = format_bind_addr(&bind_host, cfg.port);
    let (listener, bound_port) = match rt.block_on(async {
        let l = tokio::net::TcpListener::bind(&bind_addr)
            .await
            .map_err(|e| format!("Failed to bind {bind_addr}: {e}"))?;
        let port = l
            .local_addr()
            .map_err(|e| format!("Failed to inspect bound address: {e}"))?
            .port();
        Ok::<_, String>((l, port))
    }) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(stderr, "Error: {e}");
            return 1;
        }
    };

    let url = format_display_url(&bind_host, bound_port, tls_enabled);
    let _ = writeln!(
        stderr,
        "Antigravity Guard {VERSION} ({EDITION}) listening on {url}"
    );

    let auth = AuthManager::new(tokens.admin_token, tokens.viewer_token, tls_enabled);
    let collector = Collector::new(default_probe());
    let state = AppState::new(cfg, auth, store, collector, Arc::new(PosixProcessControl));

    if a.open {
        open_browser(&url, stderr);
    }

    let sig: Pin<Box<dyn Future<Output = ()> + Send + 'static>> =
        shutdown.unwrap_or_else(|| Box::pin(default_shutdown_signal()));
    match rt.block_on(serve_with_listener_and_tls(state, listener, tls_cfg, sig)) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(stderr, "Error: {e}");
            1
        }
    }
}
