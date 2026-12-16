//! Configuration defaults, policy rules, redaction, canonical audit hashing,
//! semantic version comparison, and strict path-containment helpers.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use crate::models::{AdvisoryCatalog, PolicyRule, Settings, SettingsPatch};
use crate::ADVISORIES_JSON;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Genesis `prev_hash` for `audit_log` sequence 1 (64 ASCII `'0'` characters).
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Default daily self-write budget (5 MiB).
pub const DEFAULT_DAILY_WRITE_BUDGET_BYTES: u64 = 5 * 1024 * 1024;

/// Default RAM ring buffer capacity (1,800 samples = 1 hour at 2s cadence).
pub const DEFAULT_RING_CAPACITY: usize = 1800;

/// Default nominal TBW reference (512 GB TLC).
pub const DEFAULT_RATED_TBW: u64 = 300;

/// Fixed version for Antigravity Desktop and language server (`AGY-ADV-2026-001`).
pub const FIXED_LS_VERSION: &str = "2.40.1";

/// Fixed version for standalone Antigravity IDE (`ide` release track, bundling `agy` ext >= 1.14.0).
pub const FIXED_IDE_VERSION: &str = "2.10.0";

/// Fixed version for Antigravity CLI (`AGY-ADV-2026-001`).
pub const FIXED_CLI_VERSION: &str = "1.5.31";

/// Hardcoded protected process names (case-insensitive) from `CONTRACT.md` section 8.
pub const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "kernel_task",
    "launchd",
    "windowserver",
    "loginwindow",
    "opendirectoryd",
    "securityd",
    "systemd",
    "systemd-journald",
    "sshd",
    "init",
    "kthreadd",
    "dock",
    "finder",
    "systemuiserver",
    "santad",
];

/// Valid global guard modes.
pub const VALID_GUARD_MODES: &[&str] = &["observe", "dry_run", "protect"];

/// Valid per-policy action modes.
pub const VALID_ACTION_MODES: &[&str] = &["observe", "notify", "renice", "pause", "graceful_stop"];

/// Valid manual process actions.
pub const VALID_PROCESS_ACTIONS: &[&str] = &["renice", "pause", "resume", "term", "kill"];

/// Sensitive relative paths (under `$HOME` or anywhere as directory segments)
/// blocked from workspace auditing and exclusion writes.
pub const SENSITIVE_HOME_SUBDIRS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".config/gcloud",
    ".config/gh",
    ".netrc",
    ".password-store",
    "Library/Keychains",
    "Library/Cookies",
];

/// Recommended ignore patterns for `.antigravityignore` / `.geminiignore`.
pub const RECOMMENDED_IGNORE_PATTERNS: &[&str] = &[
    "node_modules/",
    "target/",
    ".venv/",
    "venv/",
    "__pycache__/",
    "dist/",
    "build/",
    ".next/",
    ".nuxt/",
    ".turbo/",
    ".gradle/",
    ".pytest_cache/",
    ".mypy_cache/",
    ".ruff_cache/",
    "coverage/",
    "htmlcov/",
    "vendor/",
    "*.min.js",
    "*.map",
    "*.log",
    "*.db-wal",
    "*.db-shm",
    "*.profraw",
    "*.profdata",
];

/// Known heavy build/dependency directories flagged during workspace audits.
pub const HEAVY_BUILD_DIRS: &[(&str, &str)] = &[
    ("node_modules", "dependency_dir"),
    ("target", "build_output"),
    (".venv", "virtualenv"),
    ("venv", "virtualenv"),
    ("__pycache__", "cache_dir"),
    ("dist", "build_output"),
    ("build", "build_output"),
    (".next", "build_output"),
    (".nuxt", "build_output"),
    (".turbo", "cache_dir"),
    (".gradle", "cache_dir"),
    (".pytest_cache", "cache_dir"),
    (".mypy_cache", "cache_dir"),
    (".ruff_cache", "cache_dir"),
    ("coverage", "build_output"),
    ("htmlcov", "build_output"),
    ("vendor", "dependency_dir"),
    ("Pods", "dependency_dir"),
    ("DerivedData", "build_output"),
];

/// Static descriptor for the 14 default guardrail policy rules (`CONTRACT.md` section 4).
pub struct DefaultPolicySpec {
    pub rule_id: &'static str,
    pub label: &'static str,
    pub category: &'static str,
    pub unit: &'static str,
    pub warn: f64,
    pub crit: f64,
    pub action_mode: &'static str,
    pub cooldown_sec: u64,
    pub sustain_sec: u64,
}

pub const DEFAULT_POLICIES: &[DefaultPolicySpec] = &[
    DefaultPolicySpec {
        rule_id: "ssd_write_rate_mibs",
        label: "SSD write rate",
        category: "ssd",
        unit: "MiB/s",
        warn: 50.0,
        crit: 200.0,
        action_mode: "notify",
        cooldown_sec: 300,
        sustain_sec: 10,
    },
    DefaultPolicySpec {
        rule_id: "ssd_daily_write_gib",
        label: "Daily SSD writes",
        category: "ssd",
        unit: "GiB/day",
        warn: 100.0,
        crit: 500.0,
        action_mode: "notify",
        cooldown_sec: 3600,
        sustain_sec: 0,
    },
    DefaultPolicySpec {
        rule_id: "ssd_wear_pct",
        label: "NVMe wear used",
        category: "ssd",
        unit: "%",
        warn: 20.0,
        crit: 80.0,
        action_mode: "notify",
        cooldown_sec: 86400,
        sustain_sec: 0,
    },
    DefaultPolicySpec {
        rule_id: "ssd_temp_c",
        label: "NVMe temperature",
        category: "thermal",
        unit: "C",
        warn: 55.0,
        crit: 70.0,
        action_mode: "notify",
        cooldown_sec: 300,
        sustain_sec: 15,
    },
    DefaultPolicySpec {
        rule_id: "disk_free_pct",
        label: "Minimum free disk space",
        category: "ssd",
        unit: "%",
        warn: 20.0,
        crit: 10.0,
        action_mode: "notify",
        cooldown_sec: 3600,
        sustain_sec: 0,
    },
    DefaultPolicySpec {
        rule_id: "mem_swap_ratio_pct",
        label: "Combined RAM + swap of RAM",
        category: "memory",
        unit: "%",
        warn: 125.0,
        crit: 200.0,
        action_mode: "notify",
        cooldown_sec: 300,
        sustain_sec: 15,
    },
    DefaultPolicySpec {
        rule_id: "swap_used_gib",
        label: "Swap space used",
        category: "memory",
        unit: "GiB",
        warn: 4.0,
        crit: 16.0,
        action_mode: "notify",
        cooldown_sec: 600,
        sustain_sec: 15,
    },
    DefaultPolicySpec {
        rule_id: "swapout_rate_mibs",
        label: "Swap-out write rate",
        category: "memory",
        unit: "MiB/s",
        warn: 10.0,
        crit: 50.0,
        action_mode: "notify",
        cooldown_sec: 300,
        sustain_sec: 10,
    },
    DefaultPolicySpec {
        rule_id: "proc_footprint_gib",
        label: "Single process memory footprint",
        category: "process",
        unit: "GiB",
        warn: 8.0,
        crit: 24.0,
        action_mode: "notify",
        cooldown_sec: 300,
        sustain_sec: 30,
    },
    DefaultPolicySpec {
        rule_id: "proc_write_rate_mibs",
        label: "Single process write rate",
        category: "process",
        unit: "MiB/s",
        warn: 25.0,
        crit: 100.0,
        action_mode: "notify",
        cooldown_sec: 300,
        sustain_sec: 10,
    },
    DefaultPolicySpec {
        rule_id: "cpu_total_pct",
        label: "Total CPU utilization",
        category: "cpu",
        unit: "%",
        warn: 75.0,
        crit: 90.0,
        action_mode: "notify",
        cooldown_sec: 300,
        sustain_sec: 30,
    },
    DefaultPolicySpec {
        rule_id: "task_log_size_mib",
        label: "Background task log size",
        category: "antigravity",
        unit: "MiB",
        warn: 5.0,
        crit: 50.0,
        action_mode: "notify",
        cooldown_sec: 1800,
        sustain_sec: 0,
    },
    DefaultPolicySpec {
        rule_id: "wal_ratio",
        label: "SQLite WAL-to-DB ratio",
        category: "antigravity",
        unit: "x",
        warn: 10.0,
        crit: 100.0,
        action_mode: "notify",
        cooldown_sec: 600,
        sustain_sec: 0,
    },
    DefaultPolicySpec {
        rule_id: "fd_used_pct",
        label: "System open file descriptors",
        category: "system",
        unit: "%",
        warn: 75.0,
        crit: 90.0,
        action_mode: "notify",
        cooldown_sec: 600,
        sustain_sec: 10,
    },
];

/// Materialize the 14 default policy rules with `updated_at_ms`.
pub fn default_policy_rules(now: i64) -> Vec<PolicyRule> {
    DEFAULT_POLICIES
        .iter()
        .map(|s| PolicyRule {
            rule_id: s.rule_id.to_string(),
            label: s.label.to_string(),
            category: s.category.to_string(),
            enabled: true,
            warn_threshold: s.warn,
            crit_threshold: s.crit,
            unit: s.unit.to_string(),
            action_mode: s.action_mode.to_string(),
            cooldown_sec: s.cooldown_sec,
            sustain_sec: s.sustain_sec,
            updated_at_ms: now,
        })
        .collect()
}

/// Parse the embedded `advisories.json` catalog.
pub fn load_advisories() -> AdvisoryCatalog {
    serde_json::from_str(ADVISORIES_JSON).expect("embedded advisories.json must be valid")
}

/// Current Unix epoch timestamp in milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Convert a `SystemTime` to Unix epoch milliseconds.
pub fn system_time_to_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Format Unix epoch milliseconds as `YYYY-MM-DD` in UTC (Howard Hinnant's algorithm).
pub fn day_utc_from_ms(ts_ms: i64) -> String {
    let secs = ts_ms.div_euclid(1000);
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Resolve the user's home directory from `HOME`, if set and non-empty.
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Default Antigravity/Gemini data roots (`~/.gemini`).
pub fn default_gemini_roots() -> Vec<String> {
    match home_dir() {
        Some(h) => vec![h.join(".gemini").to_string_lossy().into_owned()],
        None => Vec::new(),
    }
}

/// Default allowed workspace roots (`[$HOME]`).
pub fn default_workspace_roots() -> Vec<String> {
    match home_dir() {
        Some(h) => vec![h.to_string_lossy().into_owned()],
        None => Vec::new(),
    }
}

/// Expand a leading `~` or `~/` using `home` (or `home_dir()`).
pub fn expand_tilde_with(raw: &str, home: Option<&Path>) -> String {
    let trimmed = raw.trim();
    if let Some(h) = home {
        if trimmed == "~" {
            return h.to_string_lossy().into_owned();
        }
        if let Some(rest) = trimmed.strip_prefix("~/") {
            return h.join(rest).to_string_lossy().into_owned();
        }
    }
    trimmed.to_string()
}

/// Expand a leading `~` or `~/` using the current `HOME` directory.
pub fn expand_tilde(raw: &str) -> String {
    let home = home_dir();
    expand_tilde_with(raw, home.as_deref())
}

/// Canonicalize `path` if it exists; otherwise canonicalize its deepest
/// existing ancestor and lexically normalize the remaining components.
pub fn resolve_path_for_check(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    if let Ok(canon) = std::fs::canonicalize(&abs) {
        return canon;
    }
    let mut cur = abs.as_path();
    let mut tail: Vec<Component<'_>> = Vec::new();
    let mut base = loop {
        if let Ok(canon) = std::fs::canonicalize(cur) {
            break canon;
        }
        let mut comps = cur.components();
        let Some(last) = comps.next_back() else {
            break PathBuf::new();
        };
        if matches!(last, Component::RootDir | Component::Prefix(_)) {
            break PathBuf::from(last.as_os_str());
        }
        tail.push(last);
        cur = comps.as_path();
    };
    for comp in tail.into_iter().rev() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                base.pop();
            }
            Component::Normal(seg) => base.push(seg),
            Component::RootDir | Component::Prefix(_) => base.push(comp.as_os_str()),
        }
    }
    if base.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        base
    }
}

fn validate_configured_path(raw: &str, field: &str, home: Option<&Path>) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.len() > 4096 {
        return Err(format!("{field} contains an invalid path"));
    }
    let expanded = expand_tilde_with(trimmed, home);
    let expanded_path = Path::new(&expanded);
    let resolved = resolve_path_for_check(expanded_path);
    if expanded_path == Path::new("/") || resolved == Path::new("/") {
        return Err(format!("{field} must not be the filesystem root"));
    }
    if is_sensitive_path(expanded_path, home) || is_sensitive_path(&resolved, home) {
        return Err(format!("{field} must not reference a sensitive directory"));
    }
    Ok(resolved.to_string_lossy().into_owned())
}

/// Deterministic helper for `default_data_dir`.
pub fn default_data_dir_with(
    xdg: Option<&str>,
    home: Option<&Path>,
    uid: u32,
    is_macos: bool,
) -> PathBuf {
    if let Some(x) = xdg.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(expand_tilde_with(x, home)).join("agy-guard");
    }
    if let Some(h) = home {
        if is_macos {
            return h
                .join("Library")
                .join("Application Support")
                .join("agy-guard");
        }
        return h.join(".local").join("share").join("agy-guard");
    }
    std::env::temp_dir().join(format!("agy-guard-{uid}"))
}

/// Default data directory for `agy-guard` persistence and quarantine.
pub fn default_data_dir() -> PathBuf {
    let xdg = std::env::var("XDG_DATA_HOME").ok();
    let home = home_dir();
    default_data_dir_with(
        xdg.as_deref(),
        home.as_deref(),
        agy_guard_sys::current_uid(),
        cfg!(target_os = "macos"),
    )
}

/// Default SQLite database path.
pub fn default_db_path() -> PathBuf {
    default_data_dir().join("agy-guard.db")
}

/// Default quarantine directory path.
pub fn default_quarantine_dir() -> PathBuf {
    default_data_dir().join("quarantine")
}

/// Construct default runtime settings.
pub fn default_settings() -> Settings {
    let home = home_dir();
    let quota_cache_path = std::env::var("AGY_GUARD_QUOTA_CACHE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .and_then(|v| validate_configured_path(&v, "quota_cache_path", home.as_deref()).ok());
    Settings {
        rated_tbw: DEFAULT_RATED_TBW,
        sample_interval_sec: 2,
        flush_interval_sec: 300,
        daily_write_budget_bytes: DEFAULT_DAILY_WRITE_BUDGET_BYTES,
        guard_mode: "observe".to_string(),
        meeting_guard: false,
        gemini_roots: default_gemini_roots(),
        workspace_roots: default_workspace_roots(),
        quota_cache_path,
        protected_names: Vec::new(),
        retention_1m_days: 7,
        retention_1h_days: 365,
        retention_1d_days: 3650,
        quarantine_dir: default_quarantine_dir().to_string_lossy().into_owned(),
    }
}

/// Validate and apply a `SettingsPatch` onto `current`, returning the updated copy.
pub fn apply_settings_patch(current: &Settings, patch: &SettingsPatch) -> Result<Settings, String> {
    let mut next = current.clone();
    if let Some(tbw) = patch.rated_tbw {
        if !(10..=100_000).contains(&tbw) {
            return Err("rated_tbw must be between 10 and 100000".to_string());
        }
        next.rated_tbw = tbw;
    }
    if let Some(si) = patch.sample_interval_sec {
        if !(1..=60).contains(&si) {
            return Err("sample_interval_sec must be between 1 and 60".to_string());
        }
        next.sample_interval_sec = si;
    }
    if let Some(fi) = patch.flush_interval_sec {
        if !(10..=86_400).contains(&fi) {
            return Err("flush_interval_sec must be between 10 and 86400".to_string());
        }
        next.flush_interval_sec = fi;
    }
    if let Some(budget) = patch.daily_write_budget_bytes {
        if !(65_536..=10 * 1024 * 1024 * 1024).contains(&budget) {
            return Err("daily_write_budget_bytes must be between 65536 and 10 GiB".to_string());
        }
        next.daily_write_budget_bytes = budget;
    }
    if let Some(ref mode) = patch.guard_mode {
        if !VALID_GUARD_MODES.contains(&mode.as_str()) {
            return Err("guard_mode must be observe, dry_run, or protect".to_string());
        }
        next.guard_mode = mode.clone();
    }
    if let Some(mg) = patch.meeting_guard {
        next.meeting_guard = mg;
    }
    let home = home_dir();
    if let Some(ref roots) = patch.gemini_roots {
        if roots.is_empty() || roots.len() > 16 {
            return Err("gemini_roots must contain between 1 and 16 entries".to_string());
        }
        let mut validated = Vec::with_capacity(roots.len());
        for r in roots {
            validated.push(validate_configured_path(
                r,
                "gemini_roots",
                home.as_deref(),
            )?);
        }
        next.gemini_roots = validated;
    }
    if let Some(ref roots) = patch.workspace_roots {
        if roots.is_empty() || roots.len() > 32 {
            return Err("workspace_roots must contain between 1 and 32 entries".to_string());
        }
        let mut validated = Vec::with_capacity(roots.len());
        for r in roots {
            validated.push(validate_configured_path(
                r,
                "workspace_roots",
                home.as_deref(),
            )?);
        }
        next.workspace_roots = validated;
    }
    if let Some(ref qcp) = patch.quota_cache_path {
        match qcp {
            Some(p) if p.trim().is_empty() => next.quota_cache_path = None,
            Some(p) => {
                next.quota_cache_path = Some(validate_configured_path(
                    p,
                    "quota_cache_path",
                    home.as_deref(),
                )?);
            }
            None => next.quota_cache_path = None,
        }
    }
    if let Some(ref names) = patch.protected_names {
        if names.len() > 128
            || names
                .iter()
                .any(|n| n.trim().is_empty() || n.len() > 128 || n.contains('\0'))
        {
            return Err("protected_names contains an invalid entry".to_string());
        }
        next.protected_names = names.iter().map(|n| n.trim().to_string()).collect();
    }
    if let Some(d) = patch.retention_1m_days {
        if !(1..=90).contains(&d) {
            return Err("retention_1m_days must be between 1 and 90".to_string());
        }
        next.retention_1m_days = d;
    }
    if let Some(d) = patch.retention_1h_days {
        if !(1..=1825).contains(&d) {
            return Err("retention_1h_days must be between 1 and 1825".to_string());
        }
        next.retention_1h_days = d;
    }
    if let Some(d) = patch.retention_1d_days {
        if !(1..=7300).contains(&d) {
            return Err("retention_1d_days must be between 1 and 7300".to_string());
        }
        next.retention_1d_days = d;
    }
    Ok(next)
}

/// Check whether a bind host string refers strictly to a loopback interface.
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Parse a `MAJOR.MINOR.PATCH` semantic version (ignoring optional leading `v`
/// and trailing `-prerelease` / `+build` metadata).
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let s = raw.trim().strip_prefix('v').unwrap_or_else(|| raw.trim());
    let core = s.split(['-', '+', ' ', '\t']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Compare two semantic version strings; returns `None` if either is unparseable.
pub fn compare_semver(a: &str, b: &str) -> Option<Ordering> {
    Some(parse_semver(a)?.cmp(&parse_semver(b)?))
}

/// Mask an NVMe serial number to `****` + last 4 chars (or `****` if length <= 4).
pub fn mask_serial(serial: &str) -> String {
    let trimmed = serial.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 4 {
        "****".to_string()
    } else {
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("****{tail}")
    }
}

fn is_sensitive_key(raw_key: &str) -> bool {
    let k = raw_key
        .trim_start_matches('-')
        .to_ascii_lowercase()
        .replace('-', "_");
    const NEEDLES: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "auth",
        "cookie",
        "bearer",
        "credential",
        "private_key",
        "privatekey",
    ];
    NEEDLES.iter().any(|n| k.contains(n))
}

/// Redact secret-looking flags and `KEY=val` tokens in a process command line.
///
/// Handles `--flag=val`, `--flag val`, `-flag=val`, `-flag val`, `KEY=val`, and
/// `Bearer <val>` patterns without using backtracking regular expressions.
pub fn redact_cmdline(cmdline: &str) -> String {
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    if tokens.is_empty() {
        return String::new();
    }
    let mut out = Vec::with_capacity(tokens.len());
    let mut redact_next = false;
    for (idx, tok) in tokens.iter().enumerate() {
        if redact_next {
            out.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        if let Some((key, _val)) = tok.split_once('=') {
            if is_sensitive_key(key) {
                out.push(format!("{key}=[REDACTED]"));
                continue;
            }
        }
        if tok.starts_with('-') && !tok.contains('=') && is_sensitive_key(tok) {
            out.push((*tok).to_string());
            if idx + 1 < tokens.len() && !tokens[idx + 1].starts_with("--") {
                redact_next = true;
            }
            continue;
        }
        if tok.eq_ignore_ascii_case("bearer") && idx + 1 < tokens.len() {
            out.push((*tok).to_string());
            redact_next = true;
            continue;
        }
        out.push((*tok).to_string());
    }
    out.join(" ")
}

/// Lowercase 64-character hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Replace `\r` and `\n` with ASCII space per `CONTRACT.md` section 2.
pub fn sanitize_audit_field(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect()
}

/// Return `true` if an audit-log field contains raw `\r` or `\n` characters.
pub fn has_audit_newline(s: &str) -> bool {
    s.contains(['\r', '\n'])
}

/// Serialize a JSON value as compact, recursively key-sorted JSON matching
/// Python's `json.dumps(val, sort_keys=True, separators=(",", ":"))` for UTF-8.
pub fn canonical_json_string(val: &Value) -> String {
    let mut buf = String::new();
    write_canonical_json(val, &mut buf);
    buf
}

fn write_canonical_json(val: &Value, buf: &mut String) {
    match val {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            buf.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    buf.push(',');
                }
                buf.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
                buf.push(':');
                write_canonical_json(v, buf);
            }
            buf.push('}');
        }
        Value::Array(items) => {
            buf.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    buf.push(',');
                }
                write_canonical_json(v, buf);
            }
            buf.push(']');
        }
        other => {
            buf.push_str(&serde_json::to_string(other).unwrap_or_else(|_| "null".to_string()));
        }
    }
}

/// Compute the canonical SHA-256 `entry_hash` for an `audit_log` row.
#[allow(clippy::too_many_arguments)]
pub fn canonical_audit_hash(
    seq: i64,
    created_at_ms: i64,
    actor: &str,
    action: &str,
    target: &str,
    outcome: &str,
    detail_json: &str,
    prev_hash: &str,
) -> String {
    let payload = format!(
        "{seq}\n{created_at_ms}\n{}\n{}\n{}\n{}\n{detail_json}\n{prev_hash}",
        sanitize_audit_field(actor),
        sanitize_audit_field(action),
        sanitize_audit_field(target),
        sanitize_audit_field(outcome),
    );
    sha256_hex(payload.as_bytes())
}

/// Check whether `name` is in the hardcoded or user-configured protected list.
pub fn is_protected_process_name(name: &str, extra: &[String]) -> Option<String> {
    let lower = name.trim().to_ascii_lowercase();
    if PROTECTED_PROCESS_NAMES.contains(&lower.as_str()) {
        return Some(format!("Protected system process: {name}"));
    }
    if extra
        .iter()
        .any(|p| p.trim().eq_ignore_ascii_case(lower.as_str()))
    {
        return Some(format!("Protected by user settings: {name}"));
    }
    None
}

/// Canonicalize `candidate` and verify it stays strictly within at least one
/// canonicalized directory in `roots` (component-aware `Path::starts_with`, so
/// `/sandbox-evil` never matches `/sandbox`). When `allow_equal` is `false`,
/// `candidate` must be a proper descendant of the root.
pub fn canonicalize_within_roots(
    candidate: &Path,
    roots: &[String],
    allow_equal: bool,
) -> Result<PathBuf, String> {
    if candidate.as_os_str().is_empty() {
        return Err("Path is empty".to_string());
    }
    let raw = candidate.to_string_lossy();
    if raw.contains('\0') {
        return Err("Path contains a NUL byte".to_string());
    }
    let canon = std::fs::canonicalize(candidate)
        .map_err(|_| "Path does not exist or cannot be resolved".to_string())?;
    for root in roots {
        if root.trim().is_empty() {
            continue;
        }
        let Ok(canon_root) = std::fs::canonicalize(root) else {
            continue;
        };
        if canon.starts_with(&canon_root) && (allow_equal || canon != canon_root) {
            return Ok(canon);
        }
    }
    Err("Path is outside the allowed directories".to_string())
}

/// Return `true` if `path` touches a sensitive credential/keychain or system config directory.
pub fn is_sensitive_path(path: &Path, home: Option<&Path>) -> bool {
    if path == Path::new("/etc")
        || path.starts_with("/etc")
        || path == Path::new("/private/etc")
        || path.starts_with("/private/etc")
    {
        return true;
    }
    if let Some(h) = home {
        let canon_home = std::fs::canonicalize(h).unwrap_or_else(|_| h.to_path_buf());
        for sub in SENSITIVE_HOME_SUBDIRS {
            let blocked = canon_home.join(sub);
            if path == blocked || path.starts_with(&blocked) {
                return true;
            }
        }
    }
    // Also reject sensitive directory names anywhere in the path and `/etc`, `/private/etc`, `/root/.ssh`.
    const BLOCKED_COMPONENTS: &[&str] = &[".ssh", ".gnupg", ".aws", ".kube", "Keychains"];
    for comp in path.components() {
        if let Component::Normal(os) = comp {
            let s = os.to_string_lossy();
            if BLOCKED_COMPONENTS.contains(&s.as_ref()) {
                return true;
            }
        }
    }
    // Block `.config/gcloud` anywhere.
    let mut prev_is_config = false;
    for comp in path.components() {
        if let Component::Normal(os) = comp {
            let s = os.to_string_lossy();
            if prev_is_config && s == "gcloud" {
                return true;
            }
            prev_is_config = s == ".config";
        } else {
            prev_is_config = false;
        }
    }
    false
}

/// Validate a workspace path against `workspace_roots` and the sensitive-dir denylist.
pub fn validate_workspace_path(
    candidate: &Path,
    workspace_roots: &[String],
) -> Result<PathBuf, String> {
    let canon = canonicalize_within_roots(candidate, workspace_roots, true)?;
    let home = home_dir();
    if is_sensitive_path(&canon, home.as_deref()) {
        return Err("Access to sensitive credential directories is blocked".to_string());
    }
    if !canon.is_dir() {
        return Err("Workspace path must be a directory".to_string());
    }
    Ok(canon)
}

/// Validate a path strictly inside `gemini_roots` (must be a proper descendant).
pub fn validate_gemini_path(candidate: &Path, gemini_roots: &[String]) -> Result<PathBuf, String> {
    canonicalize_within_roots(candidate, gemini_roots, false)
}
