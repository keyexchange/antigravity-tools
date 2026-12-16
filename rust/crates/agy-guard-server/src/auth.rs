//! Token resolution, constant-time verification, SHA-256-hashed opaque sessions,
//! CSRF double-submit cookies, `Host`/`Origin` guards, and token-bucket rate limiting.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0
//!
//! TODO(security): For shared or remote multi-user deployments, add OIDC/OAuth 2.0
//! authentication, MFA, leaked-credential checks, and KMS-backed secret loading.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use http::HeaderMap;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;
use subtle::ConstantTimeEq;

/// Default session maximum lifetime: 8 hours.
pub const DEFAULT_SESSION_TTL_MS: i64 = 28_800 * 1000;
/// Default session idle timeout: 30 minutes.
pub const DEFAULT_IDLE_TIMEOUT_MS: i64 = 1_800 * 1000;
const MAX_SESSIONS: usize = 1024;
const MAX_IP_BUCKETS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Viewer,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Viewer => "viewer",
        }
    }

    pub fn is_admin(self) -> bool {
        self == Self::Admin
    }
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub role: Role,
    pub via_cookie: bool,
    pub session_id: Option<String>,
    pub csrf_token: Option<String>,
    pub expires_at_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ResolvedTokens {
    pub admin_token: String,
    pub viewer_token: Option<String>,
    pub ephemeral: bool,
    pub warnings: Vec<String>,
}

/// Generate a 32-byte CSPRNG URL-safe base64 token (no padding).
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Constant-time string comparison (hashes both sides first so length is not leaked).
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let ha = sha256_bytes(a.as_bytes());
    let hb = sha256_bytes(b.as_bytes());
    bool::from(ha.ct_eq(&hb))
}

fn read_token_file(path: &Path, label: &str, warnings: &mut Vec<String>) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|_| format!("{label} file is not readable"))?;
    if !meta.is_file() || meta.len() > 4096 {
        return Err(format!("{label} file must be a regular file <= 4 KiB"));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        warnings.push(format!(
            "{label} file {} is readable by group or others (mode {mode:04o}); restrict to 0600.",
            path.display()
        ));
    }
    let raw = fs::read_to_string(path).map_err(|_| format!("{label} file is not valid UTF-8"))?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(format!("{label} file is empty"));
    }
    Ok(trimmed)
}

/// Resolve admin and optional viewer tokens following `CONTRACT.md` section 1:
/// `AGY_GUARD_TOKEN` env -> `--token-file` -> ephemeral 32-byte CSPRNG (unless
/// `require_token` or `AGY_GUARD_ENV=production`).
pub fn resolve_tokens(
    env_admin: Option<&str>,
    token_file: Option<&Path>,
    env_viewer: Option<&str>,
    viewer_token_file: Option<&Path>,
    require_token: bool,
    env_mode: Option<&str>,
) -> Result<ResolvedTokens, String> {
    let mut warnings = Vec::new();
    let is_prod = env_mode.is_some_and(|m| m.trim().eq_ignore_ascii_case("production"));

    let (admin_token, ephemeral) = if let Some(t) =
        env_admin.map(str::trim).filter(|s| !s.is_empty())
    {
        (t.to_string(), false)
    } else if let Some(path) = token_file {
        (read_token_file(path, "Admin token", &mut warnings)?, false)
    } else if require_token || is_prod {
        return Err(
            "An admin token is required (set AGY_GUARD_TOKEN or pass --token-file).".to_string(),
        );
    } else {
        warnings.push(
            "Generated an ephemeral instance-isolated admin token; set AGY_GUARD_TOKEN or --token-file for persistent or multi-instance use."
                .to_string(),
        );
        (generate_token(), true)
    };

    let viewer_token = if let Some(t) = env_viewer.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t.to_string())
    } else if let Some(path) = viewer_token_file {
        Some(read_token_file(path, "Viewer token", &mut warnings)?)
    } else {
        None
    };

    if let Some(ref vt) = viewer_token {
        if constant_time_eq(vt, &admin_token) {
            return Err("Viewer token must be distinct from the admin token.".to_string());
        }
    }

    Ok(ResolvedTokens {
        admin_token,
        viewer_token,
        ephemeral,
        warnings,
    })
}

/// Resolve tokens from the live process environment.
pub fn resolve_tokens_from_env(
    token_file: Option<&Path>,
    viewer_token_file: Option<&Path>,
    require_token: bool,
) -> Result<ResolvedTokens, String> {
    let env_admin = std::env::var("AGY_GUARD_TOKEN").ok();
    let env_viewer = std::env::var("AGY_GUARD_VIEWER_TOKEN").ok();
    let env_mode = std::env::var("AGY_GUARD_ENV").ok();
    resolve_tokens(
        env_admin.as_deref(),
        token_file,
        env_viewer.as_deref(),
        viewer_token_file,
        require_token,
        env_mode.as_deref(),
    )
}

#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub role: Role,
    pub csrf_token: String,
    pub created_at_ms: i64,
    pub last_seen_ms: i64,
    pub expires_at_ms: i64,
}

/// In-memory session and token manager. Never logs tokens, cookies, or CSRF values.
pub struct AuthManager {
    admin_token: String,
    viewer_token: Option<String>,
    pub tls_enabled: bool,
    pub session_ttl_ms: i64,
    pub idle_timeout_ms: i64,
    sessions: Mutex<HashMap<[u8; 32], SessionRecord>>,
}

impl AuthManager {
    pub fn new(admin_token: String, viewer_token: Option<String>, tls_enabled: bool) -> Self {
        Self {
            admin_token,
            viewer_token,
            tls_enabled,
            session_ttl_ms: DEFAULT_SESSION_TTL_MS,
            idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_timeouts(mut self, ttl_ms: i64, idle_ms: i64) -> Self {
        self.session_ttl_ms = ttl_ms.max(1000);
        self.idle_timeout_ms = idle_ms.max(1000);
        self
    }

    pub fn session_cookie_name(&self) -> &'static str {
        if self.tls_enabled {
            "__Host-agy_guard_session"
        } else {
            // TODO(security): Plain loopback HTTP omits `__Host-` and `Secure` because
            // browsers/clients require HTTPS for `__Host-` cookies; enable `--tls-cert`
            // and `--tls-key` to enforce `__Host-agy_guard_session` with `Secure`.
            "agy_guard_session"
        }
    }

    pub fn csrf_cookie_name(&self) -> &'static str {
        if self.tls_enabled {
            "__Host-agy_guard_csrf"
        } else {
            // TODO(security): Enable TLS to enforce the `__Host-` prefix and `Secure` flag.
            "agy_guard_csrf"
        }
    }

    fn build_cookie(&self, name: &str, value: &str, max_age: i64) -> String {
        if self.tls_enabled {
            format!("{name}={value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={max_age}")
        } else {
            format!("{name}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}")
        }
    }

    pub fn build_session_cookie(&self, session_id: &str) -> String {
        let max_age = (self.session_ttl_ms / 1000).max(1);
        self.build_cookie(self.session_cookie_name(), session_id, max_age)
    }

    pub fn build_clear_session_cookie(&self) -> String {
        self.build_cookie(self.session_cookie_name(), "", 0)
    }

    pub fn build_csrf_cookie(&self, csrf_token: &str) -> String {
        self.build_cookie(self.csrf_cookie_name(), csrf_token, 3600)
    }

    pub fn verify_token(&self, candidate: &str) -> Option<Role> {
        let is_admin = constant_time_eq(candidate, &self.admin_token);
        let is_viewer = self
            .viewer_token
            .as_deref()
            .is_some_and(|vt| constant_time_eq(candidate, vt));
        if is_admin {
            Some(Role::Admin)
        } else if is_viewer {
            Some(Role::Viewer)
        } else {
            None
        }
    }

    pub fn create_session(&self, role: Role, now_ms: i64) -> (String, SessionRecord) {
        let raw_id = generate_token();
        let key = sha256_bytes(raw_id.as_bytes());
        let rec = SessionRecord {
            role,
            csrf_token: generate_token(),
            created_at_ms: now_ms,
            last_seen_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(self.session_ttl_ms),
        };
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, s| {
            now_ms < s.expires_at_ms && now_ms.saturating_sub(s.last_seen_ms) < self.idle_timeout_ms
        });
        if map.len() >= MAX_SESSIONS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, s)| s.last_seen_ms)
                .map(|(k, _)| *k)
            {
                map.remove(&oldest);
            }
        }
        map.insert(key, rec.clone());
        (raw_id, rec)
    }

    pub fn validate_session(&self, raw_id: &str, now_ms: i64) -> Option<SessionRecord> {
        self.validate_session_with_touch(raw_id, now_ms, true)
    }

    /// Validate an opaque session ID, optionally refreshing `last_seen_ms`.
    pub fn validate_session_with_touch(
        &self,
        raw_id: &str,
        now_ms: i64,
        touch: bool,
    ) -> Option<SessionRecord> {
        if raw_id.is_empty() {
            return None;
        }
        let key = sha256_bytes(raw_id.as_bytes());
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let rec = map.get_mut(&key)?;
        if now_ms >= rec.expires_at_ms
            || now_ms.saturating_sub(rec.last_seen_ms) >= self.idle_timeout_ms
        {
            map.remove(&key);
            return None;
        }
        if touch {
            rec.last_seen_ms = now_ms;
        }
        Some(rec.clone())
    }

    pub fn revoke_session(&self, raw_id: &str) {
        let key = sha256_bytes(raw_id.as_bytes());
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&key);
    }

    /// Authenticate an incoming request using `Authorization: Bearer` or session cookie.
    /// Never reads credentials from URL query parameters.
    pub fn authenticate(&self, headers: &HeaderMap, now_ms: i64) -> Option<AuthContext> {
        self.authenticate_with_touch(headers, now_ms, true)
    }

    /// Authenticate an incoming request, optionally skipping the session idle-timeout refresh.
    pub fn authenticate_with_touch(
        &self,
        headers: &HeaderMap,
        now_ms: i64,
        touch: bool,
    ) -> Option<AuthContext> {
        let cookie_sid = parse_cookie(headers, self.session_cookie_name());
        if let Some(raw_auth) = headers.get(http::header::AUTHORIZATION) {
            // Reject non-UTF-8 Authorization headers outright rather than falling back to cookies.
            let auth_val = raw_auth.to_str().ok()?;
            if let Some((scheme, rest)) = auth_val.trim().split_once(' ') {
                if scheme.eq_ignore_ascii_case("bearer") {
                    let tok = rest.trim();
                    if let Some(role) = self.verify_token(tok) {
                        // If a session cookie is also present, bind CSRF verification to that session.
                        let sess = cookie_sid
                            .as_deref()
                            .and_then(|sid| self.validate_session_with_touch(sid, now_ms, touch));
                        return Some(AuthContext {
                            role,
                            via_cookie: cookie_sid.is_some(),
                            session_id: cookie_sid,
                            csrf_token: sess.map(|s| s.csrf_token),
                            expires_at_ms: None,
                        });
                    }
                }
            }
            return None;
        }
        let sid = cookie_sid?;
        let rec = self.validate_session_with_touch(&sid, now_ms, touch)?;
        Some(AuthContext {
            role: rec.role,
            via_cookie: true,
            session_id: Some(sid),
            csrf_token: Some(rec.csrf_token),
            expires_at_ms: Some(rec.expires_at_ms),
        })
    }
}

/// Extract a named cookie value from request `Cookie` headers.
pub fn parse_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(http::header::COOKIE) {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for part in s.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k.trim() == name {
                    let v = v.trim();
                    if !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last_ms: i64,
}

impl Bucket {
    fn refill(&mut self, now_ms: i64, rate_per_ms: f64, burst: f64) {
        let elapsed = (now_ms - self.last_ms).max(0) as f64;
        self.tokens = (self.tokens + elapsed * rate_per_ms).min(burst);
        self.last_ms = now_ms;
    }

    fn retry_after(&self, rate_per_ms: f64) -> u64 {
        let need = (1.0 - self.tokens).max(0.0);
        let wait_ms = if rate_per_ms > 0.0 {
            need / rate_per_ms
        } else {
            60_000.0
        };
        (wait_ms / 1000.0).ceil().max(1.0) as u64
    }
}

/// Per-client-IP and global token-bucket rate limiter.
pub struct RateLimiter {
    rate_per_ms: f64,
    burst: f64,
    global_rate_per_ms: f64,
    global_burst: f64,
    global: Bucket,
    per_ip: HashMap<IpAddr, Bucket>,
}

impl RateLimiter {
    pub fn new(per_min: u32, burst: u32) -> Self {
        let pm = per_min.max(1) as f64;
        let b = burst.max(1) as f64;
        let rate_per_ms = pm / 60_000.0;
        let global_burst = b * 10.0;
        Self {
            rate_per_ms,
            burst: b,
            global_rate_per_ms: rate_per_ms * 10.0,
            global_burst,
            global: Bucket {
                tokens: global_burst,
                last_ms: 0,
            },
            per_ip: HashMap::new(),
        }
    }

    pub fn with_global(mut self, global_per_min: u32, global_burst: u32) -> Self {
        self.global_rate_per_ms = global_per_min.max(1) as f64 / 60_000.0;
        self.global_burst = global_burst.max(1) as f64;
        self.global.tokens = self.global_burst;
        self
    }

    /// Return the number of currently tracked per-IP buckets.
    pub fn tracked_ips(&self) -> usize {
        self.per_ip.len()
    }

    pub fn check(&mut self, ip: IpAddr, now_ms: i64) -> Result<(), u64> {
        if self.global.last_ms == 0 {
            self.global.last_ms = now_ms;
        }
        self.global
            .refill(now_ms, self.global_rate_per_ms, self.global_burst);
        if !self.per_ip.contains_key(&ip) && self.per_ip.len() >= MAX_IP_BUCKETS {
            self.per_ip
                .retain(|_, b| now_ms.saturating_sub(b.last_ms) < 300_000);
            if self.per_ip.len() >= MAX_IP_BUCKETS {
                if let Some(oldest) = self
                    .per_ip
                    .iter()
                    .min_by_key(|(_, b)| b.last_ms)
                    .map(|(k, _)| *k)
                {
                    self.per_ip.remove(&oldest);
                }
            }
        }
        let burst = self.burst;
        let rate = self.rate_per_ms;
        let bucket = self.per_ip.entry(ip).or_insert(Bucket {
            tokens: burst,
            last_ms: now_ms,
        });
        bucket.refill(now_ms, rate, burst);
        // Verify both buckets before decrementing either so one throttled IP cannot starve global.
        if bucket.tokens < 1.0 {
            return Err(bucket.retry_after(rate));
        }
        if self.global.tokens < 1.0 {
            return Err(self.global.retry_after(self.global_rate_per_ms));
        }
        bucket.tokens -= 1.0;
        self.global.tokens -= 1.0;
        Ok(())
    }
}

/// Strip an optional `:port` from a `Host` header or authority string, preserving IPv6 brackets.
pub fn strip_host_port(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.contains(['/', ' ', '\t', '\r', '\n', '@']) {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let after = &rest[end + 1..];
        if !after.is_empty() {
            let port = after.strip_prefix(':')?;
            if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
        }
        return Some(format!("[{}]", rest[..end].to_ascii_lowercase()));
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if host.contains(':') {
            // Bare IPv6 without brackets
            return Some(format!("[{}]", s.to_ascii_lowercase()));
        }
        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        return Some(host.to_ascii_lowercase());
    }
    Some(s.to_ascii_lowercase())
}

/// Validate `Host` header against loopback defaults, configured bind host, and `extra_hosts`.
pub fn is_allowed_host(raw_host: &str, bind_host: &str, extra_hosts: &[String]) -> bool {
    let Some(host) = strip_host_port(raw_host) else {
        return false;
    };
    if matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return true;
    }
    if let Some(bh) = strip_host_port(bind_host) {
        let is_unspec = bh
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_unspecified());
        if !is_unspec && host == bh {
            return true;
        }
    }
    extra_hosts
        .iter()
        .filter_map(|h| strip_host_port(h))
        .any(|h| h == host)
}

/// Strip surrounding `[` and `]` brackets from a configured bind host (e.g. `[::1]` -> `::1`).
pub fn normalize_bind_host(host: &str) -> String {
    let trimmed = host.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Format a bind host and port for `TcpListener::bind`, bracketing IPv6 addresses.
pub fn format_bind_addr(host: &str, port: u16) -> String {
    let h = normalize_bind_host(host);
    if h.contains(':') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

/// Format a browser-openable display URL, mapping unspecified addresses to loopback
/// and bracketing IPv6 literals.
pub fn format_display_url(host: &str, port: u16, tls_enabled: bool) -> String {
    let scheme = if tls_enabled { "https" } else { "http" };
    let h = normalize_bind_host(host);
    let disp = match h.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) if v4.is_unspecified() => "127.0.0.1".to_string(),
        Ok(IpAddr::V6(v6)) if v6.is_unspecified() => "[::1]".to_string(),
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        _ if h.contains(':') => format!("[{h}]"),
        _ => h,
    };
    format!("{scheme}://{disp}:{port}")
}

/// Validate an `Origin` header against the request `Host`, TLS scheme, and explicit
/// `allowed_origins`. Never allows wildcards (`*`), `null`, or paths/queries/fragments.
pub fn is_allowed_origin(
    origin: &str,
    req_host: &str,
    allowed_origins: &[String],
    tls_enabled: bool,
) -> bool {
    let o = origin.trim();
    if o.is_empty() || o.eq_ignore_ascii_case("null") || o.contains('*') {
        return false;
    }
    let Some((scheme, authority)) = o.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    if authority.is_empty() || authority.contains(['/', '?', '#', '@', ' ', '\t', '\r', '\n']) {
        return false;
    }
    if allowed_origins.iter().any(|a| {
        let at = a.trim();
        !at.is_empty()
            && !at.contains('*')
            && !at.eq_ignore_ascii_case("null")
            && at.eq_ignore_ascii_case(o)
    }) {
        return true;
    }
    let expected_scheme = if tls_enabled { "https" } else { "http" };
    scheme.eq_ignore_ascii_case(expected_scheme) && authority.eq_ignore_ascii_case(req_host.trim())
}
