//! Axum 0.8 HTTP/TLS/SSE server for Antigravity Guard (`agy-guard-rs`).
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

#![forbid(unsafe_code)]

pub mod auth;
mod routes;
pub mod tls;

use agy_guard_core::collector::{CollectContext, Collector};
use agy_guard_core::config::{is_loopback_host, now_ms};
use agy_guard_core::models::{AntigravityReport, ErrorResponse, Snapshot};
use agy_guard_core::scanner::{
    empty_report, has_high_wal_churn, scan_antigravity, summarize_report, ScanOptions,
    ScannerState, VersionSearchPaths,
};
use agy_guard_store::{
    PolicyEvaluator, ProcessControl, Store, SystemUpdaterRunner, UpdaterRunner, UpdaterSearchConfig,
};
use auth::{
    constant_time_eq, format_bind_addr, is_allowed_host, is_allowed_origin, AuthManager,
    RateLimiter,
};
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use http::{header, HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Limited};
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};

/// Maximum POST request body size: 64 KiB (`CONTRACT.md` section 1).
pub const MAX_BODY_BYTES: usize = 65_536;

const CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=(), payment=(), usb=()";
const ALLOW_METHODS: &str = "GET, HEAD, POST, OPTIONS";

/// Server runtime configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub web_dir: Option<PathBuf>,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub api_rate_per_min: u32,
    pub api_rate_burst: u32,
    pub login_rate_per_min: u32,
    pub login_rate_burst: u32,
    pub initial_scan: bool,
    pub sse_heartbeat_interval: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8765,
            web_dir: None,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            tls_cert: None,
            tls_key: None,
            api_rate_per_min: 120,
            api_rate_burst: 60,
            login_rate_per_min: 10,
            login_rate_burst: 5,
            initial_scan: true,
            sse_heartbeat_interval: Duration::from_secs(15),
        }
    }
}

impl ServerConfig {
    pub fn tls_enabled(&self) -> bool {
        self.tls_cert.is_some() && self.tls_key.is_some()
    }
}

/// Enforce `CONTRACT.md` section 1 bind policy: non-loopback requires `--allow-remote`
/// AND either TLS (`--tls-cert` + `--tls-key`) or `--allow-insecure-remote`.
pub fn validate_bind_policy(
    host: &str,
    allow_remote: bool,
    tls_cert: Option<&PathBuf>,
    tls_key: Option<&PathBuf>,
    allow_insecure_remote: bool,
) -> Result<(), String> {
    if tls_cert.is_some() != tls_key.is_some() {
        return Err("Both --tls-cert and --tls-key must be provided together.".to_string());
    }
    if !is_loopback_host(host) {
        if !allow_remote {
            return Err(format!(
                "Refusing to bind non-loopback address '{host}' without --allow-remote."
            ));
        }
        if tls_cert.is_none() && !allow_insecure_remote {
            return Err(format!(
                "Refusing non-loopback bind '{host}' without TLS (--tls-cert/--tls-key) or --allow-insecure-remote."
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub enum SseEvent {
    Snapshot(String),
    Alert(String),
}

/// Shared application state.
pub struct AppState {
    pub started_at: Instant,
    pub config: ServerConfig,
    pub auth: AuthManager,
    api_limiter: Mutex<RateLimiter>,
    login_limiter: Mutex<RateLimiter>,
    pub(crate) store: Mutex<Store>,
    collector: Mutex<Collector>,
    scanner_state: Mutex<ScannerState>,
    evaluator: Mutex<PolicyEvaluator>,
    pub proc_ctrl: Arc<dyn ProcessControl>,
    pub updater_runner: Arc<dyn UpdaterRunner>,
    pub updater_search: Option<UpdaterSearchConfig>,
    latest_snapshot: RwLock<Snapshot>,
    latest_report: RwLock<AntigravityReport>,
    scan_in_progress: AtomicBool,
    pub(crate) update_in_progress: AtomicBool,
    pub sse_tx: broadcast::Sender<SseEvent>,
    pub shutdown_tx: watch::Sender<bool>,
    pub version_paths: Option<VersionSearchPaths>,
}

struct ScanFlagGuard<'a>(&'a AtomicBool);

impl<'a> ScanFlagGuard<'a> {
    fn new(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Release);
        Self(flag)
    }
}

impl Drop for ScanFlagGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(crate) struct UpdateFlagGuard(Arc<AppState>);

impl Drop for UpdateFlagGuard {
    fn drop(&mut self) {
        self.0.update_in_progress.store(false, Ordering::Release);
    }
}

impl AppState {
    pub fn new(
        config: ServerConfig,
        auth: AuthManager,
        store: Store,
        collector: Collector,
        proc_ctrl: Arc<dyn ProcessControl>,
    ) -> Arc<Self> {
        let (sse_tx, _) = broadcast::channel(64);
        let (shutdown_tx, _) = watch::channel(false);
        let api_limiter = RateLimiter::new(config.api_rate_per_min, config.api_rate_burst);
        let login_limiter = RateLimiter::new(config.login_rate_per_min, config.login_rate_burst);
        let state = Arc::new(Self {
            started_at: Instant::now(),
            config,
            auth,
            api_limiter: Mutex::new(api_limiter),
            login_limiter: Mutex::new(login_limiter),
            store: Mutex::new(store),
            collector: Mutex::new(collector),
            scanner_state: Mutex::new(ScannerState::default()),
            evaluator: Mutex::new(PolicyEvaluator::default()),
            proc_ctrl,
            updater_runner: Arc::new(SystemUpdaterRunner),
            updater_search: None,
            latest_snapshot: RwLock::new(Snapshot::default()),
            latest_report: RwLock::new(empty_report()),
            scan_in_progress: AtomicBool::new(false),
            update_in_progress: AtomicBool::new(false),
            sse_tx,
            shutdown_tx,
            version_paths: None,
        });
        state.sample_once();
        state
    }

    pub fn lock_store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn lock_collector(&self) -> MutexGuard<'_, Collector> {
        self.collector.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn lock_evaluator(&self) -> MutexGuard<'_, PolicyEvaluator> {
        self.evaluator.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn current_snapshot(&self) -> Snapshot {
        self.latest_snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_scan_in_progress(&self) -> bool {
        self.scan_in_progress.load(Ordering::Acquire)
    }

    pub(crate) fn try_acquire_update_guard(self: &Arc<Self>) -> Option<UpdateFlagGuard> {
        self.update_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| UpdateFlagGuard(Arc::clone(self)))
    }

    pub fn current_report(&self) -> AntigravityReport {
        self.latest_report
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Collect one live telemetry sample, update the RAM ring/rollups, evaluate
    /// guardrail policies, and publish SSE events.
    pub fn sample_once(&self) -> Snapshot {
        let now = now_ms();
        let report = self.current_report();
        let scanning = self.scan_in_progress.load(Ordering::Relaxed);
        let agy_summary = summarize_report(&report, scanning);
        let high_wal = has_high_wal_churn(&report);
        let stale_pids: HashSet<u32> = report
            .daemons
            .iter()
            .filter(|d| d.alive && (d.status == "stale_binary" || d.status == "vulnerable_live"))
            .map(|d| d.pid)
            .collect();

        let (settings, self_budget, alerts_summary, warn_bps, crit_bps) = {
            let store = self.lock_store();
            let policies = store.list_policies().unwrap_or_default();
            let wr = policies.iter().find(|p| p.rule_id == "ssd_write_rate_mibs");
            let mib = 1024.0 * 1024.0;
            (
                store.settings().clone(),
                store.self_budget(now),
                store.alerts_summary().unwrap_or_default(),
                wr.map_or(50.0 * mib, |p| p.warn_threshold * mib),
                wr.map_or(200.0 * mib, |p| p.crit_threshold * mib),
            )
        };

        let (mut snap, procs) = {
            let mut col = self.lock_collector();
            let ctx = CollectContext {
                settings: &settings,
                agy_summary,
                has_high_wal_churn: high_wal,
                stale_pids: &stale_pids,
                self_budget,
                alerts_summary,
                write_warn_bps: warn_bps,
                write_crit_bps: crit_bps,
            };
            let s = col.collect_at(now, &ctx);
            let p = col.latest_processes().to_vec();
            (s, p)
        };

        let emitted_alerts = {
            let mut store = self.lock_store();
            store.record_snapshot(&snap, &procs);
            let mut eval = self.lock_evaluator();
            let alerts = eval.evaluate(
                &mut store,
                self.proc_ctrl.as_ref(),
                &snap,
                &procs,
                Some(&report),
                now,
            );
            if !alerts.is_empty() {
                if let Ok(sum) = store.alerts_summary() {
                    snap.alerts_summary = sum;
                }
            }
            snap.self_budget = store.self_budget(now);
            if store.should_flush(now) && snap.sample_seq > 1 {
                if let Err(e) = store.flush(false, now) {
                    tracing::warn!("periodic flush failed: {e}");
                }
            }
            alerts
        };

        *self
            .latest_snapshot
            .write()
            .unwrap_or_else(|e| e.into_inner()) = snap.clone();

        if self.sse_tx.receiver_count() > 0 {
            if let Ok(j) = serde_json::to_string(&snap) {
                let _ = self.sse_tx.send(SseEvent::Snapshot(j));
            }
            for a in &emitted_alerts {
                if let Ok(j) = serde_json::to_string(a) {
                    let _ = self.sse_tx.send(SseEvent::Alert(j));
                }
            }
        }
        snap
    }

    /// Run a read-only Antigravity forensic scan and update cached report & summary.
    pub fn run_scan(&self, include_deep_sizes: bool) -> AntigravityReport {
        // Serialize concurrent scans and guard `scan_in_progress` with an RAII
        // drop guard so overlapping scans cannot clear it early and panics cannot wedge it.
        let mut sc = self.scanner_state.lock().unwrap_or_else(|e| e.into_inner());
        let _flag_guard = ScanFlagGuard::new(&self.scan_in_progress);
        let (roots, quota_path) = {
            let store = self.lock_store();
            (
                store.settings().gemini_roots.clone(),
                store.settings().quota_cache_path.clone(),
            )
        };
        let procs = self.lock_collector().latest_processes().to_vec();
        let ctrl = Arc::clone(&self.proc_ctrl);
        let opts = ScanOptions {
            roots: &roots,
            include_deep_sizes,
            quota_cache_path: quota_path.as_deref(),
            processes: &procs,
            version_paths: self.version_paths.as_ref(),
            now_ms: now_ms(),
        };
        let report = scan_antigravity(&opts, &mut sc, &|pid| ctrl.pid_alive(pid));
        let _ = self.lock_store().record_scan_run(&report);
        let summary = summarize_report(&report, false);
        *self
            .latest_report
            .write()
            .unwrap_or_else(|e| e.into_inner()) = report.clone();
        self.latest_snapshot
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .agy_summary = summary;
        report
    }

    /// Flush pending rollups and enforce retention during graceful shutdown.
    pub fn shutdown_flush(&self) {
        let now = now_ms();
        let mut store = self.lock_store();
        if let Err(e) = store.flush(true, now) {
            tracing::warn!("shutdown flush failed: {e}");
        }
        if let Err(e) = store.prune_retention(now) {
            tracing::warn!("shutdown retention prune failed: {e}");
        }
    }
}

pub(crate) fn json_error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(ErrorResponse {
            error_code: code.to_string(),
            message: message.to_string(),
        }),
    )
        .into_response()
}

fn rate_limit_response(retry_after: u64, message: &str) -> Response {
    let mut resp = json_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message);
    if let Ok(hv) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, hv);
    }
    resp
}

fn method_not_allowed_response() -> Response {
    let mut resp = json_error(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "HTTP method is not allowed.",
    );
    resp.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(ALLOW_METHODS));
    resp
}

fn is_public_route(method: &Method, path: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD) {
        if matches!(
            path,
            "/healthz" | "/api/v1/auth/status" | "/api/v1/auth/csrf"
        ) {
            return true;
        }
        return !path.starts_with("/api/") && path != "/api" && path != "/metrics";
    }
    *method == Method::POST && path == "/api/v1/auth/login"
}

fn allows_empty_post_body(path: &str) -> bool {
    path == "/api/v1/auth/logout"
        || path == "/api/v1/antigravity/scan"
        || (path.starts_with("/api/v1/quarantine/") && path.ends_with("/restore"))
}

fn is_json_content_type(val: &str) -> bool {
    let media = val.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("application/json")
}

fn apply_security_headers(
    resp: &mut Response,
    path: &str,
    tls_enabled: bool,
    echo_origin: Option<&str>,
) {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY),
    );
    h.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if path.starts_with("/api/") || path == "/api" || path == "/metrics" {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if tls_enabled {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    if let Some(origin) = echo_origin {
        if let Ok(hv) = HeaderValue::from_str(origin) {
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
            h.insert(header::VARY, HeaderValue::from_static("Origin"));
        }
    }
}

async fn security_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let tls = state.auth.tls_enabled;

    let finish = |mut resp: Response, origin: Option<&str>| {
        apply_security_headers(&mut resp, &path, tls, origin);
        resp
    };

    // 1. Strict HTTP method allow-list.
    if !matches!(
        method,
        Method::GET | Method::HEAD | Method::POST | Method::OPTIONS
    ) {
        return finish(method_not_allowed_response(), None);
    }

    // 2. Host header check (DNS rebinding guard).
    let req_host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()));
    let Some(req_host) = req_host else {
        return finish(
            json_error(
                StatusCode::FORBIDDEN,
                "invalid_host",
                "Missing Host header.",
            ),
            None,
        );
    };
    if !is_allowed_host(&req_host, &state.config.host, &state.config.allowed_hosts) {
        return finish(
            json_error(
                StatusCode::FORBIDDEN,
                "invalid_host",
                "Host header is not allowed.",
            ),
            None,
        );
    }

    // 3. Origin check (CSRF + strict CORS, never wildcard `*`, reject non-UTF-8).
    let origin_hdr = match req.headers().get(header::ORIGIN) {
        Some(raw) => match raw.to_str() {
            Ok(s) => Some(s.to_string()),
            Err(_) => {
                return finish(
                    json_error(
                        StatusCode::FORBIDDEN,
                        "origin_forbidden",
                        "Request Origin header is not valid UTF-8.",
                    ),
                    None,
                );
            }
        },
        None => None,
    };
    let echo_origin = match origin_hdr.as_deref() {
        Some(orig) if is_allowed_origin(orig, &req_host, &state.config.allowed_origins, tls) => {
            Some(orig.to_string())
        }
        Some(_) if method == Method::POST || method == Method::OPTIONS => {
            return finish(
                json_error(
                    StatusCode::FORBIDDEN,
                    "origin_forbidden",
                    "Request Origin is not allowed.",
                ),
                None,
            );
        }
        _ => None,
    };

    if method == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static(ALLOW_METHODS));
        if echo_origin.is_some() {
            resp.headers_mut().insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static(ALLOW_METHODS),
            );
            resp.headers_mut().insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("Authorization, Content-Type, X-CSRF-Token"),
            );
            resp.headers_mut().insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("600"),
            );
        }
        return finish(resp, echo_origin.as_deref());
    }

    // 4. Per-IP + global rate limiting on API and /metrics.
    let client_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |ci| ci.0.ip());
    let now = now_ms();
    if path == "/api/v1/auth/login" && method == Method::POST {
        let res = state
            .login_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check(client_ip, now);
        if let Err(retry) = res {
            return finish(
                rate_limit_response(
                    retry,
                    "Too many login attempts. Please wait before retrying.",
                ),
                echo_origin.as_deref(),
            );
        }
    } else if path.starts_with("/api/") || path == "/metrics" {
        let res = state
            .api_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .check(client_ip, now);
        if let Err(retry) = res {
            return finish(
                rate_limit_response(retry, "Rate limit exceeded. Please slow down."),
                echo_origin.as_deref(),
            );
        }
    }

    // 5. Reject non-API POSTs (other than auth-gated /metrics) and check Content-Length
    // before auth/body buffering.
    let is_api = path.starts_with("/api/") || path == "/api";
    if method == Method::POST && !is_api && path != "/metrics" {
        let resp = if path == "/healthz" {
            method_not_allowed_response()
        } else {
            json_error(StatusCode::NOT_FOUND, "not_found", "Resource not found.")
        };
        return finish(resp, echo_origin.as_deref());
    }
    if method == Method::POST && is_api {
        if let Some(cl) = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
        {
            if cl > MAX_BODY_BYTES {
                return finish(
                    json_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        "Request body exceeds the 64 KiB limit.",
                    ),
                    echo_origin.as_deref(),
                );
            }
        }
    }

    // 6. Fail-closed authentication, RBAC, and cookie CSRF check.
    let mut req = req;
    let is_api_or_metrics = path.starts_with("/api/") || path == "/api" || path == "/metrics";
    if is_api_or_metrics && !is_public_route(&method, &path) {
        let Some(ctx) = state.auth.authenticate(req.headers(), now) else {
            return finish(
                json_error(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "Authentication required.",
                ),
                echo_origin.as_deref(),
            );
        };
        if method == Method::POST {
            if ctx.via_cookie {
                let hdr = req
                    .headers()
                    .get("x-csrf-token")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim);
                let ok = match (ctx.csrf_token.as_deref(), hdr) {
                    (Some(expected), Some(got)) => constant_time_eq(expected, got),
                    _ => false,
                };
                if !ok {
                    return finish(
                        json_error(
                            StatusCode::FORBIDDEN,
                            "csrf_invalid",
                            "Missing or invalid X-CSRF-Token header.",
                        ),
                        echo_origin.as_deref(),
                    );
                }
            }
            if !ctx.role.is_admin() && path != "/api/v1/auth/logout" {
                return finish(
                    json_error(
                        StatusCode::FORBIDDEN,
                        "forbidden",
                        "Admin role is required for this action.",
                    ),
                    echo_origin.as_deref(),
                );
            }
        }
        req.extensions_mut().insert(ctx);
    }

    // 7. Streaming 64 KiB body cap and Content-Type: application/json enforcement on API POST.
    if method == Method::POST {
        if !is_api {
            return finish(method_not_allowed_response(), echo_origin.as_deref());
        }
        let ct = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if let Some(ref c) = ct {
            if !is_json_content_type(c) {
                return finish(
                    json_error(
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "unsupported_media_type",
                        "Content-Type must be application/json.",
                    ),
                    echo_origin.as_deref(),
                );
            }
        }
        let (parts, body) = req.into_parts();
        let limited = Limited::new(body, MAX_BODY_BYTES);
        let collected = match limited.collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                return finish(
                    json_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        "Request body exceeds the 64 KiB limit.",
                    ),
                    echo_origin.as_deref(),
                );
            }
        };
        if ct.is_none() && (!collected.is_empty() || !allows_empty_post_body(&path)) {
            return finish(
                json_error(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "unsupported_media_type",
                    "Content-Type must be application/json.",
                ),
                echo_origin.as_deref(),
            );
        }
        req = Request::from_parts(parts, Body::from(collected));
    }

    let mut resp = next.run(req).await;
    if resp.status() == StatusCode::METHOD_NOT_ALLOWED {
        let is_json = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_json_content_type);
        if !is_json {
            resp = method_not_allowed_response();
        } else {
            resp.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static(ALLOW_METHODS));
        }
    }
    finish(resp, echo_origin.as_deref())
}

/// Build the complete Axum router with all 33 OpenAPI paths and security middleware.
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(routes::healthz))
        .route("/metrics", get(routes::metrics))
        .route("/api/v1/auth/status", get(routes::auth_status))
        .route("/api/v1/auth/csrf", get(routes::auth_csrf))
        .route("/api/v1/auth/login", post(routes::auth_login))
        .route("/api/v1/auth/logout", post(routes::auth_logout))
        .route("/api/v1/snapshot", get(routes::get_snapshot))
        .route("/api/v1/stream", get(routes::get_stream))
        .route("/api/v1/history", get(routes::get_history))
        .route("/api/v1/ssd", get(routes::get_ssd))
        .route("/api/v1/processes", get(routes::get_processes))
        .route("/api/v1/processes/{pid}", get(routes::get_process_detail))
        .route(
            "/api/v1/processes/{pid}/action",
            post(routes::post_process_action),
        )
        .route("/api/v1/antigravity", get(routes::get_antigravity))
        .route(
            "/api/v1/antigravity/scan",
            post(routes::post_antigravity_scan),
        )
        .route(
            "/api/v1/antigravity/probe-log",
            post(routes::post_probe_log),
        )
        .route(
            "/api/v1/antigravity/update-component",
            post(routes::post_update_component),
        )
        .route(
            "/api/v1/workspace/audit",
            post(routes::post_workspace_audit),
        )
        .route(
            "/api/v1/workspace/apply-exclusions",
            post(routes::post_workspace_apply),
        )
        .route("/api/v1/remediate", post(routes::post_remediate))
        .route("/api/v1/quarantine", get(routes::get_quarantine))
        .route(
            "/api/v1/quarantine/{item_id}/restore",
            post(routes::post_quarantine_restore),
        )
        .route(
            "/api/v1/cycle/preflight",
            post(routes::post_cycle_preflight),
        )
        .route("/api/v1/cycle/execute", post(routes::post_cycle_execute))
        .route("/api/v1/alerts", get(routes::get_alerts))
        .route(
            "/api/v1/alerts/{alert_id}/state",
            post(routes::post_alert_state),
        )
        .route(
            "/api/v1/policies",
            get(routes::get_policies).post(routes::post_policies),
        )
        .route("/api/v1/audit", get(routes::get_audit))
        .route("/api/v1/audit/verify", get(routes::get_audit_verify))
        .route("/api/v1/storage", get(routes::get_storage))
        .route("/api/v1/storage/action", post(routes::post_storage_action))
        .route(
            "/api/v1/settings",
            get(routes::get_settings).post(routes::post_settings),
        )
        .route("/api/v1/export", get(routes::get_export))
        .fallback(routes::static_fallback)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            security_middleware,
        ))
        .with_state(state)
}

/// Start background sampling, optional initial forensic scan, and serve HTTP or TLS
/// on `listener` until `shutdown` completes, then flush pending rollups.
pub async fn serve_with_listener<F>(
    state: Arc<AppState>,
    listener: TcpListener,
    shutdown: F,
) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let tls_cfg =
        if let (Some(ref cert), Some(ref key)) = (&state.config.tls_cert, &state.config.tls_key) {
            Some(tls::load_tls_config(cert, key)?)
        } else {
            None
        };
    serve_with_listener_and_tls(state, listener, tls_cfg, shutdown).await
}

/// Same as [`serve_with_listener`], accepting an already-validated TLS configuration.
pub async fn serve_with_listener_and_tls<F>(
    state: Arc<AppState>,
    listener: TcpListener,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    shutdown: F,
) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (stop_tx, mut stop_rx) = watch::channel(false);

    // Optional background initial forensic scan.
    if state.config.initial_scan {
        let st = Arc::clone(&state);
        tokio::task::spawn_blocking(move || {
            let _ = st.run_scan(false);
        });
    }

    // Background periodic sampler.
    let sampler_state = Arc::clone(&state);
    let sampler = tokio::spawn(async move {
        loop {
            let interval_sec = sampler_state
                .lock_store()
                .settings()
                .sample_interval_sec
                .max(1);
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_secs(interval_sec)) => {
                    let st = Arc::clone(&sampler_state);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = st.sample_once();
                    }).await;
                }
            }
        }
    });

    // Signal active SSE streams immediately when `shutdown` resolves so graceful
    // draining completes promptly and `shutdown_flush()` runs.
    let sse_shutdown_tx = state.shutdown_tx.clone();
    let stop_tx_sig = stop_tx.clone();
    let shutdown_signal = async move {
        shutdown.await;
        let _ = sse_shutdown_tx.send(true);
        let _ = stop_tx_sig.send(true);
    };

    let app = build_router(Arc::clone(&state));
    let serve_res = match tls_config {
        Some(tls_cfg) => tls::serve_tls(listener, app, tls_cfg, shutdown_signal).await,
        None => axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_signal)
        .await
        .map_err(|e| format!("HTTP server error: {e}")),
    };

    let _ = state.shutdown_tx.send(true);
    let _ = stop_tx.send(true);
    let _ = sampler.await;
    state.shutdown_flush();
    serve_res
}

/// Bind `state.config.host:port` and run `serve_with_listener`.
pub async fn serve<F>(state: Arc<AppState>, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let addr = format_bind_addr(&state.config.host, state.config.port);
    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("Failed to bind {addr}: {e}"))?;
    serve_with_listener(state, listener, shutdown).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_flag_guard_resets_on_panic() {
        let flag = AtomicBool::new(false);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = ScanFlagGuard::new(&flag);
            assert!(flag.load(Ordering::Acquire));
            panic!("simulated scan panic");
        }));
        assert!(res.is_err());
        assert!(!flag.load(Ordering::Acquire));
    }
}
