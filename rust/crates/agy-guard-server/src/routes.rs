//! HTTP route handlers for all 33 OpenAPI paths, SSE streaming, OpenMetrics,
//! and safe static UI asset serving.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use crate::auth::{constant_time_eq, generate_token, parse_cookie, AuthContext};
use crate::{json_error, AppState, SseEvent};
use agy_guard_core::config::{
    apply_settings_patch, home_dir, load_advisories, now_ms, validate_gemini_path,
    validate_workspace_path, VALID_PROCESS_ACTIONS,
};
use agy_guard_core::exporter::build_export;
use agy_guard_core::models::{
    AlertStateResponse, AuthStatus, HealthzResponse, PoliciesResponse, PolicyPatch, SettingsPatch,
    SsdDetailResponse, StorageActionResponse, UpdateComponentRequest,
};
use agy_guard_core::parsers::{compute_ramdisk_advice, format_openmetrics, round2};
use agy_guard_core::scanner::{audit_workspace, probe_task_log};
use agy_guard_core::{EDITION, VERSION};
use agy_guard_store::{
    apply_workspace_exclusions, cycle_execute, cycle_preflight, execute_process_action,
    remediate_paths_locked, restore_quarantine_item_locked, run_storage_benchmark,
    update_component_locked, RestoreError, StoreError, ALLOWED_UPDATE_COMPONENTS,
};
use axum::body::Body;
use axum::extract::{FromRequestParts, Path as AxumPath, Query, State};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use bytes::Bytes;
use futures_util::stream;
use http::request::Parts;
use http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;

const MAX_STATIC_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Query-string extractor that maps parse errors to a JSON `400 invalid_query` envelope.
pub struct JsonQuery<T>(pub T);

impl<T, S> FromRequestParts<S> for JsonQuery<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(val)| Self(val))
            .map_err(|_| {
                json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_query",
                    "Invalid query parameter.",
                )
            })
    }
}

fn deserialize_opt_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt.as_deref().map(str::trim) {
        None => Ok(None),
        Some(s) if s.eq_ignore_ascii_case("true") || s == "1" => Ok(Some(true)),
        Some(s) if s.eq_ignore_ascii_case("false") || s == "0" => Ok(Some(false)),
        Some(_) => Err(serde::de::Error::custom(
            "expected boolean (true, false, 1, or 0)",
        )),
    }
}

fn parse_json_body<T: DeserializeOwned>(bytes: &Bytes) -> Result<T, Response> {
    if bytes.is_empty() {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            "Request body must be a valid JSON object.",
        ));
    }
    serde_json::from_slice::<T>(bytes).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            "Request body contains invalid JSON or unexpected field types.",
        )
    })
}

fn parse_optional_json_body<T: DeserializeOwned + Default>(bytes: &Bytes) -> Result<T, Response> {
    if bytes.is_empty() {
        return Ok(T::default());
    }
    parse_json_body(bytes)
}

fn map_store_err(err: StoreError) -> Response {
    match err {
        StoreError::InvalidInput(msg) => json_error(StatusCode::BAD_REQUEST, "invalid_input", &msg),
        StoreError::NotFound(msg) => json_error(StatusCode::NOT_FOUND, "not_found", &msg),
        StoreError::ReadOnly => json_error(
            StatusCode::FORBIDDEN,
            "read_only",
            "Database is opened in read-only mode.",
        ),
        StoreError::Sql(e) => {
            tracing::error!("storage query failed: {e}");
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage_error",
                "A storage operation failed.",
            )
        }
        StoreError::Io(e) => {
            tracing::error!("storage I/O failed: {e}");
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "io_error",
                "A local storage I/O operation failed.",
            )
        }
    }
}

pub async fn healthz(State(state): State<Arc<AppState>>) -> Json<HealthzResponse> {
    Json(HealthzResponse {
        status: "ok".to_string(),
        version: VERSION.to_string(),
        edition: EDITION.to_string(),
        uptime_sec: round2(state.started_at.elapsed().as_secs_f64()),
    })
}

pub async fn metrics(State(state): State<Arc<AppState>>) -> Response {
    let snap = state.current_snapshot();
    let text = format_openmetrics(&snap);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    )
        .into_response()
}

pub async fn auth_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Json<AuthStatus> {
    let now = now_ms();
    match state.auth.authenticate_with_touch(&headers, now, false) {
        Some(ctx) => Json(AuthStatus {
            authenticated: true,
            role: Some(ctx.role.as_str().to_string()),
            auth_mode: "token".to_string(),
            tls_enabled: state.auth.tls_enabled,
            expires_at_ms: ctx.expires_at_ms,
            csrf_token: ctx.csrf_token,
        }),
        None => Json(AuthStatus {
            authenticated: false,
            role: None,
            auth_mode: "token".to_string(),
            tls_enabled: state.auth.tls_enabled,
            expires_at_ms: None,
            csrf_token: None,
        }),
    }
}

pub async fn auth_csrf(State(state): State<Arc<AppState>>) -> Response {
    let token = generate_token();
    let cookie = state.auth.build_csrf_cookie(&token);
    let mut resp = Json(json!({ "csrf_token": token })).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

#[derive(Deserialize)]
struct LoginRequest {
    token: String,
}

pub async fn auth_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let cookie_csrf = parse_cookie(&headers, state.auth.csrf_cookie_name());
    let header_csrf = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let csrf_ok = match (cookie_csrf.as_deref(), header_csrf) {
        (Some(c), Some(h)) => constant_time_eq(c, h),
        _ => false,
    };
    if !csrf_ok {
        return json_error(
            StatusCode::FORBIDDEN,
            "csrf_invalid",
            "Missing or invalid CSRF token. Request /api/v1/auth/csrf first.",
        );
    }
    let req: LoginRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.token.is_empty() || req.token.len() > 512 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Token length must be between 1 and 512 characters.",
        );
    }
    let Some(role) = state.auth.verify_token(&req.token) else {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "Invalid access token.",
        );
    };
    let now = now_ms();
    let (sid, rec) = state.auth.create_session(role, now);
    let cookie = state.auth.build_session_cookie(&sid);
    let mut resp = Json(json!({
        "authenticated": true,
        "role": role.as_str(),
        "csrf_token": rec.csrf_token,
        "expires_at_ms": rec.expires_at_ms,
    }))
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

pub async fn auth_logout(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    if let Some(ref sid) = ctx.session_id {
        state.auth.revoke_session(sid);
    }
    let clear = state.auth.build_clear_session_cookie();
    let mut resp = Json(json!({ "ok": true })).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

pub async fn get_snapshot(State(state): State<Arc<AppState>>) -> Response {
    Json(state.current_snapshot()).into_response()
}

pub async fn get_stream(State(state): State<Arc<AppState>>) -> Response {
    let initial = state.current_snapshot();
    let initial_json = serde_json::to_string(&initial).unwrap_or_else(|_| "{}".to_string());
    let rx = state.sse_tx.subscribe();
    let shutdown_rx = state.shutdown_tx.subscribe();
    let hb = state.config.sse_heartbeat_interval;

    let s = stream::unfold(
        (Some(initial_json), rx, shutdown_rx, hb),
        |(first, mut rx, mut shutdown_rx, hb)| async move {
            if *shutdown_rx.borrow() {
                return None;
            }
            if let Some(payload) = first {
                let ev = Event::default().event("snapshot").data(payload);
                return Some((Ok::<Event, Infallible>(ev), (None, rx, shutdown_rx, hb)));
            }
            loop {
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow_and_update() {
                            return None;
                        }
                    }
                    msg = rx.recv() => match msg {
                        Ok(SseEvent::Snapshot(data)) => {
                            return Some((Ok(Event::default().event("snapshot").data(data)), (None, rx, shutdown_rx, hb)));
                        }
                        Ok(SseEvent::Alert(data)) => {
                            return Some((Ok(Event::default().event("alert").data(data)), (None, rx, shutdown_rx, hb)));
                        }
                        Err(RecvError::Lagged(_)) => continue,
                        Err(RecvError::Closed) => return None,
                    },
                    _ = tokio::time::sleep(hb) => {
                        let data = json!({"ts_ms": now_ms()}).to_string();
                        return Some((Ok(Event::default().event("heartbeat").data(data)), (None, rx, shutdown_rx, hb)));
                    }
                }
            }
        },
    );
    Sse::new(s).into_response()
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    range: Option<String>,
}

pub async fn get_history(
    State(state): State<Arc<AppState>>,
    JsonQuery(q): JsonQuery<HistoryQuery>,
) -> Response {
    let range = q.range.as_deref().unwrap_or("1h");
    let now = now_ms();
    let res = state.lock_store().query_history(range, now);
    match res {
        Ok(h) => Json(h).into_response(),
        Err(e) => map_store_err(e),
    }
}

pub async fn get_ssd(State(state): State<Arc<AppState>>) -> Response {
    let snap = state.current_snapshot();
    let catalog = load_advisories();
    let (smart_history, daily_writers) = {
        let store = state.lock_store();
        match (
            store.list_smart_history(0, 500),
            store.list_daily_writers(100),
        ) {
            (Ok(s), Ok(d)) => (s, d),
            (Err(e), _) | (_, Err(e)) => return map_store_err(e),
        }
    };
    let ramdisk_advice = compute_ramdisk_advice(&snap.host.os_name, &snap.memory);
    Json(SsdDetailResponse {
        ssd: snap.ssd,
        volumes: snap.volumes,
        nominal_tbw_presets: catalog.nominal_tbw_presets,
        by_category: snap.processes_summary.by_category,
        top_writers: snap.top_writers,
        smart_history,
        daily_writers,
        ramdisk_advice,
    })
    .into_response()
}

#[derive(Deserialize)]
pub struct ProcessesQuery {
    category: Option<String>,
    q: Option<String>,
    sort: Option<String>,
    order: Option<String>,
    limit: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_opt_bool")]
    orphans_only: Option<bool>,
}

pub async fn get_processes(
    State(state): State<Arc<AppState>>,
    JsonQuery(q): JsonQuery<ProcessesQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(250);
    if !(1..=1000).contains(&limit) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "limit must be between 1 and 1000.",
        );
    }
    let resp = state.lock_collector().query_processes(
        q.category.as_deref(),
        q.q.as_deref(),
        q.sort.as_deref().unwrap_or("phys_written_bytes"),
        q.order.as_deref().unwrap_or("desc"),
        limit,
        q.orphans_only.unwrap_or(false),
    );
    Json(resp).into_response()
}

pub async fn get_process_detail(
    State(state): State<Arc<AppState>>,
    AxumPath(pid_raw): AxumPath<String>,
) -> Response {
    let Ok(pid) = pid_raw.parse::<u32>() else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_pid",
            "PID must be a non-negative integer.",
        );
    };
    match state.lock_collector().process_detail(pid) {
        Some(detail) => Json(detail).into_response(),
        None => json_error(StatusCode::NOT_FOUND, "not_found", "Process not found."),
    }
}

#[derive(Deserialize)]
struct ProcessActionRequest {
    action: String,
    nice_delta: Option<i32>,
    #[serde(default)]
    dry_run: bool,
    reason: Option<String>,
}

pub async fn post_process_action(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    AxumPath(pid_raw): AxumPath<String>,
    body: Bytes,
) -> Response {
    let Ok(pid) = pid_raw.parse::<u32>() else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_pid",
            "PID must be a non-negative integer.",
        );
    };
    let req: ProcessActionRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.reason.as_ref().is_some_and(|r| r.len() > 500) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "reason must be 500 characters or fewer.",
        );
    }
    if req.action == "renice" && req.nice_delta.is_some_and(|d| !(1..=20).contains(&d)) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "nice_delta must be between 1 and 20.",
        );
    }
    let proc_opt = state
        .lock_collector()
        .latest_processes()
        .iter()
        .find(|p| p.pid == pid)
        .cloned();
    let is_reserved =
        pid <= 1 || pid == state.proc_ctrl.self_pid() || pid == state.proc_ctrl.parent_pid();
    let is_missing =
        !is_reserved && proc_opt.is_none() && VALID_PROCESS_ACTIONS.contains(&req.action.as_str());
    let mut store = state.lock_store();
    let mut resp = execute_process_action(
        &mut store,
        state.proc_ctrl.as_ref(),
        pid,
        proc_opt.as_ref(),
        &req.action,
        req.nice_delta,
        req.dry_run,
        req.reason.as_deref(),
        ctx.role.as_str(),
        now_ms(),
    );
    let status = if is_missing {
        resp.error_code = Some("not_found".to_string());
        StatusCode::NOT_FOUND
    } else if resp.outcome == "denied" {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::OK
    };
    (status, Json(resp)).into_response()
}

pub async fn get_antigravity(State(state): State<Arc<AppState>>) -> Response {
    Json(state.current_report()).into_response()
}

#[derive(Deserialize, Default)]
struct ScanRequest {
    #[serde(default)]
    include_deep_sizes: bool,
}

pub async fn post_antigravity_scan(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let req: ScanRequest = match parse_optional_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let st = Arc::clone(&state);
    match tokio::task::spawn_blocking(move || st.run_scan(req.include_deep_sizes)).await {
        Ok(report) => Json(report).into_response(),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "scan_failed",
            "Forensic scan task failed.",
        ),
    }
}

#[derive(Deserialize)]
struct ProbeLogRequest {
    path: String,
    duration_ms: Option<u64>,
    interval_ms: Option<u64>,
}

pub async fn post_probe_log(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let req: ProbeLogRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.path.is_empty() || req.path.len() > 4096 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Invalid path length.",
        );
    }
    let duration_ms = req.duration_ms.unwrap_or(3000);
    let interval_ms = req.interval_ms.unwrap_or(20);
    if !(200..=10_000).contains(&duration_ms) || !(5..=200).contains(&interval_ms) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "duration_ms must be 200..=10000 and interval_ms must be 5..=200.",
        );
    }
    let roots = state.lock_store().settings().gemini_roots.clone();
    let canon = match validate_gemini_path(Path::new(&req.path), &roots) {
        Ok(p) => p,
        Err(msg) => return json_error(StatusCode::FORBIDDEN, "path_forbidden", &msg),
    };
    let st = Arc::clone(&state);
    let res = tokio::task::spawn_blocking(move || {
        let sampler = || {
            let snap = st.current_snapshot();
            (
                snap.processes_summary.agy_phys_written_bytes,
                snap.processes_summary.agy_logical_written_bytes,
            )
        };
        probe_task_log(&canon, duration_ms, interval_ms, Some(&sampler))
    })
    .await;
    match res {
        Ok(Ok(report)) => Json(report).into_response(),
        Ok(Err(msg)) => json_error(StatusCode::BAD_REQUEST, "probe_failed", &msg),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "probe_failed",
            "Log probe task failed.",
        ),
    }
}

pub async fn post_update_component(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let req: UpdateComponentRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if !ALLOWED_UPDATE_COMPONENTS.contains(&req.component.as_str()) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Unknown component; expected one of the supported Antigravity components.",
        );
    }
    let update_guard = if req.dry_run {
        None
    } else {
        match state.try_acquire_update_guard() {
            Some(g) => Some(g),
            None => {
                return json_error(
                    StatusCode::CONFLICT,
                    "update_in_progress",
                    "Another component update is already running.",
                );
            }
        }
    };
    let st = Arc::clone(&state);
    let actor = ctx.role.as_str().to_string();
    let res = tokio::task::spawn_blocking(move || {
        let _guard = update_guard;
        let report = st.current_report();
        let home = home_dir().unwrap_or_else(|| PathBuf::from("/"));
        let rescan = || st.run_scan(false);
        update_component_locked(
            &st.store,
            &req.component,
            req.dry_run,
            &report,
            &actor,
            &home,
            st.updater_runner.as_ref(),
            st.updater_search.as_ref(),
            Some(&rescan),
            now_ms(),
        )
    })
    .await;
    match res {
        Ok(Ok(resp)) => Json(resp).into_response(),
        Ok(Err(msg)) => json_error(StatusCode::BAD_REQUEST, "invalid_input", &msg),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "update_failed",
            "Component update task failed.",
        ),
    }
}

#[derive(Deserialize)]
struct WorkspaceAuditRequest {
    path: String,
}

pub async fn post_workspace_audit(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let req: WorkspaceAuditRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.path.is_empty() || req.path.len() > 4096 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Invalid path length.",
        );
    }
    let roots = state.lock_store().settings().workspace_roots.clone();
    let canon = match validate_workspace_path(Path::new(&req.path), &roots) {
        Ok(p) => p,
        Err(msg) => return json_error(StatusCode::FORBIDDEN, "path_forbidden", &msg),
    };
    match tokio::task::spawn_blocking(move || audit_workspace(&canon)).await {
        Ok(report) => Json(report).into_response(),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "audit_failed",
            "Workspace audit task failed.",
        ),
    }
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct WorkspaceApplyRequest {
    path: String,
    target: String,
    #[serde(default = "default_true")]
    dry_run: bool,
}

pub async fn post_workspace_apply(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let req: WorkspaceApplyRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.path.is_empty() || req.path.len() > 4096 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Invalid path length.",
        );
    }
    let roots = state.lock_store().settings().workspace_roots.clone();
    let canon = match validate_workspace_path(Path::new(&req.path), &roots) {
        Ok(p) => p,
        Err(msg) => return json_error(StatusCode::FORBIDDEN, "path_forbidden", &msg),
    };
    let mut store = state.lock_store();
    match apply_workspace_exclusions(
        &mut store,
        &canon,
        &req.target,
        req.dry_run,
        ctx.role.as_str(),
        now_ms(),
    ) {
        Ok(resp) => Json(resp).into_response(),
        Err(msg) => json_error(StatusCode::BAD_REQUEST, "apply_failed", &msg),
    }
}

#[derive(Deserialize)]
struct RemediateRequest {
    kind: String,
    paths: Vec<String>,
    #[serde(default = "default_true")]
    compress: bool,
    #[serde(default = "default_true")]
    dry_run: bool,
    reason: Option<String>,
}

pub async fn post_remediate(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let req: RemediateRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.paths.iter().any(|p| p.len() > 4096)
        || req.reason.as_ref().is_some_and(|r| r.len() > 500)
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "Path or reason exceeds maximum allowed length.",
        );
    }
    let st = Arc::clone(&state);
    let actor = ctx.role.as_str().to_string();
    let res = tokio::task::spawn_blocking(move || {
        remediate_paths_locked(
            &st.store,
            st.proc_ctrl.as_ref(),
            &req.kind,
            &req.paths,
            req.compress,
            req.dry_run,
            req.reason.as_deref(),
            &actor,
            now_ms(),
        )
    })
    .await;
    match res {
        Ok(Ok(resp)) => Json(resp).into_response(),
        Ok(Err(msg)) => json_error(StatusCode::BAD_REQUEST, "invalid_input", &msg),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "remediate_failed",
            "Remediation task failed.",
        ),
    }
}

pub async fn get_quarantine(State(state): State<Arc<AppState>>) -> Response {
    match state.lock_store().list_quarantine_items() {
        Ok(items) => Json(json!({ "items": items })).into_response(),
        Err(e) => map_store_err(e),
    }
}

#[derive(Deserialize, Default)]
struct RestoreRequest {
    #[serde(default)]
    dry_run: bool,
}

pub async fn post_quarantine_restore(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    AxumPath(item_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let req: RestoreRequest = match parse_optional_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let st = Arc::clone(&state);
    let actor = ctx.role.as_str().to_string();
    let dry_run = req.dry_run;
    let res = tokio::task::spawn_blocking(move || {
        restore_quarantine_item_locked(&st.store, &item_id, dry_run, &actor, now_ms())
    })
    .await;
    match res {
        Ok(Ok(resp)) => Json(resp).into_response(),
        Ok(Err(RestoreError::NotFound(msg))) => {
            json_error(StatusCode::NOT_FOUND, "not_found", &msg)
        }
        Ok(Err(RestoreError::Conflict(msg))) => {
            json_error(StatusCode::CONFLICT, "restore_conflict", &msg)
        }
        Ok(Err(RestoreError::Forbidden(msg))) => {
            json_error(StatusCode::FORBIDDEN, "path_forbidden", &msg)
        }
        Ok(Err(RestoreError::Invalid(msg))) => {
            json_error(StatusCode::BAD_REQUEST, "restore_failed", &msg)
        }
        Ok(Err(RestoreError::Failed(msg))) => {
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "restore_failed", &msg)
        }
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "restore_failed",
            "Quarantine restore task failed.",
        ),
    }
}

#[derive(Deserialize)]
struct CycleRequest {
    pids: Vec<u32>,
    #[serde(default = "default_true")]
    dry_run: bool,
    #[serde(default)]
    force_if_busy: bool,
    reason: Option<String>,
}

pub async fn post_cycle_preflight(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let req: CycleRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.pids.is_empty() || req.pids.len() > 64 || req.pids.contains(&0) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "pids must contain between 1 and 64 positive integers.",
        );
    }
    let processes = state.lock_collector().latest_processes().to_vec();
    let report = state.current_report();
    let settings = state.lock_store().settings().clone();
    let cooldowns = state.lock_evaluator().cycle_cooldowns_ms.clone();
    let resp = cycle_preflight(
        &req.pids,
        &processes,
        &report,
        &settings,
        state.proc_ctrl.as_ref(),
        &cooldowns,
        now_ms(),
    );
    Json(resp).into_response()
}

pub async fn post_cycle_execute(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let req: CycleRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.pids.is_empty()
        || req.pids.len() > 64
        || req.pids.contains(&0)
        || req.reason.as_ref().is_some_and(|r| r.len() > 500)
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "pids must contain 1..=64 positive integers and reason must be <= 500 chars.",
        );
    }
    let processes = state.lock_collector().latest_processes().to_vec();
    let report = state.current_report();
    let mut store = state.lock_store();
    let mut eval = state.lock_evaluator();
    let resp = cycle_execute(
        &mut store,
        state.proc_ctrl.as_ref(),
        &req.pids,
        &processes,
        &report,
        req.dry_run,
        req.force_if_busy,
        req.reason.as_deref(),
        ctx.role.as_str(),
        &mut eval.cycle_cooldowns_ms,
        now_ms(),
    );
    Json(resp).into_response()
}

#[derive(Deserialize)]
pub struct AlertsQuery {
    state: Option<String>,
    severity: Option<String>,
    category: Option<String>,
    limit: Option<usize>,
}

pub async fn get_alerts(
    State(state): State<Arc<AppState>>,
    JsonQuery(q): JsonQuery<AlertsQuery>,
) -> Response {
    match state.lock_store().list_alerts(
        q.state.as_deref(),
        q.severity.as_deref(),
        q.category.as_deref(),
        q.limit.unwrap_or(200),
    ) {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => map_store_err(e),
    }
}

#[derive(Deserialize)]
struct AlertStateRequest {
    state: String,
    mute_minutes: Option<u64>,
}

pub async fn post_alert_state(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    AxumPath(alert_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let req: AlertStateRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let now = now_ms();
    let mut store = state.lock_store();
    match store.set_alert_state(&alert_id, &req.state, req.mute_minutes, now) {
        Ok(alert) => {
            let seq = store
                .append_audit(
                    ctx.role.as_str(),
                    "alert.state",
                    &alert_id,
                    "ok",
                    &json!({"state": req.state, "mute_minutes": req.mute_minutes}),
                    now,
                )
                .ok()
                .map(|e| e.seq);
            Json(AlertStateResponse {
                ok: true,
                alert,
                audit_seq: seq,
            })
            .into_response()
        }
        Err(e) => map_store_err(e),
    }
}

pub async fn get_policies(State(state): State<Arc<AppState>>) -> Response {
    let store = state.lock_store();
    match store.list_policies() {
        Ok(policies) => Json(PoliciesResponse {
            guard_mode: store.settings().guard_mode.clone(),
            meeting_guard: store.settings().meeting_guard,
            policies,
        })
        .into_response(),
        Err(e) => map_store_err(e),
    }
}

#[derive(Deserialize)]
struct PoliciesUpdateRequest {
    guard_mode: Option<String>,
    meeting_guard: Option<bool>,
    policies: Option<Vec<PolicyPatch>>,
}

pub async fn post_policies(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let req: PoliciesUpdateRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let now = now_ms();
    let mut store = state.lock_store();
    let settings_patch = if req.guard_mode.is_some() || req.meeting_guard.is_some() {
        let patch = SettingsPatch {
            guard_mode: req.guard_mode.clone(),
            meeting_guard: req.meeting_guard,
            ..SettingsPatch::default()
        };
        if let Err(msg) = apply_settings_patch(store.settings(), &patch) {
            return json_error(StatusCode::BAD_REQUEST, "invalid_input", &msg);
        }
        Some(patch)
    } else {
        None
    };
    let mut updated_count = 0usize;
    if let Some(ref patches) = req.policies {
        match store.update_policies(patches, now) {
            Ok(n) => updated_count = n,
            Err(e) => return map_store_err(e),
        }
    }
    if let Some(ref patch) = settings_patch {
        if let Err(e) = store.update_settings(patch, now) {
            return map_store_err(e);
        }
    }
    let gm = store.settings().guard_mode.clone();
    let mg = store.settings().meeting_guard;
    let _ = store.append_audit(
        ctx.role.as_str(),
        "policies.update",
        "policies",
        "ok",
        &json!({
            "guard_mode": gm,
            "meeting_guard": mg,
            "updated_rules": updated_count,
        }),
        now,
    );
    match store.list_policies() {
        Ok(policies) => Json(PoliciesResponse {
            guard_mode: store.settings().guard_mode.clone(),
            meeting_guard: store.settings().meeting_guard,
            policies,
        })
        .into_response(),
        Err(e) => map_store_err(e),
    }
}

#[derive(Deserialize)]
pub struct AuditQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

pub async fn get_audit(
    State(state): State<Arc<AppState>>,
    JsonQuery(q): JsonQuery<AuditQuery>,
) -> Response {
    match state
        .lock_store()
        .list_audit(q.limit.unwrap_or(200), q.offset.unwrap_or(0))
    {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => map_store_err(e),
    }
}

pub async fn get_audit_verify(State(state): State<Arc<AppState>>) -> Response {
    match state.lock_store().verify_audit_chain() {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => map_store_err(e),
    }
}

pub async fn get_storage(State(state): State<Arc<AppState>>) -> Response {
    match state.lock_store().storage_stats(now_ms()) {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => map_store_err(e),
    }
}

#[derive(Deserialize)]
struct StorageActionRequest {
    action: String,
}

pub async fn post_storage_action(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let req: StorageActionRequest = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let now = now_ms();
    match req.action.as_str() {
        "flush" => {
            let mut store = state.lock_store();
            match store.flush(true, now) {
                Ok(rep) => {
                    let detail = serde_json::to_value(&rep).unwrap_or_else(|_| json!({}));
                    let seq = store
                        .append_audit(
                            ctx.role.as_str(),
                            "storage.flush",
                            "sqlite",
                            "ok",
                            &detail,
                            now,
                        )
                        .ok()
                        .map(|e| e.seq);
                    Json(StorageActionResponse {
                        ok: true,
                        action: "flush".to_string(),
                        message: if rep.flushed {
                            "Flushed pending rollups to SQLite.".to_string()
                        } else {
                            "No pending rollups to flush.".to_string()
                        },
                        detail,
                        audit_seq: seq,
                    })
                    .into_response()
                }
                Err(e) => map_store_err(e),
            }
        }
        "compact" => {
            let mut store = state.lock_store();
            match store.compact(now) {
                Ok(detail) => {
                    let seq = store
                        .append_audit(
                            ctx.role.as_str(),
                            "storage.compact",
                            "sqlite",
                            "ok",
                            &detail,
                            now,
                        )
                        .ok()
                        .map(|e| e.seq);
                    Json(StorageActionResponse {
                        ok: true,
                        action: "compact".to_string(),
                        message: "Pruned expired rows and ran incremental vacuum.".to_string(),
                        detail,
                        audit_seq: seq,
                    })
                    .into_response()
                }
                Err(e) => map_store_err(e),
            }
        }
        "integrity_check" => {
            let mut store = state.lock_store();
            match store.integrity_check() {
                Ok(result) => {
                    let ok = result == "ok";
                    let detail = json!({ "quick_check": result });
                    let seq = store
                        .append_audit(
                            ctx.role.as_str(),
                            "storage.integrity_check",
                            "sqlite",
                            if ok { "ok" } else { "failed" },
                            &detail,
                            now,
                        )
                        .ok()
                        .map(|e| e.seq);
                    Json(StorageActionResponse {
                        ok,
                        action: "integrity_check".to_string(),
                        message: if ok {
                            "SQLite quick_check passed.".to_string()
                        } else {
                            "SQLite quick_check reported an issue.".to_string()
                        },
                        detail,
                        audit_seq: seq,
                    })
                    .into_response()
                }
                Err(e) => map_store_err(e),
            }
        }
        "benchmark" => {
            // Bounded to 120 samples via HTTP and runs strictly in a temp dir.
            let res = tokio::task::spawn_blocking(|| run_storage_benchmark(120)).await;
            match res {
                Ok(Ok(rep)) => {
                    let detail = serde_json::to_value(&rep).unwrap_or_else(|_| json!({}));
                    let mut store = state.lock_store();
                    store.set_last_benchmark(rep);
                    let seq = store
                        .append_audit(
                            ctx.role.as_str(),
                            "storage.benchmark",
                            "tempdir",
                            "ok",
                            &json!({"sample_count": 120}),
                            now,
                        )
                        .ok()
                        .map(|e| e.seq);
                    Json(StorageActionResponse {
                        ok: true,
                        action: "benchmark".to_string(),
                        message: "Completed bounded 120-sample storage benchmark in a temporary directory.".to_string(),
                        detail,
                        audit_seq: seq,
                    })
                    .into_response()
                }
                Ok(Err(e)) => map_store_err(e),
                Err(_) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "benchmark_failed",
                    "Storage benchmark task failed.",
                ),
            }
        }
        _ => json_error(
            StatusCode::BAD_REQUEST,
            "invalid_input",
            "action must be flush, compact, integrity_check, or benchmark.",
        ),
    }
}

pub async fn get_settings(State(state): State<Arc<AppState>>) -> Response {
    let settings = state.lock_store().settings().clone();
    Json(json!({ "settings": settings })).into_response()
}

pub async fn post_settings(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<AuthContext>,
    body: Bytes,
) -> Response {
    let patch: SettingsPatch = match parse_json_body(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let now = now_ms();
    let mut store = state.lock_store();
    match store.update_settings(&patch, now) {
        Ok((settings, changed)) => {
            if !changed.is_empty() {
                let _ = store.append_audit(
                    ctx.role.as_str(),
                    "settings.update",
                    "settings",
                    "ok",
                    &json!({ "changed_keys": changed }),
                    now,
                );
            }
            Json(json!({ "settings": settings })).into_response()
        }
        Err(e) => map_store_err(e),
    }
}

#[derive(Deserialize)]
pub struct ExportQuery {
    format: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_bool")]
    redact: Option<bool>,
}

pub async fn get_export(
    State(state): State<Arc<AppState>>,
    JsonQuery(q): JsonQuery<ExportQuery>,
) -> Response {
    let fmt = q.format.as_deref().unwrap_or("json");
    let redact = q.redact.unwrap_or(true);
    let snap = state.current_snapshot();
    let report = state.current_report();
    let (alerts, storage, audit_verify) = {
        let store = state.lock_store();
        let a = store
            .list_alerts(None, None, None, 200)
            .map(|r| r.alerts)
            .unwrap_or_default();
        let st = store.storage_stats(now_ms()).ok();
        let av = store.verify_audit_chain().ok();
        (a, st, av)
    };
    match build_export(
        fmt,
        redact,
        &snap,
        Some(&report),
        &alerts,
        storage.as_ref(),
        audit_verify.as_ref(),
    ) {
        Ok(bundle) => {
            let mut resp = Response::new(Body::from(bundle.body));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(bundle.content_type),
            );
            let disp = format!("attachment; filename=\"{}\"", bundle.filename);
            if let Ok(hv) = HeaderValue::from_str(&disp) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&bundle.sha256_hex) {
                resp.headers_mut()
                    .insert(http::HeaderName::from_static("x-report-sha256"), hv);
            }
            resp
        }
        Err(msg) => json_error(StatusCode::BAD_REQUEST, "invalid_input", &msg),
    }
}

fn mime_for_path(path: &Path) -> Option<&'static str> {
    match path.extension().and_then(|e| e.to_str())? {
        "html" => Some("text/html; charset=utf-8"),
        "css" => Some("text/css; charset=utf-8"),
        "js" | "mjs" => Some("text/javascript; charset=utf-8"),
        "json" | "map" => Some("application/json; charset=utf-8"),
        "svg" => Some("image/svg+xml"),
        "png" => Some("image/png"),
        "ico" => Some("image/x-icon"),
        "woff2" => Some("font/woff2"),
        "txt" => Some("text/plain; charset=utf-8"),
        _ => None,
    }
}

fn is_allowed_static_rel(rel: &str) -> bool {
    matches!(rel, "index.html" | "styles.css" | "favicon.svg")
        || rel.starts_with("js/")
        || rel.starts_with("assets/")
}

fn has_dot_segment(rel: &str) -> bool {
    rel.split('/').any(|seg| seg.starts_with('.'))
}

/// Safe static UI asset handler with top-level allow-list, dotfile rejection,
/// canonicalize + `starts_with` (403 on escape, no SPA fallback), MIME allow-list,
/// 16 MiB size cap, and zero-read `HEAD`.
pub async fn static_fallback(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
) -> Response {
    let raw_path = uri.path();
    if raw_path.starts_with("/api/") || raw_path == "/api" {
        return json_error(StatusCode::NOT_FOUND, "not_found", "API route not found.");
    }
    if method != Method::GET && method != Method::HEAD {
        return json_error(StatusCode::NOT_FOUND, "not_found", "Resource not found.");
    }
    let lower = raw_path.to_ascii_lowercase();
    if raw_path.contains('\0')
        || raw_path.contains('\\')
        || raw_path.contains("..")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return json_error(
            StatusCode::FORBIDDEN,
            "path_forbidden",
            "Invalid asset path.",
        );
    }
    let rel = raw_path.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    if has_dot_segment(rel) {
        return json_error(
            StatusCode::FORBIDDEN,
            "path_forbidden",
            "Hidden asset paths are not served.",
        );
    }
    let Some(ref web_dir) = state.config.web_dir else {
        return json_error(
            StatusCode::NOT_FOUND,
            "ui_unavailable",
            "Web UI directory is not configured.",
        );
    };
    let Ok(canon_root) = std::fs::canonicalize(web_dir) else {
        return json_error(
            StatusCode::NOT_FOUND,
            "ui_unavailable",
            "Web UI directory does not exist.",
        );
    };

    let candidate = canon_root.join(rel);
    let has_ext = Path::new(rel).extension().is_some();
    let allowed_rel = is_allowed_static_rel(rel);

    let target = match std::fs::symlink_metadata(&candidate) {
        Ok(sym) => match std::fs::canonicalize(&candidate) {
            Ok(c) if !c.starts_with(&canon_root) => {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "path_forbidden",
                    "Asset path escapes the web root.",
                );
            }
            Err(_) if sym.file_type().is_symlink() => {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "path_forbidden",
                    "Invalid symlinked asset path.",
                );
            }
            Ok(c) if c.is_file() => {
                let canon_rel = c
                    .strip_prefix(&canon_root)
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if has_dot_segment(&canon_rel) {
                    return json_error(
                        StatusCode::FORBIDDEN,
                        "path_forbidden",
                        "Hidden asset paths are not served.",
                    );
                }
                if allowed_rel && is_allowed_static_rel(&canon_rel) {
                    Some(c)
                } else {
                    None
                }
            }
            _ => None,
        },
        Err(_) => {
            if !has_ext && !rel.starts_with("js/") && !rel.starts_with("assets/") {
                let idx = canon_root.join("index.html");
                match std::fs::canonicalize(&idx) {
                    Ok(c) if !c.starts_with(&canon_root) => {
                        return json_error(
                            StatusCode::FORBIDDEN,
                            "path_forbidden",
                            "Asset path escapes the web root.",
                        );
                    }
                    Ok(c) if c.is_file() => Some(c),
                    _ => None,
                }
            } else {
                None
            }
        }
    };

    let Some(file_path) = target else {
        return json_error(StatusCode::NOT_FOUND, "not_found", "Asset not found.");
    };
    let Some(mime) = mime_for_path(&file_path) else {
        return json_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "Asset type is not served.",
        );
    };
    let Ok(meta) = std::fs::metadata(&file_path) else {
        return json_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "Asset could not be read.",
        );
    };
    if meta.len() > MAX_STATIC_FILE_BYTES {
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "asset_too_large",
            "Asset exceeds the 16 MiB size limit.",
        );
    }
    let (body, content_len) = if method == Method::HEAD {
        (Body::empty(), meta.len())
    } else {
        let Ok(file) = std::fs::File::open(&file_path) else {
            return json_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "Asset could not be read.",
            );
        };
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        if file
            .take(MAX_STATIC_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_err()
        {
            return json_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "Asset could not be read.",
            );
        }
        if bytes.len() as u64 > MAX_STATIC_FILE_BYTES {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "asset_too_large",
                "Asset exceeds the 16 MiB size limit.",
            );
        }
        let len = bytes.len() as u64;
        (Body::from(bytes), len)
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    if let Ok(hv) = HeaderValue::from_str(&content_len.to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, hv);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn store_error_mapping_hides_internal_details() {
        let r_io = map_store_err(StoreError::Io("secret /internal/path".into()));
        assert_eq!(r_io.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let b_io = String::from_utf8_lossy(&r_io.into_body().collect().await.unwrap().to_bytes())
            .into_owned();
        assert!(!b_io.contains("secret") && b_io.contains("io_error"));

        let bad = agy_guard_store::Store::open_readonly(Path::new("/nonexistent/sql.db"))
            .err()
            .unwrap();
        let r_sql = map_store_err(bad);
        assert_eq!(r_sql.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let b_sql = String::from_utf8_lossy(&r_sql.into_body().collect().await.unwrap().to_bytes())
            .into_owned();
        assert!(!b_sql.contains("nonexistent") && b_sql.contains("storage_error"));
    }
}
