//! HTTP, security, auth, RBAC, CSRF, rate-limit, SSE, static-file, and TLS tests
//! for `agy-guard-server`.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use agy_guard_core::collector::{Collector, PlatformProbe, RawProcess, RawSample};
use agy_guard_core::config::{default_settings, now_ms, sha256_hex};
use agy_guard_core::models::{FdInfo, HostInfo, MemoryInfo, NvmeSmart, SsdInfo, VolumeInfo};
use agy_guard_server::auth::*;
use agy_guard_server::tls::load_tls_config;
use agy_guard_server::{
    build_router, serve, serve_with_listener, validate_bind_policy, AppState, ServerConfig,
    SseEvent, MAX_BODY_BYTES,
};
use agy_guard_store::{ProcessControl, Store};
use agy_guard_sys::PosixSignal;
use axum::body::Body;
use http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{json, Value};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tower::ServiceExt;

const ADMIN_TOK: &str = "test-admin-token-0123456789abcdef";
const VIEWER_TOK: &str = "test-viewer-token-0123456789abcdef";

struct StaticProbe;
impl PlatformProbe for StaticProbe {
    fn sample(&self, ts_ms: i64) -> RawSample {
        RawSample {
            captured_at_ms: ts_ms,
            host: HostInfo {
                hostname: "node-alpha".into(),
                os_name: "Linux".into(),
                os_version: "13".into(),
                arch: "aarch64".into(),
                username: "alice".into(),
                uptime_sec: 3600,
                ..Default::default()
            },
            memory: MemoryInfo {
                total_bytes: 16 * 1024 * 1024 * 1024,
                used_bytes: 4 * 1024 * 1024 * 1024,
                available_bytes: 12 * 1024 * 1024 * 1024,
                pressure_level: 1,
                pressure_label: "normal".into(),
                ..Default::default()
            },
            ssd: SsdInfo {
                available: true,
                source_kind: "smartctl_json".into(),
                device_id: "nvme0n1".into(),
                model_name: "TestNVMe".into(),
                serial_masked: "****9999".into(),
                smart: NvmeSmart {
                    percentage_used: Some(5),
                    temperature_c: Some(33.0),
                    ..Default::default()
                },
                ..Default::default()
            },
            volumes: vec![VolumeInfo {
                mount_point: "/".into(),
                free_pct: 60.0,
                is_primary_data: true,
                ..Default::default()
            }],
            fds: FdInfo {
                open_fds: 100,
                max_fds: 10_000,
                ..Default::default()
            },
            processes: vec![
                RawProcess {
                    pid: 1,
                    ppid: 0,
                    uid: 0,
                    name: "init".into(),
                    ..Default::default()
                },
                RawProcess {
                    pid: 300,
                    ppid: 1,
                    uid: 501,
                    name: "worker".into(),
                    phys_written_bytes: 4096,
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    }
}

struct StubCtrl;
impl ProcessControl for StubCtrl {
    fn self_pid(&self) -> u32 {
        100
    }
    fn parent_pid(&self) -> u32 {
        99
    }
    fn current_uid(&self) -> u32 {
        501
    }
    fn pid_alive(&self, pid: u32) -> bool {
        pid == 1 || pid == 300
    }
    fn send_signal(&self, _pid: u32, _sig: PosixSignal) -> Result<(), String> {
        Ok(())
    }
    fn set_nice(&self, _pid: u32, delta: i32) -> Result<i32, String> {
        Ok(delta)
    }
}

fn make_state(td: &tempfile::TempDir, mut cfg: ServerConfig, tls: bool) -> Arc<AppState> {
    let groot = td.path().join("gemini");
    let wroot = td.path().join("ws");
    let qdir = td.path().join("quarantine");
    fs::create_dir_all(groot.join("antigravity/daemon")).unwrap();
    fs::create_dir_all(groot.join("antigravity/brain/c1/.system_generated/tasks")).unwrap();
    fs::create_dir_all(&wroot).unwrap();
    let mut settings = default_settings();
    settings.gemini_roots = vec![groot.to_string_lossy().into_owned()];
    settings.workspace_roots = vec![wroot.to_string_lossy().into_owned()];
    settings.quarantine_dir = qdir.to_string_lossy().into_owned();
    let store = Store::open_memory(Some(settings)).unwrap();
    if cfg.api_rate_per_min == 120 {
        cfg.api_rate_per_min = 1000;
        cfg.api_rate_burst = 500;
    }
    let auth = AuthManager::new(ADMIN_TOK.into(), Some(VIEWER_TOK.into()), tls);
    let col = Collector::new(Box::new(StaticProbe)).with_identity(100, 99, 501);
    AppState::new(cfg, auth, store, col, Arc::new(StubCtrl))
}

async fn body_text(resp: axum::response::Response) -> String {
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&b).into_owned()
}

fn assert_security_headers(
    resp: &axum::response::Response,
    expect_no_store: bool,
    expect_hsts: bool,
) {
    let h = resp.headers();
    assert!(h
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));
    assert_eq!(h.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert_eq!(h.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(h.get(header::REFERRER_POLICY).unwrap(), "no-referrer");
    assert!(h.get("permissions-policy").is_some());
    assert_eq!(h.get("cross-origin-opener-policy").unwrap(), "same-origin");
    assert_eq!(
        h.get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );
    if expect_no_store {
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "no-store");
    }
    assert_eq!(
        h.get(header::STRICT_TRANSPORT_SECURITY).is_some(),
        expect_hsts
    );
}

fn extract_cookie_pair(resp: &axum::response::Response, name: &str) -> String {
    for v in resp.headers().get_all(header::SET_COOKIE) {
        let s = v.to_str().unwrap();
        if s.starts_with(&format!("{name}=")) {
            return s.split(';').next().unwrap().to_string();
        }
    }
    panic!("missing cookie {name}");
}

#[test]
fn auth_tokens_sessions_ratelimit_and_guards() {
    let td = tempfile::tempdir().unwrap();
    let tf = td.path().join("admin.tok");
    fs::write(&tf, "  file-admin-secret \n").unwrap();
    fs::set_permissions(&tf, fs::Permissions::from_mode(0o644)).unwrap();
    let vf = td.path().join("viewer.tok");
    fs::write(&vf, "file-viewer-secret").unwrap();
    fs::set_permissions(&vf, fs::Permissions::from_mode(0o600)).unwrap();

    let r1 = resolve_tokens(None, Some(&tf), None, Some(&vf), true, None).unwrap();
    assert_eq!(r1.admin_token, "file-admin-secret");
    assert_eq!(r1.viewer_token.as_deref(), Some("file-viewer-secret"));
    assert!(!r1.ephemeral && r1.warnings.len() == 1);

    let r_env = resolve_tokens(Some("env-a"), Some(&tf), Some("env-v"), None, true, None).unwrap();
    assert_eq!(r_env.admin_token, "env-a");
    assert!(resolve_tokens(Some("same"), None, Some("same"), None, false, None).is_err());
    assert!(resolve_tokens(None, None, None, None, true, None).is_err());
    assert!(resolve_tokens(None, None, None, None, false, Some("production")).is_err());
    let r_eph = resolve_tokens(None, None, None, None, false, None).unwrap();
    assert!(r_eph.ephemeral && !r_eph.admin_token.is_empty());

    let empty = td.path().join("empty.tok");
    fs::write(&empty, "  ").unwrap();
    assert!(resolve_tokens(None, Some(&empty), None, None, false, None).is_err());
    assert!(resolve_tokens(None, Some(td.path()), None, None, false, None).is_err());
    assert!(resolve_tokens(None, Some(&td.path().join("nope")), None, None, false, None).is_err());
    let bad_utf8 = td.path().join("bad.tok");
    fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
    assert!(resolve_tokens(None, Some(&bad_utf8), None, None, false, None).is_err());

    assert!(!constant_time_eq("", ""));
    assert!(constant_time_eq("abc", "abc"));
    assert!(!constant_time_eq("abc", "abcd"));

    let am = AuthManager::new("a".into(), Some("v".into()), true).with_timeouts(5000, 2000);
    assert!(am
        .build_session_cookie("s")
        .starts_with("__Host-agy_guard_session=s; HttpOnly; Secure; SameSite=Strict; Path=/"));
    assert!(am.build_clear_session_cookie().contains("Max-Age=0"));
    assert!(am
        .build_csrf_cookie("c")
        .starts_with("__Host-agy_guard_csrf=c;"));
    assert_eq!(am.verify_token("a"), Some(Role::Admin));
    assert_eq!(am.verify_token("v"), Some(Role::Viewer));
    assert_eq!(am.verify_token("x"), None);
    let (sid, _) = am.create_session(Role::Admin, 1000);
    assert!(am.validate_session(&sid, 2000).is_some());
    assert!(am.validate_session(&sid, 4500).is_none()); // idle expired
    assert!(am.validate_session("", 1000).is_none());
    let (sid2, _) = am.create_session(Role::Viewer, 1000);
    assert!(am.validate_session(&sid2, 7000).is_none()); // ttl expired
    let (sid3, _) = am.create_session(Role::Admin, 1000);
    am.revoke_session(&sid3);
    assert!(am.validate_session(&sid3, 1001).is_none());

    // Rate limiter per-IP + global (no global starvation by throttled IP) + refill
    let mut rl = RateLimiter::new(60, 2).with_global(60, 3);
    let ip1 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    assert!(rl.check(ip1, 1000).is_ok());
    assert!(rl.check(ip1, 1000).is_ok());
    assert!(rl.check(ip1, 1000).is_err()); // throttled per-IP; must NOT consume global
    assert!(rl.check(ip1, 1000).is_err()); // repeated rejection still must NOT starve global
    assert!(rl.check(ip2, 1000).is_ok()); // 3rd global token still available for ip2
    assert!(rl.check(ip2, 1000).is_err()); // now global exhausted (3 taken)
    assert!(rl.check(ip1, 5000).is_ok());

    // Host, Origin, bind policy
    let unspec4 = Ipv4Addr::UNSPECIFIED.to_string();
    let unspec6 = Ipv6Addr::UNSPECIFIED.to_string();
    assert!(is_allowed_host("127.0.0.1:8765", "127.0.0.1", &[]));
    assert!(is_allowed_host("[::1]:8765", "127.0.0.1", &[]));
    assert!(is_allowed_host("::1", "127.0.0.1", &[]));
    assert!(is_allowed_host(
        "custom.local:8765",
        "127.0.0.1",
        &["custom.local".into()]
    ));
    assert!(is_allowed_host("10.0.0.5:8765", "10.0.0.5", &[]));
    assert!(!is_allowed_host(&unspec4, &unspec4, &[]));
    assert!(!is_allowed_host(&format!("[{unspec6}]"), &unspec6, &[]));
    assert!(!is_allowed_host("evil.example", "127.0.0.1", &[]));
    assert!(!is_allowed_host("bad:port", "127.0.0.1", &[]));
    assert!(!is_allowed_host("[::1]:bad", "127.0.0.1", &[]));
    assert!(!is_allowed_host("a/b", "127.0.0.1", &[]));

    assert!(is_allowed_origin(
        "http://127.0.0.1:8765",
        "127.0.0.1:8765",
        &[],
        false
    ));
    assert!(!is_allowed_origin(
        "https://127.0.0.1:8765",
        "127.0.0.1:8765",
        &[],
        false
    ));
    assert!(is_allowed_origin(
        "https://127.0.0.1:8765",
        "127.0.0.1:8765",
        &[],
        true
    ));
    assert!(!is_allowed_origin(
        "http://127.0.0.1:8765",
        "127.0.0.1:8765",
        &[],
        true
    ));
    assert!(is_allowed_origin(
        "https://ui.example",
        "127.0.0.1:8765",
        &["https://ui.example".into()],
        false
    ));
    assert!(!is_allowed_origin(
        "http://127.0.0.1:9999",
        "127.0.0.1:8765",
        &[],
        false
    ));
    assert!(!is_allowed_origin("null", "127.0.0.1:8765", &[], false));
    assert!(!is_allowed_origin("NULL", "127.0.0.1:8765", &[], false));
    assert!(!is_allowed_origin(
        "*",
        "127.0.0.1:8765",
        &["*".into()],
        false
    ));
    assert!(!is_allowed_origin(
        "https://*.example",
        "127.0.0.1:8765",
        &["https://*.example".into()],
        true
    ));
    assert!(!is_allowed_origin(
        "ftp://127.0.0.1:8765",
        "127.0.0.1:8765",
        &[],
        false
    ));
    for bad in [
        "http://127.0.0.1:8765/path",
        "http://127.0.0.1:8765?q=1",
        "http://127.0.0.1:8765#frag",
        "http://user@127.0.0.1:8765",
    ] {
        assert!(
            !is_allowed_origin(bad, "127.0.0.1:8765", &[], false),
            "{bad}"
        );
    }

    // Bind host normalization & display URL formatting
    assert_eq!(normalize_bind_host(" [::1] "), "::1");
    assert_eq!(format_bind_addr("::1", 8765), "[::1]:8765");
    assert_eq!(format_bind_addr("[::1]", 8765), "[::1]:8765");
    assert_eq!(format_bind_addr("127.0.0.1", 8765), "127.0.0.1:8765");
    assert_eq!(
        format_display_url(&unspec4, 9000, false),
        "http://127.0.0.1:9000"
    );
    assert_eq!(
        format_display_url(&unspec6, 9000, true),
        "https://[::1]:9000"
    );
    assert_eq!(
        format_display_url("[::1]", 9001, false),
        "http://[::1]:9001"
    );
    assert_eq!(
        format_display_url("127.0.0.1", 9002, true),
        "https://127.0.0.1:9002"
    );

    let c = PathBuf::from("c.pem");
    let k = PathBuf::from("k.pem");
    assert!(validate_bind_policy("127.0.0.1", false, None, None, false).is_ok());
    assert!(validate_bind_policy("127.0.0.1", false, Some(&c), None, false).is_err());
    assert!(validate_bind_policy(&unspec4, false, None, None, false).is_err());
    assert!(validate_bind_policy(&unspec4, true, None, None, false).is_err());
    assert!(validate_bind_policy(&unspec4, true, Some(&c), Some(&k), false).is_ok());
    assert!(validate_bind_policy(&unspec4, true, None, None, true).is_ok());
}

#[tokio::test]
async fn all_routes_security_rbac_csrf_sse_and_static() {
    let td = tempfile::tempdir().unwrap();
    let web = td.path().join("web");
    fs::create_dir_all(web.join("js")).unwrap();
    fs::create_dir_all(web.join("assets")).unwrap();
    fs::write(web.join("index.html"), "<html>ok</html>").unwrap();
    fs::write(web.join("styles.css"), "body{}").unwrap();
    fs::write(web.join("js/app.js"), "export {}").unwrap();
    fs::write(web.join("js/.hidden.js"), "nope").unwrap();
    fs::write(web.join(".env"), "SECRET=1").unwrap();
    fs::write(web.join("favicon.svg"), "<svg/>").unwrap();
    fs::write(web.join("assets/icon.png"), [0u8; 4]).unwrap();
    fs::write(web.join("assets/favicon.ico"), [0u8; 4]).unwrap();
    fs::write(web.join("assets/font.woff2"), [0u8; 4]).unwrap();
    fs::write(web.join("assets/robots.txt"), "ok").unwrap();
    fs::write(web.join("assets/meta.json"), "{}").unwrap();
    fs::write(web.join("assets/secret.sh"), "echo no").unwrap();
    fs::write(web.join("robots.txt"), "top-level-disallowed").unwrap();
    fs::write(web.join("secret.sh"), "echo no").unwrap();
    fs::File::create(web.join("assets/huge.txt"))
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    let outside = td.path().join("outside.txt");
    fs::write(&outside, "secret").unwrap();
    symlink(&outside, web.join("assets/escape.txt")).unwrap();
    symlink(&outside, web.join("escape_noext")).unwrap();
    symlink(
        td.path().join("does_not_exist"),
        web.join("assets/dangling.txt"),
    )
    .unwrap();
    symlink(web.join(".env"), web.join("assets/dotlink.txt")).unwrap();

    let cfg = ServerConfig {
        web_dir: Some(web),
        initial_scan: false,
        sse_heartbeat_interval: Duration::from_millis(80),
        ..Default::default()
    };
    let state = make_state(&td, cfg, false);
    let app = build_router(Arc::clone(&state));

    // Seed an alert and a dead daemon + task log
    let alert_id = state
        .lock_store()
        .upsert_alert(
            "fp",
            "cpu_total_pct",
            "cpu",
            "warning",
            "CPU",
            "high",
            "hint",
            &json!({}),
            now_ms(),
        )
        .unwrap()
        .0
        .alert_id;
    let hub_dead = td.path().join("gemini/antigravity/daemon/hub_999.json");
    fs::write(
        &hub_dead,
        r#"{"pid":999,"lsVersion":"2.39.0","csrfToken":"NOPE"}"#,
    )
    .unwrap();
    let tlog = td
        .path()
        .join("gemini/antigravity/brain/c1/.system_generated/tasks/task-1.log");
    fs::write(&tlog, "hello\n").unwrap();

    let req = |m: Method, uri: &str, tok: Option<&str>, body: Body, ct: Option<&str>| {
        let mut b = Request::builder()
            .method(m)
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8765");
        if let Some(t) = tok {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        if let Some(c) = ct {
            b = b.header(header::CONTENT_TYPE, c);
        }
        b.body(body).unwrap()
    };

    // Public healthz + security headers
    let r = app
        .clone()
        .oneshot(req(Method::GET, "/healthz", None, Body::empty(), None))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_security_headers(&r, false, false);
    let v: Value = serde_json::from_str(&body_text(r).await).unwrap();
    assert_eq!(v["edition"], "rust");

    // Disallowed methods -> 405
    for m in [Method::PUT, Method::DELETE, Method::PATCH, Method::TRACE] {
        let r = app
            .clone()
            .oneshot(req(m, "/healthz", None, Body::empty(), None))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            r.headers().get(header::ALLOW).unwrap(),
            "GET, HEAD, POST, OPTIONS"
        );
        assert_security_headers(&r, false, false);
    }

    // Missing and invalid Host -> 403
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .header(header::HOST, "evil.test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // OPTIONS & Origin checks
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/api/v1/snapshot")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::ORIGIN, "http://127.0.0.1:8765")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        r.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "http://127.0.0.1:8765"
    );
    assert_eq!(r.headers().get(header::VARY).unwrap(), "Origin");
    assert_eq!(
        r.headers().get(header::ACCESS_CONTROL_MAX_AGE).unwrap(),
        "600"
    );
    assert!(r
        .headers()
        .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
        .is_none());
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/api/v1/snapshot")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::ORIGIN, "https://evil.test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Unauth & query-param token rejected -> 401
    let r = app
        .clone()
        .oneshot(req(
            Method::GET,
            &format!("/api/v1/snapshot?token={ADMIN_TOK}"),
            None,
            Body::empty(),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_security_headers(&r, true, false);
    let r = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/settings",
            None,
            Body::empty(),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/snapshot",
            Some("wrong"),
            Body::empty(),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 413 (Content-Length & streaming) and 415
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/settings")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::CONTENT_LENGTH, "70000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let big = vec![b'a'; MAX_BODY_BYTES + 10];
    let r = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/settings",
            Some(ADMIN_TOK),
            Body::from(big),
            Some("application/json"),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let r = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/settings",
            Some(ADMIN_TOK),
            Body::from("{}"),
            Some("text/plain"),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let r = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/settings",
            Some(ADMIN_TOK),
            Body::from("{}"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Auth status + CSRF + login + cookie POST + logout
    let r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/auth/status",
            None,
            Body::empty(),
            None,
        ))
        .await
        .unwrap();
    assert!(body_text(r).await.contains("\"authenticated\":false"));
    let r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/auth/csrf",
            None,
            Body::empty(),
            None,
        ))
        .await
        .unwrap();
    let csrf_cookie = extract_cookie_pair(&r, "agy_guard_csrf");
    let csrf_tok = serde_json::from_str::<Value>(&body_text(r).await).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Login without CSRF -> 403, bad body -> 400, empty token -> 400, wrong token -> 401
    let r = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Body::from(json!({"token": ADMIN_TOK}).to_string()),
            Some("application/json"),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let login_req = |body: String| {
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/login")
            .header(header::HOST, "127.0.0.1:8765")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &csrf_cookie)
            .header("x-csrf-token", &csrf_tok)
            .body(Body::from(body))
            .unwrap()
    };
    assert_eq!(
        app.clone()
            .oneshot(login_req("".into()))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(login_req(r#"{"token":""}"#.into()))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(login_req(r#"{"token":"nope"}"#.into()))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let r = app
        .clone()
        .oneshot(login_req(json!({"token": ADMIN_TOK}).to_string()))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let sess_cookie = extract_cookie_pair(&r, "agy_guard_session");
    let sess_csrf = serde_json::from_str::<Value>(&body_text(r).await).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Cookie auth status + POST without/with CSRF + mixed Bearer+cookie without CSRF
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/auth/status")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::COOKIE, &sess_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(body_text(r).await.contains("\"role\":\"admin\""));
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/antigravity/scan")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::COOKIE, &sess_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/antigravity/scan")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                .header(header::COOKIE, &sess_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/logout")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::COOKIE, &sess_cookie)
                .header("x-csrf-token", &sess_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Viewer RBAC
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::GET,
                "/metrics",
                Some(VIEWER_TOK),
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/workspace/audit",
                Some(VIEWER_TOK),
                Body::from(r#"{"path":"/tmp"}"#),
                Some("application/json")
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/auth/logout",
                Some(VIEWER_TOK),
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Exercise all remaining GET endpoints
    for p in [
        "/api/v1/snapshot",
        "/api/v1/history?range=1h",
        "/api/v1/ssd",
        "/api/v1/processes?limit=50",
        "/api/v1/processes/300",
        "/api/v1/antigravity",
        "/api/v1/quarantine",
        "/api/v1/alerts",
        "/api/v1/policies",
        "/api/v1/audit",
        "/api/v1/audit/verify",
        "/api/v1/storage",
        "/api/v1/settings",
    ] {
        let r = app
            .clone()
            .oneshot(req(Method::GET, p, Some(ADMIN_TOK), Body::empty(), None))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "GET {p}");
        assert_security_headers(&r, true, false);
    }
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/history?range=bad",
                Some(ADMIN_TOK),
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/processes?limit=0",
                Some(ADMIN_TOK),
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/processes/abc",
                Some(ADMIN_TOK),
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/processes/9999",
                Some(ADMIN_TOK),
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/nope",
                Some(ADMIN_TOK),
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Export + X-Report-SHA256
    let r = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/export?format=json&redact=true",
            Some(ADMIN_TOK),
            Body::empty(),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let hdr_sha = r
        .headers()
        .get("x-report-sha256")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(r
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("attachment;"));
    let body = body_text(r).await;
    assert_eq!(hdr_sha, sha256_hex(body.as_bytes()));
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/export?format=xml",
                Some(ADMIN_TOK),
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // POST endpoints
    let post_json = |uri: &str, val: Value| {
        req(
            Method::POST,
            uri,
            Some(ADMIN_TOK),
            Body::from(val.to_string()),
            Some("application/json"),
        )
    };
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/processes/1/action",
                json!({"action":"term"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/processes/abc/action",
                json!({"action":"term"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/processes/300/action",
                json!({"action":"renice","nice_delta":2,"dry_run":true})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/processes/300/action",
                json!({"action":"term","reason":"x".repeat(501)})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    let r = app
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/antigravity/scan",
            Some(ADMIN_TOK),
            Body::empty(),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(!body_text(r).await.contains("NOPE"));

    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/antigravity/probe-log",
                json!({"path": tlog, "duration_ms": 200, "interval_ms": 50})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/antigravity/probe-log",
                json!({"path": outside, "duration_ms": 200})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/antigravity/probe-log",
                json!({"path": "", "duration_ms": 200})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/antigravity/probe-log",
                json!({"path": tlog, "duration_ms": 10})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/antigravity/probe-log",
                json!({"path": td.path().join("gemini/antigravity"), "duration_ms": 200})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    let ws = td.path().join("ws");
    assert_eq!(
        app.clone()
            .oneshot(post_json("/api/v1/workspace/audit", json!({"path": ws})))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/workspace/audit",
                json!({"path": "/etc"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json("/api/v1/workspace/audit", json!({"path": ""})))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/workspace/apply-exclusions",
                json!({"path": ws, "target": "antigravityignore", "dry_run": false})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/workspace/apply-exclusions",
                json!({"path": ws, "target": "bad"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/workspace/apply-exclusions",
                json!({"path": "/etc", "target": "geminiignore"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/workspace/apply-exclusions",
                json!({"path": "", "target": "geminiignore"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Remediate & restore
    let r = app
        .clone()
        .oneshot(post_json(
            "/api/v1/remediate",
            json!({"kind":"quarantine_stale_daemon","paths":[hub_dead],"dry_run":false}),
        ))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let qid = serde_json::from_str::<Value>(&body_text(r).await).unwrap()["results"][0]["item_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/remediate",
                json!({"kind":"bad","paths":["x"]})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/remediate",
                json!({"kind":"quarantine_task_log","paths":["x"],"reason":"a".repeat(501)})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::POST,
                &format!("/api/v1/quarantine/{qid}/restore"),
                Some(ADMIN_TOK),
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::POST,
                &format!("/api/v1/quarantine/{qid}/restore"),
                Some(ADMIN_TOK),
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/quarantine/nope/restore",
                Some(ADMIN_TOK),
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Cycle
    assert_eq!(
        app.clone()
            .oneshot(post_json("/api/v1/cycle/preflight", json!({"pids":[300]})))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json("/api/v1/cycle/preflight", json!({"pids":[]})))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/cycle/execute",
                json!({"pids":[300],"dry_run":true})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json("/api/v1/cycle/execute", json!({"pids":[]})))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Alerts, policies, settings, storage actions
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                &format!("/api/v1/alerts/{alert_id}/state"),
                json!({"state":"acknowledged"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/alerts/missing/state",
                json!({"state":"open"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(app.clone().oneshot(post_json("/api/v1/policies", json!({"guard_mode":"dry_run","meeting_guard":true,"policies":[{"rule_id":"cpu_total_pct","warn_threshold":70.0}]}))).await.unwrap().status(), StatusCode::OK);
    assert_eq!(
        app.clone()
            .oneshot(post_json("/api/v1/policies", json!({"guard_mode":"bad"})))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/policies",
                json!({"policies":[{"rule_id":"nope"}]})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json("/api/v1/settings", json!({"rated_tbw":600})))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(post_json("/api/v1/settings", json!({"rated_tbw":1})))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::POST,
                "/api/v1/settings",
                Some(ADMIN_TOK),
                Body::from("{bad"),
                Some("application/json")
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    for act in ["flush", "flush", "compact", "integrity_check", "benchmark"] {
        let r = app
            .clone()
            .oneshot(post_json("/api/v1/storage/action", json!({"action": act})))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "storage {act}");
    }
    assert_eq!(
        app.clone()
            .oneshot(post_json(
                "/api/v1/storage/action",
                json!({"action": "drop"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Static assets + SPA fallback + allow-list + dotfile + symlink escape + size cap + HEAD
    for p in [
        "/",
        "/styles.css",
        "/js/app.js",
        "/favicon.svg",
        "/assets/icon.png",
        "/assets/favicon.ico",
        "/assets/font.woff2",
        "/assets/robots.txt",
        "/assets/meta.json",
        "/processes",
    ] {
        let r = app
            .clone()
            .oneshot(req(Method::GET, p, None, Body::empty(), None))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "static {p}");
    }
    let r_head = app
        .clone()
        .oneshot(req(Method::HEAD, "/", None, Body::empty(), None))
        .await
        .unwrap();
    assert_eq!(r_head.status(), StatusCode::OK);
    assert_eq!(r_head.headers().get(header::CONTENT_LENGTH).unwrap(), "15");
    assert!(body_text(r_head).await.is_empty());
    for not_found in [
        "/secret.sh",
        "/assets/secret.sh",
        "/robots.txt",
        "/js/missing",
    ] {
        assert_eq!(
            app.clone()
                .oneshot(req(Method::GET, not_found, None, Body::empty(), None))
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND,
            "expected 404 for {not_found}"
        );
    }
    for forbidden in [
        "/.env",
        "/js/.hidden.js",
        "/assets/escape.txt",
        "/escape_noext",
        "/assets/dangling.txt",
        "/assets/dotlink.txt",
    ] {
        assert_eq!(
            app.clone()
                .oneshot(req(Method::GET, forbidden, None, Body::empty(), None))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN,
            "expected 403 for {forbidden}"
        );
    }
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::GET,
                "/assets/huge.txt",
                None,
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::GET,
                "/%2e%2e/etc/passwd",
                None,
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(req(
                Method::POST,
                "/index.html",
                None,
                Body::from("{}"),
                Some("application/json")
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // SSE stream: initial snapshot, broadcast snapshot + alert, heartbeat
    let sse_resp = app
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/stream",
            Some(ADMIN_TOK),
            Body::empty(),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_body = sse_resp.into_body();
    let f1 = sse_body
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(String::from_utf8_lossy(&f1).contains("event: snapshot"));
    state.sample_once();
    let _ = state.sse_tx.send(SseEvent::Alert(r#"{"id":"a"}"#.into()));
    let f2 = sse_body
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(String::from_utf8_lossy(&f2).contains("event: snapshot"));
    let f3 = sse_body
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(String::from_utf8_lossy(&f3).contains("event: alert"));
    let f4 = tokio::time::timeout(Duration::from_secs(2), sse_body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(String::from_utf8_lossy(&f4).contains("event: heartbeat"));

    // Rate limiting 429 + missing/unconfigured web_dir
    let td2 = tempfile::tempdir().unwrap();
    let st_rl = make_state(
        &td2,
        ServerConfig {
            api_rate_per_min: 1,
            api_rate_burst: 1,
            login_rate_per_min: 1,
            login_rate_burst: 1,
            web_dir: None,
            ..Default::default()
        },
        false,
    );
    let app_rl = build_router(st_rl);
    assert_eq!(
        app_rl
            .clone()
            .oneshot(req(Method::GET, "/", None, Body::empty(), None))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app_rl
            .clone()
            .oneshot(req(
                Method::GET,
                "/api/v1/auth/status",
                None,
                Body::empty(),
                None
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let r429 = app_rl
        .clone()
        .oneshot(req(
            Method::GET,
            "/api/v1/auth/status",
            None,
            Body::empty(),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(r429.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r429.headers().get(header::RETRY_AFTER).is_some());
    let _ = app_rl
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Body::from("{}"),
            Some("application/json"),
        ))
        .await
        .unwrap();
    let l429 = app_rl
        .clone()
        .oneshot(req(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Body::from("{}"),
            Some("application/json"),
        ))
        .await
        .unwrap();
    assert_eq!(l429.status(), StatusCode::TOO_MANY_REQUESTS);

    // Read-only store returns 403 without leaking SQL
    let dbp = td2.path().join("ro.db");
    drop(Store::open_file(&dbp, None).unwrap());
    let ro_store = Store::open_readonly(&dbp).unwrap();
    let st_ro = AppState::new(
        ServerConfig {
            web_dir: Some(td2.path().join("missing-web")),
            ..Default::default()
        },
        AuthManager::new(ADMIN_TOK.into(), None, false),
        ro_store,
        Collector::new(Box::new(StaticProbe)),
        Arc::new(StubCtrl),
    );
    let app_ro = build_router(st_ro);
    assert_eq!(
        app_ro
            .clone()
            .oneshot(req(Method::GET, "/", None, Body::empty(), None))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app_ro
            .clone()
            .oneshot(post_json(
                "/api/v1/storage/action",
                json!({"action":"flush"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn live_http_and_tls_serve() {
    let td = tempfile::tempdir().unwrap();
    // HTTP serve on 127.0.0.1:0
    let st = make_state(
        &td,
        ServerConfig {
            port: 0,
            initial_scan: true,
            ..Default::default()
        },
        false,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(serve_with_listener(st, listener, async move {
        let _ = rx.await;
    }));
    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        format!(
            "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = String::new();
    sock.read_to_string(&mut buf).await.unwrap();
    assert!(buf.starts_with("HTTP/1.1 200 OK"));
    let _ = tx.send(());
    handle.await.unwrap().unwrap();

    // `serve` helper with immediate shutdown
    let st2 = make_state(
        &td,
        ServerConfig {
            port: 0,
            initial_scan: false,
            ..Default::default()
        },
        false,
    );
    serve(st2, async {}).await.unwrap();

    // TLS error paths
    let empty_pem = td.path().join("empty.pem");
    fs::write(&empty_pem, "").unwrap();
    assert!(load_tls_config(&td.path().join("nope"), &empty_pem).is_err());
    assert!(load_tls_config(&empty_pem, &empty_pem).is_err());

    // Real TLS 1.2/1.3 round-trip using /usr/bin/openssl if present
    let cert_p = td.path().join("cert.pem");
    let key_p = td.path().join("key.pem");
    let status = Command::new("/usr/bin/openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key_p.to_str().unwrap(),
            "-out",
            cert_p.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "keyUsage=critical,digitalSignature,keyEncipherment",
            "-addext",
            "extendedKeyUsage=serverAuth",
        ])
        .output();
    if status.is_ok_and(|o| o.status.success()) {
        assert!(load_tls_config(&cert_p, &empty_pem).is_err());
        let cfg = ServerConfig {
            port: 0,
            tls_cert: Some(cert_p.clone()),
            tls_key: Some(key_p),
            initial_scan: false,
            ..Default::default()
        };
        assert!(cfg.tls_enabled());
        let st_tls = make_state(&td, cfg, true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let h = tokio::spawn(serve_with_listener(st_tls, listener, async move {
            let _ = rx.await;
        }));

        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(&cert_p).unwrap() {
            roots.add(c.unwrap()).unwrap();
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls_stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls_stream
            .write_all(format!("GET /api/v1/auth/csrf HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n", addr.port()).as_bytes())
            .await
            .unwrap();
        let mut out = String::new();
        tls_stream.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 200 OK"));
        assert!(out
            .to_ascii_lowercase()
            .contains("strict-transport-security: max-age=31536000; includesubdomains"));
        assert!(out.contains("__Host-agy_guard_csrf="));
        assert!(out.contains("Secure"));

        // Plaintext garbage against TLS listener is rejected cleanly without crashing the server.
        let mut bad_tcp = TcpStream::connect(addr).await.unwrap();
        let _ = bad_tcp.write_all(b"NOT_TLS\r\n").await;
        drop(bad_tcp);
        tokio::time::sleep(Duration::from_millis(30)).await;

        let _ = tx.send(());
        h.await.unwrap().unwrap();
    }

    // Bad TLS cert passed to serve_with_listener exits cleanly without leaking sampler
    let st_bad = make_state(
        &td,
        ServerConfig {
            tls_cert: Some(empty_pem.clone()),
            tls_key: Some(empty_pem),
            initial_scan: false,
            ..Default::default()
        },
        true,
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert!(serve_with_listener(st_bad, l, async {}).await.is_err());
}

#[tokio::test]
async fn server_edge_cases_eviction_malformed_json_and_sampler() {
    // Role::Viewer.as_str, session cap eviction (>1024), non-UTF8 cookie, non-Bearer auth
    assert_eq!(Role::Viewer.as_str(), "viewer");
    let am = AuthManager::new("a".into(), Some("v".into()), false);
    let (first_sid, _) = am.create_session(Role::Admin, 1000);
    for i in 0..1025 {
        let _ = am.create_session(Role::Viewer, 1001 + i);
    }
    assert!(am.validate_session(&first_sid, 2000).is_none());

    let mut hm = http::HeaderMap::new();
    hm.insert(
        header::COOKIE,
        http::HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
    );
    assert!(parse_cookie(&hm, "x").is_none());
    hm.insert(
        header::AUTHORIZATION,
        http::HeaderValue::from_static("Basic abc"),
    );
    assert!(am.authenticate(&hm, 1000).is_none());

    // RateLimiter IP bucket eviction when >= 4096 active (non-idle) IPs
    let mut rl = RateLimiter::new(100_000, 100_000).with_global(1_000_000, 1_000_000);
    for i in 0..4100u32 {
        let ip = IpAddr::V4(Ipv4Addr::new(
            10,
            0,
            ((i >> 8) & 0xff) as u8,
            (i & 0xff) as u8,
        ));
        let _ = rl.check(ip, 1000 + i64::from(i));
    }
    assert_eq!(rl.tracked_ips(), 4096);

    let td = tempfile::tempdir().unwrap();
    let st = make_state(
        &td,
        ServerConfig {
            port: 0,
            initial_scan: false,
            ..Default::default()
        },
        false,
    );
    let app = build_router(Arc::clone(&st));

    // Malformed JSON to every POST endpoint + non-empty optional body on scan
    for uri in [
        "/api/v1/processes/300/action",
        "/api/v1/antigravity/scan",
        "/api/v1/antigravity/probe-log",
        "/api/v1/workspace/audit",
        "/api/v1/workspace/apply-exclusions",
        "/api/v1/remediate",
        "/api/v1/quarantine/x/restore",
        "/api/v1/cycle/preflight",
        "/api/v1/cycle/execute",
        "/api/v1/alerts/x/state",
        "/api/v1/policies",
        "/api/v1/storage/action",
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header(header::HOST, "127.0.0.1:8765")
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{bad"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "bad json {uri}");
    }

    let r_scan = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/antigravity/scan")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"include_deep_sizes":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_scan.status(), StatusCode::OK);

    // Trigger alert broadcast during sample_once + SSE lag
    let mut rx = st.sse_tx.subscribe();
    {
        let mut store = st.lock_store();
        store
            .update_policies(
                &[agy_guard_core::models::PolicyPatch {
                    rule_id: "ssd_wear_pct".into(),
                    enabled: Some(true),
                    warn_threshold: Some(1.0),
                    crit_threshold: Some(2.0),
                    action_mode: Some("notify".into()),
                    cooldown_sec: Some(0),
                    sustain_sec: Some(0),
                }],
                now_ms(),
            )
            .unwrap();
        let mut s = store.settings().clone();
        s.sample_interval_sec = 1;
        store.set_runtime_settings(s);
    }
    let _ = st.sample_once();
    let _ = rx.try_recv();
    let _ = rx.try_recv();

    // SSE lag handling
    let sse_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/stream")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mut sb = sse_resp.into_body();
    let _ = sb.frame().await;
    for i in 0..80 {
        let _ = st.sse_tx.send(SseEvent::Alert(format!("{{\"i\":{i}}}")));
    }
    let _ = sb.frame().await;

    // Background sampler tick (>1s)
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (tx, rx_stop) = tokio::sync::oneshot::channel::<()>();
    let h = tokio::spawn(serve_with_listener(Arc::clone(&st), l, async move {
        let _ = rx_stop.await;
    }));
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let _ = tx.send(());
    h.await.unwrap().unwrap();

    // IPv6 host bracket formatting in `serve`
    let st_v6 = make_state(
        &td,
        ServerConfig {
            host: "::1".into(),
            port: 0,
            initial_scan: false,
            ..Default::default()
        },
        false,
    );
    let _ = serve(st_v6, async {}).await;

    // Read-only store shutdown_flush + compact 403
    let dbp = td.path().join("ro2.db");
    drop(Store::open_file(&dbp, None).unwrap());
    let st_ro = AppState::new(
        ServerConfig::default(),
        AuthManager::new(ADMIN_TOK.into(), None, false),
        Store::open_readonly(&dbp).unwrap(),
        Collector::new(Box::new(StaticProbe)),
        Arc::new(StubCtrl),
    );
    st_ro.shutdown_flush();
    let app_ro = build_router(st_ro);
    let rc = app_ro
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storage/action")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"action":"compact"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rc.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn v110_server_hardening_and_sse_shutdown() {
    let td = tempfile::tempdir().unwrap();
    let db_path = td.path().join("sse_state/agy-guard.db");
    let gem = td.path().join("gemini");
    let ws = td.path().join("ws");
    let qdir = td.path().join("sse_state/quarantine");
    fs::create_dir_all(&gem).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&qdir).unwrap();
    let mut settings = default_settings();
    settings.gemini_roots = vec![gem.to_string_lossy().into_owned()];
    settings.workspace_roots = vec![ws.to_string_lossy().into_owned()];
    settings.quarantine_dir = qdir.to_string_lossy().into_owned();

    let store = Store::open_file(&db_path, Some(settings)).unwrap();
    let auth = AuthManager::new(ADMIN_TOK.into(), Some(VIEWER_TOK.into()), false)
        .with_timeouts(60_000, 2_000);
    let cfg = ServerConfig {
        port: 0,
        initial_scan: false,
        sse_heartbeat_interval: Duration::from_secs(60),
        api_rate_per_min: 1000,
        api_rate_burst: 500,
        ..Default::default()
    };
    let state = AppState::new(
        cfg,
        auth,
        store,
        Collector::new(Box::new(StaticProbe)),
        Arc::new(StubCtrl),
    );
    let app = build_router(Arc::clone(&state));

    // R-H4: Non-API POST rejected before buffering 64 KiB body or checking Content-Type
    let big = vec![b'x'; MAX_BODY_BYTES + 10_000];
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/index.html")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from(big.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r_hz = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/healthz")
                .header(header::HOST, "127.0.0.1:8765")
                .body(Body::from(big))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_hz.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        r_hz.headers().get(header::ALLOW).unwrap(),
        "GET, HEAD, POST, OPTIONS"
    );
    let r_m_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/metrics")
                .header(header::HOST, "127.0.0.1:8765")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_m_unauth.status(), StatusCode::UNAUTHORIZED);
    let r_m_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/metrics")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("bearer {ADMIN_TOK}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_m_auth.status(), StatusCode::METHOD_NOT_ALLOWED);

    // R-M6: Non-UTF-8 Origin -> 403; non-UTF-8 Authorization -> 401 (even with valid cookie)
    let r_bad_orig = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/healthz")
                .header(header::HOST, "127.0.0.1:8765")
                .header(
                    header::ORIGIN,
                    http::HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bad_orig.status(), StatusCode::FORBIDDEN);

    let now = now_ms();
    let (sid, _) = state.auth.create_session(Role::Admin, now - 1_500);
    let cookie_hdr = format!("{}={sid}", state.auth.session_cookie_name());
    let r_bad_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/snapshot")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::COOKIE, &cookie_hdr)
                .header(
                    header::AUTHORIZATION,
                    http::HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bad_auth.status(), StatusCode::UNAUTHORIZED);

    // R-M9: GET /api/v1/auth/status does NOT extend session idle timeout
    let r_st = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/status")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::COOKIE, &cookie_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_st.status(), StatusCode::OK);
    let st_json: Value = serde_json::from_str(&body_text(r_st).await).unwrap();
    assert_eq!(st_json["authenticated"], true);
    // Original last_seen_ms was now - 1500; with 2000ms idle timeout, now + 600 must be expired.
    assert!(state
        .auth
        .validate_session_with_touch(&sid, now + 600, false)
        .is_none());

    // Case-insensitive Bearer prefix
    let r_ci = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshot")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("bEaReR {ADMIN_TOK}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ci.status(), StatusCode::OK);

    // R-M7: JSON 400 on invalid query + 1/0/true/false booleans + JSON 405 on wrong route method
    let r_q = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/processes?limit=abc")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_q.status(), StatusCode::BAD_REQUEST);
    let qv: Value = serde_json::from_str(&body_text(r_q).await).unwrap();
    assert_eq!(qv["error_code"], "invalid_query");

    for b in ["1", "0", "true", "false"] {
        let rb = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/processes?orphans_only={b}"))
                    .header(header::HOST, "127.0.0.1:8765")
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rb.status(), StatusCode::OK, "orphans_only={b}");
    }
    let r_qb = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/export?format=JSON&redact=maybe")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_qb.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_str::<Value>(&body_text(r_qb).await).unwrap()["error_code"],
        "invalid_query"
    );
    let r_exp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/export?format=JSON&redact=0")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_exp.status(), StatusCode::OK);

    let r_405 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/snapshot")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_405.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        r_405.headers().get(header::ALLOW).unwrap(),
        "GET, HEAD, POST, OPTIONS"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&body_text(r_405).await).unwrap()["error_code"],
        "method_not_allowed"
    );

    let post = |uri: &str, body: Value| {
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8765")
            .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };

    // R-H8 & R-H3: quota_cache_path JSON null clears field; sensitive/empty/root rejected
    let qpath = td.path().join("quota.json").to_string_lossy().into_owned();
    let rs1 = app
        .clone()
        .oneshot(post("/api/v1/settings", json!({"quota_cache_path": qpath})))
        .await
        .unwrap();
    assert_eq!(rs1.status(), StatusCode::OK);
    let rs2 = app
        .clone()
        .oneshot(post("/api/v1/settings", json!({"rated_tbw": 400})))
        .await
        .unwrap();
    assert_eq!(rs2.status(), StatusCode::OK);
    assert!(
        serde_json::from_str::<Value>(&body_text(rs2).await).unwrap()["settings"]
            ["quota_cache_path"]
            .is_string()
    );
    let rs3 = app
        .clone()
        .oneshot(post("/api/v1/settings", json!({"quota_cache_path": null})))
        .await
        .unwrap();
    assert_eq!(rs3.status(), StatusCode::OK);
    assert!(
        serde_json::from_str::<Value>(&body_text(rs3).await).unwrap()["settings"]
            ["quota_cache_path"]
            .is_null()
    );
    for bad in [
        json!({"gemini_roots": []}),
        json!({"gemini_roots": ["/"]}),
        json!({"gemini_roots": ["/etc"]}),
        json!({"workspace_roots": ["/private/etc"]}),
        json!({"quota_cache_path": "/etc/passwd"}),
        json!({"sample_interval_sec": 61}),
        json!({"flush_interval_sec": 86401}),
    ] {
        let rb = app
            .clone()
            .oneshot(post("/api/v1/settings", bad.clone()))
            .await
            .unwrap();
        assert_eq!(rb.status(), StatusCode::BAD_REQUEST, "bad settings {bad}");
    }

    // R-M5: post_policies does not commit guard_mode/meeting_guard when policies fail (and vice versa)
    let rp1 = app
        .clone()
        .oneshot(post(
            "/api/v1/policies",
            json!({"guard_mode": "protect", "meeting_guard": true, "policies": [{"rule_id": "nope"}]}),
        ))
        .await
        .unwrap();
    assert_eq!(rp1.status(), StatusCode::BAD_REQUEST);
    assert_eq!(state.lock_store().settings().guard_mode, "observe");
    assert!(!state.lock_store().settings().meeting_guard);

    let rp2 = app
        .clone()
        .oneshot(post(
            "/api/v1/policies",
            json!({"guard_mode": "invalid", "policies": [{"rule_id": "cpu_total_pct", "warn_threshold": 55.0}]}),
        ))
        .await
        .unwrap();
    assert_eq!(rp2.status(), StatusCode::BAD_REQUEST);
    let cpu_rule = state
        .lock_store()
        .list_policies()
        .unwrap()
        .into_iter()
        .find(|p| p.rule_id == "cpu_total_pct")
        .unwrap();
    assert_eq!(cpu_rule.warn_threshold, 75.0);

    // Process action 404 missing / 400 bad nice_delta / 403 pid 0; cycle pid 0 -> 400
    let r_miss = app
        .clone()
        .oneshot(post(
            "/api/v1/processes/99999/action",
            json!({"action": "term"}),
        ))
        .await
        .unwrap();
    assert_eq!(r_miss.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        serde_json::from_str::<Value>(&body_text(r_miss).await).unwrap()["error_code"],
        "not_found"
    );
    assert_eq!(
        app.clone()
            .oneshot(post(
                "/api/v1/processes/0/action",
                json!({"action": "term"})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(post(
                "/api/v1/processes/300/action",
                json!({"action": "renice", "nice_delta": 25})
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(post("/api/v1/cycle/preflight", json!({"pids": [0]})))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(post("/api/v1/cycle/execute", json!({"pids": [300, 0]})))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Restore HTTP error mapping: Forbidden (403) and Invalid (400)
    let arch = qdir.join("x.bin");
    fs::write(&arch, b"abc").unwrap();
    {
        let mut st = state.lock_store();
        st.insert_quarantine_item(&agy_guard_core::models::QuarantineItem {
            item_id: "q_cross".into(),
            item_kind: "task_log".into(),
            original_path: ws.join("task-1.log").to_string_lossy().into_owned(),
            archive_path: arch.to_string_lossy().into_owned(),
            original_bytes: 3,
            archive_bytes: 3,
            sha256_hex: sha256_hex(b"abc"),
            compressed: false,
            status: "quarantined".into(),
            created_at_ms: now,
            updated_at_ms: now,
            reason: "t".into(),
        })
        .unwrap();
        st.insert_quarantine_item(&agy_guard_core::models::QuarantineItem {
            item_id: "q_huge".into(),
            item_kind: "task_log".into(),
            original_path: gem.join("task-1.log").to_string_lossy().into_owned(),
            archive_path: arch.to_string_lossy().into_owned(),
            original_bytes: 513 * 1024 * 1024,
            archive_bytes: 3,
            sha256_hex: sha256_hex(b"abc"),
            compressed: false,
            status: "quarantined".into(),
            created_at_ms: now,
            updated_at_ms: now,
            reason: "t".into(),
        })
        .unwrap();
    }
    assert_eq!(
        app.clone()
            .oneshot(post("/api/v1/quarantine/q_cross/restore", json!({})))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.clone()
            .oneshot(post("/api/v1/quarantine/q_huge/restore", json!({})))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // R-M11: scan_in_progress resets cleanly
    let _ = state.run_scan(false);
    assert!(!state.is_scan_in_progress());

    // R-H1: Active SSE stream drains promptly on shutdown and runs shutdown_flush()
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx_stop) = tokio::sync::oneshot::channel::<()>();
    let srv = tokio::spawn(serve_with_listener(
        Arc::clone(&state),
        listener,
        async move {
            let _ = rx_stop.await;
        },
    ));
    let mut client = TcpStream::connect(addr).await.unwrap();
    let req_bytes = format!(
        "GET /api/v1/stream HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {ADMIN_TOK}\r\nAccept: text/event-stream\r\n\r\n"
    );
    client.write_all(req_bytes.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf))
        .await
        .expect("initial SSE read timed out")
        .unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("200 OK"));
    // Trigger shutdown while client keeps the SSE socket open.
    let _ = tx.send(());
    tokio::time::timeout(Duration::from_secs(3), srv)
        .await
        .expect("server hung waiting on open SSE stream")
        .unwrap()
        .unwrap();
    drop(client);
    drop(app);
    drop(state);

    let ro = Store::open_readonly(&db_path).unwrap();
    let stats = ro.storage_stats(now_ms()).unwrap();
    assert!(
        stats.tiers.rollups_1m_count >= 1,
        "shutdown_flush must persist pending rollup"
    );
}

#[tokio::test]
async fn update_component_endpoint_auth_csrf_dry_run_and_concurrency() {
    use agy_guard_core::models::UpdateComponentRequest;
    use agy_guard_core::scanner::VersionSearchPaths;
    use agy_guard_store::{UpdaterOutput, UpdaterRunner, UpdaterSearchConfig};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Mutex};

    // Verify UpdateComponentRequest serde default for dry_run.
    let def_req: UpdateComponentRequest =
        serde_json::from_str(r#"{"component":"agy_cli"}"#).unwrap();
    assert!(def_req.dry_run);
    let live_req: UpdateComponentRequest =
        serde_json::from_str(r#"{"component":"agy_cli","dry_run":false}"#).unwrap();
    assert!(!live_req.dry_run);

    struct BlockingRunner {
        block_first: AtomicBool,
        started_tx: Mutex<Option<mpsc::Sender<()>>>,
        release_rx: Mutex<mpsc::Receiver<()>>,
        version_file: PathBuf,
    }

    impl UpdaterRunner for BlockingRunner {
        fn run(&self, _argv: &[String], _timeout: Duration, _home_dir: &Path) -> UpdaterOutput {
            if self.block_first.swap(false, Ordering::SeqCst) {
                if let Some(tx) = self.started_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = self
                    .release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
                fs::write(&self.version_file, r#"{"version":"1.5.31"}"#).unwrap();
            }
            UpdaterOutput {
                exit_code: Some(0),
                output: "Updated ok".into(),
                timed_out: false,
            }
        }
    }

    let td = tempfile::tempdir().unwrap();
    let cfg = ServerConfig {
        initial_scan: false,
        ..ServerConfig::default()
    };
    let mut state = make_state(&td, cfg, false);
    let groot = td.path().join("gemini");
    let bin_dir = groot.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let agy_bin = bin_dir.join("agy");
    fs::write(&agy_bin, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&agy_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let ver_file = bin_dir.join("agy.version.json");
    fs::write(&ver_file, r#"{"version":"1.5.30"}"#).unwrap();

    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    {
        let st_mut = Arc::get_mut(&mut state).unwrap();
        st_mut.updater_runner = Arc::new(BlockingRunner {
            block_first: AtomicBool::new(true),
            started_tx: Mutex::new(Some(started_tx)),
            release_rx: Mutex::new(release_rx),
            version_file: ver_file.clone(),
        });
        st_mut.updater_search = Some(UpdaterSearchConfig {
            is_macos: false,
            open_bin: PathBuf::from("/nonexistent/open"),
            code_candidates: vec![],
            agy_system_candidates: vec![],
            brew_pairs: vec![],
            app_dirs: vec![],
        });
        st_mut.version_paths = Some(VersionSearchPaths {
            cli_binaries: vec![agy_bin],
            ..Default::default()
        });
    }
    let _ = state.run_scan(false);
    let app = build_router(Arc::clone(&state));

    let post_bearer = |tok: &str, body: Value| {
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/antigravity/update-component")
            .header(header::HOST, "127.0.0.1:8765")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };

    // Unauthenticated -> 401.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/antigravity/update-component")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"component":"agy_cli"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Viewer -> 403.
    let viewer = app
        .clone()
        .oneshot(post_bearer(VIEWER_TOK, json!({"component": "agy_cli"})))
        .await
        .unwrap();
    assert_eq!(viewer.status(), StatusCode::FORBIDDEN);

    // Cookie session without CSRF -> 403.
    let csrf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/auth/csrf")
                .header(header::HOST, "127.0.0.1:8765")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csrf_cookie = extract_cookie_pair(&csrf_resp, state.auth.csrf_cookie_name());
    let csrf_json: Value = serde_json::from_str(&body_text(csrf_resp).await).unwrap();
    let pre_csrf = csrf_json["csrf_token"].as_str().unwrap();
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/login")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::COOKIE, csrf_cookie)
                .header("x-csrf-token", pre_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"token": ADMIN_TOK}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let sess_cookie = extract_cookie_pair(&login_resp, state.auth.session_cookie_name());
    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/antigravity/update-component")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::COOKIE, sess_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"component":"agy_cli"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // Unknown component -> 400 invalid_input.
    let bad_comp = app
        .clone()
        .oneshot(post_bearer(ADMIN_TOK, json!({"component": "nope"})))
        .await
        .unwrap();
    assert_eq!(bad_comp.status(), StatusCode::BAD_REQUEST);
    let bad_json: Value = serde_json::from_str(&body_text(bad_comp).await).unwrap();
    assert_eq!(bad_json["error_code"], "invalid_input");

    // Malformed JSON -> 400.
    let bad_json_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/antigravity/update-component")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{not-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_json_resp.status(), StatusCode::BAD_REQUEST);

    // Default dry_run=true -> 200.
    let dry = app
        .clone()
        .oneshot(post_bearer(ADMIN_TOK, json!({"component": "agy_cli"})))
        .await
        .unwrap();
    assert_eq!(dry.status(), StatusCode::OK);
    let dry_json: Value = serde_json::from_str(&body_text(dry).await).unwrap();
    assert_eq!(dry_json["ok"], true);
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["outcome"], "dry_run");
    assert_eq!(dry_json["method"], "cli_update");
    assert_eq!(dry_json["installed_version"], "1.5.30");

    // Concurrent dry_run=false -> second request gets 409 update_in_progress, dry_run=true still gets 200.
    let app_bg = app.clone();
    let first_task = tokio::spawn(async move {
        app_bg
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/antigravity/update-component")
                    .header(header::HOST, "127.0.0.1:8765")
                    .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({"component": "agy_cli", "dry_run": false}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap()
    });
    tokio::task::spawn_blocking(move || started_rx.recv_timeout(Duration::from_secs(5)).unwrap())
        .await
        .unwrap();

    let conflict = app
        .clone()
        .oneshot(post_bearer(
            ADMIN_TOK,
            json!({"component": "agy_cli", "dry_run": false}),
        ))
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let conflict_json: Value = serde_json::from_str(&body_text(conflict).await).unwrap();
    assert_eq!(conflict_json["error_code"], "update_in_progress");

    let dry_while_busy = app
        .clone()
        .oneshot(post_bearer(ADMIN_TOK, json!({"component": "agy_cli"})))
        .await
        .unwrap();
    assert_eq!(dry_while_busy.status(), StatusCode::OK);

    let _ = release_tx.send(());
    let first_resp = first_task.await.unwrap();
    assert_eq!(first_resp.status(), StatusCode::OK);
    let first_json: Value = serde_json::from_str(&body_text(first_resp).await).unwrap();
    assert_eq!(first_json["ok"], true);
    assert_eq!(first_json["dry_run"], false);
    assert_eq!(first_json["outcome"], "updated");
    assert_eq!(first_json["installed_version"], "1.5.30");
    assert_eq!(first_json["new_version"], "1.5.31");

    // Guard released: subsequent dry_run=false succeeds and reports up_to_date.
    let second_resp = app
        .clone()
        .oneshot(post_bearer(
            ADMIN_TOK,
            json!({"component": "agy_cli", "dry_run": false}),
        ))
        .await
        .unwrap();
    assert_eq!(second_resp.status(), StatusCode::OK);
    let second_json: Value = serde_json::from_str(&body_text(second_resp).await).unwrap();
    assert_eq!(second_json["outcome"], "up_to_date");

    // Audit chain remains valid.
    let verify_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/audit/verify")
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let verify_json: Value = serde_json::from_str(&body_text(verify_resp).await).unwrap();
    assert_eq!(verify_json["valid"], true);
}
