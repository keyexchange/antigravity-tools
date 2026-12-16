//! Integration tests covering all 12 `agy-guard` CLI subcommands.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use agy_guard_cli::{exit_code_for_grade, run_cli};
use agy_guard_core::{SCHEMA_VERSION, VERSION};
use agy_guard_store::Store;
use serde_json::Value;
use std::fs;
use std::net::Ipv4Addr;

fn exec(args: &[&str]) -> (i32, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(args.iter().copied(), &mut out, &mut err, None);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

#[test]
fn all_cli_subcommands() {
    assert_eq!(exit_code_for_grade("healthy"), 0);
    assert_eq!(exit_code_for_grade("watch"), 1);
    assert_eq!(exit_code_for_grade("degraded"), 2);
    assert_eq!(exit_code_for_grade("critical"), 2);

    // help & parse error
    assert_eq!(exec(&["agy-guard", "--help"]).0, 0);
    assert_ne!(exec(&["agy-guard", "unknown-cmd"]).0, 0);

    // version (subcommand + --version / -V flags)
    let (c, o, _) = exec(&["agy-guard", "--version"]);
    assert_eq!(c, 0);
    assert!(o.contains(VERSION), "unexpected --version output: {o}");
    let (c, o, _) = exec(&["agy-guard", "-V"]);
    assert_eq!(c, 0);
    assert!(o.contains(VERSION), "unexpected -V output: {o}");
    let (c, o, _) = exec(&["agy-guard", "version"]);
    assert_eq!(c, 0);
    assert!(o.contains(VERSION) && o.contains("rust"));
    let (c, o, _) = exec(&["agy-guard", "version", "--json"]);
    assert_eq!(c, 0);
    let v: Value = serde_json::from_str(&o).unwrap();
    assert_eq!(v["edition"], "rust");
    assert_eq!(v["version"], VERSION);
    assert_eq!(v["schema_version"], SCHEMA_VERSION);

    let td = tempfile::tempdir().unwrap();
    let groot = td.path().join("gemini");
    fs::create_dir_all(groot.join("antigravity/daemon")).unwrap();
    fs::create_dir_all(groot.join("antigravity/brain/c1/.system_generated/tasks")).unwrap();
    let hub = groot.join("antigravity/daemon/hub_dead.json");
    fs::write(&hub, r#"{"pid":4000000,"lsVersion":"2.39.0"}"#).unwrap();
    let tlog = groot.join("antigravity/brain/c1/.system_generated/tasks/task-1.log");
    fs::write(&tlog, "line\n").unwrap();
    let gs = groot.to_str().unwrap();

    // check (human + json)
    let (c, o, _) = exec(&[
        "agy-guard",
        "check",
        "--gemini-root",
        gs,
        "--rated-tbw",
        "600",
    ]);
    assert!(matches!(c, 0..=2) && o.contains("Health:"));
    let (c, o, _) = exec(&["agy-guard", "check", "--json", "--gemini-root", gs]);
    assert!(matches!(c, 0..=2));
    assert!(serde_json::from_str::<Value>(&o).unwrap()["health"]["score"].is_number());

    // smart
    assert_eq!(exec(&["agy-guard", "smart", "--rated-tbw", "600"]).0, 0);
    let (c, o, _) = exec(&["agy-guard", "smart", "--json"]);
    assert_eq!(c, 0);
    assert!(serde_json::from_str::<Value>(&o)
        .unwrap()
        .get("available")
        .is_some());

    // scan
    assert_eq!(exec(&["agy-guard", "scan", "--gemini-root", gs]).0, 0);
    let (c, o, _) = exec(&["agy-guard", "scan", "--json", "--deep", "--gemini-root", gs]);
    assert_eq!(c, 0);
    assert!(serde_json::from_str::<Value>(&o).unwrap()["advisories"].is_array());

    // probe-log (validated against --gemini-root)
    let tls = tlog.to_str().unwrap();
    let other_root = td.path().join("other_gemini");
    fs::create_dir_all(&other_root).unwrap();
    assert_eq!(
        exec(&[
            "agy-guard",
            "probe-log",
            tls,
            "--gemini-root",
            other_root.to_str().unwrap(),
            "--duration-ms",
            "200",
            "--interval-ms",
            "50"
        ])
        .0,
        2
    );
    assert_eq!(
        exec(&[
            "agy-guard",
            "probe-log",
            tls,
            "--gemini-root",
            gs,
            "--duration-ms",
            "200",
            "--interval-ms",
            "50"
        ])
        .0,
        0
    );
    assert_eq!(
        exec(&[
            "agy-guard",
            "probe-log",
            tls,
            "--gemini-root",
            gs,
            "--duration-ms",
            "200",
            "--interval-ms",
            "50",
            "--json"
        ])
        .0,
        0
    );
    assert_eq!(exec(&["agy-guard", "probe-log", "/nonexistent/x.log"]).0, 2);
    assert_eq!(
        exec(&[
            "agy-guard",
            "probe-log",
            tls,
            "--gemini-root",
            gs,
            "--duration-ms",
            "10"
        ])
        .0,
        2
    );

    // audit-workspace (with --db persisting backup + audit rows)
    let ws = td.path().join("ws");
    fs::create_dir_all(ws.join("node_modules")).unwrap();
    fs::write(ws.join(".antigravityignore"), "custom/\n").unwrap();
    let wss = ws.to_str().unwrap();
    let ws_db = td.path().join("ws_state/agy-guard.db");
    let ws_dbs = ws_db.to_str().unwrap();
    assert_eq!(exec(&["agy-guard", "audit-workspace", wss]).0, 0);
    assert_eq!(exec(&["agy-guard", "audit-workspace", wss, "--json"]).0, 0);
    assert_eq!(
        exec(&[
            "agy-guard",
            "audit-workspace",
            wss,
            "--apply",
            "antigravityignore",
            "--db",
            ws_dbs
        ])
        .0,
        0
    );
    {
        let ro = Store::open_readonly(&ws_db).unwrap();
        let items = ro.list_quarantine_items().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].item_kind, "workspace_backup");
        let audit = ro.list_audit(10, 0).unwrap();
        assert!(audit
            .entries
            .iter()
            .any(|e| e.action == "workspace.apply_exclusions" && e.outcome == "ok"));
    }
    assert_eq!(
        exec(&[
            "agy-guard",
            "audit-workspace",
            wss,
            "--apply",
            "geminiignore",
            "--db",
            ws_dbs,
            "--json"
        ])
        .0,
        0
    );
    assert_eq!(
        exec(&[
            "agy-guard",
            "audit-workspace",
            wss,
            "--apply",
            "vscode_settings",
            "--db",
            ws_dbs
        ])
        .0,
        0
    );
    assert_eq!(
        exec(&["agy-guard", "audit-workspace", "/nonexistent/ws"]).0,
        2
    );
    let ssh = td.path().join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    assert_eq!(
        exec(&["agy-guard", "audit-workspace", ssh.to_str().unwrap()]).0,
        2
    );

    // db subcommands + doctor + export
    let db = td.path().join("test.db");
    let dbs = db.to_str().unwrap();
    assert_eq!(exec(&["agy-guard", "db", "stats", "--db", dbs]).0, 2); // missing
    assert!(!db.exists());
    assert_eq!(
        exec(&["agy-guard", "doctor", "--db", dbs, "--gemini-root", gs]).0,
        0
    );
    assert_eq!(exec(&["agy-guard", "db", "migrate", "--db", dbs]).0, 0);
    assert_eq!(
        exec(&["agy-guard", "db", "migrate", "--db", dbs, "--json"]).0,
        0
    );
    for act in ["stats", "verify-audit", "integrity", "compact"] {
        assert_eq!(
            exec(&["agy-guard", "db", act, "--db", dbs]).0,
            0,
            "db {act}"
        );
        assert_eq!(
            exec(&["agy-guard", "db", act, "--db", dbs, "--json"]).0,
            0,
            "db {act} json"
        );
    }
    assert_eq!(
        exec(&[
            "agy-guard",
            "doctor",
            "--db",
            dbs,
            "--gemini-root",
            gs,
            "--json"
        ])
        .0,
        0
    );

    let bad_db = td.path().join("bad.db");
    fs::write(&bad_db, b"not sqlite").unwrap();
    assert_eq!(
        exec(&[
            "agy-guard",
            "doctor",
            "--db",
            bad_db.to_str().unwrap(),
            "--gemini-root",
            gs
        ])
        .0,
        1
    );
    assert_eq!(
        exec(&["agy-guard", "db", "stats", "--db", bad_db.to_str().unwrap()]).0,
        1
    );

    // remediate (dry-run, invalid, apply)
    let hs = hub.to_str().unwrap();
    assert_eq!(
        exec(&[
            "agy-guard",
            "remediate",
            "--kind",
            "quarantine_stale_daemon",
            "--path",
            hs,
            "--db",
            dbs,
            "--gemini-root",
            gs
        ])
        .0,
        0
    );
    assert!(hub.exists());
    assert_eq!(
        exec(&[
            "agy-guard",
            "remediate",
            "--kind",
            "bad",
            "--path",
            hs,
            "--db",
            dbs,
            "--gemini-root",
            gs
        ])
        .0,
        2
    );
    assert_eq!(
        exec(&[
            "agy-guard",
            "remediate",
            "--kind",
            "quarantine_stale_daemon",
            "--path",
            hs,
            "--apply",
            "--no-compress",
            "--db",
            dbs,
            "--gemini-root",
            gs,
            "--json"
        ])
        .0,
        0
    );
    assert!(!hub.exists());
    // Denied remediation item returns exit 1
    assert_eq!(
        exec(&[
            "agy-guard",
            "remediate",
            "--kind",
            "quarantine_stale_daemon",
            "--path",
            hs,
            "--db",
            dbs,
            "--gemini-root",
            gs
        ])
        .0,
        1
    );

    // export
    assert_eq!(
        exec(&["agy-guard", "export", "--format", "json", "--db", dbs]).0,
        0
    );
    assert_eq!(
        exec(&[
            "agy-guard",
            "export",
            "--format",
            "csv",
            "--no-redact",
            "--db",
            dbs
        ])
        .0,
        0
    );
    let out_md = td.path().join("rep.md");
    assert_eq!(
        exec(&[
            "agy-guard",
            "export",
            "--format",
            "markdown",
            "--out",
            out_md.to_str().unwrap(),
            "--db",
            dbs
        ])
        .0,
        0
    );
    assert!(out_md.is_file());
    assert_eq!(exec(&["agy-guard", "export", "--format", "xml"]).0, 2);
    assert_eq!(
        exec(&["agy-guard", "export", "--out", "/nonexistent/dir/r.json"]).0,
        1
    );

    // bench-storage
    assert_eq!(
        exec(&["agy-guard", "bench-storage", "--samples", "10"]).0,
        0
    );
    assert_eq!(
        exec(&["agy-guard", "bench-storage", "--samples", "10", "--json"]).0,
        0
    );
    assert_eq!(exec(&["agy-guard", "bench-storage", "--samples", "0"]).0, 2);

    // serve validation + ephemeral start/shutdown
    let unspec = Ipv4Addr::UNSPECIFIED.to_string();
    assert_eq!(
        exec(&["agy-guard", "serve", "--host", &unspec, "--memory"]).0,
        2
    );
    assert_eq!(
        exec(&[
            "agy-guard",
            "serve",
            "--host",
            &unspec,
            "--allow-remote",
            "--memory"
        ])
        .0,
        2
    );
    assert_eq!(
        exec(&["agy-guard", "serve", "--memory", "--sample-interval", "0"]).0,
        2
    );
    assert_eq!(
        exec(&["agy-guard", "serve", "--memory", "--sample-interval", "61"]).0,
        2
    );
    assert_eq!(
        exec(&["agy-guard", "serve", "--memory", "--flush-interval", "1"]).0,
        2
    );
    assert_eq!(
        exec(&[
            "agy-guard",
            "serve",
            "--memory",
            "--flush-interval",
            "86401"
        ])
        .0,
        2
    );
    if std::env::var("AGY_GUARD_TOKEN")
        .unwrap_or_default()
        .is_empty()
    {
        assert_eq!(
            exec(&["agy-guard", "serve", "--memory", "--require-token"]).0,
            2
        );
    }

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        [
            "agy-guard",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--memory",
            "--no-initial-scan",
            "--sample-interval",
            "5",
            "--flush-interval",
            "60",
            "--gemini-root",
            gs,
            "--workspace-root",
            wss,
        ],
        &mut out,
        &mut err,
        Some(Box::pin(async {})),
    );
    assert_eq!(code, 0);
    let err_s = String::from_utf8_lossy(&err);
    let prefix = "listening on http://127.0.0.1:";
    let port_str = err_s
        .split_once(prefix)
        .unwrap_or_else(|| panic!("missing listening URL in: {err_s}"))
        .1
        .lines()
        .next()
        .unwrap()
        .trim();
    let bound_port: u16 = port_str.parse().expect("numeric bound port");
    assert!(bound_port > 0, "expected ephemeral port > 0, got {err_s}");

    // Unspecified bind host maps display URL to 127.0.0.1 and accepts max interval bounds
    let mut out_u = Vec::new();
    let mut err_u = Vec::new();
    let code_u = run_cli(
        [
            "agy-guard",
            "serve",
            "--host",
            &unspec,
            "--allow-remote",
            "--allow-insecure-remote",
            "--port",
            "0",
            "--memory",
            "--no-initial-scan",
            "--sample-interval",
            "60",
            "--flush-interval",
            "86400",
        ],
        &mut out_u,
        &mut err_u,
        Some(Box::pin(async {})),
    );
    assert_eq!(code_u, 0);
    let err_us = String::from_utf8_lossy(&err_u);
    assert!(err_us.contains(prefix) && !err_us.contains(&format!("{prefix}0\n")));

    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let code2 = run_cli(
        [
            "agy-guard",
            "serve",
            "--port",
            "0",
            "--db",
            dbs,
            "--no-initial-scan",
        ],
        &mut out2,
        &mut err2,
        Some(Box::pin(async {})),
    );
    assert_eq!(code2, 0);
}

#[test]
fn cli_edge_cases_and_binary_entrypoint() {
    use agy_guard_cli::format_smart_human;
    use agy_guard_core::models::{EnduranceInfo, NvmeSmart, SsdInfo};
    use std::process::{Command, Stdio};

    let ssd = SsdInfo {
        available: true,
        model_name: "TestSSD".into(),
        device_id: "disk0".into(),
        serial_masked: "****1234".into(),
        smart: NvmeSmart {
            percentage_used: Some(6),
            temperature_c: Some(32.5),
            ..Default::default()
        },
        endurance: EnduranceInfo {
            tbw_written: Some(11.25),
            ..Default::default()
        },
        ..Default::default()
    };
    let txt = format_smart_human(&ssd);
    assert!(txt.contains("Wear: 6%") && txt.contains("32.5 C") && txt.contains("11.250 TB"));

    let td = tempfile::tempdir().unwrap();
    let missing = td.path().join("nope.db");
    let ms = missing.to_str().unwrap();
    for act in ["stats", "verify-audit", "integrity", "compact"] {
        assert_eq!(
            exec(&["agy-guard", "db", act, "--db", ms]).0,
            2,
            "missing db {act}"
        );
        assert!(!missing.exists(), "db {act} must not create missing DB");
    }

    let bad = td.path().join("bad.db");
    fs::write(&bad, b"not a sqlite db").unwrap();
    let bs = bad.to_str().unwrap();
    assert_eq!(exec(&["agy-guard", "db", "migrate", "--db", bs]).0, 1);
    assert_eq!(exec(&["agy-guard", "db", "compact", "--db", bs]).0, 1);
    assert_eq!(
        exec(&[
            "agy-guard",
            "remediate",
            "--kind",
            "quarantine_crash_log",
            "--path",
            bs,
            "--db",
            bs
        ])
        .0,
        1
    );
    assert_eq!(
        exec(&["agy-guard", "export", "--format", "json", "--db", bs]).0,
        0
    );
    assert_eq!(
        exec(&["agy-guard", "serve", "--db", bs, "--port", "0"]).0,
        1
    );

    // Default scan root + check with a 32k SQLite DB (triggers factor printing)
    assert_eq!(exec(&["agy-guard", "scan"]).0, 0);
    let gr = td.path().join("g");
    fs::create_dir_all(gr.join("antigravity")).unwrap();
    let mut hdr = vec![0u8; 4096];
    hdr[..16].copy_from_slice(b"SQLite format 3\0");
    hdr[16..18].copy_from_slice(&32_768u16.to_be_bytes());
    fs::write(gr.join("antigravity/test.db"), &hdr).unwrap();
    let (_, out_chk, _) = exec(&["agy-guard", "check", "--gemini-root", gr.to_str().unwrap()]);
    assert!(out_chk.contains("32 KiB"));

    // audit-workspace --apply failure (invalid settings.json)
    let ws = td.path().join("ws_bad");
    fs::create_dir_all(ws.join(".vscode")).unwrap();
    fs::write(ws.join(".vscode/settings.json"), "not-json").unwrap();
    let ws_bad_db = td.path().join("ws_bad.db");
    assert_eq!(
        exec(&[
            "agy-guard",
            "audit-workspace",
            ws.to_str().unwrap(),
            "--apply",
            "vscode_settings",
            "--db",
            ws_bad_db.to_str().unwrap()
        ])
        .0,
        1
    );
    assert_eq!(
        exec(&[
            "agy-guard",
            "audit-workspace",
            ws.to_str().unwrap(),
            "--apply",
            "geminiignore",
            "--db",
            bs
        ])
        .0,
        1
    );

    // serve --open (no-op if xdg-open missing) and serve with bad TLS cert -> exit 1
    let mut o = Vec::new();
    let mut e = Vec::new();
    let c = run_cli(
        [
            "agy-guard",
            "serve",
            "--memory",
            "--port",
            "0",
            "--no-initial-scan",
            "--open",
        ],
        &mut o,
        &mut e,
        Some(Box::pin(async {})),
    );
    assert_eq!(c, 0);
    let mut o_tls = Vec::new();
    let mut e_tls = Vec::new();
    let c_tls = run_cli(
        [
            "agy-guard",
            "serve",
            "--memory",
            "--port",
            "0",
            "--no-initial-scan",
            "--tls-cert",
            bs,
            "--tls-key",
            bs,
        ],
        &mut o_tls,
        &mut e_tls,
        Some(Box::pin(async {})),
    );
    assert_eq!(c_tls, 1);
    assert!(
        !String::from_utf8_lossy(&e_tls).contains("listening on"),
        "invalid TLS must fail before printing listening URL"
    );

    // Bracketed IPv6 loopback host (if IPv6 loopback is enabled in this environment)
    if std::net::TcpListener::bind("[::1]:0").is_ok() {
        let mut o6 = Vec::new();
        let mut e6 = Vec::new();
        let c6 = run_cli(
            [
                "agy-guard",
                "serve",
                "--host",
                "[::1]",
                "--port",
                "0",
                "--memory",
                "--no-initial-scan",
            ],
            &mut o6,
            &mut e6,
            Some(Box::pin(async {})),
        );
        assert_eq!(c6, 0);
        let e6s = String::from_utf8_lossy(&e6);
        assert!(e6s.contains("listening on http://[::1]:") && !e6s.contains(":0\n"));
    }

    // Exercise compiled `agy-guard` binary (covers main.rs, run_env, and SIGTERM shutdown)
    let bin = env!("CARGO_BIN_EXE_agy-guard");
    let v_out = Command::new(bin)
        .args(["version", "--json"])
        .output()
        .unwrap();
    assert!(v_out.status.success());
    let mut child = Command::new(bin)
        .args(["serve", "--memory", "--port", "0", "--no-initial-scan"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(250));
    let _ = agy_guard_sys::send_signal(child.id(), agy_guard_sys::PosixSignal::Term);
    let status = child.wait().unwrap();
    assert!(status.success() || status.code().is_none());

    // Dry-run remediate without --db uses in-memory store (never creates default DB)
    let xdg = td.path().join("xdg_dry");
    fs::create_dir_all(&xdg).unwrap();
    fs::create_dir_all(gr.join("antigravity/daemon")).unwrap();
    let dry_hub = gr.join("antigravity/daemon/hub_dry.json");
    fs::write(&dry_hub, r#"{"pid":4000001}"#).unwrap();
    let rem_out = Command::new(bin)
        .env("XDG_DATA_HOME", &xdg)
        .args([
            "remediate",
            "--kind",
            "quarantine_stale_daemon",
            "--path",
            dry_hub.to_str().unwrap(),
            "--gemini-root",
            gr.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(rem_out.status.success());
    assert!(!xdg.join("agy-guard/agy-guard.db").exists());
    assert!(dry_hub.exists());

    // AGY_GUARD_QUOTA_CACHE env is respected by default_settings / scan
    let qf = td.path().join("quota.json");
    fs::write(&qf, r#"{"buckets":[{"name":"pro","remaining_pct":80.0}]}"#).unwrap();
    let scan_out = Command::new(bin)
        .env("AGY_GUARD_QUOTA_CACHE", &qf)
        .args(["scan", "--json", "--gemini-root", gr.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(scan_out.status.success());
    let sv: Value = serde_json::from_slice(&scan_out.stdout).unwrap();
    assert_eq!(sv["quota_watch"]["configured"], true);
    assert_eq!(sv["quota_watch"]["available"], true);

    // On Linux without xdg-open, --open emits a warning to stderr.
    #[cfg(target_os = "linux")]
    if !std::path::Path::new("/usr/bin/xdg-open").exists() {
        let es = String::from_utf8_lossy(&e);
        assert!(
            es.contains("Warning: could not open browser"),
            "expected warning in stderr: {es}"
        );
    }
}
