//! Thorough unit and integration tests for `agy-guard-store`.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use agy_guard_core::config::{default_settings, sha256_hex, GENESIS_HASH};
use agy_guard_core::models::*;
use agy_guard_core::scanner::empty_report;
use agy_guard_store::*;
use agy_guard_sys::PosixSignal;
use flate2::write::GzEncoder;
use flate2::Compression;
use rusqlite::Connection;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::Mutex;

fn make_snap(ts_ms: i64, cpu: f64, disk_w: u64, pct_used: u8, cw: u8) -> Snapshot {
    Snapshot {
        captured_at_ms: ts_ms,
        health: HealthInfo {
            score: 90,
            grade: "healthy".into(),
            factors: vec![],
        },
        cpu: CpuInfo {
            total_pct: cpu,
            load_1m: 1.5,
            ..Default::default()
        },
        memory: MemoryInfo {
            total_bytes: 16 * 1024 * 1024 * 1024,
            used_bytes: 4 * 1024 * 1024 * 1024,
            pressure_level: 1,
            swapouts_total_bytes: disk_w / 10,
            ..Default::default()
        },
        ssd: SsdInfo {
            available: true,
            source_kind: "iokit_nvme_smart".into(),
            device_id: "disk0".into(),
            model_name: "TestSSD".into(),
            firmware_rev: "1.0".into(),
            serial_masked: "****1234".into(),
            capacity_bytes: 500_000_000_000,
            smart: NvmeSmart {
                critical_warning: cw,
                temperature_c: Some(35.0),
                available_spare_pct: Some(100),
                spare_threshold_pct: Some(10),
                percentage_used: Some(pct_used),
                bytes_written_total: Some(disk_w),
                ..Default::default()
            },
            io: SsdIoInfo {
                boot_write_bytes: disk_w,
                write_bps: 1024.0,
                ..Default::default()
            },
            ..Default::default()
        },
        battery: BatteryInfo {
            present: true,
            power_watts: Some(-10.0),
            ..Default::default()
        },
        ..Default::default()
    }
}

struct TestCtrl {
    self_pid: u32,
    parent_pid: u32,
    uid: u32,
    alive: HashSet<u32>,
    fail: bool,
    calls: Mutex<Vec<String>>,
}

impl TestCtrl {
    fn new(alive: &[u32]) -> Self {
        Self {
            self_pid: 100,
            parent_pid: 99,
            uid: 501,
            alive: alive.iter().copied().collect(),
            fail: false,
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl ProcessControl for TestCtrl {
    fn self_pid(&self) -> u32 {
        self.self_pid
    }
    fn parent_pid(&self) -> u32 {
        self.parent_pid
    }
    fn current_uid(&self) -> u32 {
        self.uid
    }
    fn pid_alive(&self, pid: u32) -> bool {
        self.alive.contains(&pid)
    }
    fn send_signal(&self, pid: u32, sig: PosixSignal) -> Result<(), String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("sig:{pid}:{sig:?}"));
        if self.fail {
            Err("EPERM".into())
        } else {
            Ok(())
        }
    }
    fn set_nice(&self, pid: u32, delta: i32) -> Result<i32, String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("nice:{pid}:{delta}"));
        if self.fail {
            Err("EPERM".into())
        } else {
            Ok(delta)
        }
    }
}

#[test]
fn store_tiers_pragmas_readonly_budget_and_audit() {
    let td = tempfile::tempdir().unwrap();
    let db = td.path().join("sub/guard.db");
    let mut store = Store::open_file(&db, None).unwrap();
    assert!(store.has_readonly_reader());
    assert!(store.reader_is_query_only().unwrap());
    assert!(!store.is_memory_only());
    let mode = fs::metadata(&db).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let t0 = 1_797_292_800_000i64; // 2026-12-15T00:00:00Z
    assert!(!store.should_flush(t0));
    assert_eq!(
        store.flush(false, t0).unwrap().skipped_reason.as_deref(),
        Some("nothing_pending")
    );

    let p1 = vec![ProcessItem {
        pid: 500,
        app_group: "Antigravity".into(),
        category: "antigravity".into(),
        phys_written_bytes: 1000,
        logical_written_bytes: 2000,
        phys_read_bytes: 500,
        footprint_bytes: 4096,
        cpu_pct: 10.0,
        start_time_ms: 100,
        ..Default::default()
    }];
    let p2 = vec![ProcessItem {
        pid: 500,
        app_group: "Antigravity".into(),
        category: "antigravity".into(),
        phys_written_bytes: 5000,
        logical_written_bytes: 9000,
        phys_read_bytes: 900,
        footprint_bytes: 8192,
        cpu_pct: 25.0,
        start_time_ms: 100,
        ..Default::default()
    }];
    store.record_snapshot(&make_snap(t0, 20.0, 1_000_000, 5, 0), &p1);
    // Unchanged SMART within 1h -> delta-suppressed!
    store.record_snapshot(&make_snap(t0 + 2_000, 40.0, 2_000_000, 5, 0), &p2);
    // Pending 1m visible before flush
    let h_pre = store.query_history("6h", t0 + 5_000).unwrap();
    assert_eq!(h_pre.tier, "1m");
    assert_eq!(h_pre.points.len(), 1);
    assert_eq!(h_pre.points[0].cpu_avg_pct, 30.0);
    assert_eq!(h_pre.smart_points.len(), 1);
    assert_eq!(h_pre.daily_writers[0].phys_written_bytes, 4000);

    let fr = store.flush(true, t0 + 5_000).unwrap();
    assert!(fr.flushed && fr.smart_written == 1 && fr.daily_writers_written == 1);

    // Merge another sample in the same 1m bucket + changed percentage_used
    store.record_snapshot(&make_snap(t0 + 10_000, 60.0, 3_000_000, 6, 0), &p2);
    let h_merged = store.query_history("24h", t0 + 10_000).unwrap();
    assert_eq!(h_merged.points[0].sample_count, 3);
    let fr2 = store.flush(true, t0 + 10_000).unwrap();
    assert_eq!(fr2.smart_written, 1);

    for r in [
        "1m", "5m", "15m", "1h", "6h", "24h", "7d", "30d", "1y", "all",
    ] {
        assert!(!store
            .query_history(r, t0 + 10_000)
            .unwrap()
            .points
            .is_empty());
    }
    assert!(store.query_history("99y", t0).is_err());

    // Self-write budget throttling & critical warning auto-throttle
    let mut tiny = store.settings().clone();
    tiny.daily_write_budget_bytes = 1024;
    store.set_runtime_settings(tiny);
    store.record_snapshot(&make_snap(t0 + 20_000, 10.0, 3_000_000, 6, 0), &[]);
    let fr3 = store.flush(true, t0 + 20_000).unwrap();
    assert!(fr3.throttled);
    store.record_snapshot(&make_snap(t0 + 21_000, 10.0, 3_000_000, 6, 0), &[]);
    assert_eq!(
        store
            .flush(false, t0 + 21_000)
            .unwrap()
            .skipped_reason
            .as_deref(),
        Some("self_write_budget_throttled")
    );
    store.record_snapshot(&make_snap(t0 + 22_000, 10.0, 3_000_000, 6, 1), &[]);
    assert_eq!(
        store
            .flush(false, t0 + 22_000)
            .unwrap()
            .skipped_reason
            .as_deref(),
        Some("nvme_critical_warning_throttle")
    );
    assert!(store.self_budget(t0 + 22_000).throttled);
    assert_eq!(store.effective_flush_interval_sec(), 1200);
    // Next day budget resets physical_bytes_today
    assert_eq!(store.self_budget(t0 + 86_400_000).physical_bytes_today, 0);

    // Settings & policies diff-only + validation
    let (_, changed) = store
        .update_settings(
            &SettingsPatch {
                rated_tbw: Some(600),
                ..Default::default()
            },
            t0,
        )
        .unwrap();
    assert_eq!(changed, vec!["rated_tbw"]);
    let (_, changed0) = store
        .update_settings(
            &SettingsPatch {
                rated_tbw: Some(600),
                ..Default::default()
            },
            t0,
        )
        .unwrap();
    assert!(changed0.is_empty());

    let pols = store.list_policies().unwrap();
    assert_eq!(pols.len(), 14);
    assert_eq!(
        store
            .update_policies(
                &[PolicyPatch {
                    rule_id: "cpu_total_pct".into(),
                    enabled: Some(true),
                    warn_threshold: Some(75.0),
                    crit_threshold: Some(90.0),
                    action_mode: None,
                    cooldown_sec: None,
                    sustain_sec: None
                }],
                t0
            )
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .update_policies(
                &[PolicyPatch {
                    rule_id: "cpu_total_pct".into(),
                    enabled: Some(false),
                    warn_threshold: Some(70.0),
                    crit_threshold: Some(85.0),
                    action_mode: Some("renice".into()),
                    cooldown_sec: Some(60),
                    sustain_sec: Some(5)
                }],
                t0
            )
            .unwrap(),
        1
    );
    for bad in [
        PolicyPatch {
            rule_id: "nope".into(),
            enabled: None,
            warn_threshold: None,
            crit_threshold: None,
            action_mode: None,
            cooldown_sec: None,
            sustain_sec: None,
        },
        PolicyPatch {
            rule_id: "cpu_total_pct".into(),
            enabled: None,
            warn_threshold: Some(-1.0),
            crit_threshold: None,
            action_mode: None,
            cooldown_sec: None,
            sustain_sec: None,
        },
        PolicyPatch {
            rule_id: "cpu_total_pct".into(),
            enabled: None,
            warn_threshold: None,
            crit_threshold: Some(f64::NAN),
            action_mode: None,
            cooldown_sec: None,
            sustain_sec: None,
        },
        PolicyPatch {
            rule_id: "cpu_total_pct".into(),
            enabled: None,
            warn_threshold: None,
            crit_threshold: None,
            action_mode: Some("kill".into()),
            cooldown_sec: None,
            sustain_sec: None,
        },
        PolicyPatch {
            rule_id: "cpu_total_pct".into(),
            enabled: None,
            warn_threshold: None,
            crit_threshold: None,
            action_mode: None,
            cooldown_sec: Some(999_999),
            sustain_sec: None,
        },
        PolicyPatch {
            rule_id: "cpu_total_pct".into(),
            enabled: None,
            warn_threshold: None,
            crit_threshold: None,
            action_mode: None,
            cooldown_sec: None,
            sustain_sec: Some(9999),
        },
        PolicyPatch {
            rule_id: "cpu_total_pct".into(),
            enabled: None,
            warn_threshold: Some(95.0),
            crit_threshold: Some(80.0),
            action_mode: None,
            cooldown_sec: None,
            sustain_sec: None,
        },
        PolicyPatch {
            rule_id: "disk_free_pct".into(),
            enabled: None,
            warn_threshold: Some(10.0),
            crit_threshold: Some(20.0),
            action_mode: None,
            cooldown_sec: None,
            sustain_sec: None,
        },
    ] {
        assert!(store.update_policies(&[bad], t0).is_err());
    }

    // Alerts lifecycle
    let (a1, is_new) = store
        .upsert_alert(
            "fp1",
            "cpu_total_pct",
            "cpu",
            "warning",
            "CPU",
            "high",
            "hint",
            &json!({"v": 80}),
            t0,
        )
        .unwrap();
    assert!(is_new);
    let (_, is_new2) = store
        .upsert_alert(
            "fp1",
            "cpu_total_pct",
            "cpu",
            "critical",
            "CPU",
            "higher",
            "hint",
            &json!({"v": 95}),
            t0 + 1000,
        )
        .unwrap();
    assert!(!is_new2);
    store
        .set_alert_state(&a1.alert_id, "acknowledged", None, t0 + 2000)
        .unwrap();
    store
        .set_alert_state(&a1.alert_id, "muted", Some(1), t0 + 2000)
        .unwrap();
    assert_eq!(store.alert_counts().unwrap().muted_count, 1);
    let (a_re, reopened) = store
        .upsert_alert(
            "fp1",
            "cpu_total_pct",
            "cpu",
            "warning",
            "CPU",
            "again",
            "hint",
            &json!({}),
            t0 + 70_000,
        )
        .unwrap();
    assert!(reopened && a_re.state == "open");
    store
        .set_alert_state(&a1.alert_id, "resolved", None, t0 + 80_000)
        .unwrap();
    let (_, reopened2) = store
        .upsert_alert(
            "fp1",
            "cpu_total_pct",
            "cpu",
            "warning",
            "CPU",
            "again",
            "hint",
            &json!({}),
            t0 + 90_000,
        )
        .unwrap();
    assert!(reopened2);
    assert!(store
        .set_alert_state(&a1.alert_id, "bogus", None, t0)
        .is_err());
    assert!(store
        .set_alert_state(&a1.alert_id, "muted", Some(0), t0)
        .is_err());
    assert!(store.set_alert_state("missing", "open", None, t0).is_err());
    assert_eq!(store.alerts_summary().unwrap().open_count, 1);

    // Scan run, stats, compact, integrity
    let mut rep = empty_report();
    rep.scan_id = "scan1".into();
    rep.finished_at_ms = t0;
    store.record_scan_run(&rep).unwrap();
    let stats = store.storage_stats(t0).unwrap();
    assert_eq!(stats.pragmas.page_size, 4096);
    assert_eq!(stats.pragmas.journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(stats.pragmas.auto_vacuum, 2);
    assert_eq!(stats.pragmas.synchronous, 1);
    assert_eq!(stats.pragmas.temp_store, 2);
    assert_eq!(stats.pragmas.wal_autocheckpoint, 256);
    assert_eq!(stats.pragmas.journal_size_limit, 4_194_304);
    assert_eq!(stats.tiers.scan_runs_count, 1);
    assert_eq!(store.integrity_check().unwrap(), "ok");

    // Audit chain
    assert_eq!(store.verify_audit_chain().unwrap().head_hash, GENESIS_HASH);
    let e1 = store
        .append_audit("admin", "test.a", "t1", "ok", &json!({"b": 2, "a": 1}), t0)
        .unwrap();
    assert_eq!(e1.detail_json, r#"{"a":1,"b":2}"#);
    let e2 = store
        .append_audit("admin", "test.b", "t2", "dry_run", &json!({}), t0 + 1)
        .unwrap();
    assert_eq!(e2.prev_hash, e1.entry_hash);
    assert_eq!(store.list_audit(10, 0).unwrap().total_entries, 2);
    assert!(store.verify_audit_chain().unwrap().valid);

    // Reopen read-only: ring empty -> falls back to 1m rollup; writes rejected
    let mut ro = Store::open_readonly(&db).unwrap();
    assert_eq!(ro.settings().rated_tbw, 600);
    assert!(!ro
        .query_history("1h", t0 + 10_000)
        .unwrap()
        .points
        .is_empty());
    assert!(matches!(ro.flush(true, t0), Err(StoreError::ReadOnly)));
    assert!(matches!(
        ro.append_audit("a", "b", "c", "ok", &json!({}), t0),
        Err(StoreError::ReadOnly)
    ));
    drop(ro);

    // Compact prunes old rows when called far in the future
    let comp = store.compact(t0 + 4000 * 86_400_000).unwrap();
    assert!(comp["pruned_rows"].as_u64().unwrap() >= 3);
    assert_eq!(comp["checkpoint"].as_array().unwrap().len(), 3);
    drop(store);

    // Tamper detection: entry_hash, prev_hash, seq gap
    let raw = Connection::open(&db).unwrap();
    raw.execute("UPDATE audit_log SET target = 'tampered' WHERE seq = 2", [])
        .unwrap();
    let v1 = Store::open_readonly(&db)
        .unwrap()
        .verify_audit_chain()
        .unwrap();
    assert!(!v1.valid && v1.broken_seq == Some(2) && v1.checked_entries == 1);
    raw.execute("UPDATE audit_log SET prev_hash = 'bad' WHERE seq = 2", [])
        .unwrap();
    let v2 = Store::open_readonly(&db)
        .unwrap()
        .verify_audit_chain()
        .unwrap();
    assert!(!v2.valid && v2.reason.unwrap().contains("prev_hash"));
    raw.execute("DELETE FROM audit_log WHERE seq = 1", [])
        .unwrap();
    let v3 = Store::open_readonly(&db)
        .unwrap()
        .verify_audit_chain()
        .unwrap();
    assert!(
        !v3.valid && v3.checked_entries == 0 && v3.reason.unwrap().contains("Expected sequence 1")
    );

    // Memory store & ring cap
    let mut mem = Store::open_memory(None).unwrap();
    assert!(mem.is_memory_only());
    for i in 0..1805 {
        mem.record_snapshot(&make_snap(t0 + i * 1000, 5.0, 0, 1, 0), &[]);
    }
    assert_eq!(mem.self_budget(t0).ring_len, 1800);
    assert_eq!(
        mem.flush(true, t0 + 2_000_000)
            .unwrap()
            .physical_bytes_delta,
        0
    );
}

#[test]
fn storage_benchmark_measures_real_amplification() {
    assert!(run_storage_benchmark(0).is_err());
    assert!(run_storage_benchmark(5001).is_err());
    let rep = run_storage_benchmark(60).unwrap();
    assert_eq!(rep.modes.len(), 3);
    let json_m = &rep.modes[0];
    let s32 = &rep.modes[1];
    let s4 = &rep.modes[2];
    assert_eq!(json_m.mode, "naive_json_rewrite");
    assert_eq!(s32.mode, "naive_sqlite_32k_full");
    assert_eq!(s4.mode, "coalesced_sqlite_4k_strict");
    assert!(s32.bytes_written_est > s4.bytes_written_est * 5);
    assert!(json_m.bytes_written_est > s4.bytes_written_est);
    assert_eq!(s4.amp_vs_coalesced, 1.0);
}

#[test]
fn guardrails_interlocks_policies_cycle_and_quarantine() {
    let posix = PosixProcessControl;
    assert!(posix.self_pid() > 0);
    let _ = posix.parent_pid();
    let _ = posix.current_uid();
    assert!(posix.pid_alive(posix.self_pid()));
    assert!(posix.send_signal(1, PosixSignal::Term).is_err());
    assert!(posix.set_nice(1, 5).is_err());

    let td = tempfile::tempdir().unwrap();
    let groot = td.path().join("gemini");
    let wroot = td.path().join("ws");
    let qdir = td.path().join("quarantine");
    fs::create_dir_all(groot.join("antigravity/brain/c1/.system_generated/tasks")).unwrap();
    fs::create_dir_all(groot.join("antigravity/daemon")).unwrap();
    fs::create_dir_all(groot.join("antigravity/crashes")).unwrap();
    fs::create_dir_all(&wroot).unwrap();

    let mut settings = default_settings();
    settings.gemini_roots = vec![groot.to_string_lossy().into_owned()];
    settings.workspace_roots = vec![wroot.to_string_lossy().into_owned()];
    settings.quarantine_dir = qdir.to_string_lossy().into_owned();
    let mut store = Store::open_memory(Some(settings)).unwrap();

    let mut ctrl = TestCtrl::new(&[200, 201]);
    let ok_proc = ProcessItem {
        pid: 200,
        uid: 501,
        name: "worker".into(),
        app_group: "worker".into(),
        write_bps: 150.0 * 1048576.0,
        footprint_bytes: 30 * 1024 * 1024 * 1024,
        ..Default::default()
    };
    let other_uid = ProcessItem {
        pid: 201,
        uid: 999,
        name: "worker".into(),
        ..Default::default()
    };
    let sys_proc = ProcessItem {
        pid: 202,
        uid: 0,
        name: "launchd".into(),
        ..Default::default()
    };

    assert!(check_process_interlock(200, Some(&ok_proc), "bogus", None, &[], &ctrl).is_err());
    assert!(check_process_interlock(200, Some(&ok_proc), "renice", Some(0), &[], &ctrl).is_err());
    assert!(check_process_interlock(1, Some(&ok_proc), "term", None, &[], &ctrl).is_err());
    assert!(check_process_interlock(100, Some(&ok_proc), "term", None, &[], &ctrl).is_err());
    assert!(check_process_interlock(99, Some(&ok_proc), "term", None, &[], &ctrl).is_err());
    assert!(check_process_interlock(200, None, "term", None, &[], &ctrl).is_err());
    assert!(check_process_interlock(201, Some(&other_uid), "term", None, &[], &ctrl).is_err());
    let mut root_ctrl = TestCtrl::new(&[202]);
    root_ctrl.uid = 0;
    assert!(check_process_interlock(202, Some(&sys_proc), "term", None, &[], &root_ctrl).is_err());

    let denied = execute_process_action(
        &mut store, &ctrl, 1, None, "term", None, false, None, "admin", 1000,
    );
    assert_eq!(denied.outcome, "denied");
    let dr = execute_process_action(
        &mut store,
        &ctrl,
        200,
        Some(&ok_proc),
        "renice",
        Some(5),
        true,
        Some("test"),
        "admin",
        1000,
    );
    assert_eq!(dr.outcome, "dry_run");
    for act in ["renice", "pause", "resume", "term", "kill"] {
        let r = execute_process_action(
            &mut store,
            &ctrl,
            200,
            Some(&ok_proc),
            act,
            Some(5),
            false,
            None,
            "admin",
            1000,
        );
        assert_eq!(r.outcome, "ok");
    }
    ctrl.fail = true;
    let failed = execute_process_action(
        &mut store,
        &ctrl,
        200,
        Some(&ok_proc),
        "term",
        None,
        false,
        None,
        "admin",
        1000,
    );
    assert_eq!(failed.outcome, "failed");
    ctrl.fail = false;

    // PolicyEvaluator: sustain, cooldown, meeting_guard, dry_run, protect, disk_free_pct
    store
        .update_policies(
            &[
                PolicyPatch {
                    rule_id: "proc_write_rate_mibs".into(),
                    enabled: Some(true),
                    warn_threshold: Some(25.0),
                    crit_threshold: Some(100.0),
                    action_mode: Some("renice".into()),
                    cooldown_sec: Some(60),
                    sustain_sec: Some(10),
                },
                PolicyPatch {
                    rule_id: "proc_footprint_gib".into(),
                    enabled: Some(true),
                    warn_threshold: Some(8.0),
                    crit_threshold: Some(24.0),
                    action_mode: Some("pause".into()),
                    cooldown_sec: Some(60),
                    sustain_sec: Some(0),
                },
                PolicyPatch {
                    rule_id: "cpu_total_pct".into(),
                    enabled: Some(true),
                    warn_threshold: Some(80.0),
                    crit_threshold: Some(90.0),
                    action_mode: Some("notify".into()),
                    cooldown_sec: Some(60),
                    sustain_sec: Some(0),
                },
                PolicyPatch {
                    rule_id: "fd_used_pct".into(),
                    enabled: Some(true),
                    warn_threshold: None,
                    crit_threshold: None,
                    action_mode: Some("observe".into()),
                    cooldown_sec: None,
                    sustain_sec: None,
                },
            ],
            1000,
        )
        .unwrap();
    store
        .update_settings(
            &SettingsPatch {
                guard_mode: Some("dry_run".into()),
                meeting_guard: Some(true),
                ..Default::default()
            },
            1000,
        )
        .unwrap();

    let mut snap = make_snap(10_000, 65.0, 0, 25, 0); // 65 >= 80*0.75=60!
    snap.volumes.push(VolumeInfo {
        mount_point: "/".into(),
        free_pct: 8.0,
        is_primary_data: true,
        ..Default::default()
    });
    snap.ssd.endurance.boot_gb_per_day = Some(150.0);
    let mut eval = PolicyEvaluator::default();
    let a1 = eval.evaluate(
        &mut store,
        &ctrl,
        &snap,
        std::slice::from_ref(&ok_proc),
        None,
        10_000,
    );
    assert!(a1.iter().any(|a| a.rule_id == "cpu_total_pct"));
    assert!(a1
        .iter()
        .any(|a| a.rule_id == "disk_free_pct" && a.severity == "critical"));
    assert!(!a1.iter().any(|a| a.rule_id == "proc_write_rate_mibs")); // waiting for 10s sustain

    store
        .update_settings(
            &SettingsPatch {
                guard_mode: Some("protect".into()),
                ..Default::default()
            },
            20_000,
        )
        .unwrap();
    let a2 = eval.evaluate(
        &mut store,
        &ctrl,
        &snap,
        std::slice::from_ref(&ok_proc),
        None,
        21_000,
    );
    assert!(a2.iter().any(|a| a.rule_id == "proc_write_rate_mibs"));
    assert!(!a2.iter().any(|a| a.rule_id == "cpu_total_pct")); // in cooldown

    // Cycle preflight & execute (busy + force + cooldown + dead)
    let mut rep = empty_report();
    rep.task_logs.hot_count = 1;
    rep.sqlite_audit.total_wal_bytes = 20 * 1024 * 1024;
    let mut cds = HashMap::new();
    let ce_busy = cycle_execute(
        &mut store,
        &ctrl,
        &[200, 999],
        std::slice::from_ref(&ok_proc),
        &rep,
        false,
        false,
        None,
        "admin",
        &mut cds,
        50_000,
    );
    assert_eq!(ce_busy.results[0].outcome, "denied");
    assert_eq!(ce_busy.results[1].outcome, "denied");
    let ce_force = cycle_execute(
        &mut store,
        &ctrl,
        &[200],
        std::slice::from_ref(&ok_proc),
        &rep,
        false,
        true,
        None,
        "admin",
        &mut cds,
        50_000,
    );
    assert_eq!(ce_force.results[0].outcome, "ok");
    let pre_cd = cycle_preflight(
        &[200],
        &[ok_proc],
        &empty_report(),
        store.settings(),
        &ctrl,
        &cds,
        55_000,
    );
    assert!(!pre_cd.plans[0].eligible && pre_cd.plans[0].cooldown_remaining_sec > 0);

    // Remediation & restore
    let now = agy_guard_core::config::now_ms();
    let tlog = groot.join("antigravity/brain/c1/.system_generated/tasks/task-old.log");
    let payload = b"hello quarantine log content repeated ".repeat(20);
    fs::write(&tlog, &payload).unwrap();
    let expected_sha = sha256_hex(&payload);
    let outside = td.path().join("outside.log");
    fs::write(&outside, b"no").unwrap();
    let sym = groot.join("antigravity/brain/c1/.system_generated/tasks/task-sym.log");
    symlink(&outside, &sym).unwrap();
    let bad_name = groot.join("antigravity/brain/c1/.system_generated/tasks/notes.txt");
    fs::write(&bad_name, b"no").unwrap();

    assert!(remediate_paths(
        &mut store,
        &ctrl,
        "bad",
        &["x".into()],
        true,
        true,
        None,
        "admin",
        now
    )
    .is_err());
    assert!(remediate_paths(
        &mut store,
        &ctrl,
        "quarantine_task_log",
        &[],
        true,
        true,
        None,
        "admin",
        now
    )
    .is_err());

    // Hot log refused at `now`
    let r_hot = remediate_paths(
        &mut store,
        &ctrl,
        "quarantine_task_log",
        &[
            tlog.to_string_lossy().into_owned(),
            sym.to_string_lossy().into_owned(),
            outside.to_string_lossy().into_owned(),
            bad_name.to_string_lossy().into_owned(),
            groot
                .join("antigravity/daemon")
                .to_string_lossy()
                .into_owned(),
            groot.join("missing.log").to_string_lossy().into_owned(),
        ],
        true,
        false,
        None,
        "admin",
        now,
    )
    .unwrap();
    assert!(r_hot.results.iter().all(|r| r.outcome == "denied"));

    // At now + 120s, dry-run then compressed quarantine then restore
    let future = now + 120_000;
    let r_dry = remediate_paths(
        &mut store,
        &ctrl,
        "quarantine_task_log",
        &[tlog.to_string_lossy().into_owned()],
        true,
        true,
        None,
        "admin",
        future,
    )
    .unwrap();
    assert_eq!(r_dry.results[0].outcome, "dry_run");
    assert!(tlog.exists());

    let r_ok = remediate_paths(
        &mut store,
        &ctrl,
        "quarantine_task_log",
        &[tlog.to_string_lossy().into_owned()],
        true,
        false,
        Some("cleanup"),
        "admin",
        future,
    )
    .unwrap();
    assert_eq!(r_ok.results[0].outcome, "ok");
    assert_eq!(
        r_ok.results[0].sha256_hex.as_deref(),
        Some(expected_sha.as_str())
    );
    assert!(!tlog.exists());
    let qid = r_ok.results[0].item_id.clone().unwrap();

    assert!(restore_quarantine_item(&mut store, "missing", false, "admin", future).is_err());
    let rs_dry = restore_quarantine_item(&mut store, &qid, true, "admin", future).unwrap();
    assert!(rs_dry.sha256_verified && !tlog.exists());
    let rs_ok = restore_quarantine_item(&mut store, &qid, false, "admin", future).unwrap();
    assert!(rs_ok.ok && fs::read(&tlog).unwrap() == payload);
    assert!(restore_quarantine_item(&mut store, &qid, false, "admin", future).is_err()); // already restored

    // Uncompressed + overwrite refusal + tampered SHA-256
    let r_raw = remediate_paths(
        &mut store,
        &ctrl,
        "quarantine_task_log",
        &[tlog.to_string_lossy().into_owned()],
        false,
        false,
        None,
        "admin",
        future + 120_000,
    )
    .unwrap();
    let qid2 = r_raw.results[0].item_id.clone().unwrap();
    fs::write(&tlog, b"blocker").unwrap();
    let err_ow = restore_quarantine_item(&mut store, &qid2, false, "admin", future).unwrap_err();
    assert!(
        matches!(err_ow, RestoreError::Conflict(_)) && err_ow.to_string().contains("overwrite")
    );
    assert_eq!(fs::read(&tlog).unwrap(), b"blocker");
    fs::remove_file(&tlog).unwrap();
    let item2 = store.get_quarantine_item(&qid2).unwrap().unwrap();
    fs::write(&item2.archive_path, b"corrupted").unwrap();
    let err_sha = restore_quarantine_item(&mut store, &qid2, false, "admin", future).unwrap_err();
    assert!(
        matches!(err_sha, RestoreError::Conflict(_)) && err_sha.to_string().contains("SHA-256")
    );

    // Gzip bomb guard (decompressed > original_bytes)
    let bomb_path = qdir.join("bomb.bin.gz");
    let mut enc = GzEncoder::new(fs::File::create(&bomb_path).unwrap(), Compression::fast());
    enc.write_all(&[0u8; 1024]).unwrap();
    enc.finish().unwrap();
    store
        .insert_quarantine_item(&QuarantineItem {
            item_id: "q_bomb".into(),
            item_kind: "task_log".into(),
            original_path: tlog.to_string_lossy().into_owned(),
            archive_path: bomb_path.to_string_lossy().into_owned(),
            original_bytes: 10,
            archive_bytes: 32,
            sha256_hex: "0".repeat(64),
            compressed: true,
            status: "quarantined".into(),
            created_at_ms: now,
            updated_at_ms: now,
            reason: "t".into(),
        })
        .unwrap();
    let err_bomb =
        restore_quarantine_item(&mut store, "q_bomb", false, "admin", future).unwrap_err();
    assert!(
        matches!(err_bomb, RestoreError::Invalid(_)) && err_bomb.to_string().contains("exceeded")
    );

    // Daemon & crash log remediation (live refused, dead allowed)
    let hub_live = groot.join("antigravity/daemon/hub_200.json");
    let hub_dead = groot.join("antigravity/daemon/hub_999.json");
    fs::write(&hub_live, r#"{"pid":200}"#).unwrap();
    fs::write(&hub_dead, r#"{"pid":999}"#).unwrap();
    let rd = remediate_paths(
        &mut store,
        &ctrl,
        "quarantine_stale_daemon",
        &[
            hub_live.to_string_lossy().into_owned(),
            hub_dead.to_string_lossy().into_owned(),
            bad_name.to_string_lossy().into_owned(),
        ],
        true,
        false,
        None,
        "admin",
        now,
    )
    .unwrap();
    assert_eq!(rd.results[0].outcome, "denied");
    assert_eq!(rd.results[1].outcome, "ok");
    assert_eq!(rd.results[2].outcome, "denied");

    let cr_live = groot.join("antigravity/crashes/crash_200.log");
    let cr_dead = groot.join("antigravity/crashes/crash_999.log");
    fs::write(&cr_live, "x").unwrap();
    fs::write(&cr_dead, "x").unwrap();
    let rc = remediate_paths(
        &mut store,
        &ctrl,
        "quarantine_crash_log",
        &[
            cr_live.to_string_lossy().into_owned(),
            cr_dead.to_string_lossy().into_owned(),
            bad_name.to_string_lossy().into_owned(),
        ],
        true,
        false,
        None,
        "admin",
        now,
    )
    .unwrap();
    assert_eq!(rc.results[0].outcome, "denied");
    assert_eq!(rc.results[1].outcome, "ok");
    assert_eq!(rc.results[2].outcome, "denied");

    // Workspace exclusions with backup into quarantine
    fs::write(wroot.join(".antigravityignore"), "custom/\n").unwrap();
    let wa_dry =
        apply_workspace_exclusions(&mut store, &wroot, "antigravityignore", true, "admin", now)
            .unwrap();
    assert!(wa_dry.dry_run && wa_dry.backup_item_id.is_none());
    let wa_app =
        apply_workspace_exclusions(&mut store, &wroot, "antigravityignore", false, "admin", now)
            .unwrap();
    assert!(wa_app.ok && wa_app.backup_item_id.is_some());
    let wa_idem =
        apply_workspace_exclusions(&mut store, &wroot, "antigravityignore", false, "admin", now)
            .unwrap();
    assert!(wa_idem.added_patterns.is_empty() && wa_idem.backup_item_id.is_none());
    assert!(store
        .list_quarantine_items()
        .unwrap()
        .iter()
        .any(|i| i.item_kind == "workspace_backup"));
}

#[test]
fn store_and_guardrails_edge_cases() {
    let td = tempfile::tempdir().unwrap();
    let db = td.path().join("edge.db");
    let groot = td.path().join("gemini");
    fs::create_dir_all(groot.join("antigravity/brain/c1/.system_generated/tasks")).unwrap();
    fs::create_dir_all(groot.join("antigravity/crashes")).unwrap();
    let mut settings = default_settings();
    settings.gemini_roots = vec![groot.to_string_lossy().into_owned()];
    settings.quarantine_dir = td.path().join("q").to_string_lossy().into_owned();
    let mut store = Store::open_file(&db, Some(settings.clone())).unwrap();

    let t0 = 1_797_292_800_000i64;
    let mut s_no_temp = make_snap(t0, 10.0, 0, 1, 0);
    s_no_temp.ssd.smart.temperature_c = None;
    s_no_temp.ssd.device_id.clear();
    let s_temp = make_snap(t0 + 1000, 10.0, 0, 1, 0);
    let mut s_no_temp2 = make_snap(t0 + 2000, 10.0, 0, 1, 0);
    s_no_temp2.ssd.smart.temperature_c = None;
    let pa = |w: u64| {
        vec![
            ProcessItem {
                pid: 10,
                app_group: "A".into(),
                category: "other".into(),
                phys_written_bytes: w,
                start_time_ms: 1,
                ..Default::default()
            },
            ProcessItem {
                pid: 11,
                app_group: "B".into(),
                category: "other".into(),
                phys_written_bytes: w * 2,
                start_time_ms: 1,
                ..Default::default()
            },
        ]
    };
    store.record_snapshot(&s_no_temp, &pa(100));
    store.record_snapshot(&s_temp, &pa(200));
    store.record_snapshot(&s_no_temp2, &pa(300));
    store.flush(true, t0 + 3000).unwrap();

    // Add more pending writes for same day+app_group to test merge + sort
    store.record_snapshot(&make_snap(t0 + 4000, 10.0, 0, 1, 0), &pa(500));
    let dws = store.list_daily_writers(10).unwrap();
    assert_eq!(dws.len(), 2);
    assert_eq!(dws[0].app_group, "B");
    assert_eq!(dws[0].phys_written_bytes, 800);

    // Day rotation
    store.record_snapshot(&make_snap(t0 + 86_400_000, 10.0, 0, 1, 0), &[]);
    assert_eq!(store.self_budget(t0 + 86_400_000).flush_count_today, 0);

    // Alert counts: critical open + resolved
    let (ac, _) = store
        .upsert_alert("c1", "r", "ssd", "critical", "t", "s", "h", &json!({}), t0)
        .unwrap();
    let (ar, _) = store
        .upsert_alert("c2", "r", "ssd", "info", "t", "s", "h", &json!({}), t0)
        .unwrap();
    store
        .set_alert_state(&ar.alert_id, "resolved", None, t0)
        .unwrap();
    let counts = store.alert_counts().unwrap();
    assert_eq!(counts.critical_open, 1);
    assert_eq!(counts.resolved_count, 1);
    let _ = ac;

    // Guardrails: disk_free_pct warning, graceful_stop in protect, observe mode, non-busy cycle_preflight
    let ctrl = TestCtrl::new(&[300]);
    let p = ProcessItem {
        pid: 300,
        uid: 501,
        name: "worker".into(),
        app_group: "worker".into(),
        write_bps: 200.0 * 1048576.0,
        ..Default::default()
    };
    store
        .update_policies(
            &[PolicyPatch {
                rule_id: "proc_write_rate_mibs".into(),
                enabled: Some(true),
                warn_threshold: Some(25.0),
                crit_threshold: Some(100.0),
                action_mode: Some("graceful_stop".into()),
                cooldown_sec: Some(0),
                sustain_sec: Some(0),
            }],
            t0,
        )
        .unwrap();
    let mut snap = make_snap(t0, 10.0, 0, 1, 0);
    snap.volumes.push(VolumeInfo {
        mount_point: "/".into(),
        free_pct: 15.0,
        is_primary_data: true,
        ..Default::default()
    });
    let mut eval = PolicyEvaluator::default();
    let a_obs = eval.evaluate(&mut store, &ctrl, &snap, std::slice::from_ref(&p), None, t0);
    assert!(a_obs
        .iter()
        .any(|a| a.rule_id == "disk_free_pct" && a.severity == "warning"));
    assert!(ctrl.calls.lock().unwrap().is_empty()); // observe mode never signals

    store
        .update_settings(
            &SettingsPatch {
                guard_mode: Some("protect".into()),
                ..Default::default()
            },
            t0,
        )
        .unwrap();
    let _ = eval.evaluate(
        &mut store,
        &ctrl,
        &snap,
        std::slice::from_ref(&p),
        None,
        t0 + 1000,
    );
    assert!(ctrl
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "sig:300:Term"));

    let idle_p = ProcessItem {
        pid: 300,
        uid: 501,
        name: "worker".into(),
        app_group: "worker".into(),
        ..Default::default()
    };
    let pre = cycle_preflight(
        &[300],
        &[idle_p],
        &empty_report(),
        store.settings(),
        &ctrl,
        &HashMap::new(),
        t0,
    );
    assert_eq!(pre.plans[0].recommended_action, "term");

    // Sparse >512 MiB file rejected + quarantine_dir is a regular file (copy error)
    let huge = groot.join("antigravity/crashes/crash_9999.log");
    fs::File::create(&huge)
        .unwrap()
        .set_len(513 * 1024 * 1024)
        .unwrap();
    let rh = remediate_paths(
        &mut store,
        &ctrl,
        "quarantine_crash_log",
        &[huge.to_string_lossy().into_owned()],
        false,
        false,
        None,
        "admin",
        t0,
    )
    .unwrap();
    assert_eq!(rh.results[0].outcome, "denied");

    let small = groot.join("antigravity/crashes/crash_9998.log");
    fs::write(&small, "x").unwrap();
    let blocker = td.path().join("qfile");
    fs::write(&blocker, "not a dir").unwrap();
    let mut s_bad = settings.clone();
    s_bad.quarantine_dir = blocker.to_string_lossy().into_owned();
    store.set_runtime_settings(s_bad);
    let rf = remediate_paths(
        &mut store,
        &ctrl,
        "quarantine_crash_log",
        &[small.to_string_lossy().into_owned()],
        false,
        false,
        None,
        "admin",
        t0,
    )
    .unwrap();
    assert_eq!(rf.results[0].outcome, "failed");

    // Read-only store triggers insert_quarantine_item failure branch
    drop(store);
    let mut ro = Store::open_readonly(&db).unwrap();
    ro.set_runtime_settings(settings);
    let rro = remediate_paths(
        &mut ro,
        &ctrl,
        "quarantine_crash_log",
        &[small.to_string_lossy().into_owned()],
        false,
        false,
        None,
        "admin",
        t0,
    )
    .unwrap();
    assert_eq!(rro.results[0].outcome, "failed");
    assert!(small.is_file(), "original must remain when DB insert fails");
    let q_left: Vec<_> = fs::read_dir(td.path().join("q")).unwrap().collect();
    assert!(
        q_left.is_empty(),
        "archive must be removed when DB insert fails"
    );
}

#[test]
fn v110_store_and_guardrails_hardening() {
    use agy_guard_core::config::canonical_audit_hash;

    let td = tempfile::tempdir().unwrap();
    let db_dir = td.path().join("state");
    let db = db_dir.join("agy-guard.db");
    let gem = td.path().join("gemini");
    let ws = td.path().join("ws");
    let qdir = td.path().join("quarantine");
    fs::create_dir_all(gem.join(".system_generated/tasks")).unwrap();
    fs::create_dir_all(ws.join(".ssh")).unwrap();
    fs::create_dir_all(&qdir).unwrap();

    let mut settings = default_settings();
    settings.gemini_roots = vec![gem.to_string_lossy().into_owned()];
    settings.workspace_roots = vec![ws.to_string_lossy().into_owned()];
    settings.quarantine_dir = qdir.to_string_lossy().into_owned();

    // R-M4: parent dir 0700, DB & sidecars 0600, periodic prune on flush, single-tx self_write_daily
    let t0 = 1_797_292_800_000i64;
    let mut store = Store::open_file(&db, Some(settings.clone())).unwrap();
    assert_eq!(
        fs::metadata(&db_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&db).unwrap().permissions().mode() & 0o777,
        0o600
    );
    for suffix in ["-wal", "-shm"] {
        let sc = std::path::PathBuf::from(format!("{}{suffix}", db.display()));
        if sc.exists() {
            assert_eq!(
                fs::metadata(&sc).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    store.record_snapshot(&make_snap(t0, 10.0, 0, 1, 0), &[]);
    let fr1 = store.flush(true, t0).unwrap();
    assert!(fr1.flushed);
    // Advance 10 days (> default 7-day 1m retention and > 1h prune interval)
    let t_later = t0 + 10 * 86_400_000;
    store.record_snapshot(&make_snap(t_later, 20.0, 0, 1, 0), &[]);
    let fr2 = store.flush(true, t_later).unwrap();
    assert!(fr2.flushed);
    assert_eq!(
        store.storage_stats(t_later).unwrap().tiers.rollups_1m_count,
        1
    );

    // Memory compact returns checkpoint: null
    let mut mem = Store::open_memory(None).unwrap();
    assert!(mem.compact(t0).unwrap()["checkpoint"].is_null());

    // R-M10: verify_audit_chain rejects \r and \n even when entry_hash matches sanitized text
    let e1 = store
        .append_audit("admin", "a.1", "t1", "ok", &json!({}), t0)
        .unwrap();
    let e2 = store
        .append_audit("admin", "a.2", "t 2", "ok", &json!({}), t0 + 1)
        .unwrap();
    drop(store);

    let raw = Connection::open(&db).unwrap();
    let count_swd: i64 = raw
        .query_row("SELECT COUNT(*) FROM self_write_daily", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count_swd, 2);

    // Replace space in target with '\n' — canonical_audit_hash would sanitize '\n' -> ' ' and match!
    let same_hash = canonical_audit_hash(
        e2.seq,
        e2.created_at_ms,
        &e2.actor,
        &e2.action,
        "t\n2",
        &e2.outcome,
        &e2.detail_json,
        &e1.entry_hash,
    );
    assert_eq!(same_hash, e2.entry_hash);
    raw.execute(
        "UPDATE audit_log SET target = 't' || char(10) || '2' WHERE seq = 2",
        [],
    )
    .unwrap();
    let vn = Store::open_readonly(&db)
        .unwrap()
        .verify_audit_chain()
        .unwrap();
    assert!(!vn.valid && vn.broken_seq == Some(2) && vn.checked_entries == 1);
    assert!(vn.reason.unwrap().contains("newline"));

    raw.execute(
        "UPDATE audit_log SET target = 't 2', actor = 'ad' || char(13) || 'min' WHERE seq = 2",
        [],
    )
    .unwrap();
    let vr = Store::open_readonly(&db)
        .unwrap()
        .verify_audit_chain()
        .unwrap();
    assert!(!vr.valid && vr.broken_seq == Some(2) && vr.checked_entries == 1);

    // R-M4: user_version >= 1 skips re-seeding; load_state_from_db merges valid keys & skips bad/quarantine_dir
    raw.execute("DELETE FROM policies WHERE rule_id = 'fd_used_pct'", [])
        .unwrap();
    raw.execute_batch(
        "INSERT INTO settings (setting_key, setting_json, updated_at_ms) VALUES
            ('rated_tbw', '777', 1),
            ('meeting_guard', 'true', 1),
            ('sample_interval_sec', '\"not-an-int\"', 1),
            ('flush_interval_sec', '{broken', 1),
            ('gemini_roots', '[\"/etc\"]', 1),
            ('quarantine_dir', '\"/tmp/evil-qdir\"', 1);",
    )
    .unwrap();
    drop(raw);

    let reopened = Store::open_file(&db, Some(settings.clone())).unwrap();
    assert_eq!(reopened.list_policies().unwrap().len(), 13);
    assert_eq!(reopened.settings().rated_tbw, 777);
    assert!(reopened.settings().meeting_guard);
    assert_eq!(reopened.settings().sample_interval_sec, 2);
    assert_eq!(reopened.settings().flush_interval_sec, 300);
    assert_eq!(reopened.settings().gemini_roots, settings.gemini_roots);
    assert_eq!(reopened.settings().quarantine_dir, settings.quarantine_dir);

    // R-H2 + R-M3: streaming >128 KiB compressed & uncompressed via *_locked, reclaimed bytes,
    // oversized uncompressed, >512 MiB original_bytes, sensitive dest, cross-kind scoping
    let store_m = Mutex::new(reopened);
    let ctrl = TestCtrl::new(&[200]);
    let future = agy_guard_core::config::now_ms() + 120_000;
    let big_payload = b"streaming-chunk-data-0123456789\n".repeat(6500); // 208,000 bytes (> 3 * 64 KiB)
    let log_gz = gem.join(".system_generated/tasks/task-big-gz.log");
    let log_raw = gem.join(".system_generated/tasks/task-big-raw.log");
    fs::write(&log_gz, &big_payload).unwrap();
    fs::write(&log_raw, &big_payload).unwrap();

    let rgz = remediate_paths_locked(
        &store_m,
        &ctrl,
        "quarantine_task_log",
        &[log_gz.to_string_lossy().into_owned()],
        true,
        false,
        None,
        "admin",
        future,
    )
    .unwrap();
    assert_eq!(rgz.results[0].outcome, "ok");
    assert_eq!(
        rgz.total_reclaimed_bytes,
        rgz.results[0]
            .original_bytes
            .saturating_sub(rgz.results[0].archive_bytes)
    );
    assert!(rgz.total_reclaimed_bytes > 0);
    let q_gz = rgz.results[0].item_id.clone().unwrap();
    restore_quarantine_item_locked(&store_m, &q_gz, false, "admin", future).unwrap();
    assert_eq!(fs::read(&log_gz).unwrap(), big_payload);
    assert_eq!(
        fs::metadata(&log_gz).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let rraw = remediate_paths_locked(
        &store_m,
        &ctrl,
        "quarantine_task_log",
        &[log_raw.to_string_lossy().into_owned()],
        false,
        false,
        None,
        "admin",
        future,
    )
    .unwrap();
    assert_eq!(rraw.total_reclaimed_bytes, 0);
    let q_raw = rraw.results[0].item_id.clone().unwrap();
    restore_quarantine_item_locked(&store_m, &q_raw, false, "admin", future).unwrap();
    assert_eq!(fs::read(&log_raw).unwrap(), big_payload);

    // Oversized uncompressed archive, >512 MiB original_bytes, sensitive dest, cross-kind scoping
    let over_arch = qdir.join("over.bin");
    fs::write(&over_arch, vec![b'z'; 100]).unwrap();
    let dest_over = gem.join(".system_generated/tasks/task-over.log");
    {
        let mut s = store_m.lock().unwrap();
        let mk = |id: &str, kind: &str, orig: &std::path::Path, orig_b: u64| QuarantineItem {
            item_id: id.into(),
            item_kind: kind.into(),
            original_path: orig.to_string_lossy().into_owned(),
            archive_path: over_arch.to_string_lossy().into_owned(),
            original_bytes: orig_b,
            archive_bytes: 100,
            sha256_hex: sha256_hex(&[b'z'; 100]),
            compressed: false,
            status: "quarantined".into(),
            created_at_ms: future,
            updated_at_ms: future,
            reason: "t".into(),
        };
        s.insert_quarantine_item(&mk("q_over", "task_log", &dest_over, 10))
            .unwrap();
        s.insert_quarantine_item(&mk("q_cap", "task_log", &dest_over, 512 * 1024 * 1024 + 1))
            .unwrap();
        s.insert_quarantine_item(&mk(
            "q_sens",
            "workspace_backup",
            &ws.join(".ssh/config"),
            100,
        ))
        .unwrap();
        s.insert_quarantine_item(&mk(
            "q_wb_in_gem",
            "workspace_backup",
            &gem.join(".antigravityignore"),
            100,
        ))
        .unwrap();
        s.insert_quarantine_item(&mk("q_tl_in_ws", "task_log", &ws.join("task-x.log"), 100))
            .unwrap();
    }
    assert!(matches!(
        restore_quarantine_item_locked(&store_m, "q_over", false, "admin", future),
        Err(RestoreError::Invalid(_))
    ));
    assert!(!dest_over.exists());
    assert!(
        fs::read_dir(gem.join(".system_generated/tasks"))
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| !e.file_name().to_string_lossy().starts_with(".restore_")),
        "no leftover .restore_*.tmp file"
    );
    assert!(matches!(
        restore_quarantine_item_locked(&store_m, "q_cap", false, "admin", future),
        Err(RestoreError::Invalid(_))
    ));
    for id in ["q_sens", "q_wb_in_gem", "q_tl_in_ws"] {
        assert!(
            matches!(
                restore_quarantine_item_locked(&store_m, id, false, "admin", future),
                Err(RestoreError::Forbidden(_))
            ),
            "expected Forbidden for {id}"
        );
    }

    // apply_workspace_exclusions preserves existing file mode atomically
    let ign = ws.join(".antigravityignore");
    fs::write(&ign, "keep/\n").unwrap();
    fs::set_permissions(&ign, fs::Permissions::from_mode(0o640)).unwrap();
    {
        let mut s = store_m.lock().unwrap();
        apply_workspace_exclusions(&mut s, &ws, "antigravityignore", false, "admin", future)
            .unwrap();
    }
    assert_eq!(
        fs::metadata(&ign).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert!(fs::read_dir(&ws)
        .unwrap()
        .filter_map(Result::ok)
        .all(|e| !e.file_name().to_string_lossy().starts_with(".agy_excl_")));

    // LOW: default nice_delta = 10, PolicyEvaluator suppresses already-open alert,
    // cycle_preflight 1 MiB/s + labels, cycle_execute dedup
    let mut s = store_m.lock().unwrap();
    let p_low = ProcessItem {
        pid: 200,
        uid: 501,
        name: "worker".into(),
        app_group: "worker".into(),
        write_bps: 0.5 * 1048576.0,
        ..Default::default()
    };
    let r_nice = execute_process_action(
        &mut s,
        &ctrl,
        200,
        Some(&p_low),
        "renice",
        None,
        false,
        None,
        "admin",
        future,
    );
    assert!(r_nice.ok);
    assert!(ctrl
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|c| c == "nice:200:10"));

    let p_busy = ProcessItem {
        write_bps: 1.5 * 1048576.0,
        ..p_low.clone()
    };
    let pre_busy = cycle_preflight(
        &[200, 999],
        &[p_busy],
        &empty_report(),
        s.settings(),
        &ctrl,
        &HashMap::new(),
        future,
    );
    assert_eq!(pre_busy.plans[0].recommended_action, "wait_or_force");
    assert_eq!(pre_busy.plans[1].recommended_action, "none");

    let mut cds = HashMap::new();
    let ce_dup = cycle_execute(
        &mut s,
        &ctrl,
        &[200, 200, 200],
        std::slice::from_ref(&p_low),
        &empty_report(),
        true,
        false,
        None,
        "admin",
        &mut cds,
        future,
    );
    assert_eq!(ce_dup.results.len(), 1);

    s.update_policies(
        &[PolicyPatch {
            rule_id: "ssd_wear_pct".into(),
            enabled: Some(true),
            warn_threshold: Some(1.0),
            crit_threshold: Some(2.0),
            action_mode: Some("notify".into()),
            cooldown_sec: Some(0),
            sustain_sec: Some(0),
        }],
        future,
    )
    .unwrap();
    let mut eval = PolicyEvaluator::default();
    let snap = make_snap(future, 5.0, 0, 50, 0);
    let first = eval.evaluate(&mut s, &ctrl, &snap, &[], None, future);
    let wear_alert = first.iter().find(|a| a.rule_id == "ssd_wear_pct").unwrap();
    let second = eval.evaluate(&mut s, &ctrl, &snap, &[], None, future + 1000);
    assert!(
        !second.iter().any(|a| a.rule_id == "ssd_wear_pct"),
        "already-open alert must not be re-emitted"
    );
    s.set_alert_state(&wear_alert.alert_id, "resolved", None, future + 2000)
        .unwrap();
    let third = eval.evaluate(&mut s, &ctrl, &snap, &[], None, future + 3000);
    assert!(
        third.iter().any(|a| a.rule_id == "ssd_wear_pct"),
        "reopened alert must be emitted"
    );
}

#[test]
fn component_updater_planning_execution_sanitization_and_audit() {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn write_exec(path: &Path, mode: u32) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(path, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn empty_search() -> UpdaterSearchConfig {
        UpdaterSearchConfig {
            is_macos: false,
            open_bin: PathBuf::from("/nonexistent/open"),
            code_candidates: vec![],
            agy_system_candidates: vec![],
            brew_pairs: vec![],
            app_dirs: vec![],
        }
    }

    struct MockRunner {
        calls: Mutex<Vec<(Vec<String>, Duration)>>,
        next: Mutex<UpdaterOutput>,
        check_store_unlocked: Option<Arc<Mutex<Store>>>,
    }

    impl MockRunner {
        fn new(out: UpdaterOutput) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                next: Mutex::new(out),
                check_store_unlocked: None,
            }
        }
        fn set(&self, out: UpdaterOutput) {
            *self.next.lock().unwrap() = out;
        }
        fn call_count(&self) -> usize {
            self.calls.lock().unwrap().len()
        }
    }

    impl UpdaterRunner for MockRunner {
        fn run(&self, argv: &[String], timeout: Duration, _home_dir: &Path) -> UpdaterOutput {
            if let Some(ref st) = self.check_store_unlocked {
                assert!(
                    st.try_lock().is_ok(),
                    "Store mutex must not be held while updater subprocess runs"
                );
            }
            self.calls.lock().unwrap().push((argv.to_vec(), timeout));
            self.next.lock().unwrap().clone()
        }
    }

    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let groot = home.join(".gemini");
    let outside = td.path().join("outside");
    fs::create_dir_all(groot.join("bin")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Default / system_defaults coverage.
    let sys_def = UpdaterSearchConfig::default();
    assert_eq!(sys_def.open_bin, PathBuf::from("/usr/bin/open"));
    assert_eq!(sys_def.code_candidates.len(), 6);
    assert_eq!(sys_def.agy_system_candidates.len(), 3);
    assert_eq!(sys_def.brew_pairs.len(), 2);
    assert_eq!(ALLOWED_UPDATE_COMPONENTS.len(), 5);

    // is_safe_executable edge cases.
    let missing = td.path().join("does-not-exist");
    assert!(!is_safe_executable(&missing));
    assert!(!is_safe_executable(td.path()));
    let non_exec = td.path().join("plain");
    write_exec(&non_exec, 0o644);
    assert!(!is_safe_executable(&non_exec));
    let world_w = td.path().join("world_writable");
    write_exec(&world_w, 0o777);
    assert!(!is_safe_executable(&world_w));
    let good = td.path().join("good_bin");
    write_exec(&good, 0o755);
    assert!(is_safe_executable(&good));

    // sanitize_update_output: ANSI CSI strip, non-CSI preserved, redaction, UTF-8 16 KiB truncation.
    let noisy = "\x1b[32mUpdating\x1b[0m --token=supersecret123\n\
                 API_KEY=abc Bearer topsecret\n\
                 keep \x1bX and \x1b[31";
    let clean = sanitize_update_output(noisy);
    assert!(
        clean.contains("Updating --token=[REDACTED]"),
        "got: {clean}"
    );
    assert!(clean.contains("API_KEY=[REDACTED] Bearer [REDACTED]"));
    assert!(!clean.contains("supersecret123"));
    assert!(!clean.contains("topsecret"));
    assert!(clean.contains("keep \x1bX and \x1b[31"));

    // Multi-byte UTF-8 character straddling the 16 KiB byte boundary.
    let mut big = "a".repeat(UPDATE_OUTPUT_MAX_BYTES - 1);
    big.push('\u{20AC}'); // 3 bytes
    big.push_str("tail");
    let trunc = sanitize_update_output(&big);
    assert!(trunc.ends_with("\n... [truncated]"));
    assert_eq!(
        trunc.len(),
        (UPDATE_OUTPUT_MAX_BYTES - 1) + "\n... [truncated]".len()
    );

    let mut settings = default_settings();
    settings.gemini_roots = vec![groot.to_string_lossy().into_owned()];
    let store = Arc::new(Mutex::new(Store::open_memory(Some(settings)).unwrap()));
    let mut runner = MockRunner::new(UpdaterOutput {
        exit_code: Some(0),
        output: "\x1b[1mDone\x1b[0m --password=secret".to_string(),
        timed_out: false,
    });
    runner.check_store_unlocked = Some(Arc::clone(&store));

    let make_daemon = |pid: u32, alive: bool, status: &str| DaemonInfo {
        pid,
        alive,
        status: status.to_string(),
        ..Default::default()
    };

    let mut base_report = empty_report();
    base_report.daemons = vec![
        make_daemon(400, true, "stale_binary"),
        make_daemon(200, true, "vulnerable_live"),
        make_daemon(200, true, "vulnerable_live"),
        make_daemon(500, false, "vulnerable_live"),
        make_daemon(600, true, "healthy"),
    ];

    // Unknown component -> Err, no runner call, no audit row.
    let err = update_component_locked(
        &store,
        "bogus_component",
        true,
        &base_report,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        None,
        1_000,
    )
    .unwrap_err();
    assert!(err.contains("Unknown component"));
    assert_eq!(runner.call_count(), 0);

    // agy_cli: symlink escape outside gemini_roots is rejected -> manual_only.
    let evil_bin = outside.join("agy");
    write_exec(&evil_bin, 0o755);
    let link_agy = groot.join("bin/agy");
    symlink(&evil_bin, &link_agy).unwrap();
    let mut r_cli = base_report.clone();
    r_cli.versions.push(ComponentVersion {
        component: "agy_cli".into(),
        display_name: "Antigravity CLI (agy)".into(),
        installed: true,
        version: Some("1.5.30".into()),
        path: Some(link_agy.to_string_lossy().into_owned()),
        fixed_version: Some("1.5.31".into()),
        status: "vulnerable".into(),
        ..Default::default()
    });
    let resp_escape = update_component_locked(
        &store,
        "agy_cli",
        false,
        &r_cli,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        None,
        1_001,
    )
    .unwrap();
    assert_eq!(resp_escape.method, "manual_only");
    assert_eq!(resp_escape.outcome, "manual_required");
    assert!(resp_escape.ok);
    assert!(resp_escape.rescan_recommended);
    assert_eq!(runner.call_count(), 0);
    assert_eq!(resp_escape.requires_restart_of_pids, vec![200, 400]);

    // agy_cli: world-writable binary rejected.
    fs::remove_file(&link_agy).unwrap();
    write_exec(&link_agy, 0o777);
    let resp_ww = update_component_locked(
        &store,
        "agy_cli",
        true,
        &r_cli,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        None,
        1_002,
    )
    .unwrap();
    assert_eq!(resp_ww.method, "manual_only");
    assert_eq!(resp_ww.outcome, "dry_run");
    assert!(!resp_ww.supported);

    // agy_cli: wrong basename in detected_path falls through to <root>/bin/agy.
    let other_file = groot.join("bin/agy.version.json");
    fs::write(&other_file, r#"{"version":"1.5.30"}"#).unwrap();
    fs::set_permissions(&link_agy, fs::Permissions::from_mode(0o755)).unwrap();
    let mut r_cli_alt = r_cli.clone();
    r_cli_alt.versions[0].path = Some(other_file.to_string_lossy().into_owned());
    let resp_root = update_component_locked(
        &store,
        "agy_cli",
        true,
        &r_cli_alt,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        None,
        1_003,
    )
    .unwrap();
    assert_eq!(resp_root.method, "cli_update");
    assert_eq!(resp_root.command_display.as_ref().unwrap()[1], "update");
    assert_eq!(
        resp_root.docs_url.as_deref(),
        Some("https://antigravity.google/docs/changelog/?tab=cli#rel-cli-1.5.31")
    );

    // agy_cli: detected_path matches exact filename "agy", dry_run=false -> updated!
    let store_ref = Arc::clone(&store);
    let rescan_calls = AtomicUsize::new(0);
    let rescan_updated = || {
        assert!(
            store_ref.try_lock().is_ok(),
            "Store mutex must not be held during rescan_fn"
        );
        rescan_calls.fetch_add(1, Ordering::SeqCst);
        let mut nr = empty_report();
        nr.versions.push(ComponentVersion {
            component: "agy_cli".into(),
            installed: true,
            version: Some("1.5.31".into()),
            ..Default::default()
        });
        nr.daemons.push(make_daemon(999, true, "stale_binary"));
        nr
    };
    let resp_upd = update_component_locked(
        &store,
        "agy_cli",
        false,
        &r_cli,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        Some(&rescan_updated),
        1_004,
    )
    .unwrap();
    assert!(resp_upd.ok);
    assert_eq!(resp_upd.outcome, "updated");
    assert_eq!(resp_upd.new_version.as_deref(), Some("1.5.31"));
    assert_eq!(resp_upd.exit_code, Some(0));
    assert!(!resp_upd.rescan_recommended);
    assert_eq!(resp_upd.requires_restart_of_pids, vec![999]);
    assert!(resp_upd
        .output_excerpt
        .contains("Done --password=[REDACTED]"));
    assert_eq!(rescan_calls.load(Ordering::SeqCst), 1);

    // agy_cli: installed_version=None -> updated ("from not installed to ...").
    let mut r_cli_none = r_cli.clone();
    r_cli_none.versions[0].version = None;
    let resp_from_none = update_component_locked(
        &store,
        "agy_cli",
        false,
        &r_cli_none,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        Some(&rescan_updated),
        1_005,
    )
    .unwrap();
    assert_eq!(resp_from_none.outcome, "updated");
    assert!(resp_from_none.message.contains("not installed"));

    // agy_cli: up_to_date when version unchanged.
    let rescan_same = || r_cli.clone();
    let resp_same = update_component_locked(
        &store,
        "agy_cli",
        false,
        &r_cli,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        Some(&rescan_same),
        1_006,
    )
    .unwrap();
    assert_eq!(resp_same.outcome, "up_to_date");
    assert!(!resp_same.rescan_recommended);

    // agy_cli: up_to_date with new_version=None (no rescan_fn) -> rescan_recommended=true.
    let resp_nover = update_component_locked(
        &store,
        "agy_cli",
        false,
        &r_cli,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        None,
        1_007,
    )
    .unwrap();
    assert_eq!(resp_nover.outcome, "up_to_date");
    assert!(resp_nover.new_version.is_none());
    assert!(resp_nover.rescan_recommended);

    // agy_cli: failed with exit status 2.
    runner.set(UpdaterOutput {
        exit_code: Some(2),
        output: "network error".into(),
        timed_out: false,
    });
    let resp_fail = update_component_locked(
        &store,
        "agy_cli",
        false,
        &r_cli,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        None,
        1_008,
    )
    .unwrap();
    assert!(!resp_fail.ok);
    assert_eq!(resp_fail.outcome, "failed");
    assert_eq!(resp_fail.exit_code, Some(2));
    assert!(resp_fail.message.contains("exit status 2"));

    // agy_cli: failed with launch error (exit_code=None).
    runner.set(UpdaterOutput {
        exit_code: None,
        output: "No such file".into(),
        timed_out: false,
    });
    let resp_launch = update_component_locked(
        &store,
        "agy_cli",
        false,
        &r_cli,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        None,
        1_009,
    )
    .unwrap();
    assert!(!resp_launch.ok);
    assert_eq!(resp_launch.outcome, "failed");
    assert!(resp_launch.message.contains("a launch error"));

    // agy_cli: timeout.
    runner.set(UpdaterOutput {
        exit_code: Some(137),
        output: "partial".into(),
        timed_out: true,
    });
    let resp_to = update_component_locked(
        &store,
        "agy_cli",
        false,
        &r_cli,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        None,
        1_010,
    )
    .unwrap();
    assert!(!resp_to.ok);
    assert_eq!(resp_to.outcome, "timeout");
    assert!(resp_to.exit_code.is_none());
    assert!(resp_to.rescan_recommended);

    // agy_cli: system candidate fallback when no root binary exists.
    fs::remove_file(&link_agy).unwrap();
    let sys_agy = td.path().join("sysbin/agy");
    write_exec(&sys_agy, 0o755);
    let mut s_sys = empty_search();
    s_sys.agy_system_candidates.push(sys_agy.clone());
    let resp_sys = update_component_locked(
        &store,
        "agy_cli",
        true,
        &empty_report(),
        "admin",
        &home,
        &runner,
        Some(&s_sys),
        None,
        1_011,
    )
    .unwrap();
    assert_eq!(resp_sys.method, "cli_update");
    assert_eq!(
        resp_sys.command_display.unwrap()[0],
        sys_agy.to_string_lossy()
    );

    // vscode_extension: vscode_cli with warning when installed & fixed_version=None; empty restart PIDs.
    let code_bin = td.path().join("bin/code");
    write_exec(&code_bin, 0o755);
    let mut s_code = empty_search();
    s_code.code_candidates.push(code_bin.clone());
    let mut r_vs = base_report.clone();
    r_vs.versions.push(ComponentVersion {
        component: "vscode_extension".into(),
        display_name: "Antigravity VS Code Extension".into(),
        installed: true,
        version: Some("1.13.0".into()),
        fixed_version: None,
        ..Default::default()
    });
    let resp_vs = update_component_locked(
        &store,
        "vscode_extension",
        true,
        &r_vs,
        "admin",
        &home,
        &runner,
        Some(&s_code),
        None,
        1_012,
    )
    .unwrap();
    assert_eq!(resp_vs.method, "vscode_cli");
    assert_eq!(
        resp_vs.command_display.unwrap(),
        vec![
            code_bin.to_string_lossy().into_owned(),
            "--install-extension".into(),
            ALLOWED_VSCODE_EXTENSION_ID.into(),
            "--force".into()
        ]
    );
    assert!(resp_vs
        .warning
        .as_deref()
        .unwrap()
        .contains("No fixed version"));
    assert!(resp_vs.requires_restart_of_pids.is_empty());

    // vscode_extension: manual_only when no code candidate and not installed -> no warning.
    let resp_vs_man = update_component_locked(
        &store,
        "vscode_extension",
        true,
        &base_report,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        None,
        1_013,
    )
    .unwrap();
    assert_eq!(resp_vs_man.method, "manual_only");
    assert!(resp_vs_man.warning.is_none());

    // antigravity_desktop: homebrew_cask.
    let brew_bin = td.path().join("brew/bin/brew");
    let caskroom = td.path().join("brew/Caskroom");
    write_exec(&brew_bin, 0o755);
    fs::create_dir_all(caskroom.join("antigravity")).unwrap();
    let mut s_brew = empty_search();
    s_brew.brew_pairs.push((brew_bin.clone(), caskroom.clone()));
    let resp_brew = update_component_locked(
        &store,
        "antigravity_desktop",
        true,
        &base_report,
        "admin",
        &home,
        &runner,
        Some(&s_brew),
        None,
        1_014,
    )
    .unwrap();
    assert_eq!(resp_brew.method, "homebrew_cask");
    assert_eq!(
        resp_brew.command_display.unwrap(),
        vec![
            brew_bin.to_string_lossy().into_owned(),
            "upgrade".into(),
            "--cask".into(),
            "antigravity".into()
        ]
    );

    // antigravity_ide: homebrew_cask uses antigravity-ide.
    fs::create_dir_all(caskroom.join("antigravity-ide")).unwrap();
    let resp_ide_brew = update_component_locked(
        &store,
        "antigravity_ide",
        true,
        &base_report,
        "admin",
        &home,
        &runner,
        Some(&s_brew),
        None,
        1_015,
    )
    .unwrap();
    assert_eq!(resp_ide_brew.method, "homebrew_cask");
    assert_eq!(resp_ide_brew.command_display.unwrap()[3], "antigravity-ide");

    // antigravity_desktop: open_app (macOS) dry_run and live -> opened_app (never updated).
    let open_bin = td.path().join("bin/open");
    write_exec(&open_bin, 0o755);
    let apps = td.path().join("Applications");
    let plist = apps.join("Antigravity.app/Contents/Info.plist");
    fs::create_dir_all(plist.parent().unwrap()).unwrap();
    fs::write(&plist, "<plist/>").unwrap();
    let mut s_mac = empty_search();
    s_mac.is_macos = true;
    s_mac.open_bin = open_bin.clone();
    s_mac.app_dirs.push(apps.clone());
    let resp_open_dry = update_component_locked(
        &store,
        "antigravity_desktop",
        true,
        &base_report,
        "admin",
        &home,
        &runner,
        Some(&s_mac),
        None,
        1_016,
    )
    .unwrap();
    assert_eq!(resp_open_dry.method, "open_app");
    assert!(resp_open_dry.message.contains("ready to open"));
    assert!(resp_open_dry
        .warning
        .as_deref()
        .unwrap()
        .contains("Squirrel"));

    runner.set(UpdaterOutput {
        exit_code: Some(0),
        output: String::new(),
        timed_out: false,
    });
    let resp_open_live = update_component_locked(
        &store,
        "antigravity_desktop",
        false,
        &base_report,
        "admin",
        &home,
        &runner,
        Some(&s_mac),
        None,
        1_017,
    )
    .unwrap();
    assert!(resp_open_live.ok);
    assert_eq!(resp_open_live.outcome, "opened_app");
    assert!(resp_open_live.rescan_recommended);
    assert_eq!(
        runner.calls.lock().unwrap().last().unwrap().1,
        UPDATE_OPEN_TIMEOUT
    );

    // antigravity_desktop: manual_only on non-macOS without brew.
    let resp_desk_man = update_component_locked(
        &store,
        "antigravity_desktop",
        true,
        &base_report,
        "admin",
        &home,
        &runner,
        Some(&empty_search()),
        None,
        1_018,
    )
    .unwrap();
    assert_eq!(resp_desk_man.method, "manual_only");

    // language_server: manual_required (does not invoke runner). Also exercises search=None fallback.
    let before = runner.call_count();
    let resp_ls = update_component_locked(
        &store,
        "language_server",
        false,
        &base_report,
        "admin",
        &home,
        &runner,
        None,
        None,
        1_019,
    )
    .unwrap();
    assert_eq!(resp_ls.method, "manual_only");
    assert_eq!(resp_ls.outcome, "manual_required");
    assert!(resp_ls.ok);
    assert_eq!(runner.call_count(), before);

    // Verify audit chain and every entry's action + schema-valid outcome.
    let verify = store.lock().unwrap().verify_audit_chain().unwrap();
    assert!(verify.valid, "audit chain broken: {:?}", verify.reason);
    assert_eq!(verify.checked_entries, 19);
    let audit_list = store.lock().unwrap().list_audit(100, 0).unwrap();
    for e in &audit_list.entries {
        assert_eq!(e.action, "component.update");
        assert!(matches!(
            e.outcome.as_str(),
            "ok" | "dry_run" | "denied" | "failed"
        ));
    }

    // SystemUpdaterRunner: empty argv, /bin/echo, /usr/bin/env sanitization, /bin/false,
    // /bin/cat > 16 KiB truncation, /bin/sleep timeout, and nonexistent binary.
    let sys = SystemUpdaterRunner;
    let empty_out = sys.run(&[], Duration::from_secs(1), &home);
    assert!(empty_out.exit_code.is_none() && !empty_out.timed_out);

    let echo_out = sys.run(
        &["/bin/echo".into(), "hello-guard".into()],
        Duration::from_secs(5),
        &home,
    );
    assert_eq!(echo_out.exit_code, Some(0));
    assert!(!echo_out.timed_out);
    assert_eq!(echo_out.output.trim(), "hello-guard");

    let env_bin = if Path::new("/usr/bin/env").is_file() {
        "/usr/bin/env"
    } else {
        "/bin/env"
    };
    let env_out = sys.run(&[env_bin.into()], Duration::from_secs(5), &home);
    assert_eq!(env_out.exit_code, Some(0));
    assert!(env_out.output.contains("NO_COLOR=1"));
    assert!(env_out.output.contains("HOMEBREW_NO_AUTO_UPDATE=1"));
    assert!(env_out.output.contains(&format!("HOME={}", home.display())));
    assert!(!env_out.output.contains("AGY_GUARD_"));

    let false_out = sys.run(&["/bin/false".into()], Duration::from_secs(5), &home);
    assert_eq!(false_out.exit_code, Some(1));
    assert!(!false_out.timed_out);

    let big_file = td.path().join("big.txt");
    fs::write(&big_file, "x".repeat(UPDATE_OUTPUT_MAX_BYTES + 2048)).unwrap();
    let cat_out = sys.run(
        &["/bin/cat".into(), big_file.to_string_lossy().into_owned()],
        Duration::from_secs(5),
        &home,
    );
    assert_eq!(cat_out.exit_code, Some(0));
    assert!(cat_out.output.ends_with("\n... [truncated]"));

    let sleep_out = sys.run(
        &["/bin/sleep".into(), "5".into()],
        Duration::from_millis(60),
        &home,
    );
    assert!(sleep_out.timed_out);
    assert!(sleep_out.exit_code.is_none());

    let nope_out = sys.run(
        &["/nonexistent/updater-binary".into()],
        Duration::from_secs(1),
        &home,
    );
    assert!(!nope_out.timed_out);
    assert!(nope_out.exit_code.is_none());
}
