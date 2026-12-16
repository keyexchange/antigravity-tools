//! Thorough unit and integration tests for `agy-guard-core`.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0

use agy_guard_core::collector::{
    default_probe, AllowListedCommandRunner, CollectContext, Collector, CommandRunner,
    DarwinBackend, LinuxProbe, MacOsProbe, PlatformProbe, RawProcess, RawSample, RealDarwinBackend,
};
use agy_guard_core::config::*;
use agy_guard_core::exporter::{build_export, csv_cell, redact_text, run_doctor};
use agy_guard_core::models::*;
use agy_guard_core::parsers::*;
use agy_guard_core::scanner::*;
use agy_guard_core::{ADVISORIES_JSON, EDITION, SCHEMA_SQL, SCHEMA_VERSION, VERSION};
use agy_guard_darwin::{CpuTicks, ProcRusage, NVME_SMART_LOG_LEN};
use serde_json::json;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn make_sqlite_bytes(
    page_size: u32,
    change_counter: u32,
    page_count: u32,
    freelist: u32,
) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    buf[..16].copy_from_slice(b"SQLite format 3\0");
    let raw_ps: u16 = if page_size == 65_536 {
        1
    } else {
        page_size as u16
    };
    buf[16..18].copy_from_slice(&raw_ps.to_be_bytes());
    buf[24..28].copy_from_slice(&change_counter.to_be_bytes());
    buf[28..32].copy_from_slice(&page_count.to_be_bytes());
    buf[36..40].copy_from_slice(&freelist.to_be_bytes());
    buf
}

fn make_wal_bytes(magic: u32, page_size: u32, ckpt: u32, s1: u32, s2: u32, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len.max(32)];
    buf[0..4].copy_from_slice(&magic.to_be_bytes());
    buf[8..12].copy_from_slice(&page_size.to_be_bytes());
    buf[12..16].copy_from_slice(&ckpt.to_be_bytes());
    buf[16..20].copy_from_slice(&s1.to_be_bytes());
    buf[20..24].copy_from_slice(&s2.to_be_bytes());
    buf
}

#[test]
fn config_constants_semver_redaction_and_hash() {
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    assert_eq!(SCHEMA_VERSION, "1.0.0");
    assert_eq!(EDITION, "rust");
    assert!(SCHEMA_SQL.contains("CREATE TABLE IF NOT EXISTS audit_log"));
    assert!(!ADVISORIES_JSON.is_empty());
    assert_eq!(GENESIS_HASH.len(), 64);

    let rules = default_policy_rules(1000);
    assert_eq!(rules.len(), 14);
    assert_eq!(rules[0].rule_id, "ssd_write_rate_mibs");
    assert_eq!(rules[4].rule_id, "disk_free_pct");
    assert_eq!(rules[4].warn_threshold, 20.0);
    assert_eq!(rules[4].crit_threshold, 10.0);
    assert_eq!(rules[13].rule_id, "fd_used_pct");

    let cat = load_advisories();
    assert_eq!(cat.advisories.len(), 4);
    assert_eq!(cat.nominal_tbw_presets.len(), 6);

    assert!(now_ms() > 1_700_000_000_000);
    assert_eq!(day_utc_from_ms(0), "1970-01-01");
    assert_eq!(day_utc_from_ms(1_709_164_800_000), "2024-02-29");
    assert_eq!(day_utc_from_ms(1_797_292_800_000), "2026-12-15");
    assert_eq!(day_utc_from_ms(-86_400_000), "1969-12-31");
    assert_eq!(day_utc_from_ms(-100_000_000_000_000), "-1199-02-15");

    assert!(is_loopback_host("127.0.0.1"));
    assert!(is_loopback_host("127.0.0.5"));
    assert!(is_loopback_host("localhost"));
    assert!(is_loopback_host("::1"));
    assert!(is_loopback_host("[::1]"));
    assert!(!is_loopback_host(
        &std::net::Ipv4Addr::UNSPECIFIED.to_string()
    ));
    assert!(!is_loopback_host("192.168.1.10"));
    assert!(!is_loopback_host("example.com"));

    assert_eq!(parse_semver("v2.40.1-rc1+build"), Some((2, 40, 1)));
    assert_eq!(parse_semver("1.5"), Some((1, 5, 0)));
    assert_eq!(parse_semver("1.2.3.4"), None);
    assert_eq!(parse_semver("abc"), None);
    assert_eq!(compare_semver("2.40.0", "2.40.1"), Some(Ordering::Less));
    assert_eq!(compare_semver("2.40.1", "2.40.1"), Some(Ordering::Equal));
    assert_eq!(compare_semver("2.41.0", "2.40.1"), Some(Ordering::Greater));
    assert_eq!(compare_semver("bad", "2.40.1"), None);

    assert_eq!(mask_serial("C02XYZ99AB12"), "****AB12");
    assert_eq!(mask_serial("  1234 "), "****");
    assert_eq!(mask_serial(""), "****");

    assert_eq!(redact_cmdline(""), "");
    let cmd = "app --token=abc --api-key xyz -password=p1 SECRET_KEY=s1 --auth --other ok Bearer tok99 --cookie";
    let red = redact_cmdline(cmd);
    assert_eq!(
        red,
        "app --token=[REDACTED] --api-key [REDACTED] -password=[REDACTED] SECRET_KEY=[REDACTED] --auth --other ok Bearer [REDACTED] --cookie"
    );
    assert!(!red.contains("abc"));
    assert!(!red.contains("xyz"));
    assert!(!red.contains("tok99"));

    // Canonical JSON matches Python json.dumps(..., sort_keys=True, separators=(",", ":"))
    let v = json!({"z": 1, "a": {"d": true, "b": [3, {"y": null, "x": "hi"}]}, "m": "ok"});
    let cj = canonical_json_string(&v);
    assert_eq!(
        cj,
        r#"{"a":{"b":[3,{"x":"hi","y":null}],"d":true},"m":"ok","z":1}"#
    );

    let h = canonical_audit_hash(
        1,
        1_700_000_000_000,
        "admin\n",
        "settings.update",
        "target\r\n1",
        "ok",
        &cj,
        GENESIS_HASH,
    );
    let expected_payload =
        format!("1\n1700000000000\nadmin \nsettings.update\ntarget  1\nok\n{cj}\n{GENESIS_HASH}");
    assert_eq!(h, sha256_hex(expected_payload.as_bytes()));
    // Cross-checked directly against Python hashlib.sha256 + json.dumps(sort_keys=True, separators=(",", ":")).
    assert_eq!(
        h,
        "47c71d3ccd76f22f2be86b8a0c26f1db7cf87c37d6076c5449693de5c50c3f2c"
    );

    assert!(is_protected_process_name("WindowServer", &[]).is_some());
    assert!(is_protected_process_name("santad", &[]).is_some());
    assert!(is_protected_process_name("MyApp", &["myapp".to_string()]).is_some());
    assert!(is_protected_process_name("worker", &[]).is_none());

    let _ = default_db_path();
    let _ = default_quarantine_dir();
    let s = default_settings();
    assert_eq!(s.summary().guard_mode, "observe");
}

#[test]
fn settings_patch_validation_and_path_containment() {
    let base = default_settings();
    let good = SettingsPatch {
        rated_tbw: Some(600),
        sample_interval_sec: Some(5),
        flush_interval_sec: Some(60),
        daily_write_budget_bytes: Some(1_048_576),
        guard_mode: Some("dry_run".to_string()),
        meeting_guard: Some(true),
        gemini_roots: Some(vec![" /tmp/g ".to_string()]),
        workspace_roots: Some(vec!["/tmp/w".to_string()]),
        quota_cache_path: Some(Some(" /tmp/q.json ".to_string())),
        protected_names: Some(vec!["keepme".to_string()]),
        retention_1m_days: Some(14),
        retention_1h_days: Some(180),
        retention_1d_days: Some(1000),
    };
    let updated = apply_settings_patch(&base, &good).unwrap();
    assert_eq!(updated.rated_tbw, 600);
    assert_eq!(updated.quota_cache_path.as_deref(), Some("/tmp/q.json"));

    let cleared = apply_settings_patch(
        &updated,
        &SettingsPatch {
            quota_cache_path: Some(Some("  ".to_string())),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(cleared.quota_cache_path.is_none());
    let cleared2 = apply_settings_patch(
        &updated,
        &SettingsPatch {
            quota_cache_path: Some(None),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(cleared2.quota_cache_path.is_none());

    let bad_patches = [
        SettingsPatch {
            rated_tbw: Some(1),
            ..Default::default()
        },
        SettingsPatch {
            sample_interval_sec: Some(0),
            ..Default::default()
        },
        SettingsPatch {
            flush_interval_sec: Some(5),
            ..Default::default()
        },
        SettingsPatch {
            daily_write_budget_bytes: Some(10),
            ..Default::default()
        },
        SettingsPatch {
            guard_mode: Some("wild".into()),
            ..Default::default()
        },
        SettingsPatch {
            gemini_roots: Some(vec!["".into()]),
            ..Default::default()
        },
        SettingsPatch {
            workspace_roots: Some(vec!["a\0b".into()]),
            ..Default::default()
        },
        SettingsPatch {
            quota_cache_path: Some(Some("a\0b".into())),
            ..Default::default()
        },
        SettingsPatch {
            protected_names: Some(vec!["".into()]),
            ..Default::default()
        },
        SettingsPatch {
            retention_1m_days: Some(91),
            ..Default::default()
        },
        SettingsPatch {
            retention_1h_days: Some(0),
            ..Default::default()
        },
        SettingsPatch {
            retention_1d_days: Some(9999),
            ..Default::default()
        },
    ];
    for bp in &bad_patches {
        assert!(
            apply_settings_patch(&base, bp).is_err(),
            "expected err for {bp:?}"
        );
    }

    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("sandbox");
    let evil = td.path().join("sandbox-evil");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&evil).unwrap();
    let inside = root.join("ok.txt");
    fs::write(&inside, b"ok").unwrap();
    let outside = evil.join("secret.txt");
    fs::write(&outside, b"no").unwrap();
    let link = root.join("escape.txt");
    symlink(&outside, &link).unwrap();

    let roots = vec![
        "".to_string(),
        td.path().join("missing").to_string_lossy().into_owned(),
        root.to_string_lossy().into_owned(),
    ];
    assert!(canonicalize_within_roots(Path::new(""), &roots, true).is_err());
    assert!(canonicalize_within_roots(Path::new("/tmp/a\0b"), &roots, true).is_err());
    assert!(canonicalize_within_roots(&root.join("nope"), &roots, true).is_err());
    assert!(canonicalize_within_roots(&outside, &roots, true).is_err());
    assert!(canonicalize_within_roots(&link, &roots, true).is_err());
    assert!(canonicalize_within_roots(&root, &roots, false).is_err());
    assert!(canonicalize_within_roots(&root, &roots, true).is_ok());
    assert!(validate_gemini_path(&inside, &roots).is_ok());
    assert!(validate_workspace_path(&inside, &roots).is_err()); // file, not dir
    assert!(validate_workspace_path(&root, &roots).is_ok());

    let ssh = root.join(".ssh");
    fs::create_dir_all(&ssh).unwrap();
    assert!(validate_workspace_path(&ssh, &roots).is_err());
    assert!(is_sensitive_path(&root.join(".config/gcloud/creds"), None));
    assert!(is_sensitive_path(
        &root.join("Library/Cookies"),
        Some(&root)
    ));
    assert!(!is_sensitive_path(&root.join("src/main.rs"), Some(&root)));
}

#[test]
fn nvme_and_macos_parsers() {
    assert_eq!(round2(f64::NAN), 0.0);
    assert_eq!(round3(f64::INFINITY), 0.0);
    assert_eq!(round2(1.236), 1.24);

    assert!(parse_nvme_smart_log(&[0u8; 100]).is_err());
    let mut raw = [0u8; 512];
    raw[0] = 0x1f;
    raw[1..3].copy_from_slice(&308u16.to_le_bytes());
    raw[3] = 95;
    raw[4] = 10;
    raw[5] = 12;
    raw[32..48].copy_from_slice(&1000u128.to_le_bytes());
    raw[48..64].copy_from_slice(&2000u128.to_le_bytes());
    raw[64..80].copy_from_slice(&u128::MAX.to_le_bytes());
    raw[80..96].copy_from_slice(&50u128.to_le_bytes());
    raw[96..112].copy_from_slice(&9u128.to_le_bytes());
    raw[112..128].copy_from_slice(&42u128.to_le_bytes());
    raw[128..144].copy_from_slice(&100u128.to_le_bytes());
    raw[144..160].copy_from_slice(&2u128.to_le_bytes());
    raw[160..176].copy_from_slice(&1u128.to_le_bytes());
    raw[176..192].copy_from_slice(&3u128.to_le_bytes());
    let s = parse_nvme_smart_log(&raw).unwrap();
    assert_eq!(s.warning_flags.len(), 5);
    assert_eq!(s.temperature_c, Some(34.85));
    assert_eq!(s.bytes_written_total, Some(2000 * 512_000));
    assert_eq!(s.host_read_cmds, Some(u64::MAX));
    assert_eq!(s.power_on_hours, Some(100));
    raw[1] = 0;
    raw[2] = 0;
    assert_eq!(parse_nvme_smart_log(&raw).unwrap().temperature_c, None);

    let sc = parse_smartctl_json(
        r#"{
          "model_name": "NVMe Test",
          "firmware_version": "1.0",
          "serial_number": "SN9999ABCD",
          "user_capacity": {"bytes": 500000000000},
          "logical_block_size": 4096,
          "smart_status": {"passed": true},
          "temperature": {"current": 38},
          "nvme_smart_health_information_log": {
            "critical_warning": 2,
            "available_spare": 100,
            "available_spare_threshold": 10,
            "percentage_used": 5,
            "data_units_read": "10",
            "data_units_written": 20,
            "host_reads": 1,
            "host_writes": 2,
            "controller_busy_time": 3,
            "power_cycles": 4,
            "power_on_hours": 5,
            "unsafe_shutdowns": 0,
            "media_errors": 0,
            "num_err_log_entries": 0
          }
        }"#,
    )
    .unwrap();
    assert_eq!(sc.serial_masked.as_deref(), Some("****ABCD"));
    assert_eq!(sc.smart.temperature_c, Some(38.0));
    assert_eq!(sc.smart.data_units_read, Some(10));
    assert!(parse_smartctl_json("{}").is_none());

    let nc = parse_nvme_cli_json(
        r#"{"critical_warning":0,"temperature":303,"avail_spare":99,"spare_thresh":10,"percent_used":4,"data_units_written":10}"#,
    )
    .unwrap();
    assert_eq!(nc.temperature_c, Some(29.85));
    assert_eq!(
        parse_nvme_cli_json(r#"{"critical_warning":0,"temperature":41}"#)
            .unwrap()
            .temperature_c,
        Some(41.0)
    );
    assert_eq!(
        parse_nvme_cli_json(r#"{"critical_warning":0,"temperature":0}"#)
            .unwrap()
            .temperature_c,
        None
    );
    assert!(parse_nvme_cli_json(r#"{"foo":1}"#).is_none());

    let ioreg_nvme = r#"
+-o Other <class IOBlockStorageDevice>
  "Device Characteristics" = {"Product Name"="SDXC"}
+-o NS_01@1 <class IOEmbeddedNVMeBlockDevice>
  "NVMe SMART Capable" = Yes
  "Logical Block Size" = 4096
  "Encryption" = Yes
  "IOStorageFeatures" = {"Unmap"=Yes}
  "BitsPerCell" = 3
  "ChipID" = "T8132"
  "Device Characteristics" = {"Serial Number"="ABCDEF1234","Product Name"="APPLE SSD","Vendor Name"="Apple","Product Revision Level"="241.0"}
"#;
    let ni = parse_ioreg_nvme(ioreg_nvme);
    assert_eq!(ni.model_name, "APPLE SSD");
    assert_eq!(ni.serial_masked, "****1234");
    assert_eq!(ni.trim_supported, Some(true));
    assert_eq!(ni.nand_info.cell_type.as_deref(), Some("TLC"));
    assert_eq!(ni.nand_info.encryption.as_deref(), Some("hardware"));
    assert_eq!(
        parse_ioreg_nvme("\"Unmap\"=No\n\"Encryption\" = No\n\"BitsPerCell\" = 1")
            .nand_info
            .cell_type
            .as_deref(),
        Some("SLC")
    );
    assert_eq!(
        parse_ioreg_nvme("\"BitsPerCell\" = 2")
            .nand_info
            .cell_type
            .as_deref(),
        Some("MLC")
    );
    assert_eq!(
        parse_ioreg_nvme("\"BitsPerCell\" = 4")
            .nand_info
            .cell_type
            .as_deref(),
        Some("QLC")
    );
    assert_eq!(
        parse_ioreg_nvme("\"BitsPerCell\" = 9").nand_info.cell_type,
        None
    );

    let bs = parse_ioreg_block_stats(
        "  \"Statistics\" = {\"Bytes (Read)\"=10,\"Bytes (Write)\"=20,\"Operations (Read)\"=1,\"Operations (Write)\"=2}\n\
           \"Statistics\" = {\"Bytes (Read)\"=1000,\"Bytes (Write)\"=2000,\"Operations (Read)\"=5,\"Operations (Write)\"=6,\"Errors (Read)\"=1,\"Errors (Write)\"=2}\n",
    );
    assert_eq!(bs.write_bytes, 2000);
    assert_eq!(bs.write_errors, 2);

    let bs_multi = parse_ioreg_block_stats(
        "+-o IOBlockStorageDriver <class IOBlockStorageDriver>\n\
         \"Statistics\" = {\"Bytes (Read)\"=5000,\"Bytes (Write)\"=6000,\"Operations (Read)\"=10,\"Operations (Write)\"=20}\n\
         +-o APPLE SSD AP1024Z Media <class IOMedia>\n\
         +-o IOBlockStorageDriver <class IOBlockStorageDriver>\n\
         \"Statistics\" = {\"Bytes (Read)\"=500000,\"Bytes (Write)\"=900000,\"Operations (Read)\"=99,\"Operations (Write)\"=99}\n\
         +-o SABRENT Media <class IOMedia>\n",
    );
    assert_eq!(bs_multi.write_bytes, 6000);

    assert!(!parse_ioreg_battery("nothing").present);
    let bat = parse_ioreg_battery(
        "+-o AppleSmartBattery\n\
         \"CurrentCapacity\" = 50\n\
         \"MaxCapacity\" = 100\n\
         \"IsCharging\" = No\n\
         \"ExternalConnected\" = Yes\n\
         \"CycleCount\" = 79\n\
         \"Voltage\" = 12000\n\
         \"Amperage\" = 18446744073709550616\n\
         \"Temperature\" = 3150\n\
         \"TimeRemaining\" = 65535\n\
         \"BatteryData\" = {\"DesignCapacity\"=6000,\"NominalChargeCapacity\"=5700}\n",
    );
    assert!(bat.present);
    assert_eq!(bat.amperage_ma, Some(-1000));
    assert_eq!(bat.power_watts, Some(-12.0));
    assert_eq!(bat.temperature_c, Some(31.5));
    assert_eq!(bat.health_pct, Some(95.0));
    assert_eq!(bat.time_remaining_min, None);
    let bat0 =
        parse_ioreg_battery("AppleSmartBattery\n\"Temperature\" = 0\n\"TimeRemaining\" = 45\n");
    assert_eq!(bat0.temperature_c, None);
    assert_eq!(bat0.time_remaining_min, Some(45));

    let cl = parse_ioreg_cpu_clusters("\"cluster-type\" = \"E\"\n\"cluster-type\" = \"P\"\n");
    assert_eq!(cl, vec!["E", "P"]);
    assert_eq!(build_cluster_labels(2, 1, 1, &cl), vec!["E", "P"]);
    assert_eq!(build_cluster_labels(3, 2, 1, &[]), vec!["E", "P", "P"]);
    assert_eq!(build_cluster_labels(2, 2, 0, &[]), vec!["P", "P"]);

    let t0 = vec![CpuTicks {
        user: 10,
        system: 10,
        idle: 80,
        nice: 0,
    }];
    let t1 = vec![CpuTicks {
        user: 30,
        system: 20,
        idle: 140,
        nice: 10,
    }];
    let ci = compute_cpu_info(Some(&t0), &t1, 1, 0, &[], (1.0, 2.0, 3.0));
    assert_eq!(ci.total_pct, 40.0);
    assert_eq!(ci.nice_pct, 10.0);
    let ci_zero = compute_cpu_info(Some(&t0), &t0, 1, 0, &[], (0.0, 0.0, 0.0));
    assert_eq!(ci_zero.idle_pct, 100.0);

    let vms = parse_vm_stat(
        "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n\
         Pages free: 10.\nPages active: 20.\nPages inactive: 30.\nPages speculative: 5.\n\
         Pages wired down: 40.\nPages purgeable: 2.\nFile-backed pages: 15.\nAnonymous pages: 25.\n\
         Pages stored in compressor: 100.\nPages occupied by compressor: 50.\n\
         Compressions: 7.\nDecompressions: 8.\nPageins: 9.\nPageouts: 11.\nSwapins: 12.\nSwapouts: 13.\n\
         Other: 1.\nBad: abc.\nno colon\n",
    );
    assert_eq!(vms.page_size, 16384);
    assert_eq!(vms.swapouts, 13);

    let sw = parse_swapusage("total = 2.00G  used = 512.00M  free = 1024K  (encrypted)");
    assert_eq!(sw.total_bytes, 2 * 1024 * 1024 * 1024);
    assert_eq!(sw.used_bytes, 512 * 1024 * 1024);
    assert_eq!(sw.free_bytes, 1024 * 1024);
    assert_eq!(sw.encrypted, Some(true));
    let sw2 = parse_swapusage("total = 1T used = 100B free = 50 other = 1");
    assert_eq!(sw2.encrypted, Some(false));
    assert_eq!(parse_swapusage("total = -1M").total_bytes, 0);

    assert_eq!(
        parse_memory_pressure("System-wide memory free percentage: 64%"),
        Some(64.0)
    );
    assert_eq!(parse_memory_pressure("none"), None);
    assert_eq!(pressure_label(1), "normal");
    assert_eq!(pressure_label(2), "warning");
    assert_eq!(pressure_label(4), "critical");

    assert_eq!(
        parse_pmset_therm("No thermal warning level has been recorded\nNo performance warning level has been recorded").0,
        "nominal"
    );
    assert_eq!(parse_pmset_therm("CPU_Speed_Limit = 50").0, "critical");
    assert_eq!(parse_pmset_therm("CPU_Speed_Limit = 80").0, "warning");
    assert_eq!(parse_pmset_therm("Thermal warning active").0, "warning");
    assert_eq!(parse_pmset_therm("CPU_Speed_Limit = 100").0, "nominal");

    let ns = parse_netstat_ib(
        "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\n\
         lo0 16384 <Link#1> 1 0 999 1 0 999 0\n\
         en0 1500 <Link#2> aa:bb:cc:dd:ee:ff 10 1 1000 20 2 2000 0\n\
         en0 1500 10.0.0/24 10.0.0.2 10 0 1000 20 0 2000 0\n\
         utun0 1500 <Link#3> 5 0 500 6 0 600 0\n",
    );
    assert_eq!(ns.rx_bytes, 1500);
    assert_eq!(ns.tx_bytes, 2600);
    assert_eq!(ns.rx_errors, 1);

    assert_eq!(parse_etime(""), 0);
    assert_eq!(parse_etime("2-01:02:03"), 2 * 86400 + 3723);
    assert_eq!(parse_etime("05:10"), 310);
    assert_eq!(parse_etime("42"), 42);
    assert_eq!(parse_etime("bad"), 0);

    let ps = parse_ps_output(
        "\n  10 1 501 dev S 01:00 12.5 1.0 1024 4096 /Applications/Antigravity.app/Contents/MacOS/Antigravity --flag\n\
         short line\nbad 1 0 u S 00:01 0 0 0 0 x\n",
    );
    assert_eq!(ps.len(), 1);
    assert_eq!(ps[0].rss_bytes, 1024 * 1024);
    let (exe, name) = split_ps_command(&ps[0].command);
    assert_eq!(name, "Antigravity");
    assert!(exe.ends_with("MacOS/Antigravity"));
    assert_eq!(split_ps_command("").1, "unknown");
    assert_eq!(split_ps_command("(kernel_task)").1, "kernel_task");

    let vols = parse_df_output(
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
         devfs 100 100 0 100% /dev\n\
         /dev/disk3s1 1000 200 800 20% /\n\
         /dev/disk3s2 1000 900 100 90% /System/Volumes/Preboot\n\
         /dev/disk3s5 1000 750 250 75% /System/Volumes/Data\n\
         /dev/disk4 0 0 0 0% /Volumes/Zero\n\
         /dev/disk5 bad 0 0 0% /Volumes/Bad\n\
         /dev/disk6 1000 950 50 95% /Volumes/My Disk\n",
    );
    assert_eq!(vols.len(), 3);
    assert!(vols.iter().any(|v| v.mount_point == "/System/Volumes/Data"
        && v.is_primary_data
        && v.waf_risk == "moderate"));
    assert!(vols
        .iter()
        .any(|v| v.mount_point == "/Volumes/My Disk" && v.waf_risk == "critical"));
    assert_eq!(waf_risk_for_free_pct(15.0), "high");
    let mut empty_v: Vec<VolumeInfo> = Vec::new();
    mark_primary_volume(&mut empty_v);

    let du = parse_diskutil_info(
        "   Device / Media Name: APPLE SSD\n   Disk Size: 500.3 GB (500277792768 Bytes)\n   Device Block Size: 4096 Bytes\n   SMART Status: Verified\n   Other: x\n",
    );
    assert_eq!(du.capacity_bytes, 500_277_792_768);
    assert_eq!(du.block_size_bytes, 4096);
    assert_eq!(du.smart_status.as_deref(), Some("Verified"));
    assert_eq!(
        parse_sysctl_boottime("{ sec = 1700000000, usec = 1 }"),
        Some(1_700_000_000)
    );
    assert_eq!(
        parse_sysctl_loadavg("{ 1.25 2.50 3.75 }"),
        (1.25, 2.5, 3.75)
    );
}

#[test]
fn linux_sqlite_category_endurance_health_and_metrics() {
    let (cores, btime) = parse_proc_stat(
        "cpu 1 2 3 4\ncpu0 10 2 5 80 3 1 1\ncpux 1 2 3 4\ncpu1 1 2\nbtime 1700000000\n",
    );
    assert_eq!(cores.len(), 1);
    assert_eq!(cores[0].system, 7);
    assert_eq!(cores[0].idle, 83);
    assert_eq!(btime, Some(1_700_000_000));

    let mi = parse_proc_meminfo("MemTotal: 100 kB\nHugePages_Total: 0\nBad: x\nEmpty:\n");
    assert_eq!(mi.get("MemTotal"), Some(&102_400));
    let vm = parse_proc_vmstat("pswpin 4\npswpout 9\nbad x\n");
    assert_eq!(vm.get("pswpout"), Some(&9));
    let swaps = parse_proc_swaps("Filename Type Size Used Priority\n/swapfile file 1024 0 -2\n");
    assert_eq!(swaps[0].size_bytes, 1_048_576);
    assert_eq!(parse_proc_uptime("1234.56 999.0"), 1234);

    let ds = parse_proc_diskstats(
        "259 0 nvme0n1 10 0 20 0 30 0 40 0 0 0 0\n\
         259 1 nvme0n1p1 10 0 20 0 30 0 40 0 0 0 0\n\
         8 0 sda 1 0 2 0 3 0 4 0 0 0 0\n\
         8 1 sda1 1 0 2 0 3 0 4 0 0 0 0\n\
         179 0 mmcblk0 1 0 2 0 1 0 2 0 0 0 0\n\
         7 0 loop0 9 0 9 0 9 0 9 0 0 0 0\n\
         short\n",
    );
    assert_eq!(ds.read_bytes, 24 * 512);
    assert_eq!(ds.write_bytes, 46 * 512);

    let nd = parse_proc_net_dev(
        "Inter-|\n lo: 1 0 0 0 0 0 0 0 1 0 0\n eth0: 100 1 2 0 0 0 0 0 200 1 3\n bad: 1 2\n",
    );
    assert_eq!(nd.rx_bytes, 100);
    assert_eq!(nd.tx_errors, 3);

    let mnts = parse_proc_mounts("overlay / overlay rw 0 0\n/dev/sda1 /mnt/my\\040disk ext4 rw 0 0\n/dev/sda1 /mnt/my\\040disk ext4 rw 0 0\nproc /proc proc rw 0 0\n");
    assert_eq!(mnts.len(), 2);
    assert_eq!(mnts[1].1, "/mnt/my disk");
    assert_eq!(parse_proc_file_nr("120 0 1000"), (120, 1000));
    assert_eq!(parse_proc_file_nr("bad"), (0, 0));

    let st =
        parse_proc_pid_stat("42 (my (app)) S 1 0 0 0 0 0 0 0 7 0 100 50 0 0 0 0 1 0 200 8192 10")
            .unwrap();
    assert_eq!(st.comm, "my (app)");
    assert_eq!(st.majflt, 7);
    assert_eq!(st.utime_ticks, 100);
    assert_eq!(st.starttime_ticks, 200);
    assert!(parse_proc_pid_stat("42 )(").is_none());
    assert!(parse_proc_pid_stat("42 (a) S 1").is_none());

    let pst = parse_proc_pid_status("Uid:\t1000\t1000\nVmHWM:\t20 kB\nVmRSS:\t10 kB\nVmSwap:\t5 kB\nvoluntary_ctxt_switches:\t3\nnonvoluntary_ctxt_switches:\t4\n");
    assert_eq!(pst.uid, 1000);
    assert_eq!(pst.vm_swap_bytes, 5120);
    let pio =
        parse_proc_pid_io("rchar: 1\nwchar: 2\nread_bytes: 3\nwrite_bytes: 4\nother: 5\nbad: x\n");
    assert_eq!(pio.write_bytes, 4);
    let (_, red) = parse_proc_cmdline(b"bin\0--token=secret\0");
    assert_eq!(red, "bin --token=[REDACTED]");
    assert_eq!(
        parse_os_release("NAME=\"Debian\"\nVERSION_ID=\"13\"\n"),
        ("Debian".into(), "13".into())
    );
    assert_eq!(
        parse_passwd_users("alice:x:1000:1000:::\n")
            .get(&1000)
            .map(String::as_str),
        Some("alice")
    );
    assert_eq!(
        parse_proc_cpuinfo_brand("model name : TestCPU\n").as_deref(),
        Some("TestCPU")
    );
    assert_eq!(parse_proc_cpuinfo_brand("processor : 0\n"), None);

    let sh = parse_sqlite_header(&make_sqlite_bytes(65_536, 9, 10, 2)).unwrap();
    assert_eq!(sh.page_size, 65_536);
    assert_eq!(sh.freelist_count, 2);
    assert!(parse_sqlite_header(b"bad").is_none());
    assert!(parse_sqlite_header(&make_sqlite_bytes(3000, 1, 1, 0)).is_none());
    let wh = parse_wal_header(&make_wal_bytes(0x377f_0682, 4096, 5, 0xaa, 0xbb, 32)).unwrap();
    assert_eq!(wh.checkpoint_seq, 5);
    assert_eq!(wh.salt_hex, "000000aa000000bb");
    assert!(parse_wal_header(&make_wal_bytes(0x377f_0683, 4096, 1, 0, 0, 32)).is_some());
    assert!(parse_wal_header(&make_wal_bytes(0x1234, 4096, 1, 0, 0, 32)).is_none());
    assert!(parse_wal_header(&[0u8; 8]).is_none());

    assert_eq!(categorize_process("agy-guard", "", "", 501).0, "companion");
    assert_eq!(
        categorize_process("agy", "/usr/local/bin/agy", "", 501).0,
        "antigravity"
    );
    assert_eq!(
        categorize_process("node", "", "mcp-server", 501).0,
        "agent_mcp"
    );
    assert_eq!(categorize_process("podman", "", "", 501).0, "vm_container");
    assert_eq!(
        categorize_process(
            "Google Chrome",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "",
            501
        ),
        ("browser", "Google Chrome".into())
    );
    assert_eq!(categorize_process("rustc", "", "", 501).0, "build_index");
    assert_eq!(
        categorize_process("Slack", "/Applications/Slack.app/x", "", 501).0,
        "companion"
    );
    assert_eq!(
        categorize_process("daemon", "/usr/sbin/d", "", 0).0,
        "system"
    );
    assert_eq!(
        categorize_process("myapp", "/opt/myapp", "", 501).0,
        "other"
    );
    assert_eq!(extract_app_group("", "/opt/foo"), "foo");
    assert_eq!(extract_app_group("", ""), "unknown");
    for c in [
        "antigravity",
        "agent_mcp",
        "vm_container",
        "browser",
        "companion",
        "build_index",
        "system",
        "other",
    ] {
        assert!(!category_label(c).is_empty());
    }

    let smart = NvmeSmart {
        percentage_used: Some(10),
        bytes_written_total: Some(30_000_000_000_000),
        power_on_hours: Some(240),
        ..Default::default()
    };
    let end = compute_endurance(
        &smart,
        500_000_000_000,
        100_000_000_000,
        86_400,
        1_000_000.0,
        300,
        Some(15.0),
    );
    assert_eq!(end.tbw_written, Some(30.0));
    assert_eq!(end.tbw_used_pct, Some(10.0));
    assert_eq!(end.free_space_waf_risk, "high");
    assert!(end.est_days_remaining_nominal.unwrap() > 0.0);
    assert_eq!(end.est_days_remaining_controller, Some(90.0));
    let smart_done = NvmeSmart {
        percentage_used: Some(100),
        ..Default::default()
    };
    assert_eq!(
        compute_endurance(&smart_done, 0, 0, 0, 0.0, 0, None).est_days_remaining_controller,
        Some(0.0)
    );

    let gib = 1024 * 1024 * 1024u64;
    let m_ok = MemoryInfo {
        available_bytes: 16 * gib,
        swap_used_bytes: 0,
        pressure_level: 1,
        ..Default::default()
    };
    let r1 = compute_ramdisk_advice("macOS", &m_ok);
    assert!(
        r1.recommended && r1.suggested_size_mib == 4096 && r1.create_command.contains("hdiutil")
    );
    let r2 = compute_ramdisk_advice(
        "Linux",
        &MemoryInfo {
            available_bytes: 16 * gib,
            pressure_level: 2,
            ..Default::default()
        },
    );
    assert!(!r2.recommended && r2.create_command.contains("tmpfs"));
    assert!(
        !compute_ramdisk_advice(
            "Linux",
            &MemoryInfo {
                available_bytes: 16 * gib,
                swap_used_bytes: 3 * gib,
                pressure_level: 1,
                ..Default::default()
            }
        )
        .recommended
    );
    assert!(
        !compute_ramdisk_advice(
            "Linux",
            &MemoryInfo {
                available_bytes: 4 * gib,
                pressure_level: 1,
                ..Default::default()
            }
        )
        .recommended
    );

    assert!(linear_regression_slope_mib_per_min(&[(0, 0), (1000, 0)]).is_none());
    assert!(
        linear_regression_slope_mib_per_min(&[(0, 0), (1000, 0), (2000, 0), (3000, 0)]).is_none()
    );
    let pts = vec![
        (0, 0),
        (20_000, 20 * 1048576),
        (40_000, 40 * 1048576),
        (60_000, 60 * 1048576),
    ];
    assert_eq!(linear_regression_slope_mib_per_min(&pts), Some(60.0));

    // Health score: clean = 100 healthy
    let mib = 1024.0 * 1024.0;
    let h_clean = compute_health_score(&HealthInput {
        ssd: &SsdInfo::default(),
        volumes: &[],
        memory: &MemoryInfo {
            total_bytes: 16 * gib,
            pressure_level: 1,
            ..Default::default()
        },
        cpu_total_pct: 10.0,
        fds: &FdInfo {
            open_fds: 10,
            max_fds: 1000,
            ..Default::default()
        },
        agy: &AgySummary::default(),
        has_high_wal_churn: false,
        rated_tbw: 300,
        write_warn_bps: 50.0 * mib,
        write_crit_bps: 200.0 * mib,
        self_throttled: false,
    });
    assert_eq!(h_clean.score, 100);
    assert_eq!(h_clean.grade, "healthy");

    // All critical penalties -> clamped to 0
    let ssd_crit = SsdInfo {
        smart: NvmeSmart {
            critical_warning: 1,
            media_errors: Some(2),
            available_spare_pct: Some(10),
            spare_threshold_pct: Some(10),
            percentage_used: Some(85),
            bytes_written_total: Some(250_000_000_000_000),
            temperature_c: Some(72.0),
            ..Default::default()
        },
        io: SsdIoInfo {
            write_bps: 250.0 * mib,
            ..Default::default()
        },
        ..Default::default()
    };
    let h_crit = compute_health_score(&HealthInput {
        ssd: &ssd_crit,
        volumes: &[VolumeInfo {
            mount_point: "/".into(),
            free_pct: 5.0,
            is_primary_data: true,
            ..Default::default()
        }],
        memory: &MemoryInfo {
            total_bytes: 16 * gib,
            used_bytes: 16 * gib,
            swap_used_bytes: 16 * gib,
            pressure_level: 4,
            ..Default::default()
        },
        cpu_total_pct: 95.0,
        fds: &FdInfo {
            open_fds: 950,
            max_fds: 1000,
            ..Default::default()
        },
        agy: &AgySummary {
            vulnerable_live_daemon_count: 1,
            truncation_events: 1,
            ..Default::default()
        },
        has_high_wal_churn: true,
        rated_tbw: 300,
        write_warn_bps: 50.0 * mib,
        write_crit_bps: 200.0 * mib,
        self_throttled: true,
    });
    assert_eq!(h_crit.score, 0);
    assert_eq!(h_crit.grade, "critical");

    // Warning/info/middle tiers + watch & degraded grades
    let ssd_warn = SsdInfo {
        smart: NvmeSmart {
            percentage_used: Some(50),
            bytes_written_total: Some(160_000_000_000_000),
            temperature_c: Some(60.0),
            ..Default::default()
        },
        io: SsdIoInfo {
            write_bps: 60.0 * mib,
            ..Default::default()
        },
        ..Default::default()
    };
    let h_warn = compute_health_score(&HealthInput {
        ssd: &ssd_warn,
        volumes: &[VolumeInfo {
            mount_point: "/".into(),
            free_pct: 15.0,
            is_primary_data: true,
            ..Default::default()
        }],
        memory: &MemoryInfo {
            total_bytes: 16 * gib,
            used_bytes: 16 * gib,
            swap_used_bytes: 5 * gib,
            pressure_level: 2,
            ..Default::default()
        },
        cpu_total_pct: 80.0,
        fds: &FdInfo {
            open_fds: 800,
            max_fds: 1000,
            ..Default::default()
        },
        agy: &AgySummary {
            vulnerable_install_count: 1,
            critical_log_count: 1,
            sqlite_32k_count: 1,
            ..Default::default()
        },
        has_high_wal_churn: false,
        rated_tbw: 300,
        write_warn_bps: 50.0 * mib,
        write_crit_bps: 200.0 * mib,
        self_throttled: false,
    });
    assert!(h_warn.factors.len() >= 10);

    // Wear 20% (-8) + TBW 30% (-4) + oversized log (-5) = 83 (watch)
    let h_watch = compute_health_score(&HealthInput {
        ssd: &SsdInfo {
            smart: NvmeSmart {
                percentage_used: Some(20),
                bytes_written_total: Some(95_000_000_000_000),
                ..Default::default()
            },
            ..Default::default()
        },
        volumes: &[],
        memory: &MemoryInfo::default(),
        cpu_total_pct: 10.0,
        fds: &FdInfo::default(),
        agy: &AgySummary {
            oversized_log_count: 1,
            ..Default::default()
        },
        has_high_wal_churn: false,
        rated_tbw: 300,
        write_warn_bps: 50.0 * mib,
        write_crit_bps: 200.0 * mib,
        self_throttled: false,
    });
    assert_eq!(h_watch.score, 83);
    assert_eq!(h_watch.grade, "watch");

    // Wear 10% (-4) + crit warning (-35) + temp 55 (-6) = 55 (degraded)
    let h_deg = compute_health_score(&HealthInput {
        ssd: &SsdInfo {
            smart: NvmeSmart {
                critical_warning: 1,
                percentage_used: Some(10),
                temperature_c: Some(55.0),
                ..Default::default()
            },
            ..Default::default()
        },
        volumes: &[],
        memory: &MemoryInfo::default(),
        cpu_total_pct: 0.0,
        fds: &FdInfo::default(),
        agy: &AgySummary::default(),
        has_high_wal_churn: false,
        rated_tbw: 300,
        write_warn_bps: 50.0 * mib,
        write_crit_bps: 200.0 * mib,
        self_throttled: false,
    });
    assert_eq!(h_deg.score, 55);
    assert_eq!(h_deg.grade, "degraded");

    let mut snap = Snapshot {
        health: h_watch,
        ssd: ssd_crit,
        ..Default::default()
    };
    snap.ssd.available = true;
    snap.ssd.smart.bytes_read_total = Some(12345);
    snap.volumes.push(VolumeInfo {
        mount_point: "/mnt/\"a\"\\b\n".into(),
        free_pct: 50.0,
        ..Default::default()
    });
    snap.self_budget.throttled = true;
    snap.alerts_summary = AlertsSummary {
        open_count: 3,
        critical_open: 1,
        warning_open: 1,
        ..Default::default()
    };
    let om = format_openmetrics(&snap);
    assert!(om.contains("agy_guard_health_score 83"));
    assert!(om.contains("# TYPE agy_guard_nvme_bytes_read_total counter"));
    assert!(om.contains("agy_guard_nvme_bytes_read_total 12345"));
    assert!(om.contains("agy_guard_nvme_critical_warning "));
    assert!(om.contains("agy_guard_self_write_throttled 1"));
    assert!(om.contains("agy_guard_alerts_open{severity=\"info\"} 1"));
    assert!(om.contains("mount=\"/mnt/\\\"a\\\"\\\\b\\n\""));
    snap.ssd.available = false;
    let om_unavail = format_openmetrics(&snap);
    assert!(!om_unavail.contains("agy_guard_nvme_"));
}

#[test]
fn scanner_probe_and_workspace_audit() {
    let empty = empty_report();
    assert_eq!(empty.advisories.len(), 4);
    assert!(summarize_report(&empty, false).last_scan_ms.is_none());

    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("gemini");
    let p1 = root.join("antigravity");
    let p2 = root.join("antigravity-ide");
    fs::create_dir_all(p1.join("daemon")).unwrap();
    fs::create_dir_all(p1.join("conversations")).unwrap();
    fs::create_dir_all(p1.join("annotations")).unwrap();
    fs::create_dir_all(p1.join("crashes")).unwrap();
    fs::create_dir_all(p1.join("brain/cid1/.system_generated/tasks")).unwrap();
    fs::create_dir_all(p1.join("brain/cid2")).unwrap();
    fs::create_dir_all(p2.join("conversations")).unwrap();
    fs::create_dir_all(p2.join("brain/cid1/.system_generated/tasks")).unwrap();
    fs::create_dir_all(root.join("config")).unwrap();

    // Daemon descriptors with csrfToken that MUST be dropped
    fs::write(
        p1.join("daemon/hub_1.json"),
        r#"{"pid":101,"httpPort":8001,"httpsPort":8002,"lsVersion":"2.39.0","csrfToken":"SUPER_SECRET_DROP_ME"}"#,
    )
    .unwrap();
    fs::write(
        p1.join("daemon/hub_2.json"),
        r#"{"pid":102,"lsVersion":"2.40.1"}"#,
    )
    .unwrap();
    fs::write(
        p1.join("daemon/hub_3.json"),
        r#"{"pid":103,"lsVersion":"2.40.2"}"#,
    )
    .unwrap();
    fs::write(
        p1.join("daemon/hub_4.json"),
        r#"{"pid":999,"lsVersion":"2.40.1"}"#,
    )
    .unwrap();
    fs::write(
        p1.join("daemon/hub_5.json"),
        r#"{"pid":104,"lsVersion":"bad"}"#,
    )
    .unwrap();
    fs::write(p1.join("daemon/hub_6.json"), r#"{"pid":105}"#).unwrap();
    fs::write(p1.join("daemon/hub_bad.json"), "not-json").unwrap();
    fs::write(p1.join("daemon/ignore.txt"), "x").unwrap();
    symlink(
        p1.join("daemon/hub_1.json"),
        p1.join("daemon/hub_link.json"),
    )
    .unwrap();
    assert!(read_hub_descriptor(&p1.join("daemon/hub_link.json")).is_err());

    // SQLite DBs + WAL + clone across profiles + proto
    let sum_db = p1.join("conversation_summaries.db");
    fs::write(&sum_db, make_sqlite_bytes(32_768, 7, 1, 0)).unwrap();
    fs::write(
        p1.join("conversation_summaries.db-wal"),
        make_wal_bytes(0x377f_0682, 32_768, 3, 1, 2, 1024),
    )
    .unwrap();
    fs::write(p1.join("conversation_summaries.db-shm"), [0u8; 32]).unwrap();
    fs::write(p1.join("state.pb"), [1u8; 64]).unwrap();
    let clone_bytes = make_sqlite_bytes(4096, 11, 2, 1);
    fs::write(p1.join("conversations/cid1.db"), &clone_bytes).unwrap();
    fs::write(p2.join("conversations/cid1.db"), &clone_bytes).unwrap();
    fs::write(p1.join("conversations/cid2.pb"), [0u8; 200]).unwrap();
    fs::write(p2.join("conversations/cid2.pb"), [0u8; 200]).unwrap();
    fs::write(p1.join("annotations/cid1.json"), "{}").unwrap();

    // Task log with single-line hazard (>256 KiB) and hardlink duplicate
    let tlog = p1.join("brain/cid1/.system_generated/tasks/task-1.log");
    fs::write(&tlog, vec![b'a'; 300 * 1024]).unwrap();
    let _ = fs::hard_link(
        &tlog,
        p2.join("brain/cid1/.system_generated/tasks/task-1.log"),
    );
    let tlog_watch = p1.join("brain/cid1/.system_generated/tasks/task-2.log");
    fs::write(&tlog_watch, vec![b'b'; 1024 * 1024 + 10]).unwrap();
    fs::write(p1.join("brain/cid1/.system_generated/tasks/other.txt"), "x").unwrap();

    // Crash logs
    fs::write(p1.join("crashes/crash_101_abc.log"), "boom").unwrap();
    fs::write(p1.join("crashes/crash_999.log"), "old").unwrap();
    assert_eq!(extract_crash_pid_hint("crash_1.log"), None);
    assert_eq!(extract_crash_pid_hint("crash_42_x.log"), Some(42));

    // Version files
    let vdir = td.path().join("versions");
    fs::create_dir_all(vdir.join("ext/google.antigravity-1.12.0")).unwrap();
    let plist = vdir.join("Info.plist");
    fs::write(
        &plist,
        "<plist><dict><key>CFBundleShortVersionString</key><string>2.40.2</string></dict></plist>",
    )
    .unwrap();
    let ls_bin = vdir.join("language_server");
    fs::write(&ls_bin, "bin").unwrap();
    let cli_bin = vdir.join("agy");
    fs::write(&cli_bin, "cli").unwrap();
    fs::write(vdir.join("VERSION"), "1.5.30").unwrap();
    let vp = VersionSearchPaths {
        desktop_manifests: vec![plist],
        ls_binaries: vec![ls_bin],
        cli_binaries: vec![cli_bin],
        vscode_ext_dirs: vec![vdir.join("ext")],
        cli_version_override: None,
    };

    // Quota cache
    let qpath = td.path().join("quota.json");
    fs::write(
        &qpath,
        r#"{"buckets":[{"name":"pro","remaining_pct":90.0,"reset_hint":"1h"}]}"#,
    )
    .unwrap();

    let now = now_ms();
    let procs = vec![
        ProcessItem {
            pid: 101,
            start_time_ms: now,
            ..Default::default()
        },
        ProcessItem {
            pid: 102,
            start_time_ms: now,
            ..Default::default()
        },
        ProcessItem {
            pid: 103,
            start_time_ms: now + 10_000,
            ..Default::default()
        },
        ProcessItem {
            pid: 104,
            start_time_ms: now,
            ..Default::default()
        },
        ProcessItem {
            pid: 105,
            start_time_ms: 1000,
            ..Default::default()
        },
    ];
    let roots = vec![
        root.to_string_lossy().into_owned(),
        td.path()
            .join("does-not-exist")
            .to_string_lossy()
            .into_owned(),
    ];
    let mut state = ScannerState::default();
    let rep = scan_antigravity(
        &ScanOptions {
            roots: &roots,
            include_deep_sizes: true,
            quota_cache_path: Some(qpath.to_str().unwrap()),
            processes: &procs,
            version_paths: Some(&vp),
            now_ms: now,
        },
        &mut state,
        &|pid| matches!(pid, 101..=105),
    );
    let ser = serde_json::to_string(&rep).unwrap();
    assert!(!ser.contains("SUPER_SECRET_DROP_ME"));
    assert!(!ser.contains("csrfToken"));

    // Dual-bundle track check: Antigravity.app (hub >= 2.40.1) + Antigravity IDE.app (ide >= 2.10.0)
    let app_plist = vdir.join("Antigravity.app/Contents/Info.plist");
    let ide_plist = vdir.join("Antigravity IDE.app/Contents/Info.plist");
    let app_ls = vdir.join("Antigravity.app/Contents/Resources/bin/language_server");
    fs::create_dir_all(app_plist.parent().unwrap()).unwrap();
    fs::create_dir_all(ide_plist.parent().unwrap()).unwrap();
    fs::create_dir_all(app_ls.parent().unwrap()).unwrap();
    fs::write(
        &app_plist,
        "<plist><dict><key>CFBundleShortVersionString</key><string>2.41.1</string></dict></plist>",
    )
    .unwrap();
    fs::write(
        &ide_plist,
        "<plist><dict><key>CFBundleShortVersionString</key><string>2.10.0</string></dict></plist>",
    )
    .unwrap();
    fs::write(&app_ls, "ls").unwrap();
    let vp_dual = VersionSearchPaths {
        desktop_manifests: vec![app_plist.clone(), ide_plist.clone()],
        ls_binaries: vec![app_ls.clone()],
        cli_binaries: vec![],
        vscode_ext_dirs: vec![],
        cli_version_override: None,
    };
    let rep_dual = scan_antigravity(
        &ScanOptions {
            roots: &[],
            include_deep_sizes: false,
            quota_cache_path: None,
            processes: &[],
            version_paths: Some(&vp_dual),
            now_ms: now,
        },
        &mut ScannerState::default(),
        &|_| false,
    );
    assert_eq!(rep_dual.versions[0].status, "patched");
    assert_eq!(rep_dual.versions[1].status, "patched");
    assert_eq!(rep_dual.versions[1].version.as_deref(), Some("2.41.1"));

    fs::write(
        &ide_plist,
        "<plist><dict><key>CFBundleShortVersionString</key><string>2.9.0</string></dict></plist>",
    )
    .unwrap();
    let rep_old_ide = scan_antigravity(
        &ScanOptions {
            roots: &[],
            include_deep_sizes: false,
            quota_cache_path: None,
            processes: &[],
            version_paths: Some(&vp_dual),
            now_ms: now,
        },
        &mut ScannerState::default(),
        &|_| false,
    );
    assert_eq!(rep_old_ide.versions[0].status, "vulnerable");
    assert_eq!(rep_old_ide.versions[0].version.as_deref(), Some("2.9.0"));
    assert_eq!(rep_old_ide.versions[1].status, "patched");
    assert!(rep
        .daemons
        .iter()
        .any(|d| d.pid == 101 && d.status == "vulnerable_live"));
    assert!(rep
        .daemons
        .iter()
        .any(|d| d.pid == 102 && d.status == "stale_binary"));
    assert!(rep
        .daemons
        .iter()
        .any(|d| d.pid == 103 && d.status == "patched"));
    assert!(rep
        .daemons
        .iter()
        .any(|d| d.pid == 999 && d.status == "dead_stale"));
    assert!(rep
        .daemons
        .iter()
        .any(|d| d.pid == 104 && d.status == "unknown"));
    assert!(rep
        .daemons
        .iter()
        .any(|d| d.pid == 105 && d.status == "stale_binary"));
    assert!(rep.task_logs.items.iter().any(|l| l.single_line_hazard));
    assert!(rep.task_logs.items.iter().any(|l| l.is_duplicate));
    assert_eq!(rep.sqlite_audit.page_size_32k_count, 1);
    assert!(rep.sqlite_audit.items.iter().any(|d| d.is_clone_suspect));
    assert_eq!(rep.duplicates.duplicate_conversation_count, 2);
    assert_eq!(rep.crash_logs.len(), 2);
    assert!(rep.quota_watch.available);
    assert!(!has_high_wal_churn(&rep));
    let sum = summarize_report(&rep, false);
    assert_eq!(sum.vulnerable_live_daemon_count, 1);
    assert_eq!(sum.vulnerable_install_count, 2); // cli 1.5.30 + vscode ext 1.12.0

    // Second scan: shrink task log (truncation), grow WAL, drop quota while idle (now + 10 min)
    fs::write(&tlog, b"tiny").unwrap();
    fs::write(
        p1.join("conversation_summaries.db-wal"),
        make_wal_bytes(0x377f_0682, 32_768, 4, 1, 2, 2048),
    )
    .unwrap();
    fs::write(
        &qpath,
        r#"{"models":{"pro":{"remaining_fraction":0.85,"reset_time":"soon"}}}"#,
    )
    .unwrap();
    let rep2 = scan_antigravity(
        &ScanOptions {
            roots: &roots,
            include_deep_sizes: false,
            quota_cache_path: Some(qpath.to_str().unwrap()),
            processes: &[],
            version_paths: None,
            now_ms: now + 600_000,
        },
        &mut state,
        &|_| false,
    );
    assert!(rep2.task_logs.truncation_events >= 1);
    assert!(rep2.idle_churn.detected);
    assert!(rep2.quota_watch.idle_drop_detected);

    // Quota edge cases
    fs::write(&qpath, r#"{"remaining_pct":50.0}"#).unwrap();
    let r_q1 = scan_antigravity(
        &ScanOptions {
            roots: &[],
            include_deep_sizes: false,
            quota_cache_path: qpath.to_str(),
            processes: &[],
            version_paths: Some(&VersionSearchPaths::default()),
            now_ms: now,
        },
        &mut state,
        &|_| false,
    );
    assert_eq!(r_q1.quota_watch.buckets[0].name, "default");
    fs::write(&qpath, "{}").unwrap();
    let r_q2 = scan_antigravity(
        &ScanOptions {
            roots: &[],
            include_deep_sizes: false,
            quota_cache_path: qpath.to_str(),
            processes: &[],
            version_paths: Some(&VersionSearchPaths::default()),
            now_ms: now,
        },
        &mut state,
        &|_| false,
    );
    assert!(r_q2.quota_watch.buckets.is_empty());
    fs::write(&qpath, "bad json").unwrap();
    let r_q3 = scan_antigravity(
        &ScanOptions {
            roots: &[],
            include_deep_sizes: false,
            quota_cache_path: qpath.to_str(),
            processes: &[],
            version_paths: Some(&VersionSearchPaths::default()),
            now_ms: now,
        },
        &mut state,
        &|_| false,
    );
    assert!(!r_q3.quota_watch.available);
    let r_q4 = scan_antigravity(
        &ScanOptions {
            roots: &[],
            include_deep_sizes: false,
            quota_cache_path: Some("/nonexistent/q.json"),
            processes: &[],
            version_paths: Some(&VersionSearchPaths::default()),
            now_ms: now,
        },
        &mut state,
        &|_| false,
    );
    assert!(r_q4.quota_watch.configured && !r_q4.quota_watch.available);

    // Direct profile root + package.json desktop manifest
    let pkg = vdir.join("package.json");
    fs::write(&pkg, r#"{"version":"2.40.0"}"#).unwrap();
    let vp_vuln = VersionSearchPaths {
        desktop_manifests: vec![pkg],
        ls_binaries: vec![vdir.join("language_server")],
        ..Default::default()
    };
    let r_direct = scan_antigravity(
        &ScanOptions {
            roots: &[p1.to_string_lossy().into_owned()],
            include_deep_sizes: false,
            quota_cache_path: None,
            processes: &[],
            version_paths: Some(&vp_vuln),
            now_ms: now + 900_000,
        },
        &mut state,
        &|_| false,
    );
    assert_eq!(r_direct.versions[0].status, "vulnerable");
    assert!(!r_direct.idle_churn.detected);

    // probe_task_log
    assert!(probe_task_log(&tlog, 100, 10, None).is_err());
    assert!(probe_task_log(&tlog, 200, 1, None).is_err());
    assert!(probe_task_log(&td.path().join("nope"), 200, 20, None).is_err());
    assert!(probe_task_log(td.path(), 200, 20, None).is_err());

    let pfile = td.path().join("probe.log");
    fs::write(&pfile, vec![b'x'; 4096]).unwrap();
    let idle = probe_task_log(&pfile, 200, 40, None).unwrap();
    assert_eq!(idle.verdict, "idle");

    let pf2 = pfile.clone();
    let th = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        let _ = fs::write(&pf2, b"");
    });
    let trunc = probe_task_log(&pfile, 220, 20, None).unwrap();
    th.join().unwrap();
    assert_eq!(trunc.verdict, "truncation_detected");
    assert!(trunc.zero_drop_count >= 1);

    let pf3 = pfile.clone();
    let th2 = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        let _ = fs::write(&pf3, b"0123456789");
    });
    let calls = Arc::new(Mutex::new(0u64));
    let c2 = Arc::clone(&calls);
    let sampler = move || {
        let mut g = c2.lock().unwrap();
        *g += 1;
        if *g == 1 {
            (0, 0)
        } else {
            (2 * 1024 * 1024, 0)
        }
    };
    let amp = probe_task_log(&pfile, 220, 20, Some(&sampler)).unwrap();
    th2.join().unwrap();
    assert_eq!(amp.verdict, "high_amplification");

    let pf4 = pfile.clone();
    let th3 = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        let _ = fs::write(&pf4, b"0123456789abcdef");
    });
    let clean = probe_task_log(&pfile, 220, 20, None).unwrap();
    th3.join().unwrap();
    assert_eq!(clean.verdict, "clean");

    // audit_workspace & prepare_workspace_exclusions
    let ws = td.path().join("ws");
    fs::create_dir_all(ws.join("node_modules/pkg")).unwrap();
    fs::create_dir_all(ws.join("target")).unwrap();
    fs::create_dir_all(ws.join(".git")).unwrap();
    fs::create_dir_all(ws.join(".ssh")).unwrap();
    fs::create_dir_all(ws.join("a/b/c/d/e")).unwrap();
    fs::write(ws.join(".gitignore"), "target/\n").unwrap();
    fs::write(ws.join("bundle.js"), vec![b'z'; 1024 * 1024 + 16]).unwrap();
    symlink(td.path(), ws.join("sym")).unwrap();
    let wa = audit_workspace(&ws);
    assert_eq!(wa.risk_level, "high");
    assert_eq!(wa.unignored_dirs.len(), 1);
    assert_eq!(wa.unignored_dirs[0].rel_path, "node_modules");
    assert_eq!(wa.large_single_line_files.len(), 1);
    assert!(wa.skipped_entries >= 2);

    fs::write(ws.join(".antigravityignore"), "node_modules/").unwrap();
    let (_, added, merged) = prepare_workspace_exclusions(&ws, "antigravityignore").unwrap();
    assert!(!added.contains(&"node_modules/".to_string()));
    assert!(merged.contains("target/"));
    let (_, _, _) = prepare_workspace_exclusions(&ws, "geminiignore").unwrap();
    let (_, v_added, v_text) = prepare_workspace_exclusions(&ws, "vscode_settings").unwrap();
    assert!(!v_added.is_empty() && v_text.contains("files.watcherExclude"));
    assert!(prepare_workspace_exclusions(&ws, "bad").is_err());

    fs::create_dir_all(ws.join(".vscode")).unwrap();
    fs::write(ws.join(".vscode/settings.json"), "not-json").unwrap();
    assert!(prepare_workspace_exclusions(&ws, "vscode_settings").is_err());
    fs::write(ws.join(".vscode/settings.json"), "[]").unwrap();
    assert!(prepare_workspace_exclusions(&ws, "vscode_settings").is_err());
    fs::write(
        ws.join(".vscode/settings.json"),
        r#"{"files.watcherExclude":1}"#,
    )
    .unwrap();
    assert!(prepare_workspace_exclusions(&ws, "vscode_settings").is_err());
    fs::write(ws.join(".vscode/settings.json"), &v_text).unwrap();
    fs::remove_file(ws.join("bundle.js")).unwrap();
    let wa_low = audit_workspace(&ws);
    assert_eq!(wa_low.risk_level, "low");

    symlink(&pfile, ws.join(".geminiignore")).unwrap();
    assert!(prepare_workspace_exclusions(&ws, "geminiignore").is_err());
}

struct MapRunner(HashMap<String, String>);
impl CommandRunner for MapRunner {
    fn run(&self, bin: &str, args: &[&str]) -> Option<String> {
        let key = format!("{bin} {}", args.join(" ")).trim().to_string();
        self.0
            .get(&key)
            .cloned()
            .or_else(|| self.0.get(bin).cloned())
    }
}

struct StubDarwin {
    ok: bool,
}
impl DarwinBackend for StubDarwin {
    fn read_nvme_smart(&self) -> Result<[u8; NVME_SMART_LOG_LEN], String> {
        if self.ok {
            let mut b = [0u8; 512];
            b[1..3].copy_from_slice(&305u16.to_le_bytes());
            b[3] = 100;
            b[4] = 10;
            b[5] = 6;
            Ok(b)
        } else {
            Err("no nvme".into())
        }
    }
    fn proc_rusage(&self, pid: i32) -> Result<ProcRusage, String> {
        if self.ok && pid == 200 {
            Ok(ProcRusage {
                resident_size: 8192,
                phys_footprint: 16384,
                peak_phys_footprint: 32768,
                diskio_bytes_read: 100,
                diskio_bytes_written: 200,
                logical_writes: 400,
                ..Default::default()
            })
        } else {
            Err("denied".into())
        }
    }
    fn proc_fd_count(&self, pid: i32) -> Result<u32, String> {
        if self.ok && pid == 200 {
            Ok(12)
        } else {
            Err("denied".into())
        }
    }
    fn cpu_ticks(&self) -> Result<Vec<CpuTicks>, String> {
        if self.ok {
            Ok(vec![
                CpuTicks {
                    user: 10,
                    system: 5,
                    idle: 85,
                    nice: 0,
                },
                CpuTicks {
                    user: 20,
                    system: 10,
                    idle: 70,
                    nice: 0,
                },
            ])
        } else {
            Err("err".into())
        }
    }
}

struct SeqProbe(Mutex<Vec<RawSample>>);
impl PlatformProbe for SeqProbe {
    fn sample(&self, now_ms: i64) -> RawSample {
        let mut g = self.0.lock().unwrap();
        let mut s = if g.len() > 1 {
            g.remove(0)
        } else {
            g[0].clone()
        };
        s.captured_at_ms = now_ms;
        s
    }
}

#[test]
fn collector_probes_and_exporter() {
    let runner = AllowListedCommandRunner;
    assert!(runner.run("/bin/sh", &["-c", "echo hi"]).is_none());
    assert!(runner.run("/bin/df", &["-k\0P"]).is_none());
    assert!(runner.run("/usr/sbin/ioreg", &[]).is_none());
    assert!(runner.run("/bin/df", &["-kP"]).is_some());

    let rd = RealDarwinBackend;
    let _ = rd.read_nvme_smart();
    let _ = rd.proc_rusage(1);
    let _ = rd.proc_fd_count(1);
    let _ = rd.cpu_ticks();

    // Real default_probe (LinuxProbe::system in Podman)
    let live = default_probe().sample(now_ms());
    assert!(live.memory.total_bytes > 0);
    assert!(!live.processes.is_empty());

    // Synthetic LinuxProbe roots for NVMe/thermal/battery/pressure branches
    let td = tempfile::tempdir().unwrap();
    let proc_r = td.path().join("proc");
    let sys_r = td.path().join("sys");
    let etc_r = td.path().join("etc");
    fs::create_dir_all(proc_r.join("sys/kernel")).unwrap();
    fs::create_dir_all(proc_r.join("sys/fs")).unwrap();
    fs::create_dir_all(proc_r.join("net")).unwrap();
    fs::create_dir_all(proc_r.join("55/fd")).unwrap();
    fs::create_dir_all(sys_r.join("class/nvme/nvme0")).unwrap();
    fs::create_dir_all(sys_r.join("block/nvme0n1/queue")).unwrap();
    fs::create_dir_all(sys_r.join("class/thermal/thermal_zone0")).unwrap();
    fs::create_dir_all(sys_r.join("class/power_supply/AC")).unwrap();
    fs::create_dir_all(sys_r.join("class/power_supply/BAT0")).unwrap();
    fs::create_dir_all(&etc_r).unwrap();

    fs::write(
        etc_r.join("os-release"),
        "NAME=\"LinuxTest\"\nVERSION_ID=\"1\"\n",
    )
    .unwrap();
    fs::write(etc_r.join("passwd"), "dev:x:1000:1000:::\n").unwrap();
    fs::write(
        proc_r.join("meminfo"),
        "MemTotal: 1000 kB\nMemFree: 20 kB\nMemAvailable: 20 kB\n",
    )
    .unwrap();
    fs::write(
        proc_r.join("55/stat"),
        "55 (worker) S 1 0 0 0 0 0 0 0 0 0 10 5 0 0 0 0 1 0 10 4096 2",
    )
    .unwrap();
    fs::write(proc_r.join("55/status"), "Uid:\t1000\n").unwrap();
    fs::write(
        proc_r.join("55/io"),
        "rchar: 1\nwchar: 2\nread_bytes: 3\nwrite_bytes: 4\n",
    )
    .unwrap();
    fs::write(proc_r.join("55/cmdline"), b"worker\0--secret=abc\0").unwrap();
    fs::write(sys_r.join("class/nvme/nvme0/model"), "TestNVMe\n").unwrap();
    fs::write(sys_r.join("class/nvme/nvme0/firmware_rev"), "FW1\n").unwrap();
    fs::write(sys_r.join("class/nvme/nvme0/serial"), "SER123456\n").unwrap();
    fs::write(sys_r.join("block/nvme0n1/size"), "1000000\n").unwrap();
    fs::write(
        sys_r.join("block/nvme0n1/queue/logical_block_size"),
        "4096\n",
    )
    .unwrap();
    fs::write(
        sys_r.join("block/nvme0n1/queue/discard_max_bytes"),
        "4096\n",
    )
    .unwrap();
    fs::write(sys_r.join("class/thermal/thermal_zone0/temp"), "90000\n").unwrap();
    fs::write(sys_r.join("class/thermal/thermal_zone0/type"), "cpu\n").unwrap();
    fs::write(sys_r.join("class/power_supply/AC/type"), "Mains\n").unwrap();
    fs::write(sys_r.join("class/power_supply/BAT0/type"), "Battery\n").unwrap();
    fs::write(
        sys_r.join("class/power_supply/BAT0/status"),
        "Discharging\n",
    )
    .unwrap();
    fs::write(sys_r.join("class/power_supply/BAT0/capacity"), "80\n").unwrap();
    fs::write(
        sys_r.join("class/power_supply/BAT0/voltage_now"),
        "12000000\n",
    )
    .unwrap();
    fs::write(
        sys_r.join("class/power_supply/BAT0/current_now"),
        "1000000\n",
    )
    .unwrap();
    fs::write(sys_r.join("class/power_supply/BAT0/energy_full"), "45000\n").unwrap();
    fs::write(
        sys_r.join("class/power_supply/BAT0/energy_full_design"),
        "50000\n",
    )
    .unwrap();
    fs::write(sys_r.join("class/power_supply/BAT0/temp"), "310\n").unwrap();

    let mut m = HashMap::new();
    m.insert("/usr/sbin/smartctl".into(), r#"{"smart_status":{"passed":false},"nvme_smart_health_information_log":{"critical_warning":0,"percentage_used":3}}"#.into());
    let lp1 = LinuxProbe::with_roots(
        proc_r.clone(),
        sys_r.clone(),
        etc_r.clone(),
        Box::new(MapRunner(m)),
        false,
    )
    .sample(10_000);
    assert!(
        lp1.ssd.available
            && lp1.ssd.smart_status == "Failing"
            && lp1.ssd.serial_masked == "****3456"
    );
    assert_eq!(lp1.memory.pressure_level, 4);
    assert_eq!(lp1.thermal.state, "critical");
    assert_eq!(lp1.battery.power_watts, Some(-12.0));
    assert_eq!(lp1.battery.health_pct, Some(90.0));

    fs::write(
        proc_r.join("meminfo"),
        "MemTotal: 1000 kB\nMemAvailable: 100 kB\n",
    )
    .unwrap();
    fs::write(sys_r.join("class/thermal/thermal_zone0/temp"), "72000\n").unwrap();
    fs::write(
        sys_r.join("class/power_supply/BAT0/power_now"),
        "15000000\n",
    )
    .unwrap();
    let mut m2 = HashMap::new();
    m2.insert(
        "/usr/bin/nvme".into(),
        r#"{"critical_warning":1,"percent_used":9}"#.into(),
    );
    let lp2 = LinuxProbe::with_roots(
        proc_r.clone(),
        sys_r.clone(),
        etc_r.clone(),
        Box::new(MapRunner(m2)),
        false,
    )
    .sample(10_000);
    assert_eq!(lp2.ssd.source_kind, "nvme_cli_json");
    assert_eq!(lp2.ssd.smart_status, "Warning");
    assert_eq!(lp2.memory.pressure_level, 2);
    assert_eq!(lp2.thermal.state, "warning");
    assert_eq!(lp2.battery.power_watts, Some(-15.0));

    let lp3 = LinuxProbe::with_roots(
        proc_r,
        sys_r,
        etc_r,
        Box::new(MapRunner(HashMap::new())),
        false,
    )
    .sample(10_000);
    assert!(!lp3.ssd.available && lp3.ssd.source_kind == "sysfs_only");

    // MacOsProbe (ok + err)
    let swap_dir = td.path().join("vm");
    fs::create_dir_all(&swap_dir).unwrap();
    fs::write(swap_dir.join("swapfile0"), [0u8; 64]).unwrap();
    let mut mm = HashMap::new();
    mm.insert(
        "/usr/sbin/sysctl -n kern.hostname".into(),
        "mac-test".into(),
    );
    mm.insert(
        "/usr/sbin/sysctl -n kern.boottime".into(),
        "{ sec = 1000, usec = 0 }".into(),
    );
    mm.insert(
        "/usr/sbin/sysctl -n hw.memsize".into(),
        "17179869184".into(),
    );
    mm.insert(
        "/usr/sbin/sysctl -n hw.perflevel0.logicalcpu".into(),
        "1".into(),
    );
    mm.insert(
        "/usr/sbin/sysctl -n hw.perflevel1.logicalcpu".into(),
        "1".into(),
    );
    mm.insert("/usr/sbin/sysctl -n kern.num_files".into(), "100".into());
    mm.insert("/usr/sbin/sysctl -n kern.maxfiles".into(), "1000".into());
    mm.insert("/usr/bin/vm_stat".into(), "page size of 16384 bytes\nPages stored in compressor: 20.\nPages occupied by compressor: 10.\n".into());
    mm.insert(
        "/bin/ps".into(),
        "200 1 501 dev S 00:10 5.0 1.0 100 200 /usr/bin/agy\n".into(),
    );
    let mp = MacOsProbe::new(Box::new(MapRunner(mm)), Box::new(StubDarwin { ok: true }))
        .with_swap_dir(swap_dir)
        .sample(2_000_000);
    assert!(mp.ssd.available && mp.host.os_name == "macOS" && mp.memory.swapfile_count == 1);
    assert_eq!(mp.memory.compressor_ratio, Some(2.0));
    assert_eq!(mp.processes[0].open_fds, Some(12));

    let mp_err = MacOsProbe::new(
        Box::new(MapRunner(HashMap::new())),
        Box::new(StubDarwin { ok: false }),
    )
    .sample(2_000_000);
    assert!(!mp_err.ssd.available && mp_err.host.hostname == "localhost");

    // Collector deltas, leak, indexing loop, orphan, dup LS, query & detail
    let make_sample = |step: u64| RawSample {
        host: HostInfo {
            hostname: "workstation-1".into(),
            username: "alice".into(),
            os_name: "Linux".into(),
            ..Default::default()
        },
        cpu_ticks: vec![CpuTicks {
            user: 10 * step,
            system: 5 * step,
            idle: 85 * step,
            nice: 0,
        }],
        memory: MemoryInfo {
            total_bytes: 16 * 1024 * 1024 * 1024,
            used_bytes: 4 * 1024 * 1024 * 1024,
            swapins_total_bytes: step * 1000,
            swapouts_total_bytes: step * 2000,
            pressure_level: 1,
            pressure_label: "normal".into(),
            ..Default::default()
        },
        disk_io: DiskIoCounters {
            read_bytes: step * 10_000,
            write_bytes: step * 20_000,
            read_ops: step,
            write_ops: step * 2,
            ..Default::default()
        },
        net: NetCounters {
            rx_bytes: step * 500,
            tx_bytes: step * 600,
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
                pid: 10,
                ppid: 1,
                uid: 501,
                name: "agy-guard".into(),
                phys_written_bytes: 4096,
                logical_written_bytes: 8192,
                ..Default::default()
            },
            RawProcess {
                pid: 20,
                ppid: 1,
                uid: 999,
                name: "otheruser".into(),
                ..Default::default()
            },
            RawProcess {
                pid: 30,
                ppid: 1,
                uid: 501,
                name: "language_server_linux".into(),
                exe_path: "/opt/language_server_linux (deleted)".into(),
                elapsed_sec: 300,
                start_time_ms: 1000,
                cpu_pct_hint: Some(90.0),
                footprint_bytes: (600 + step * 100) * 1024 * 1024,
                phys_read_bytes: step * 500 * 1024 * 1024,
                phys_written_bytes: step * 500 * 1024 * 1024,
                logical_written_bytes: step * 250 * 1024 * 1024,
                open_fds: Some(50),
                ..Default::default()
            },
            RawProcess {
                pid: 31,
                ppid: 30,
                uid: 501,
                name: "language_server_linux".into(),
                start_time_ms: 1000,
                cpu_time_ticks: Some(step * 100),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let mut col = Collector::new(Box::new(SeqProbe(Mutex::new(vec![
        make_sample(1),
        make_sample(2),
        make_sample(3),
        make_sample(4),
    ]))))
    .with_identity(10, 9, 501);
    let settings = default_settings();
    let stale = HashSet::new();
    let mut last_snap = Snapshot::default();
    for i in 0..4 {
        let ctx = CollectContext {
            settings: &settings,
            agy_summary: AgySummary::default(),
            has_high_wal_churn: false,
            stale_pids: &stale,
            self_budget: SelfBudget::default(),
            alerts_summary: AlertsSummary::default(),
            write_warn_bps: 50.0 * 1048576.0,
            write_crit_bps: 200.0 * 1048576.0,
        };
        last_snap = col.collect_at(100_000 + i * 10_000, &ctx);
    }
    assert_eq!(last_snap.processes_summary.duplicate_ls_count, 1);
    assert_eq!(last_snap.processes_summary.orphan_agy_count, 1);
    assert_eq!(last_snap.processes_summary.leak_suspect_count, 1);
    assert_eq!(last_snap.processes_summary.indexing_loop_suspect_count, 1);
    assert_eq!(last_snap.self_budget.proc_phys_written_bytes, 4096);

    for key in [
        "pid",
        "name",
        "cpu_pct",
        "footprint_bytes",
        "write_bps",
        "logical_written_bytes",
        "phys_read_bytes",
        "open_fds",
        "elapsed_sec",
        "phys_written_bytes",
    ] {
        let r = col.query_processes(Some("all"), None, key, "asc", 10, false);
        assert_eq!(r.returned_processes, 5);
    }
    assert_eq!(
        col.query_processes(Some("antigravity"), Some("30"), "pid", "desc", 10, true)
            .returned_processes,
        1
    );
    let det = col.process_detail(30).unwrap();
    assert_eq!(det.parent_chain.len(), 1);
    assert_eq!(det.children.len(), 1);
    assert_eq!(det.allowed_actions.len(), 5);
    assert!(col.process_detail(1).unwrap().allowed_actions.is_empty());
    assert!(col.process_detail(99999).is_none());

    // Exporter & doctor
    assert_eq!(csv_cell("=CMD()"), "'=CMD()");
    assert_eq!(csv_cell("a,\"b\""), "\"a,\"\"b\"\"\"");
    assert_eq!(
        redact_text(
            "/home/alice/x workstation-1 alice",
            Some("/home/alice"),
            "workstation-1",
            "alice"
        ),
        "~/x host-redacted user-redacted"
    );

    let alerts = vec![AlertItem {
        rule_id: "r1".into(),
        severity: "warning".into(),
        title: "t".into(),
        state: "open".into(),
        ..Default::default()
    }];
    let av = AuditVerifyResponse {
        valid: true,
        checked_entries: 2,
        head_hash: "aa".into(),
        broken_seq: None,
        reason: None,
    };
    let ej = build_export("json", true, &last_snap, None, &alerts, None, Some(&av)).unwrap();
    assert!(ej.body.contains("host-redacted") && !ej.body.contains("workstation-1"));
    assert_eq!(ej.sha256_hex, sha256_hex(ej.body.as_bytes()));
    let ec = build_export("csv", false, &last_snap, None, &alerts, None, None).unwrap();
    assert!(ec.body.starts_with("section,metric,reading,unit\n"));
    let em = build_export("markdown", true, &last_snap, None, &alerts, None, Some(&av)).unwrap();
    assert!(em.body.contains("# Antigravity Guard Diagnostic Report"));
    last_snap.ssd.available = true;
    last_snap.ssd.smart.percentage_used = Some(6);
    last_snap.ssd.endurance.tbw_written = Some(12.3);
    last_snap.health.factors.clear();
    let em2 = build_export("markdown", false, &last_snap, None, &[], None, None).unwrap();
    assert!(em2.body.contains("No active health penalties.") && em2.body.contains("6%"));
    assert!(build_export("xml", true, &last_snap, None, &[], None, None).is_err());

    let d_ok = run_doctor(
        &last_snap,
        &[td.path().to_string_lossy().into_owned()],
        Some(Path::new("/tmp/x.db")),
        Some(Ok("ok".into())),
        Some(&av),
    );
    assert!(d_ok.ok);
    let av_bad = AuditVerifyResponse {
        valid: false,
        checked_entries: 1,
        head_hash: "0".into(),
        broken_seq: Some(1),
        reason: Some("tampered".into()),
    };
    let d_fail = run_doctor(
        &Snapshot::default(),
        &[],
        Some(Path::new("/tmp/x.db")),
        Some(Ok("corrupt".into())),
        Some(&av_bad),
    );
    assert!(!d_fail.ok);
    let d_err = run_doctor(
        &Snapshot::default(),
        &[],
        Some(Path::new("/tmp/x.db")),
        Some(Err("boom".into())),
        None,
    );
    assert!(!d_err.ok);
    let d_none = run_doctor(
        &Snapshot::default(),
        &[],
        Some(Path::new("/tmp/x.db")),
        None,
        None,
    );
    assert!(d_none.ok);
}

#[test]
fn edge_cases_for_scanner_collector_parsers_and_exporter() {
    let td = tempfile::tempdir().unwrap();

    // Parser edge cases: duplicate key without digits, blank lines, missing colons, short lines
    assert_eq!(
        parse_ioreg_block_stats(
            "not a stats line\n\"Statistics\" = {\"Bytes (Read)\"=abc,\"Bytes (Read)\"=42}\n"
        )
        .read_bytes,
        42
    );
    assert!(parse_df_output("short\n").is_empty());
    assert_eq!(parse_diskutil_info("no colon here\n").capacity_bytes, 0);
    assert!(parse_proc_meminfo("nocolon\n").is_empty());
    assert!(parse_proc_mounts("only two\n").is_empty());
    assert_eq!(parse_proc_pid_status("nocolon\n").uid, 0);
    assert_eq!(parse_proc_pid_io("nocolon\n").rchar, 0);
    assert_eq!(
        parse_netstat_ib("en0 1500 <Link#2> aa:bb 1 2 3 4 5 6\n").rx_bytes,
        3
    );
    // Health score: tbw_nominal < 0.3, wear < 10, markdown export with factors
    let mut snap = Snapshot::default();
    snap.ssd.smart.percentage_used = Some(5);
    snap.ssd.smart.bytes_written_total = Some(1_000_000);
    let h = compute_health_score(&HealthInput {
        ssd: &snap.ssd,
        volumes: &[],
        memory: &MemoryInfo::default(),
        cpu_total_pct: 95.0,
        fds: &FdInfo::default(),
        agy: &AgySummary::default(),
        has_high_wal_churn: false,
        rated_tbw: 300,
        write_warn_bps: 50.0 * 1048576.0,
        write_crit_bps: 200.0 * 1048576.0,
        self_throttled: false,
    });
    assert_eq!(h.score, 88);
    snap.health = h;
    snap.volumes.push(VolumeInfo {
        mount_point: "/".into(),
        free_pct: 50.0,
        ..Default::default()
    });
    let md = build_export("markdown", true, &snap, None, &[], None, None).unwrap();
    assert!(md.body.contains("| CPU utilization | critical | -12 |"));
    let csv = build_export("csv", true, &snap, None, &[], None, None).unwrap();
    assert!(csv.body.contains("volume_free_pct"));

    // Scanner edge cases: agy.version.json, custom profile dir, sparse 10 MiB WAL, sparse 5 MiB log,
    // multiline sample, quota >2 MiB & invalid UTF-8, symlinked .vscode & settings.json, inode change
    let root = td.path().join("g2");
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::write(
        root.join("bin/agy.version.json"),
        r#"{"schemaVersion":1,"version":"1.5.31"}"#,
    )
    .unwrap();
    let custom = root.join("custom_prof");
    fs::create_dir_all(custom.join("brain/c1/.system_generated/tasks")).unwrap();
    fs::create_dir_all(custom.join("brain/c1/a/b/c/d/e/f")).unwrap();
    fs::write(custom.join("brain/not_a_dir"), "x").unwrap();
    fs::create_dir_all(custom.join("conversations/subdir")).unwrap();
    fs::create_dir_all(custom.join("daemon")).unwrap();
    fs::create_dir_all(custom.join("crashes")).unwrap();
    fs::write(custom.join("crashes/readme.txt"), "x").unwrap();
    symlink(
        custom.join("crashes/readme.txt"),
        custom.join("crashes/crash_10.log"),
    )
    .unwrap();
    symlink(
        custom.join("crashes/readme.txt"),
        custom.join("brain/c1/sym"),
    )
    .unwrap();
    symlink(
        custom.join("crashes/readme.txt"),
        custom.join("brain/c1/.system_generated/tasks/task-sym.log"),
    )
    .unwrap();
    fs::write(custom.join("daemon/hub_u.json"), r#"{"pid":777}"#).unwrap();

    // Sparse 5 MiB task log (warning) + multiline file
    let warn_log = custom.join("brain/c1/.system_generated/tasks/task-warn.log");
    {
        let f = fs::File::create(&warn_log).unwrap();
        f.set_len(5 * 1024 * 1024).unwrap();
    }
    let ml = td.path().join("multi.txt");
    fs::write(&ml, "short\nlonger_line_here\nx\n").unwrap();
    assert_eq!(sample_max_line_bytes(&ml, 1024), 16);
    assert_eq!(sample_max_line_bytes(&td.path().join("missing"), 1024), 0);

    // 4 KiB ok DB + 4 KiB DB with sparse 11 MiB WAL (ratio > 100, high_wal_count += 1)
    fs::write(custom.join("ok.db"), make_sqlite_bytes(4096, 1, 1, 0)).unwrap();
    fs::write(custom.join("tiny.db"), b"SQLite").unwrap(); // short header -> Ok(0) break
    let big_db = custom.join("bigwal.db");
    fs::write(&big_db, make_sqlite_bytes(4096, 2, 1, 0)).unwrap();
    let big_wal = custom.join("bigwal.db-wal");
    fs::write(&big_wal, make_wal_bytes(0x377f_0682, 4096, 1, 1, 2, 32)).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&big_wal)
        .unwrap()
        .set_len(11 * 1024 * 1024)
        .unwrap();

    // Version edge cases: empty plist, oversized manifest, ls without desktop, ext > 1.13.0
    let vd = td.path().join("vd");
    fs::create_dir_all(vd.join("ext1/google.antigravity-1.14.0")).unwrap();
    fs::create_dir_all(vd.join("ext2/google.antigravity-bad")).unwrap();
    let empty_plist = vd.join("Info.plist");
    fs::write(
        &empty_plist,
        "<key>CFBundleShortVersionString</key><string>  </string>",
    )
    .unwrap();
    let ls_only = vd.join("ls");
    fs::write(&ls_only, "x").unwrap();
    let vp1 = VersionSearchPaths {
        desktop_manifests: vec![empty_plist],
        ls_binaries: vec![ls_only],
        vscode_ext_dirs: vec![vd.join("ext1")],
        ..Default::default()
    };
    let mut sc = ScannerState::default();
    let rs = root.to_string_lossy().into_owned();
    let rep = scan_antigravity(
        &ScanOptions {
            roots: &[rs.clone(), rs],
            include_deep_sizes: true,
            quota_cache_path: None,
            processes: &[],
            version_paths: Some(&vp1),
            now_ms: now_ms(),
        },
        &mut sc,
        &|pid| pid == 777,
    );
    assert_eq!(rep.profiles.len(), 1); // deduped
    assert!(has_high_wal_churn(&rep));
    assert!(rep
        .sqlite_audit
        .items
        .iter()
        .any(|d| d.filename == "ok.db" && d.severity == "ok"));
    assert!(rep
        .sqlite_audit
        .items
        .iter()
        .any(|d| d.filename == "bigwal.db" && d.severity == "critical"));
    assert!(rep
        .task_logs
        .items
        .iter()
        .any(|l| l.filename == "task-warn.log" && l.severity == "warning"));
    assert!(rep
        .daemons
        .iter()
        .any(|d| d.pid == 777 && d.status == "unknown"));
    assert_eq!(rep.versions[0].status, "unknown");
    assert_eq!(rep.versions[1].status, "check_daemon");
    assert_eq!(rep.versions[2].version.as_deref(), Some("1.5.31"));
    assert_eq!(rep.versions[2].status, "patched");
    assert_eq!(rep.versions[3].status, "check_daemon");

    let big_pkg = vd.join("package.json");
    fs::File::create(&big_pkg)
        .unwrap()
        .set_len(300 * 1024)
        .unwrap();
    let bad_cli = vd.join("agy");
    fs::write(&bad_cli, "x").unwrap();
    fs::write(vd.join("VERSION"), "not-semver").unwrap();
    fs::write(
        vd.join("ext2/google.antigravity-bad/package.json"),
        r#"{"version":"nope"}"#,
    )
    .unwrap();
    let vp2 = VersionSearchPaths {
        desktop_manifests: vec![big_pkg],
        cli_binaries: vec![bad_cli],
        vscode_ext_dirs: vec![vd.join("ext2")],
        ..Default::default()
    };
    let q_big = td.path().join("qbig.json");
    fs::File::create(&q_big)
        .unwrap()
        .set_len(3 * 1024 * 1024)
        .unwrap();
    let r_big = scan_antigravity(
        &ScanOptions {
            roots: &[],
            include_deep_sizes: false,
            quota_cache_path: q_big.to_str(),
            processes: &[],
            version_paths: Some(&vp2),
            now_ms: now_ms(),
        },
        &mut sc,
        &|_| false,
    );
    assert!(!r_big.quota_watch.available && r_big.quota_watch.note.contains("2 MiB"));
    assert_eq!(r_big.versions[2].status, "unknown");
    assert_eq!(r_big.versions[3].status, "unknown");
    let q_bin = td.path().join("qbin.json");
    fs::write(&q_bin, [0xff, 0xfe]).unwrap();
    let r_bin = scan_antigravity(
        &ScanOptions {
            roots: &[],
            include_deep_sizes: false,
            quota_cache_path: q_bin.to_str(),
            processes: &[],
            version_paths: Some(&VersionSearchPaths::default()),
            now_ms: now_ms(),
        },
        &mut sc,
        &|_| false,
    );
    assert!(!r_bin.quota_watch.available && r_bin.quota_watch.note.contains("Could not read"));

    // probe_task_log inode replacement
    let pf = td.path().join("rot.log");
    let pf_new = td.path().join("rot.log.new");
    fs::write(&pf, "aaa").unwrap();
    let pf_c = pf.clone();
    let th = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        let _ = fs::write(&pf_new, "bbbb");
        let _ = fs::rename(&pf_new, &pf_c);
    });
    let pr = probe_task_log(&pf, 220, 20, None).unwrap();
    th.join().unwrap();
    assert!(pr.inode_changed);

    // symlinked .vscode and settings.json
    let ws2 = td.path().join("ws2");
    fs::create_dir_all(&ws2).unwrap();
    symlink(td.path(), ws2.join(".vscode")).unwrap();
    assert!(prepare_workspace_exclusions(&ws2, "vscode_settings").is_err());
    fs::remove_file(ws2.join(".vscode")).unwrap();
    fs::create_dir_all(ws2.join(".vscode")).unwrap();
    symlink(&ml, ws2.join(".vscode/settings.json")).unwrap();
    assert!(prepare_workspace_exclusions(&ws2, "vscode_settings").is_err());

    // Collector edge cases
    assert!(AllowListedCommandRunner
        .run("/bin/df", &["/nonexistent/agy_path"])
        .is_none());
    let pr2 = td.path().join("p2");
    let sr2 = td.path().join("s2");
    let er2 = td.path().join("e2");
    fs::create_dir_all(pr2.join("99")).unwrap();
    fs::write(pr2.join("99/stat"), "bad").unwrap();
    fs::create_dir_all(sr2.join("class/nvme/nvme0")).unwrap();
    fs::create_dir_all(&er2).unwrap();
    let mut m = HashMap::new();
    m.insert("/usr/sbin/smartctl".into(), r#"{"smart_status":{"passed":true},"nvme_smart_health_information_log":{"critical_warning":0}}"#.into());
    let lp = LinuxProbe::with_roots(
        pr2.clone(),
        sr2.clone(),
        er2.clone(),
        Box::new(MapRunner(m)),
        false,
    )
    .sample(1000);
    assert_eq!(lp.ssd.smart_status, "Verified");
    assert!(!lp.battery.present);
    assert_eq!(lp.memory.used_pct, 0.0);

    // Battery without voltage/energy + MacOsProbe with ioreg model & block size
    fs::create_dir_all(sr2.join("class/power_supply/BAT1")).unwrap();
    fs::write(sr2.join("class/power_supply/BAT1/type"), "Battery\n").unwrap();
    let lp_b = LinuxProbe::with_roots(pr2, sr2, er2, Box::new(MapRunner(HashMap::new())), false)
        .sample(1000);
    assert!(
        lp_b.battery.present
            && lp_b.battery.power_watts.is_none()
            && lp_b.battery.health_pct.is_none()
    );

    let mut mm = HashMap::new();
    mm.insert("/usr/sbin/ioreg -r -c IOBlockStorageDevice -d 1".into(), "\"NVMe SMART Capable\" = Yes\n\"Logical Block Size\" = 4096\n\"Product Name\" = \"APPLE SSD\"\n".into());
    let mp =
        MacOsProbe::new(Box::new(MapRunner(mm)), Box::new(StubDarwin { ok: true })).sample(1000);
    assert_eq!(mp.ssd.model_name, "APPLE SSD");
    assert_eq!(mp.ssd.block_size_bytes, 4096);

    // Collector history cap (>60), query mismatch, missing parent PID
    let sample = RawSample {
        processes: vec![RawProcess {
            pid: 50,
            ppid: 49,
            uid: 501,
            name: "solo".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut col =
        Collector::new(Box::new(SeqProbe(Mutex::new(vec![sample])))).with_identity(10, 9, 501);
    let settings = default_settings();
    let stale = HashSet::new();
    for i in 0..65 {
        let ctx = CollectContext {
            settings: &settings,
            agy_summary: AgySummary::default(),
            has_high_wal_churn: false,
            stale_pids: &stale,
            self_budget: SelfBudget::default(),
            alerts_summary: AlertsSummary::default(),
            write_warn_bps: 50.0 * 1048576.0,
            write_crit_bps: 200.0 * 1048576.0,
        };
        let _ = col.collect_at(1000 + i * 1000, &ctx);
    }
    assert_eq!(col.process_detail(50).unwrap().history.len(), 60);
    assert_eq!(
        col.query_processes(None, Some("nomatch"), "pid", "asc", 10, false)
            .returned_processes,
        0
    );
}

#[test]
fn v110_core_hardening_and_parity() {
    use agy_guard_core::collector::smartctl_exit_ok;
    use std::path::PathBuf;
    use std::process::Command;

    // R-H8: SettingsPatch.quota_cache_path distinguishes omitted vs JSON null vs string
    let p_omit: SettingsPatch = serde_json::from_str("{}").unwrap();
    assert_eq!(p_omit.quota_cache_path, None);
    let p_null: SettingsPatch = serde_json::from_str(r#"{"quota_cache_path":null}"#).unwrap();
    assert_eq!(p_null.quota_cache_path, Some(None));
    let p_set: SettingsPatch =
        serde_json::from_str(r#"{"quota_cache_path":"/tmp/q_test.json"}"#).unwrap();
    assert_eq!(
        p_set.quota_cache_path,
        Some(Some("/tmp/q_test.json".to_string()))
    );

    let base = default_settings();
    let s1 = apply_settings_patch(&base, &p_set).unwrap();
    assert!(s1.quota_cache_path.is_some());
    let s2 = apply_settings_patch(&s1, &p_omit).unwrap();
    assert_eq!(s2.quota_cache_path, s1.quota_cache_path);
    let s3 = apply_settings_patch(&s2, &p_null).unwrap();
    assert_eq!(s3.quota_cache_path, None);

    // R-M9 interval bounds: sample 1..=60, flush 10..=86400
    let ok_bounds = apply_settings_patch(
        &base,
        &SettingsPatch {
            sample_interval_sec: Some(60),
            flush_interval_sec: Some(86_400),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(ok_bounds.sample_interval_sec, 60);
    assert_eq!(ok_bounds.flush_interval_sec, 86_400);
    assert!(apply_settings_patch(
        &base,
        &SettingsPatch {
            sample_interval_sec: Some(61),
            ..Default::default()
        }
    )
    .is_err());
    assert!(apply_settings_patch(
        &base,
        &SettingsPatch {
            flush_interval_sec: Some(86_401),
            ..Default::default()
        }
    )
    .is_err());

    // R-H3: sensitive paths, empty root lists, "/", and symlink-to-/etc rejected
    let td = tempfile::tempdir().unwrap();
    let etc_link = td.path().join("etc_link");
    symlink("/etc", &etc_link).unwrap();
    assert!(is_sensitive_path(Path::new("/etc"), None));
    assert!(is_sensitive_path(Path::new("/etc/passwd"), None));
    assert!(is_sensitive_path(Path::new("/private/etc"), None));
    assert!(is_sensitive_path(Path::new("/private/etc/hosts"), None));

    for bad_root in [
        "/",
        "/tmp/..",
        "/etc",
        "/etc/ssl",
        "/private/etc",
        "/tmp/nonexistent/../../etc/hosts",
        "~/.ssh",
        etc_link.to_str().unwrap(),
    ] {
        assert!(
            apply_settings_patch(
                &base,
                &SettingsPatch {
                    gemini_roots: Some(vec![bad_root.to_string()]),
                    ..Default::default()
                }
            )
            .is_err(),
            "gemini_roots should reject {bad_root}"
        );
        assert!(
            apply_settings_patch(
                &base,
                &SettingsPatch {
                    workspace_roots: Some(vec![bad_root.to_string()]),
                    ..Default::default()
                }
            )
            .is_err(),
            "workspace_roots should reject {bad_root}"
        );
        assert!(
            apply_settings_patch(
                &base,
                &SettingsPatch {
                    quota_cache_path: Some(Some(bad_root.to_string())),
                    ..Default::default()
                }
            )
            .is_err(),
            "quota_cache_path should reject {bad_root}"
        );
    }
    assert!(apply_settings_patch(
        &base,
        &SettingsPatch {
            gemini_roots: Some(vec![]),
            ..Default::default()
        }
    )
    .is_err());
    assert!(apply_settings_patch(
        &base,
        &SettingsPatch {
            workspace_roots: Some(vec![]),
            ..Default::default()
        }
    )
    .is_err());

    // expand_tilde_with & default_data_dir_with
    let fake_home = Path::new("/home/alice");
    assert_eq!(expand_tilde_with("~", Some(fake_home)), "/home/alice");
    assert_eq!(
        expand_tilde_with(" ~/dev ", Some(fake_home)),
        "/home/alice/dev"
    );
    assert_eq!(expand_tilde_with("/opt/x", Some(fake_home)), "/opt/x");
    assert_eq!(
        default_data_dir_with(Some("~/xdg"), Some(fake_home), 1000, true),
        PathBuf::from("/home/alice/xdg/agy-guard")
    );
    assert_eq!(
        default_data_dir_with(None, Some(fake_home), 1000, true),
        PathBuf::from("/home/alice/Library/Application Support/agy-guard")
    );
    assert_eq!(
        default_data_dir_with(None, Some(fake_home), 1000, false),
        PathBuf::from("/home/alice/.local/share/agy-guard")
    );
    let fallback = default_data_dir_with(None, None, 501, false);
    assert_eq!(fallback, std::env::temp_dir().join("agy-guard-501"));
    assert_ne!(fallback, std::env::temp_dir().join("agy-guard"));

    // R-M10 helper & scanner LOW
    assert!(has_audit_newline("a\nb"));
    assert!(has_audit_newline("a\rb"));
    assert!(!has_audit_newline("clean"));
    assert!(RECOMMENDED_IGNORE_PATTERNS.contains(&"vendor/"));
    assert_eq!(pattern_to_vscode_glob("vendor/"), "**/vendor/**");
    assert_eq!(pattern_to_vscode_glob("*.log"), "**/*.log");

    // R-H3: read_quota_watch rejects symlink, directory, FIFO, sensitive path, and >2 MiB
    let q_ok = td.path().join("q_ok.json");
    fs::write(&q_ok, r#"{"buckets":[{"name":"b","remaining_pct":50.0}]}"#).unwrap();
    let q_sym = td.path().join("q_sym.json");
    symlink(&q_ok, &q_sym).unwrap();
    let q_dir = td.path().join("q_dir");
    fs::create_dir_all(&q_dir).unwrap();
    let q_big = td.path().join("q_big.json");
    fs::File::create(&q_big)
        .unwrap()
        .set_len(2 * 1024 * 1024 + 1)
        .unwrap();
    let q_fifo = td.path().join("q_fifo.json");
    let mkfifo_ok = ["/usr/bin/mkfifo", "/bin/mkfifo"].iter().any(|bin| {
        Path::new(bin).is_file()
            && Command::new(bin)
                .arg(&q_fifo)
                .status()
                .is_ok_and(|s| s.success())
    });

    let run_q = |p: &Path| {
        let mut sc = ScannerState::default();
        let s = p.to_string_lossy().into_owned();
        scan_antigravity(
            &ScanOptions {
                roots: &[],
                include_deep_sizes: false,
                quota_cache_path: Some(&s),
                processes: &[],
                version_paths: None,
                now_ms: now_ms(),
            },
            &mut sc,
            &|_| false,
        )
        .quota_watch
    };
    assert!(run_q(&q_ok).available);
    assert!(!run_q(&q_sym).available);
    assert!(!run_q(&q_dir).available);
    assert!(!run_q(&q_big).available);
    assert!(!run_q(Path::new("/etc/hosts")).available);
    if mkfifo_ok {
        assert!(!run_q(&q_fifo).available);
    }

    // R-H7: LinuxProbe respects smartctl exit-code bitmask
    struct StatusRunner(i32, String);
    impl CommandRunner for StatusRunner {
        fn run(&self, _bin: &str, _args: &[&str]) -> Option<String> {
            None
        }
        fn run_with_status(&self, bin: &str, _args: &[&str]) -> Option<(i32, String)> {
            if bin.ends_with("/smartctl") {
                Some((self.0, self.1.clone()))
            } else {
                None
            }
        }
    }
    let proc_r = td.path().join("proc");
    let sys_r = td.path().join("sys");
    let etc_r = td.path().join("etc");
    fs::create_dir_all(&proc_r).unwrap();
    fs::create_dir_all(sys_r.join("class/nvme/nvme0")).unwrap();
    fs::create_dir_all(sys_r.join("block/nvme0n1/queue")).unwrap();
    fs::create_dir_all(&etc_r).unwrap();
    fs::write(sys_r.join("class/nvme/nvme0/model"), "TestNVMe\n").unwrap();
    fs::write(sys_r.join("block/nvme0n1/size"), "1000000\n").unwrap();
    let smart_json = r#"{"smart_status":{"passed":false},"nvme_smart_health_information_log":{"critical_warning":4,"temperature":42,"available_spare":90,"available_spare_threshold":10,"percentage_used":15,"data_units_read":10,"data_units_written":20}}"#.to_string();

    assert!(smartctl_exit_ok(8) && smartctl_exit_ok(64) && !smartctl_exit_ok(2));
    let s_fail_drive = LinuxProbe::with_roots(
        proc_r.clone(),
        sys_r.clone(),
        etc_r.clone(),
        Box::new(StatusRunner(8, smart_json.clone())),
        false,
    )
    .sample(1000);
    assert!(s_fail_drive.ssd.available);
    assert_eq!(s_fail_drive.ssd.smart_status, "Failing");
    assert_eq!(s_fail_drive.ssd.smart.percentage_used, Some(15));

    let s_open_err = LinuxProbe::with_roots(
        proc_r,
        sys_r,
        etc_r,
        Box::new(StatusRunner(2, smart_json)),
        false,
    )
    .sample(1000);
    assert!(!s_open_err.ssd.available);

    // Exporter: finite negative numbers exempt from CSV formula quoting; case-insensitive format
    assert_eq!(csv_cell("-12.5"), "-12.5");
    assert_eq!(csv_cell("-42"), "-42");
    assert_eq!(csv_cell("-1+1"), "'-1+1");
    assert_eq!(csv_cell("-inf"), "'-inf");
    assert_eq!(csv_cell("-NaN"), "'-NaN");
    assert_eq!(csv_cell("+5"), "'+5");
    let snap = Snapshot::default();
    assert_eq!(
        build_export("JSON", true, &snap, None, &[], None, None)
            .unwrap()
            .content_type,
        "application/json; charset=utf-8"
    );
    assert_eq!(
        build_export(" Csv ", true, &snap, None, &[], None, None)
            .unwrap()
            .content_type,
        "text/csv; charset=utf-8"
    );
    assert_eq!(
        build_export("Markdown", true, &snap, None, &[], None, None)
            .unwrap()
            .content_type,
        "text/markdown; charset=utf-8"
    );

    // Parsers: omit volume_free_pct header when empty; saturating CPU tick sums
    let om_empty = format_openmetrics(&snap);
    assert!(!om_empty.contains("agy_guard_volume_free_pct"));
    let mut snap_vol = Snapshot::default();
    snap_vol.volumes.push(VolumeInfo {
        mount_point: "/".into(),
        free_pct: 50.0,
        ..Default::default()
    });
    assert!(format_openmetrics(&snap_vol).contains("# TYPE agy_guard_volume_free_pct gauge"));

    let max_ticks = [CpuTicks {
        user: u64::MAX,
        system: u64::MAX,
        idle: u64::MAX,
        nice: u64::MAX,
    }];
    let cpu = compute_cpu_info(None, &max_ticks, 1, 0, &[], (0.0, 0.0, 0.0));
    assert!(cpu.total_pct.is_finite());
}
