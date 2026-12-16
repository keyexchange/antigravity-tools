"""Tests for agy_guard.__init__, __main__, config, and parsers."""

from __future__ import annotations

import getpass
import importlib
import json
import os
import subprocess
from pathlib import Path

import pytest

import agy_guard
from agy_guard import config, parsers
from agy_guard.config import GIB, MIB, ConfigError
from tests.conftest import make_nvme_log, make_sqlite_header, make_wal_header


def test_package_metadata_and_main_import() -> None:
    expected_version = (Path(__file__).resolve().parents[2] / "VERSION").read_text(encoding="utf-8").strip()
    assert agy_guard.__version__ == expected_version
    assert config.VERSION == expected_version
    assert agy_guard.EDITION == "python"
    assert agy_guard.SCHEMA_VERSION == "1.0.0"
    assert agy_guard.DB_SCHEMA_VERSION == 1
    mod = importlib.import_module("agy_guard.__main__")
    assert callable(mod.main)


def test_config_defaults_and_loaders(tmp_path: Path) -> None:
    assert len(config.DEFAULT_POLICIES) == 14
    assert len({p["rule_id"] for p in config.DEFAULT_POLICIES}) == 14
    assert len(config.PROTECTED_PROCESS_NAMES) == 15
    assert config.utc_day_str(0) == "1970-01-01"
    assert config.now_ms() > 1_700_000_000_000
    assert config.canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
    for bad_num in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            config.canonical_json({"x": bad_num})
    assert config.MAX_QUARANTINE_FILE_BYTES == 512 * MIB
    assert config.sanitize_single_line("a\rb\nc") == "a b c"

    assert config.default_data_dir("darwin", {}, tmp_path) == tmp_path / "Library/Application Support/agy-guard"
    assert config.default_data_dir("linux", {}, tmp_path) == tmp_path / ".local/share/agy-guard"
    assert config.default_data_dir("darwin", {"XDG_DATA_HOME": str(tmp_path / "xdg")}, tmp_path) == tmp_path / "xdg/agy-guard"
    assert config.default_db_path().endswith("agy-guard.db")
    assert config.default_quarantine_dir().endswith("quarantine")
    assert config.default_gemini_roots(tmp_path) == [str(tmp_path / ".gemini")]
    assert config.default_workspace_roots(tmp_path) == [str(tmp_path)]
    assert config.default_web_dir().name == "static"

    adv = config.load_advisories()
    assert len(adv["advisories"]) == 4
    assert len(adv["nominal_tbw_presets"]) == 6
    assert "CREATE TABLE IF NOT EXISTS rollups_1m" in config.load_schema_sql()

    s = config.default_settings(gemini_roots=["/a"], workspace_roots=["/b"], quarantine_dir="/q")
    assert s["rated_tbw"] == 300
    assert s["guard_mode"] == "observe"
    assert s["meeting_guard"] is False
    assert s["quarantine_dir"] == "/q"
    assert s["daily_write_budget_bytes"] == 5 * MIB


def test_validate_settings_patch(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    ok_dir = home / "proj"
    ok_dir.mkdir()
    qfile = home / "quota.json"
    qfile.write_text("{}", encoding="utf-8")

    patched = config.validate_settings_patch(
        {
            "rated_tbw": 600,
            "sample_interval_sec": 5,
            "flush_interval_sec": 60,
            "daily_write_budget_bytes": 10 * MIB,
            "guard_mode": "dry_run",
            "meeting_guard": True,
            "gemini_roots": [str(ok_dir)],
            "workspace_roots": [str(ok_dir)],
            "quota_cache_path": str(qfile),
            "protected_names": ["MyApp", "myapp"],
            "retention_1m_days": 14,
            "retention_1h_days": 180,
            "retention_1d_days": 1000,
        },
        home_dir=str(home),
    )
    assert patched["rated_tbw"] == 600
    assert patched["protected_names"] == ["myapp"]
    assert config.validate_settings_patch({"quota_cache_path": ""})["quota_cache_path"] is None
    assert config.validate_settings_patch({"quota_cache_path": None})["quota_cache_path"] is None
    assert config.validate_settings_patch({"protected_names": []})["protected_names"] == []

    bad_patches = [
        {"unknown_key": 1},
        {"rated_tbw": True},
        {"rated_tbw": 5},
        {"rated_tbw": float("nan")},
        {"rated_tbw": float("inf")},
        {"guard_mode": "aggressive"},
        {"meeting_guard": "yes"},
        {"gemini_roots": "not-a-list"},
        {"gemini_roots": []},
        {"gemini_roots": [f"/p{i}" for i in range(40)]},
        {"gemini_roots": ["bad\x00path"]},
        {"gemini_roots": ["/"]},
        {"gemini_roots": ["/etc"]},
        {"gemini_roots": [str(home / ".ssh")]},
        {"workspace_roots": ["/"]},
        {"workspace_roots": ["/private/etc"]},
        {"workspace_roots": [str(home / ".ssh" / "keys")]},
        {"quota_cache_path": str(home / ".ssh" / "id_rsa")},
        {"quota_cache_path": 123},
        {"quota_cache_path": "a\x00b"},
    ]
    for bp in bad_patches:
        with pytest.raises(ValueError):
            config.validate_settings_patch(bp, home_dir=str(home))


def test_path_boundaries_and_sensitive(tmp_path: Path) -> None:
    root = tmp_path / "sandbox"
    sibling = tmp_path / "sandbox-evil"
    root.mkdir()
    sibling.mkdir()
    inside = root / "file.log"
    inside.write_text("ok", encoding="utf-8")
    outside = sibling / "file.log"
    outside.write_text("no", encoding="utf-8")
    link = root / "escape.log"
    link.symlink_to(outside)

    assert config.resolve_within_roots(str(inside), [str(root)]) == os.path.realpath(inside)
    assert config.resolve_within_roots(str(root), [str(root)], allow_root=False) is None
    assert config.resolve_within_roots(str(root), [str(root)], allow_root=True) == os.path.realpath(root)
    assert config.resolve_within_roots(str(outside), [str(root)]) is None
    assert config.resolve_within_roots(str(link), [str(root)]) is None
    assert config.resolve_within_roots("", [str(root)]) is None
    assert config.resolve_within_roots("a\x00b", [str(root)]) is None
    assert config.resolve_within_roots(str(inside), ["", "x\x00y"]) is None
    assert config.resolve_within_roots("/", ["/"], allow_root=False) is None
    assert config.resolve_within_roots("/", ["/"], allow_root=True) == "/"
    assert config.resolve_within_roots(str(inside), ["/"], allow_root=False) == os.path.realpath(inside)
    assert config.is_sensitive_path(str(tmp_path / ".aws" / "credentials"), home_dir=str(tmp_path))
    assert not config.is_sensitive_path(str(tmp_path / ".aws-notes"), home_dir=str(tmp_path))
    assert config.is_sensitive_path("/etc", home_dir=str(tmp_path))
    assert config.is_sensitive_path("/etc/passwd", home_dir=str(tmp_path))
    assert config.is_sensitive_path("/private/etc", home_dir=str(tmp_path))
    assert config.is_sensitive_path("/private/etc/hosts", home_dir=str(tmp_path))
    precomp = config.resolved_sensitive_paths(str(tmp_path))
    assert len(precomp) == len(set(precomp))
    assert config.is_sensitive_path(str(tmp_path / ".ssh" / "id_ed25519"), sensitive_paths=precomp)
    assert config.is_safe_device_name("nvme0n1")
    assert not config.is_safe_device_name("../nvme0")


def test_run_allowed_command(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError):
        config.run_allowed_command([])
    with pytest.raises(ValueError):
        config.run_allowed_command(["/bin/sh", "-c", "echo hi"])
    with pytest.raises(ValueError):
        config.run_allowed_command(["/bin/df", "bad\x00arg"])

    out = config.run_allowed_command(["/bin/df", "-kP"])
    assert out is not None and "Filesystem" in out

    class _Fail:
        returncode = 1
        stdout = "nope"

    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: _Fail())
    assert config.run_allowed_command(["/bin/df"]) is None

    def _boom(*a, **kw):
        raise subprocess.TimeoutExpired(cmd="df", timeout=1)

    monkeypatch.setattr(subprocess, "run", _boom)
    assert config.run_allowed_command(["/bin/df"]) is None

    # smartctl bitmask exit codes: bits 0-1 fail, bits 2-7 (e.g. 8, 64) still return stdout
    for rc, expected in ((0, '{"ok":1}'), (8, '{"ok":1}'), (64, '{"ok":1}'), (72, '{"ok":1}'), (1, None), (2, None), (3, None)):
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *a, _rc=rc, **kw: type("_R", (), {"returncode": _rc, "stdout": '{"ok":1}'})(),
        )
        assert (
            config.run_allowed_command(
                ["/usr/sbin/smartctl", "-j", "-a", "/dev/disk0"],
                ok_returncode=config.smartctl_ok_returncode,
            )
            == expected
        )

    # safe_getuser fallback when passwd entry is absent
    assert config.safe_getuser()
    monkeypatch.setattr(getpass, "getuser", lambda: (_ for _ in ()).throw(KeyError("no uid")))
    assert config.safe_getuser() == str(os.geteuid())
    monkeypatch.setattr(getpass, "getuser", lambda: (_ for _ in ()).throw(OSError("no passwd")))
    assert config.safe_getuser() == str(os.geteuid())


def test_bind_and_tokens(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert config.is_loopback_host("127.0.0.1")
    assert config.is_loopback_host("localhost")
    assert config.is_loopback_host("[::1]")
    assert not config.is_loopback_host("0.0.0.0")
    assert not config.is_loopback_host("example.com")

    config.validate_bind_config("127.0.0.1")
    config.validate_bind_config("0.0.0.0", allow_remote=True, tls_cert="c", tls_key="k")
    config.validate_bind_config("0.0.0.0", allow_remote=True, allow_insecure_remote=True)
    with pytest.raises(ConfigError):
        config.validate_bind_config("127.0.0.1", tls_cert="c")
    with pytest.raises(ConfigError):
        config.validate_bind_config("0.0.0.0")
    with pytest.raises(ConfigError):
        config.validate_bind_config("0.0.0.0", allow_remote=True)

    tok, src, warns = config.resolve_admin_token(env={"AGY_GUARD_TOKEN": "  abc  "})
    assert (tok, src, warns) == ("abc", "env", [])

    tf = tmp_path / "tok"
    tf.write_text("file-secret\n", encoding="utf-8")
    os.chmod(tf, 0o644)
    tok, src, warns = config.resolve_admin_token(token_file=str(tf), env={})
    assert tok == "file-secret" and src == "file" and len(warns) == 1

    os.chmod(tf, 0o600)
    tok, src, warns = config.resolve_admin_token(token_file=str(tf), env={})
    assert warns == []

    with pytest.raises(ConfigError):
        config.resolve_admin_token(token_file=str(tmp_path / "missing"), env={})
    with pytest.raises(ConfigError):
        config.resolve_admin_token(token_file=str(tmp_path), env={})
    empty_tf = tmp_path / "empty"
    empty_tf.write_text("   \n", encoding="utf-8")
    with pytest.raises(ConfigError):
        config.resolve_admin_token(token_file=str(empty_tf), env={})

    orig_read = Path.read_text

    def _fail_read(self: Path, *a, **kw):
        if self == tf:
            raise OSError("denied")
        return orig_read(self, *a, **kw)

    monkeypatch.setattr(Path, "read_text", _fail_read)
    with pytest.raises(ConfigError):
        config.resolve_admin_token(token_file=str(tf), env={})
    monkeypatch.undo()

    with pytest.raises(ConfigError):
        config.resolve_admin_token(require_token=True, env={})
    with pytest.raises(ConfigError):
        config.resolve_admin_token(env={"AGY_GUARD_ENV": "production"})

    etok, esrc, ewarns = config.resolve_admin_token(env={})
    assert esrc == "ephemeral" and len(etok) >= 40 and "instance-isolated" in ewarns[0]

    assert config.resolve_viewer_token(env={"AGY_GUARD_VIEWER_TOKEN": "v1"}) == ("v1", [])
    assert config.resolve_viewer_token(viewer_token_file=str(tf), env={}) == ("file-secret", [])
    assert config.resolve_viewer_token(env={}) == (None, [])


def test_mask_serial_redact_cmdline_and_semver() -> None:
    assert config.mask_serial(None) == "****"
    assert config.mask_serial("1234") == "****"
    assert config.mask_serial("  ABCDEF9876 ") == "****9876"

    assert config.redact_cmdline("") == ""
    cmd = (
        "API_KEY=xyz app --token=s1 --api-key s2 --password s3 --author Alice "
        "--no-auth --port 80 --secret --next --csrfToken=s4 Bearer tok99 --cookie"
    )
    red = config.redact_cmdline(cmd)
    for secret in ("xyz", "s1", "s2", "s3", "s4", "tok99"):
        assert secret not in red
    assert "--author Alice" in red
    assert "--no-auth --port 80" in red
    assert "--secret --next" in red
    assert red.endswith("--cookie")

    # Quoted secret values (closed and unclosed) and URL userinfo/query secrets
    qcmd = (
        'tool --password="my secret tail" --api-key \'two words\' '
        'DB_SECRET="a \\"b\\" c" --url=https://alice:pw99@example.test:8443/v1?token=tok1&page=2&api_key=k2#frag '
        'https://u:p@h?token=x&ok=1 --flag=keep --secret="unclosed tail'
    )
    qred = config.redact_cmdline(qcmd)
    for leaked in ("my secret", "tail", "two words", "pw99", "alice:", "tok1", "k2", "u:p", "token=x", "unclosed"):
        assert leaked not in qred
    assert "--password=[REDACTED]" in qred
    assert "--api-key [REDACTED]" in qred
    assert "DB_SECRET=[REDACTED]" in qred
    assert "--url=https://[REDACTED]@example.test:8443/v1?token=[REDACTED]&page=2&api_key=[REDACTED]#frag" in qred
    assert "https://[REDACTED]@h?token=[REDACTED]&ok=1" in qred
    assert "--flag=keep" in qred

    assert config.parse_semver(None) is None
    assert config.parse_semver("bad") is None
    assert config.compare_semver("v2.40.0", "2.40.1") == -1
    assert config.compare_semver("2.40.1-rc.1", "2.40.1") == -1
    assert config.compare_semver("2.40.1+build1", "2.40.1") == 0
    assert config.compare_semver("2.41.0", "2.40.1") == 1
    assert config.compare_semver("nope", "2.40.1") is None


def test_nvme_smart_and_cli_parsers() -> None:
    with pytest.raises(ValueError):
        parsers.parse_nvme_smart_log(b"\x00" * 100)
    raw = make_nvme_log(critical_warning=0b11111, temp_k=315, dur=10, duw=20, pct_used=7)
    sm = parsers.parse_nvme_smart_log(raw)
    assert len(sm["warning_flags"]) == 5
    assert sm["temperature_c"] == 41.85
    assert sm["bytes_read_total"] == 5_120_000
    assert sm["bytes_written_total"] == 10_240_000
    assert sm["percentage_used"] == 7
    assert parsers.parse_nvme_smart_log(make_nvme_log(temp_k=0))["temperature_c"] is None

    assert parsers.parse_smartctl_json("not-json") is None
    assert parsers.parse_smartctl_json("[]") is None
    assert parsers.parse_smartctl_json("{}") is None
    sc = parsers.parse_smartctl_json(
        json.dumps(
            {
                "model_name": "NVMe X",
                "firmware_version": "FW1",
                "serial_number": "SN0000ABCD",
                "user_capacity": {"bytes": 1_000_000},
                "logical_block_size": 4096,
                "smart_status": {"passed": False},
                "temperature": {"current": 44},
                "nvme_smart_health_information_log": {
                    "critical_warning": 2,
                    "available_spare": "95",
                    "available_spare_threshold": 10.0,
                    "percentage_used": True,
                    "data_units_read": 5,
                    "data_units_written": "bad",
                },
            }
        )
    )
    assert sc is not None
    assert sc["serial_masked"] == "****ABCD"
    assert sc["smart_status"] == "Failing"
    assert sc["smart"]["temperature_c"] == 44.0
    assert sc["smart"]["available_spare_pct"] == 95
    assert sc["smart"]["spare_threshold_pct"] == 10
    assert sc["smart"]["percentage_used"] is None
    assert sc["smart"]["bytes_written_total"] is None
    assert sc["smart"]["warning_flags"] == ["temperature_threshold"]

    assert parsers.parse_nvme_cli_json("{bad") is None
    assert parsers.parse_nvme_cli_json("{}") is None
    nc = parsers.parse_nvme_cli_json(
        json.dumps({"critical_warning": 0, "temperature": 300, "avail_spare": 100, "spare_thresh": 10, "percent_used": 3, "data_units_read": 2, "data_units_written": 4})
    )
    assert nc is not None and nc["temperature_c"] == 26.85 and nc["bytes_written_total"] == 2_048_000


def test_macos_parsers() -> None:
    ioreg_nvme = '''
      "Model Number" = "APPLE SSD TEST"
      "Firmware Revision" = "1.2.3"
      "Serial Number" = "XYZ99998888"
      "Controller Characteristics" = {"default-bits-per-cell"=3,"vendor-name"="Vendor  ","page-size"=16384,"chip-id"="S5","Encryption Type"="AES-XTS","capacity"=512000000000}
    '''
    nv = parsers.parse_ioreg_nvme(ioreg_nvme)
    assert nv["serial_masked"] == "****8888"
    assert nv["nand_info"]["cell_type"] == "TLC"
    assert nv["nand_info"]["vendor"] == "Vendor"
    assert parsers.parse_ioreg_nvme("")["nand_info"]["cell_type"] is None

    blk = parsers.parse_ioreg_block_stats(
        '"Statistics" = {"Bytes (Read)"=10,"Bytes (Write)"=20,"Operations (Read)"=1,"Operations (Write)"=2,"Errors (Read)"=0,"Errors (Write)"=0}\n'
        '"Statistics" = {"Bytes (Read)"=1000,"Bytes (Write)"=2000,"Operations (Read)"=10,"Operations (Write)"=20,"Errors (Read)"=1,"Errors (Write)"=2}\n'
    )
    assert blk["boot_write_bytes"] == 2000 and blk["write_errors"] == 2

    du = parsers.parse_diskutil_info(
        "Device Identifier: disk0\nDevice / Media Name: SSD\nSMART Status: Verified\n"
        "Disk Size: 500 GB (500277792768 Bytes)\nDevice Block Size: 4096 Bytes\n"
    )
    assert du["capacity_bytes"] == 500277792768 and du["block_size_bytes"] == 4096
    assert parsers.parse_spnvme_trim("TRIM Support: Yes") is True
    assert parsers.parse_spnvme_trim("TRIM Support: No") is False
    assert parsers.parse_spnvme_trim("none") is None

    assert parsers.parse_ioreg_battery("empty")["present"] is False
    assert parsers.parse_ioreg_battery('AppleSmartBattery\n  "BatteryInstalled" = No\n')["present"] is False
    neg_amp = (1 << 64) - 1500
    batt = parsers.parse_ioreg_battery(
        f'+-o AppleSmartBattery\n'
        f'  "BatteryInstalled" = Yes\n'
        f'  "CurrentCapacity" = 50\n'
        f'  "MaxCapacity" = 100\n'
        f'  "IsCharging" = No\n'
        f'  "ExternalConnected" = No\n'
        f'  "CycleCount" = 42\n'
        f'  "Voltage" = 12000\n'
        f'  "Amperage" = {neg_amp}\n'
        f'  "VirtualTemperature" = 3050\n'
        f'  "TimeRemaining" = 65535\n'
        f'  "BatteryData" = {{"DesignCapacity"=6000,"NominalChargeCapacity"=5400}}\n'
        f'  "ChargerData" = {{"IsCharging"=1}}\n'
    )
    assert batt["present"] is True
    assert batt["amperage_ma"] == -1500
    assert batt["power_watts"] == -18.0
    assert batt["temperature_c"] == 30.5
    assert batt["health_pct"] == 90.0
    assert batt["time_remaining_min"] is None
    assert batt["is_charging"] is False

    assert parsers.parse_ioreg_cpu_clusters('"cluster-type" = <"E">\n"cluster-type" = <"P">') == ["E", "P"]
    assert parsers.parse_sysctl_output("a: 1\nno_colon\nb: 2") == {"a": "1", "b": "2"}
    assert parsers.parse_boottime("{ sec = 10, usec = 500000 }") == 10500
    assert parsers.parse_boottime("bad") is None
    sw = parsers.parse_swapusage("total = 2.00G  used = 512.00M  free = 1536.00M  (encrypted)")
    assert sw["total_bytes"] == 2 * GIB and sw["used_bytes"] == 512 * MIB and sw["encrypted"] is True
    assert parsers.parse_swapusage("")["encrypted"] is None

    vm = parsers.parse_vm_stat(
        'Mach Virtual Memory Statistics: (page size of 16384 bytes)\n'
        'Pages free: 100.\nPages active: 200.\nPages inactive: 50.\nPages speculative: 10.\n'
        'Pages wired down: 100.\nPages purgeable: 20.\nAnonymous pages: 220.\n'
        'Pages stored in compressor: 200.\nPages occupied by compressor: 100.\n'
        'Swapins: 2.\nSwapouts: 3.\nPageins: 4.\nPageouts: 5.\n'
    )
    mem = parsers.build_macos_memory(vm, 1000 * 16384, sw, 2, 45.0, [{"name": "swapfile0", "size_bytes": 10}])
    assert mem["pressure_label"] == "warning"
    assert mem["compressor_ratio"] == 2.0
    assert mem["used_bytes"] == (200 + 100 + 100) * 16384
    assert parsers.pressure_label_for_level(4) == "critical"
    assert parsers.pressure_label_for_level(1) == "normal"
    assert parsers.pressure_label_for_level(9) == "critical"
    assert parsers.pressure_label_for_level(0) == "unknown"
    assert parsers.parse_memory_pressure("System-wide memory free percentage: 46%") == 46.0
    assert parsers.parse_memory_pressure("none") is None

    assert parsers.parse_pmset_therm("CPU_Speed_Limit = 40")[0] == "critical"
    assert parsers.parse_pmset_therm("CPU_Speed_Limit = 70")[0] == "serious"
    assert parsers.parse_pmset_therm("CPU_Speed_Limit = 90")[0] == "fair"
    assert parsers.parse_pmset_therm("CPU_Speed_Limit = 100")[0] == "nominal"
    assert parsers.parse_pmset_therm("Thermal warning level: 1")[0] == "serious"
    assert parsers.parse_pmset_therm("Note: No thermal warning level has been recorded") == ("nominal", None)

    net = parsers.parse_netstat_ibn(
        "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\n"
        "lo0 16384 <Link#1> 1 0 999 1 0 999 0\n"
        "short <Link#2> 1\n"
        "en0 1500 <Link#3> aa:bb 10 1 500 20 2 700 0\n"
        "en0 1500 <Link#3> aa:bb 10 1 500 20 2 700 0\n"
        "gif0* 1280 <Link#4> 0 0 100 0 0 200 0\n"
    )
    assert net == {"rx_total_bytes": 600, "tx_total_bytes": 900, "rx_errors": 1, "tx_errors": 2}

    fs = parsers.parse_mount_fstypes("/dev/disk3s5 on /System/Volumes/Data (apfs, local)\n")
    assert fs["/System/Volumes/Data"] == "apfs"
    df_txt = (
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
        "badline\n"
        "devfs 100 100 0 100% /dev\n"
        "/dev/disk7s1 1000 900 100 90% /private/var/run/com.apple.security.cryptexd/mnt/x\n"
        "/dev/disk3s1 1000 200 50 80% /\n"
        "/dev/disk3s5 1000 850 150 85% /System/Volumes/Data\n"
    )
    vols = parsers.parse_df_kp(df_txt, fs, "macOS")
    assert len(vols) == 2
    assert [v["mount_point"] for v in vols if v["is_primary_data"]] == ["/System/Volumes/Data"]
    assert vols[0]["waf_risk"] == "critical"
    assert vols[1]["waf_risk"] == "high"
    vols_root = parsers.parse_df_kp(
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk1 1000 750 250 75% /\n"
    )
    assert vols_root[0]["is_primary_data"] is True and vols_root[0]["waf_risk"] == "moderate"
    assert parsers.waf_risk_for_free_pct(None) == "low"
    assert parsers.waf_risk_for_free_pct(50.0) == "low"

    assert parsers.parse_etime("") == 0
    assert parsers.parse_etime("02-01:02:03") == 2 * 86400 + 3600 + 120 + 3
    assert parsers.parse_etime("05:10") == 310
    assert parsers.parse_etime("42") == 42
    assert parsers.parse_etime("xx:yy") == 0

    ps_comm = (
        "\n"
        "too short\n"
        "bad 0 0 u 0 0 0 0 00:01 S /bin/x\n"
        "10 1 501 alice 2.5 1.0 1024 2048 01:00 S /Applications/My App.app/Contents/MacOS/My App\n"
    )
    ps_args = "\n10 /Applications/My App.app/Contents/MacOS/My App --token=secret123\n"
    procs = parsers.parse_ps_output(ps_comm, ps_args)
    assert len(procs) == 1
    assert procs[0]["name"] == "My App"
    assert "secret123" not in procs[0]["cmdline_redacted"]


def test_linux_and_sqlite_parsers() -> None:
    stat_txt = "cpu 1 2 3 4\ncpu0 10 2 5 80 3 1 1 0\ncpu1 bad 2 3 4\ncpux 1 2 3 4\n"
    assert parsers.parse_proc_stat(stat_txt) == [(10, 7, 83, 2)]

    mi = parsers.parse_proc_meminfo("MemTotal: 1000 kB\nMemFree: 200 kB\nMemAvailable: 100 kB\nSwapTotal: 500 kB\nSwapFree: 100 kB\nZswap: 10 kB\nZswapped: 20 kB\nEmpty:\nBad: abc\nNoColon\nHuge: 5\n")
    assert mi["MemTotal"] == 1000 * 1024 and mi["Huge"] == 5
    vms = parsers.parse_proc_vmstat("pswpin 2\npswpout 3\npgpgin 4\npgpgout 5\nbad x\n")
    sws = parsers.parse_proc_swaps("Filename Type Size Used Prio\nshort\n/swapfile file 1024 0 -2\n")
    assert sws == [{"name": "swapfile", "size_bytes": 1024 * 1024}]
    assert parsers.parse_proc_pressure_some("some avg10=12.50 avg60=1.0\n") == 12.5
    assert parsers.parse_proc_pressure_some("full avg10=1.0\n") is None

    lm_psi = parsers.build_linux_memory(mi, vms, sws, psi_avg10=30.0)
    assert lm_psi["pressure_level"] == 4 and lm_psi["compressor_ratio"] == 2.0
    lm_no_psi = parsers.build_linux_memory(mi, vms, sws, psi_avg10=None)
    assert lm_no_psi["pressure_level"] == 2

    dev, ds = parsers.parse_proc_diskstats(
        "short\n"
        "259 0 nvme0n1p1 1 0 100 0 1 0 100 0 0 0 0\n"
        "259 1 sda bad 0 10 0 1 0 10 0 0 0 0\n"
        "259 2 nvme0n1 10 0 20 0 30 0 40 0 0 0 0\n"
    )
    assert dev == "nvme0n1" and ds["boot_read_bytes"] == 10240 and ds["boot_write_bytes"] == 20480

    nd = parsers.parse_proc_net_dev(
        "hdr\nlo: 9 0 0 0 0 0 0 0 9 0 0 0\neth0: 100 1 2 0 0 0 0 0 200 1 3 0\nbad: 1 2\n"
    )
    assert nd == {"rx_total_bytes": 100, "tx_total_bytes": 200, "rx_errors": 2, "tx_errors": 3}

    assert parsers.parse_proc_loadavg("1.5 2.5 3.5 1/100") == (1.5, 2.5, 3.5)
    assert parsers.parse_proc_loadavg("1.5") == (0.0, 0.0, 0.0)
    assert parsers.parse_proc_loadavg("a b c") == (0.0, 0.0, 0.0)
    assert parsers.parse_proc_uptime("123.4 99.0") == 123.4
    assert parsers.parse_proc_uptime("") == 0.0
    assert parsers.parse_proc_uptime("bad") == 0.0
    assert parsers.parse_proc_file_nr("50 0 1000") == (50, 1000)
    assert parsers.parse_proc_file_nr("50") == (0, 0)

    mnts = parsers.parse_proc_mounts(
        "short\nproc /proc proc rw\n/dev/nvme0n1p1 / ext4 rw\n/dev/nvme0n1p1 / ext4 rw\n/dev/sda1 /mnt/my\\040disk xfs rw\n"
    )
    assert mnts == [("/dev/nvme0n1p1", "/", "ext4"), ("/dev/sda1", "/mnt/my disk", "xfs")]

    assert parsers.parse_proc_pid_stat("no parens") is None
    assert parsers.parse_proc_pid_stat("xx (a) S 1") is None
    assert parsers.parse_proc_pid_stat("10 (a) S 1") is None
    fields = ["S", "1"] + ["0"] * 20
    fields[9] = "7"
    fields[11] = "10"
    fields[12] = "20"
    fields[19] = "300"
    fields[20] = "4096"
    fields[21] = "5"
    ps = parsers.parse_proc_pid_stat("42 (my (app)) " + " ".join(fields))
    assert ps is not None and ps["name"] == "my (app)" and ps["starttime_ticks"] == 300
    fields[1] = "bad"
    assert parsers.parse_proc_pid_stat("42 (a) " + " ".join(fields)) is None

    st = parsers.parse_proc_pid_status("NoColon\nEmpty:\nName: foo\nUid: 1000 1000\nVmRSS: 64 kB\nvoluntary_ctxt_switches: 9\n")
    assert st == {"Uid": 1000, "VmRSS": 65536, "voluntary_ctxt_switches": 9}
    assert parsers.parse_proc_pid_io("nocolon\nwrite_bytes: 512\n") == {"write_bytes": 512}

    assert parsers.parse_sqlite_header(b"bad") is None
    h64 = parsers.parse_sqlite_header(make_sqlite_header(page_size=65536, change_counter=9, page_count=4, freelist_count=1))
    assert h64 == {"page_size": 65536, "change_counter": 9, "page_count": 4, "freelist_count": 1}
    assert parsers.parse_wal_header(b"short") is None
    assert parsers.parse_wal_header(make_wal_header(magic=0x1234)) is None
    wh = parsers.parse_wal_header(make_wal_header())
    assert wh == {"page_size": 4096, "checkpoint_seq": 3, "salt": "1122334455667788"}


def test_categorize_math_ramdisk_and_health() -> None:
    assert parsers.categorize_process("python3", "/usr/bin/python3", "python3 -m agy_guard serve") == ("companion", "agy-guard")
    assert parsers.categorize_process("Electron", "/Applications/Antigravity IDE.app/Contents/MacOS/Electron", "") == ("antigravity", "Antigravity IDE")
    assert parsers.categorize_process("my-mcp", "/usr/local/bin/my-mcp", "")[0] == "agent_mcp"
    assert parsers.categorize_process("podman", "/opt/homebrew/bin/podman", "")[0] == "vm_container"
    assert parsers.categorize_process("Google Chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "") == ("browser", "Google Chrome")
    assert parsers.categorize_process("zsh", "/bin/zsh", "")[0] == "companion"
    assert parsers.categorize_process("rustc", "/usr/bin/rustc", "")[0] == "build_index"
    assert parsers.categorize_process("launchd", "/sbin/launchd", "", uid=0)[0] == "system"
    assert parsers.categorize_process("customtool", "/opt/customtool", "", uid=501)[0] == "other"

    cpu0 = parsers.compute_cpu_delta([(10, 10, 10, 0)], [(10, 10, 10, 0)], [], (0.1, 0.2, 0.3))
    assert cpu0["idle_pct"] == 100.0 and cpu0["cores"][0]["cluster"] == "U"
    cpu1 = parsers.compute_cpu_delta(None, [(25, 25, 50, 0)], ["P"], (1.0, 1.0, 1.0))
    assert cpu1["total_pct"] == 50.0 and cpu1["perf_cores"] == 1

    end = parsers.compute_endurance(
        {"bytes_written_total": 100_000_000_000_000, "percentage_used": 10, "power_on_hours": 2400},
        {"boot_write_bytes": 10_000_000_000},
        capacity_bytes=500_000_000_000,
        rated_tbw=300,
        rated_tbw_source="nominal_reference",
        uptime_sec=86400,
        primary_free_pct=50.0,
        rolling_write_bps=1_000_000.0,
    )
    assert end["tbw_written"] == 100.0
    assert end["est_days_remaining_nominal"] == 20000.0  # uses boot_bpd (10 GB/day) matching Rust
    assert end["est_days_remaining_controller"] == 900.0
    assert end["rolling_gb_per_day"] == 86.4
    end_fb = parsers.compute_endurance(
        {"bytes_written_total": 100_000_000_000_000, "percentage_used": 10, "power_on_hours": 2400},
        {"boot_write_bytes": 0},
        capacity_bytes=500_000_000_000,
        rated_tbw=300,
        rated_tbw_source="nominal_reference",
        uptime_sec=10,
        primary_free_pct=50.0,
    )
    assert end_fb["est_days_remaining_nominal"] == 200.0  # falls back to lifetime_bpd (1 TB/POH-day)

    rd_mac = parsers.compute_ramdisk_advice("macOS", 16 * GIB, 0, 1)
    assert rd_mac["recommended"] is True and "hdiutil" in rd_mac["create_command"]
    rd_lin = parsers.compute_ramdisk_advice("Linux", 16 * GIB, 0, 1)
    assert rd_lin["recommended"] is True and "tmpfs" in rd_lin["create_command"]
    rd_no = parsers.compute_ramdisk_advice("macOS", 4 * GIB, 3 * GIB, 2)
    assert rd_no["recommended"] is False and rd_no["suggested_size_mib"] == 0

    assert parsers.compute_linear_slope_mib_per_min([(0, 0), (1, 1)]) is None
    assert parsers.compute_linear_slope_mib_per_min([(i * 1000, 0) for i in range(5)]) is None
    pts = [(i * 15_000, (100 + i * 10) * MIB) for i in range(5)]
    assert parsers.compute_linear_slope_mib_per_min(pts) == 40.0

    # Exercise every single health score threshold & grade!
    base_kw = dict(
        cpu={"total_pct": 10.0},
        memory={"total_bytes": 16 * GIB, "used_bytes": 4 * GIB, "swap_used_bytes": 0, "pressure_level": 1},
        ssd={"smart": {"critical_warning": 0, "media_errors": 0, "available_spare_pct": 100, "spare_threshold_pct": 10, "percentage_used": 1, "bytes_written_total": 10**12, "temperature_c": 30.0}, "io": {"write_bps": 0}},
        volumes=[{"is_primary_data": True, "free_pct": 60.0}],
        fds={"open_fds": 10, "max_fds": 1000},
        agy_summary={},
        self_budget={"throttled": False},
    )
    assert parsers.compute_health_score(**base_kw) == {"score": 100, "grade": "healthy", "factors": []}

    # All critical branches
    crit = parsers.compute_health_score(
        cpu={"total_pct": 95.0},
        memory={"total_bytes": 16 * GIB, "used_bytes": 16 * GIB, "swap_used_bytes": 16 * GIB, "pressure_level": 4},
        ssd={"smart": {"critical_warning": 1, "media_errors": 2, "available_spare_pct": 10, "spare_threshold_pct": 10, "percentage_used": 85, "bytes_written_total": int(250e12), "temperature_c": 72.0}, "io": {"write_bps": 250 * MIB}},
        volumes=[{"is_primary_data": True, "free_pct": 5.0}],
        fds={"open_fds": 950, "max_fds": 1000},
        agy_summary={"vulnerable_live_daemon_count": 1, "truncation_events": 2, "sqlite_32k_count": 5},
        self_budget={"throttled": True},
        severe_wal_churn=True,
    )
    assert crit["score"] == 0 and crit["grade"] == "critical"

    # Warning branches
    warn = parsers.compute_health_score(
        cpu={"total_pct": 80.0},
        memory={"total_bytes": 16 * GIB, "used_bytes": 16 * GIB, "swap_used_bytes": 5 * GIB, "pressure_level": 2},
        ssd={"smart": {"percentage_used": 55, "bytes_written_total": int(160e12), "temperature_c": 60.0}, "io": {"write_bps": 60 * MIB}},
        volumes=[{"is_primary_data": True, "free_pct": 15.0}],
        fds={"open_fds": 800, "max_fds": 1000},
        agy_summary={"vulnerable_install_count": 1, "critical_log_count": 1, "sqlite_32k_count": 1},
        self_budget={"throttled": False},
    )
    assert warn["grade"] == "critical"

    # Mid/info branches: wear 25 (-8), tbw 0.35 (-4), oversized (-5) -> 83 (watch)
    mid = parsers.compute_health_score(
        **{
            **base_kw,
            "ssd": {"smart": {"percentage_used": 25, "bytes_written_total": int(105e12)}, "io": {"write_bps": 0}},
            "agy_summary": {"oversized_log_count": 2},
        }
    )
    assert mid["score"] == 83 and mid["grade"] == "watch"

    # Wear 12 (-4) + critical warning (-35) + disk_free 15 (-10) -> 51 (degraded)
    deg = parsers.compute_health_score(
        **{
            **base_kw,
            "ssd": {"smart": {"critical_warning": 1, "percentage_used": 12}, "io": {"write_bps": 0}},
            "volumes": [{"is_primary_data": True, "free_pct": 15.0}],
        }
    )
    assert deg["score"] == 51 and deg["grade"] == "degraded"
