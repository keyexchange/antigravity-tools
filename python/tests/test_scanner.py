"""Tests for agy_guard.scanner (forensics, probe_task_log, workspace audit/apply)."""

from __future__ import annotations

import json
import os
import plistlib
import stat
import time
from pathlib import Path

import pytest

from agy_guard import scanner
from agy_guard.config import MIB
from agy_guard.store import GuardStore
from tests.conftest import make_real_sqlite_db, make_sqlite_header, make_wal_header


def test_scanner_helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert scanner.is_pid_alive(0) is False
    assert scanner.is_pid_alive(os.getpid()) is True
    assert scanner.is_pid_alive(999_999) is False

    monkeypatch.setattr(os, "kill", lambda _p, _s: (_ for _ in ()).throw(PermissionError()))
    assert scanner.is_pid_alive(123) is True
    monkeypatch.setattr(os, "kill", lambda _p, _s: (_ for _ in ()).throw(OSError("einval")))
    assert scanner.is_pid_alive(123) is False
    monkeypatch.undo()

    assert scanner.parse_crash_pid_hint("crash_42_uuid.log") == 42
    assert scanner.parse_crash_pid_hint("crash_nope.log") is None

    # read_hub_descriptor strictly drops csrfToken and rejects malformed inputs
    hub = tmp_path / "hub_1.json"
    hub.write_text(json.dumps({"pid": 12, "httpPort": 80, "httpsPort": 443, "lsVersion": "2.40.1", "csrfToken": "SECRET"}), encoding="utf-8")
    desc = scanner.read_hub_descriptor(str(hub))
    assert desc == {"pid": 12, "http_port": 80, "https_port": 443, "ls_version": "2.40.1"}
    assert "SECRET" not in json.dumps(desc)

    assert scanner.read_hub_descriptor(str(tmp_path / "missing.json")) is None
    bad_arr = tmp_path / "hub_arr.json"
    bad_arr.write_text("[]", encoding="utf-8")
    assert scanner.read_hub_descriptor(str(bad_arr)) is None
    bad_pid = tmp_path / "hub_bool.json"
    bad_pid.write_text('{"pid": true}', encoding="utf-8")
    assert scanner.read_hub_descriptor(str(bad_pid)) is None

    assert scanner._read_prefix(str(tmp_path / "missing"), 10) == b""
    assert scanner._sample_max_line_bytes(str(tmp_path / "missing"), 10) == 0
    assert scanner._stat_file_meta(str(tmp_path / "missing")) == (None, None)

    bad_plist = tmp_path / "bad.plist"
    bad_plist.write_bytes(b"not a plist")
    assert scanner._read_plist_version(str(bad_plist)) is None
    list_plist = tmp_path / "list.plist"
    list_plist.write_bytes(plistlib.dumps([1, 2]))
    assert scanner._read_plist_version(str(list_plist)) is None

    assert scanner._read_json_file(str(tmp_path / "missing.json")) is None
    assert scanner._read_json_file(str(bad_arr)) is None

    # _dir_size_recursive skips symlinks and tolerates missing dir
    d = tmp_path / "rec"
    (d / "sub").mkdir(parents=True)
    (d / "sub" / "a.bin").write_bytes(b"12345")
    (d / "link").symlink_to(d / "sub" / "a.bin")
    assert scanner._dir_size_recursive(str(d)) == 5
    assert scanner._dir_size_recursive(str(tmp_path / "nope")) == 0

    # empty_antigravity_report default loader
    er = scanner.empty_antigravity_report()
    assert er["scan_id"] is None and len(er["advisories"]) == 4


def test_scanner_full_profiles_versions_and_quota(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "gemini"
    app_dir = tmp_path / "apps"
    linux_dir = tmp_path / "linux_app"
    vsc_dir = tmp_path / "vscode_ext"

    # macOS app bundles
    for bname, ver in (("Antigravity.app", "2.40.2"), ("Antigravity IDE.app", "2.10.0")):
        cdir = app_dir / bname / "Contents"
        (cdir / "MacOS").mkdir(parents=True)
        (cdir / "Info.plist").write_bytes(plistlib.dumps({"CFBundleShortVersionString": ver}))
        if bname == "Antigravity.app":
            (cdir / "MacOS" / "Antigravity").write_bytes(b"bin")

    # CLI version
    (root / "bin").mkdir(parents=True)
    agy_bin = root / "bin" / "agy"
    agy_bin.write_bytes(b"cli")
    (root / "bin" / "agy.version.json").write_text(
        json.dumps({"version": "1.5.30", "mtimeMs": 1000, "ino": 7, "installedAt": 2000}),
        encoding="utf-8",
    )

    # VS Code extension (one without package.json, one valid vulnerable)
    (vsc_dir / "z-antigravity-empty").mkdir(parents=True)
    ext = vsc_dir / "google.google-antigravity-1.13.0"
    ext.mkdir(parents=True)
    (ext / "package.json").write_text(json.dumps({"version": "1.13.0"}), encoding="utf-8")

    # Profile 1 and Profile 2 (duplicate conversation + clone suspect + duplicate log)
    p1 = root / "antigravity"
    p2 = root / "antigravity-ide"
    for p in (p1, p2):
        (p / "conversations").mkdir(parents=True)
        (p / "annotations").mkdir()
        (p / "log").mkdir()
        (p / "daemon").mkdir()
        (p / "crashes").mkdir()
        (p / "brain" / "c1" / ".system_generated" / "tasks").mkdir(parents=True)
    (p1 / "extra").mkdir()
    (p1 / "extra" / "f.txt").write_bytes(b"1234")
    (p1 / "symlink_top").symlink_to(p1 / "extra" / "f.txt")
    (p1 / "agyhub_summaries_proto.pb").write_bytes(b"proto")
    (p1 / "brain" / "c2").mkdir()
    (p1 / "brain" / "notadir").write_text("x", encoding="utf-8")
    (p1 / "brain" / "sym").symlink_to(p1 / "brain" / "c2")
    (p1 / "annotations" / "c1.pbtxt").write_text("ok", encoding="utf-8")
    (p1 / "annotations" / "sym").symlink_to(p1 / "annotations" / "c1.pbtxt")
    (p1 / "log" / "cli.log").write_bytes(b"hello")
    (p1 / "log" / "sym").symlink_to(p1 / "log" / "cli.log")
    (root / "not_a_profile").mkdir()
    (root / "sym_profile").symlink_to(p1)

    # Summary DB + WAL + SHM (small DB so it tests >100 retention too!)
    sum_db = p1 / "conversation_summaries.db"
    sum_db.write_bytes(make_sqlite_header(page_size=4096, page_count=1, freelist_count=0))
    (p1 / "conversation_summaries.db-wal").write_bytes(make_wal_header())
    (p1 / "conversation_summaries.db-shm").write_bytes(b"\x00" * 32)

    # Duplicate 32k DB in p1 and p2
    make_real_sqlite_db(p1 / "conversations" / "c1.db", page_size=32768)
    (p2 / "conversations" / "c1.db").write_bytes((p1 / "conversations" / "c1.db").read_bytes())
    (p1 / "conversations" / "sym.db").symlink_to(p1 / "conversations" / "c1.db")

    # High WAL ratio DB (100x+ critical and >=50x + >=10 MiB severe WAL via sparse file)
    big_wal_db = p1 / "conversations" / "walcrit.db"
    big_wal_db.write_bytes(make_sqlite_header(page_size=4096, page_count=1, freelist_count=0))
    with open(p1 / "conversations" / "walcrit.db-wal", "wb") as fh:
        fh.write(make_wal_header())
        fh.truncate(11 * MIB)

    # Warning WAL ratio DB (15x)
    warn_db = p1 / "conversations" / "walwarn.db"
    warn_db.write_bytes(make_sqlite_header(page_size=4096, page_count=1, freelist_count=0))
    (p1 / "conversations" / "walwarn.db-wal").write_bytes(b"\x00" * 1500)

    # 102 extra small DBs (200B > 100B summary DB) to test top-100 + summary DB retention
    hdr200 = make_sqlite_header(page_size=4096, page_count=1, freelist_count=0) + b"\x00" * 100
    for i in range(102):
        (p1 / "conversations" / f"extra-{i:03d}.db").write_bytes(hdr200)

    # Daemons covering all 5 statuses + invalid file + non-hub file
    (p1 / "daemon" / "ignore.txt").write_text("x", encoding="utf-8")
    (p1 / "daemon" / "hub_bad.json").write_text("{", encoding="utf-8")
    daemons_spec = [
        ("hub_1.json", 10, "2.40.0"),  # vulnerable_live
        ("hub_2.json", 11, "2.40.1"),  # stale_binary (below desktop 2.40.2)
        ("hub_3.json", 12, "2.40.2"),  # patched
        ("hub_4.json", 13, "2.40.2"),  # stale_binary (started_before_update)
        ("hub_5.json", 14, None),      # unknown
        ("hub_6.json", 99, "2.30.0"),  # dead_stale
    ]
    for fn, pid, lsv in daemons_spec:
        (p1 / "daemon" / fn).write_text(
            json.dumps({"pid": pid, "httpPort": 1000 + pid, "httpsPort": 2000 + pid, "lsVersion": lsv, "csrfToken": "LEAKME"}),
            encoding="utf-8",
        )

    # Crash logs
    (p1 / "crashes" / "crash_10_abc.log").write_text("c", encoding="utf-8")
    (p1 / "crashes" / "crash_99_def.log").write_text("c", encoding="utf-8")
    (p1 / "crashes" / "other.txt").write_text("x", encoding="utf-8")
    (p1 / "crashes" / "crash_sym.log").symlink_to(p1 / "crashes" / "crash_99_def.log")

    # Task logs: ok, watch (1 MiB), warning (5 MiB), critical (50 MiB sparse), single-line hazard, duplicate, + 102 old + 1 tiny hot
    tdir1 = p1 / "brain" / "c1" / ".system_generated" / "tasks"
    tdir2 = p2 / "brain" / "c1" / ".system_generated" / "tasks"
    old_t = time.time() - 3600
    (tdir1 / "note.txt").write_text("x", encoding="utf-8")
    (tdir1 / "task-dir.log").mkdir()
    for i in range(102):
        f = tdir1 / f"task-old-{i:03d}.log"
        f.write_bytes(b"a" * 500)
        os.utime(f, (old_t, old_t))
    dup1 = tdir1 / "task-dup.log"
    dup2 = tdir2 / "task-dup.log"
    dup1.write_bytes(b"x" * 1000)
    dup2.write_bytes(b"x" * 1000)
    os.utime(dup1, (old_t, old_t))
    os.utime(dup2, (old_t, old_t))

    for name, sz in (("task-watch.log", 1 * MIB), ("task-warn.log", 5 * MIB), ("task-crit.log", 50 * MIB)):
        fp = tdir1 / name
        with open(fp, "wb") as fh:
            fh.truncate(sz)
        os.utime(fp, (old_t, old_t))

    # Tiny hot log (smaller than 500B so it lands past index 100 and is kept because is_hot)
    hot_log = tdir1 / "task-hot.log"
    hot_log.write_bytes(b"hi")

    # Quota cache (groups format)
    qfile = tmp_path / "quota.json"
    qfile.write_text(
        json.dumps(
            {
                "last_updated": 1_700_000_000.0,
                "groups": [
                    "bad",
                    {
                        "displayName": "Pro",
                        "buckets": [
                            {"disabled": True, "remainingFraction": 0.5},
                            {"window": "20h", "remainingFraction": 0.9, "resetTime": "later"},
                        ],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    alive_set = {10, 11, 12, 13, 14}
    sc = scanner.AntigravityScanner(
        app_dirs=[str(app_dir)],
        linux_app_dirs=[str(linux_dir)],
        vscode_ext_dirs=[str(tmp_path / "missing_ext"), str(vsc_dir)],
        pid_alive_fn=lambda p: p in alive_set,
    )
    assert sc.scan_in_progress is False
    procs = {
        13: {
            "start_time_ms": 1000,
            "exe_path": str(agy_bin),
            "is_stale_binary": False,
            "elapsed_sec": 99,
            "footprint_bytes": 1024,
            "phys_written_bytes": 2048,
            "logical_written_bytes": 4096,
            "write_bps": 0.0,
            "cpu_pct": 1.0,
            "is_orphan": True,
        }
    }
    ts1 = int(time.time() * 1000)
    rep = sc.scan([str(root), str(tmp_path / "missing_root")], processes_by_pid=procs, include_deep_sizes=True, quota_cache_path=str(qfile), ts_ms=ts1)
    assert "LEAKME" not in json.dumps(rep)
    assert "csrfToken" not in json.dumps(rep)
    assert sc.severe_wal_churn is True
    assert sc.get_latest_report()["scan_id"] == rep["scan_id"]
    statuses = {d["pid"]: d["status"] for d in rep["daemons"]}
    assert statuses == {10: "vulnerable_live", 11: "stale_binary", 12: "patched", 13: "stale_binary", 14: "unknown", 99: "dead_stale"}
    assert rep["task_logs"]["critical_count"] == 1
    assert rep["task_logs"]["oversized_count"] == 2
    assert any(x["filename"] == "task-hot.log" for x in rep["task_logs"]["items"])
    assert any(x["single_line_hazard"] for x in rep["task_logs"]["items"])
    assert any(x["is_duplicate"] for x in rep["task_logs"]["items"])
    assert any(d["is_summary_db"] for d in rep["sqlite_audit"]["items"])
    assert any(d["is_clone_suspect"] for d in rep["sqlite_audit"]["items"])
    assert rep["duplicates"]["duplicate_conversation_count"] == 1
    assert rep["quota_watch"]["available"] is True and rep["quota_watch"]["buckets"][0]["remaining_pct"] == 90.0
    assert sc.get_summary()["vulnerable_live_daemon_count"] == 1

    # Second scan: age hot_log, truncate dup1 (same inode), drop quota -> detects O_TRUNC + idle drop + idle churn
    os.utime(hot_log, (old_t, old_t))
    with open(dup1, "r+b") as fh:
        fh.truncate(100)
    os.utime(dup1, (old_t, old_t))
    qfile.write_text(
        json.dumps({"last_updated_ms": 1_700_000_010_000, "buckets": ["bad", {"name": "Pro (20h)", "remaining_pct": 85.0, "reset_hint": "soon"}]}),
        encoding="utf-8",
    )
    rep2 = sc.scan([str(root)], quota_cache_path=str(qfile), ts_ms=ts1 + 10_000)
    assert rep2["task_logs"]["truncation_events"] == 1
    assert rep2["quota_watch"]["idle_drop_detected"] is True
    assert rep2["idle_churn"]["detected"] is True

    # Delta-based est_rewrite_gib_per_hr: positive on truncation scan, 0.0 on subsequent idle scan
    trunc_log = tdir1 / "task-warn.log"
    with open(trunc_log, "r+b") as fh:
        fh.truncate(1024)
    os.utime(trunc_log, (old_t, old_t))
    rep3 = sc.scan([str(root)], ts_ms=ts1 + 20_000)
    item3 = next(x for x in rep3["task_logs"]["items"] if x["filename"] == "task-warn.log")
    assert item3["truncation_count"] == 1 and item3["est_rewrite_gib_per_hr"] > 0.0
    rep4 = sc.scan([str(root)], ts_ms=ts1 + 30_000)
    item4 = next(x for x in rep4["task_logs"]["items"] if x["filename"] == "task-warn.log")
    assert item4["truncation_count"] == 1 and item4["est_rewrite_gib_per_hr"] == 0.0

    # Missing quota file + direct profile root + Linux desktop package.json + not_installed branches
    (linux_dir / "resources" / "app").mkdir(parents=True)
    (linux_dir / "resources" / "app" / "package.json").write_text(json.dumps({"version": "2.40.1"}), encoding="utf-8")
    sc_lin = scanner.AntigravityScanner(app_dirs=[], linux_app_dirs=[str(linux_dir)], vscode_ext_dirs=[])
    r_lin = sc_lin.scan([str(p2)], quota_cache_path=str(tmp_path / "no_quota.json"))
    assert r_lin["versions"][0]["status"] == "patched"
    assert r_lin["versions"][1]["status"] == "not_installed"
    assert r_lin["versions"][2]["status"] == "not_installed"
    assert r_lin["versions"][3]["status"] == "not_installed"
    assert r_lin["quota_watch"]["configured"] is True and r_lin["quota_watch"]["available"] is False
    assert len(r_lin["profiles"]) == 1

    # Profile with only daemon/ (no brain/) covers missing brain_dir OSError branch
    p_nobrain = tmp_path / "nobrain"
    (p_nobrain / "daemon").mkdir(parents=True)
    assert len(sc_lin.scan([str(p_nobrain)])["profiles"]) == 1


def test_scanner_oserror_resilience(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "g"
    prof = root / "antigravity"
    (prof / "brain" / "c1" / ".system_generated" / "tasks").mkdir(parents=True)
    (prof / "daemon").mkdir()
    (prof / "crashes").mkdir()
    (prof / "annotations").mkdir()
    (prof / "log").mkdir()
    (prof / "conversations").mkdir()
    vsc = tmp_path / "vsc"
    vsc.mkdir()

    class _ErrEntry:
        def __init__(self, name: str, path: str, *, fail_is_dir: bool = False, is_dir_val: bool = False):
            self.name = name
            self.path = path
            self._fail_dir = fail_is_dir
            self._is_dir = is_dir_val

        def is_symlink(self):
            return False

        def is_dir(self, follow_symlinks=False):
            if self._fail_dir:
                raise OSError("boom")
            return self._is_dir

        def is_file(self, follow_symlinks=False):
            return not self._is_dir

        def stat(self, follow_symlinks=False):
            raise OSError("stat boom")

    class _Ctx:
        def __init__(self, items):
            self._items = items
        def __enter__(self):
            return iter(self._items)
        def __exit__(self, *a):
            return False

    hub = prof / "daemon" / "hub_1.json"
    hub.write_text('{"pid": 999999}', encoding="utf-8")
    real_scandir = os.scandir

    def _bad_scandir(p):
        ps = str(p)
        if ps == str(vsc):
            raise OSError("no")
        if ps.endswith("/daemon"):
            return _Ctx([_ErrEntry("hub_1.json", str(hub))])
        if ps.endswith("/crashes"):
            return _Ctx([_ErrEntry("crash_1.log", ps + "/crash_1.log")])
        if ps.endswith("/annotations"):
            return _Ctx([_ErrEntry("a.pbtxt", ps + "/a.pbtxt")])
        if ps.endswith("/log"):
            return _Ctx([_ErrEntry("a.log", ps + "/a.log")])
        if ps.endswith("/conversations"):
            return _Ctx([_ErrEntry("a.db", ps + "/a.db")])
        if ps.endswith("/tasks"):
            return _Ctx([_ErrEntry("task-1.log", ps + "/task-1.log")])
        if ps.endswith("/brain"):
            return _Ctx([
                _ErrEntry("bad", ps + "/bad", fail_is_dir=True),
                _ErrEntry("c1", str(prof / "brain" / "c1"), is_dir_val=True),
            ])
        if ps == os.path.realpath(prof):
            return _Ctx([_ErrEntry("f", ps + "/f")])
        return real_scandir(p)

    monkeypatch.setattr(os, "scandir", _bad_scandir)
    sc = scanner.AntigravityScanner(app_dirs=[], linux_app_dirs=[], vscode_ext_dirs=[str(vsc)], pid_alive_fn=lambda _p: False)
    rep = sc.scan([str(root)])
    assert rep["daemons"][0]["mtime_ms"] == 0
    assert scanner._dir_size_recursive(str(prof / "log")) == 0

    # _discover_profiles scandir failure & entry.is_dir failure & profile top scandir failure
    monkeypatch.setattr(os, "scandir", lambda _p: (_ for _ in ()).throw(OSError("no")))
    assert scanner._discover_profiles([str(root)]) == []
    assert sc.scan([str(prof)])["profiles"] == []

    monkeypatch.setattr(os, "scandir", lambda _p: _Ctx([_ErrEntry("x", str(root / "x"), fail_is_dir=True)]))
    assert scanner._discover_profiles([str(root)]) == []


def test_probe_task_log_all_verdicts(tmp_path: Path) -> None:
    log = tmp_path / "task-1.log"
    log.write_bytes(b"a" * 100)

    with pytest.raises(ValueError):
        scanner.probe_task_log(str(log), [str(tmp_path)], duration_ms=100)
    with pytest.raises(ValueError):
        scanner.probe_task_log(str(log), [str(tmp_path)], interval_ms=1)
    with pytest.raises(PermissionError):
        scanner.probe_task_log("/etc/passwd", [str(tmp_path)], duration_ms=200)
    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    ssh_file = ssh_dir / "id_test"
    ssh_file.write_text("secret", encoding="utf-8")
    with pytest.raises(PermissionError):
        scanner.probe_task_log(str(ssh_file), [str(tmp_path)], duration_ms=200, home_dir=str(tmp_path))
    with pytest.raises(FileNotFoundError):
        scanner.probe_task_log(str(tmp_path / "missing.log"), [str(tmp_path)], duration_ms=200)

    # Idle
    t = [0.0]
    res_idle = scanner.probe_task_log(
        str(log), [str(tmp_path)], duration_ms=200, interval_ms=100,
        clock_fn=lambda: t[0], sleep_fn=lambda dt: t.__setitem__(0, t[0] + dt),
    )
    assert res_idle["verdict"] == "idle"

    # Truncation to zero
    t = [0.0]
    def _sleep_trunc(dt: float):
        t[0] += dt
        if t[0] >= 0.1:
            with open(log, "r+b") as fh:
                fh.truncate(0)
    res_tr = scanner.probe_task_log(
        str(log), [str(tmp_path)], duration_ms=200, interval_ms=100,
        clock_fn=lambda: t[0], sleep_fn=_sleep_trunc,
    )
    assert res_tr["verdict"] == "truncation_detected" and res_tr["zero_drop_count"] == 1

    # High amplification
    log.write_bytes(b"a" * 10)
    t = [0.0]
    io_calls = iter([(0, 0), (10_000, 10_000)])
    def _sleep_grow(dt: float):
        t[0] += dt
        with open(log, "ab") as fh:
            fh.write(b"b" * 10)
    res_amp = scanner.probe_task_log(
        str(log), [str(tmp_path)], duration_ms=200, interval_ms=100,
        agy_io_fn=lambda: next(io_calls),
        clock_fn=lambda: t[0], sleep_fn=_sleep_grow,
    )
    assert res_amp["verdict"] == "high_amplification"

    # Clean + >500 sample capping
    t = [0.0]
    def _sleep_fast(dt: float):
        t[0] += dt
        if abs(t[0] - 0.005) < 1e-6:
            with open(log, "ab") as fh:
                fh.write(b"c")
    res_clean = scanner.probe_task_log(
        str(log), [str(tmp_path)], duration_ms=3000, interval_ms=5,
        clock_fn=lambda: t[0], sleep_fn=_sleep_fast,
    )
    assert res_clean["verdict"] == "clean" and len(res_clean["samples"]) <= 500 and res_clean["sample_count"] > 500

    # File removed mid-probe
    t = [0.0]
    def _sleep_unlink(dt: float):
        t[0] += dt
        log.unlink()
    res_gone = scanner.probe_task_log(
        str(log), [str(tmp_path)], duration_ms=200, interval_ms=100,
        clock_fn=lambda: t[0], sleep_fn=_sleep_unlink,
    )
    assert res_gone["sample_count"] == 1

    # File swapped for symlink mid-probe stops cleanly via os.lstat without following target
    log.write_bytes(b"z" * 20)
    other = tmp_path / "other.log"
    other.write_bytes(b"q" * 500)
    t = [0.0]
    def _sleep_symlink(dt: float):
        t[0] += dt
        log.unlink()
        log.symlink_to(other)
    res_sym = scanner.probe_task_log(
        str(log), [str(tmp_path)], duration_ms=200, interval_ms=100,
        clock_fn=lambda: t[0], sleep_fn=_sleep_symlink,
    )
    assert res_sym["sample_count"] == 1 and res_sym["final_bytes"] == 20


def test_workspace_audit_and_apply(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    ws = home / "repo"
    (ws / "node_modules").mkdir(parents=True)
    (ws / "target").mkdir()
    (ws / "dist").mkdir()
    (ws / "src").mkdir()
    (ws / "link").symlink_to(ws / "src")
    (ws / ".gitignore").write_text("# comment\n!keep\n**/dist/\n", encoding="utf-8")
    (ws / ".vscode").mkdir()
    (ws / ".vscode" / "settings.json").write_text(json.dumps({"files.watcherExclude": {"**/target": True}}), encoding="utf-8")
    # Giant single-line file (>1 MiB, >256 KiB line)
    (ws / "bundle.js").write_bytes(b"a" * (MIB + 10))

    with pytest.raises(PermissionError):
        scanner.audit_workspace("/etc", [str(home)], home_dir=str(home))
    with pytest.raises(PermissionError):
        scanner.audit_workspace(str(home / ".ssh"), [str(home)], home_dir=str(home))

    missing = scanner.audit_workspace(str(home / "nope"), [str(home)], home_dir=str(home))
    assert missing["exists"] is False

    rep = scanner.audit_workspace(str(ws), [str(home)], home_dir=str(home))
    assert rep["risk_level"] == "high"
    assert [d["rel_path"] for d in rep["unignored_dirs"]] == ["node_modules"]
    assert len(rep["large_single_line_files"]) == 1
    assert rep["has_vscode_watcher_exclude"] is True
    assert rep["skipped_entries"] >= 1
    assert "vendor/" in scanner.RECOMMENDED_IGNORE_PATTERNS
    assert "vendor/" in rep["missing_patterns"]
    # Leading "**/" is stripped when computing missing_patterns (**/dist/ and **/target already set)
    assert "dist/" not in rep["missing_patterns"]
    assert "target/" not in rep["missing_patterns"]

    # Audit home itself skips .ssh as sensitive
    rep_home = scanner.audit_workspace(str(home), [str(home)], home_dir=str(home))
    assert rep_home["skipped_entries"] >= 1

    # Entry cap + scandir OSError + entry OSError + _read_ignore_patterns OSError
    monkeypatch.setattr(scanner, "_WS_MAX_ENTRIES", 2)
    assert scanner.audit_workspace(str(ws), [str(home)], home_dir=str(home))["capped"] is True
    monkeypatch.undo()

    orig_read = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **kw: (_ for _ in ()).throw(OSError("no")) if self.name == ".gitignore" else orig_read(self, *a, **kw))
    assert scanner._read_ignore_patterns(str(ws / ".gitignore")) == (False, [])
    monkeypatch.undo()

    real_scandir = os.scandir
    class _BadE:
        name = "bad"
        path = str(ws / "bad")
        def is_symlink(self):
            raise OSError("no")
    class _Ctx:
        def __enter__(self):
            return iter([_BadE()])
        def __exit__(self, *a):
            return False
    def _sc(p):
        if str(p).endswith("/src"):
            raise OSError("no")
        if str(p) == os.path.realpath(ws):
            return _Ctx()
        return real_scandir(p)
    monkeypatch.setattr(os, "scandir", _sc)
    assert scanner.audit_workspace(str(ws), [str(home)], home_dir=str(home))["skipped_entries"] == 1
    monkeypatch.setattr(os, "scandir", lambda p: (_ for _ in ()).throw(OSError("no")) if str(p).endswith("/src") else real_scandir(p))
    assert scanner.audit_workspace(str(ws), [str(home)], home_dir=str(home))["skipped_entries"] >= 2
    monkeypatch.undo()

    # Medium and low risk
    (ws / "bundle.js").unlink()
    assert scanner.audit_workspace(str(ws), [str(home)], home_dir=str(home))["risk_level"] == "medium"

    store = GuardStore(memory_only=True)
    qdir = tmp_path / "q"
    (ws / ".antigravityignore").write_text("custom_dir", encoding="utf-8")  # no trailing newline

    dry = scanner.apply_workspace_exclusions(str(ws), "antigravityignore", [str(home)], store=store, quarantine_dir=str(qdir), dry_run=True, home_dir=str(home))
    assert dry["dry_run"] is True and dry["backup_item_id"] is None and len(dry["added_patterns"]) > 0

    applied = scanner.apply_workspace_exclusions(str(ws), "antigravityignore", [str(home)], store=store, quarantine_dir=str(qdir), dry_run=False, home_dir=str(home))
    assert applied["backup_item_id"] is not None
    assert scanner.audit_workspace(str(ws), [str(home)], home_dir=str(home))["risk_level"] == "low"

    # Re-apply is idempotent (0 added)
    again = scanner.apply_workspace_exclusions(str(ws), "antigravityignore", [str(home)], store=store, quarantine_dir=str(qdir), dry_run=False, home_dir=str(home))
    assert again["added_patterns"] == []

    # geminiignore + vscode_settings (including non-dict section)
    g_res = scanner.apply_workspace_exclusions(str(ws), "geminiignore", [str(home)], dry_run=False, home_dir=str(home))
    assert g_res["ok"] is True and (ws / ".geminiignore").is_file()
    (ws / ".vscode" / "settings.json").write_text('{"search.exclude": "oops"}', encoding="utf-8")
    v_res = scanner.apply_workspace_exclusions(str(ws), "vscode_settings", [str(home)], store=store, quarantine_dir=str(qdir), dry_run=False, home_dir=str(home))
    assert v_res["ok"] is True and len(v_res["added_patterns"]) > 0

    # search.exclude-only update is written when files.watcherExclude is already complete,
    # preserving existing file mode and creating a 0o600 backup archive.
    vs_file = ws / ".vscode" / "settings.json"
    full_doc = json.loads(vs_file.read_text(encoding="utf-8"))
    full_doc["search.exclude"] = {}
    vs_file.write_text(json.dumps(full_doc), encoding="utf-8")
    os.chmod(vs_file, 0o640)
    v_dry = scanner.apply_workspace_exclusions(str(ws), "vscode_settings", [str(home)], dry_run=True, home_dir=str(home))
    assert v_dry["added_patterns"] == [] and "search.exclude" in v_dry["message"]
    v_se = scanner.apply_workspace_exclusions(str(ws), "vscode_settings", [str(home)], store=store, quarantine_dir=str(qdir), dry_run=False, home_dir=str(home))
    assert v_se["added_patterns"] == [] and v_se["backup_item_id"] is not None
    assert "Updated search.exclude" in v_se["message"]
    assert json.loads(vs_file.read_text(encoding="utf-8"))["search.exclude"]["**/vendor"] is True
    assert stat.S_IMODE(os.stat(vs_file).st_mode) == 0o640
    bak_item = store.get_quarantine_item(v_se["backup_item_id"])
    assert bak_item is not None and stat.S_IMODE(os.stat(bak_item["archive_path"]).st_mode) == 0o600

    # Error cases
    with pytest.raises(ValueError):
        scanner.apply_workspace_exclusions(str(ws), "bad", [str(home)], home_dir=str(home))
    with pytest.raises(FileNotFoundError):
        scanner.apply_workspace_exclusions(str(home / "missing"), "geminiignore", [str(home)], home_dir=str(home))
    (ws / ".vscode" / "settings.json").write_text("{bad json", encoding="utf-8")
    with pytest.raises(ValueError):
        scanner.apply_workspace_exclusions(str(ws), "vscode_settings", [str(home)], home_dir=str(home))

    # Symlink target and symlink .vscode and resolve_within_roots escape + atomic write failure cleanup
    ws2 = home / "repo2"
    ws2.mkdir()
    (ws2 / ".vscode").symlink_to(ws / ".vscode")
    with pytest.raises(PermissionError):
        scanner.apply_workspace_exclusions(str(ws2), "vscode_settings", [str(home)], home_dir=str(home))
    (ws2 / ".geminiignore").symlink_to(ws / ".geminiignore")
    with pytest.raises(PermissionError):
        scanner.apply_workspace_exclusions(str(ws2), "geminiignore", [str(home)], home_dir=str(home))

    monkeypatch.setattr(scanner, "resolve_within_roots", lambda c, r, allow_root=False: os.path.realpath(c) if allow_root else None)
    with pytest.raises(PermissionError):
        scanner.apply_workspace_exclusions(str(ws2), "antigravityignore", [str(home)], home_dir=str(home))
    monkeypatch.undo()

    monkeypatch.setattr(os, "replace", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        scanner.apply_workspace_exclusions(str(ws2), "antigravityignore", [str(home)], dry_run=False, home_dir=str(home))
    assert not list(ws2.glob(".agy-guard-*"))
    store.close()
