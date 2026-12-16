"""Tests for agy_guard.auth, guardrails, and exporter."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import signal
import sqlite3
import stat
import time
from pathlib import Path

import pytest

from agy_guard import auth, exporter, guardrails
from agy_guard.collector import TelemetryCollector
from agy_guard.config import GIB, MIB, SCHEMA_VERSION
from agy_guard.scanner import AntigravityScanner, empty_antigravity_report
from agy_guard.store import GuardStore
from tests.conftest import StubPlatform, make_raw_process, make_raw_sample


def test_auth_hosts_origins_cookies_ratelimit_and_sessions(monkeypatch: pytest.MonkeyPatch) -> None:
    assert auth.constant_time_eq("a", "a") is True
    assert auth.constant_time_eq("", "a") is False
    assert auth.constant_time_eq("a", "b") is False

    assert auth.strip_host_port("") == ""
    assert auth.strip_host_port("[::1]:8765") == "[::1]"
    assert auth.strip_host_port("[::1") == ""
    assert auth.strip_host_port("::1") == ""
    assert auth.strip_host_port("LocalHost:8765") == "localhost"
    for bad_host in (
        "127.0.0.1 evil",
        "127.0.0.1\r\n",
        "127.0.0.1\n",
        "127.0.0.1/path",
        "user@127.0.0.1",
        "127.0.0.1:",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:abc",
        "127.0.0.1:\u0668\u0660",
        ":8765",
        "[]",
        "[::1]junk",
        "[::1]:",
        "[::1]:70000",
    ):
        assert auth.strip_host_port(bad_host) == "", bad_host
    assert auth.strip_host_port("[::1]") == "[::1]"

    assert auth.is_allowed_host(None, "127.0.0.1") is False
    assert auth.is_allowed_host("[bad", "127.0.0.1") is False
    assert auth.is_allowed_host("127.0.0.1:8765", "127.0.0.1") is True
    assert auth.is_allowed_host("[::1]:8765", "::1") is True
    assert auth.is_allowed_host("guard.local:9000", "127.0.0.1", ["guard.local"]) is True
    assert auth.is_allowed_host("myhost.local:8765", "myhost.local") is True
    assert auth.is_allowed_host("0.0.0.0:8765", "0.0.0.0") is False
    assert auth.is_allowed_host("[::]:8765", "::") is False
    assert auth.is_allowed_host("127.0.0.1:8765", "0.0.0.0") is True
    assert auth.is_allowed_host("evil.example", "127.0.0.1") is False

    assert auth.check_origin(None, "127.0.0.1:8765") == (True, None)
    assert auth.check_origin("null", "127.0.0.1:8765") == (False, None)
    assert auth.check_origin("*", "127.0.0.1:8765") == (False, None)
    assert auth.check_origin("ftp://127.0.0.1", "127.0.0.1") == (False, None)
    assert auth.check_origin("http://127.0.0.1:8765/", "127.0.0.1:8765") == (False, None)
    assert auth.check_origin("http://127.0.0.1:8765/path", "127.0.0.1:8765") == (False, None)
    assert auth.check_origin("http://127.0.0.1:8765?a=1", "127.0.0.1:8765") == (False, None)
    assert auth.check_origin("http://127.0.0.1:8765#frag", "127.0.0.1:8765") == (False, None)
    assert auth.check_origin("http://u@127.0.0.1:8765", "127.0.0.1:8765") == (False, None)
    assert auth.check_origin("http://[bad", "127.0.0.1:8765") == (False, None)
    assert auth.check_origin("http://127.0.0.1:8765", "127.0.0.1:8765") == (True, "http://127.0.0.1:8765")
    assert auth.check_origin("http://127.0.0.1:8765", "127.0.0.1:8765", tls_enabled=True) == (False, None)
    assert auth.check_origin("https://127.0.0.1:8765", "127.0.0.1:8765", tls_enabled=False) == (False, None)
    assert auth.check_origin("https://127.0.0.1:8765", "127.0.0.1:8765", tls_enabled=True) == (True, "https://127.0.0.1:8765")
    assert auth.check_origin("https://ui.local", "127.0.0.1:8765", ["https://ui.local/"]) == (True, "https://ui.local")
    assert auth.check_origin("https://evil.example", "127.0.0.1:8765") == (False, None)

    assert auth.parse_cookies(None) == {}
    assert auth.parse_cookies("a=1; b=2") == {"a": "1", "b": "2"}
    assert auth.parse_cookies("bad[key]=1") == {}
    # Malformed sibling cookie, bare token without '=', and duplicate name (first wins)
    assert auth.parse_cookies("bad[key]=1; noeq; agy_guard_session=first; bad key=2; agy_guard_session=second; tok=a=b==") == {
        "agy_guard_session": "first",
        "tok": "a=b==",
    }

    # RateLimiter: per-IP, global, refill, eviction
    t = [0.0]
    rl = auth.RateLimiter(per_min=60, burst=2, global_per_min=60, global_burst=20, clock_fn=lambda: t[0], max_buckets=16)
    assert rl.allow("1.1.1.1") == (True, 0)
    assert rl.allow("1.1.1.1") == (True, 0)
    ok, wait = rl.allow("1.1.1.1")
    assert ok is False and wait >= 1
    for i in range(18):
        t[0] += 0.001
        rl.allow(f"10.0.0.{i}")
    assert len(rl._buckets) <= 16
    rl_g = auth.RateLimiter(per_min=600, burst=10, global_per_min=60, global_burst=1, clock_fn=lambda: t[0])
    assert rl_g.allow("a") == (True, 0)
    assert rl_g.allow("b")[0] is False

    # SessionStore: TTL, idle, eviction, invalidation
    ms = [1000]
    ss = auth.SessionStore(ttl_sec=10, idle_sec=5, clock_ms_fn=lambda: ms[0], max_sessions=4)
    assert ss.get(None) is None
    assert ss.get("nope") is None
    assert ss.invalidate(None) is False
    sids = []
    for _ in range(5):
        ms[0] += 10
        sid, _ = ss.create("admin")
        sids.append(sid)
    assert ss.get(sids[0]) is None  # evicted oldest
    assert ss.get(sids[-1]) is not None
    ms[0] += 3000
    peek = ss.get(sids[-1], touch=False)
    assert peek is not None and peek.last_seen_ms == ms[0] - 3000
    ms[0] += 2500  # 5500ms since last touch -> idle expired because touch=False did not extend
    assert ss.get(sids[-1]) is None
    sid_new, _ = ss.create("viewer")  # triggers _evict_expired_locked
    assert ss.invalidate(sid_new) is True

    # AuthManager: TLS vs HTTP, Bearer + cookie, invalid Bearer fails closed
    with pytest.raises(ValueError):
        auth.AuthManager(admin_token="")
    am_tls = auth.AuthManager(admin_token="adm", viewer_token="vw", tls_enabled=True)
    assert am_tls.session_cookie_name == "__Host-agy_guard_session"
    assert am_tls.csrf_cookie_name == "__Host-agy_guard_csrf"
    tok, c_hdr = am_tls.issue_preauth_csrf()
    assert "Secure" in c_hdr and "HttpOnly" in c_hdr and "SameSite=Strict" in c_hdr
    assert am_tls.verify_preauth_csrf({"Cookie": f"__Host-agy_guard_csrf={tok}", "X-CSRF-Token": tok})
    assert am_tls.verify_token("") is None
    assert am_tls.verify_token("adm") == "admin"
    assert am_tls.verify_token("vw") == "viewer"
    assert am_tls.verify_token("no") is None
    rec, sc = am_tls.create_session_cookie("admin")
    raw_sid = sc.split(";", 1)[0].split("=", 1)[1]
    assert am_tls.authenticate({"Authorization": "Bearer bad", "Cookie": f"__Host-agy_guard_session={raw_sid}"}).authenticated is False
    both = am_tls.authenticate({"Authorization": "Bearer adm", "Cookie": f"__Host-agy_guard_session={raw_sid}"})
    assert both.authenticated and both.via_cookie and both.csrf_token == rec.csrf_token
    assert am_tls.authenticate({"Authorization": "Bearer vw"}).role == "viewer"
    assert am_tls.authenticate({"Cookie": f"__Host-agy_guard_session={raw_sid}"}).auth_mode == "session"
    assert am_tls.authenticate({}).authenticated is False
    assert "Max-Age=0" in am_tls.clear_session_cookie()


def test_process_actions_policy_evaluator_and_cycle() -> None:
    store = GuardStore(memory_only=True)
    procs = {
        500: {"pid": 500, "uid": 501, "name": "agy", "app_group": "agy", "footprint_bytes": 100, "phys_written_bytes": 200, "write_bps": 0.0},
        501: {"pid": 501, "uid": 0, "name": "rootproc", "app_group": "rootproc", "footprint_bytes": 100, "phys_written_bytes": 0, "write_bps": 0.0},
        502: {"pid": 502, "uid": 501, "name": "busy", "app_group": "busy", "footprint_bytes": 100, "phys_written_bytes": 0, "write_bps": 2 * MIB},
    }
    sent: list[tuple[int, int]] = []
    prios: list[tuple[int, int, int]] = []
    kw = dict(store=store, processes_by_pid=procs, self_pid=10, parent_pid=9, current_uid=501,
              kill_fn=lambda p, s: sent.append((p, s)), setpriority_fn=lambda w, p, v: prios.append((w, p, v)), getpriority_fn=lambda w, p: 5)

    assert guardrails.execute_process_action(500, "bogus", **kw)[0] == 403
    assert guardrails.execute_process_action(500, "renice", nice_delta=0, **kw)[0] == 400
    assert guardrails.execute_process_action(1, "term", **kw)[0] == 403
    assert guardrails.execute_process_action(999, "term", **kw)[0] == 404
    assert guardrails.execute_process_action(501, "term", **kw)[0] == 403
    assert guardrails.execute_process_action(500, "term", dry_run=True, **kw)[1]["outcome"] == "dry_run"
    assert guardrails.execute_process_action(500, "renice", nice_delta=10, **kw)[0] == 200
    assert prios[-1][2] == 15
    assert guardrails.execute_process_action(500, "pause", **kw)[0] == 200
    assert sent[-1] == (500, signal.SIGSTOP)

    for exc, expected in ((ProcessLookupError(), 404), (PermissionError(), 403), (OSError("x"), 500)):
        st_code, _ = guardrails.execute_process_action(500, "term", **{**kw, "kill_fn": lambda _p, _s, e=exc: (_ for _ in ()).throw(e)})
        assert st_code == expected

    # PolicyEvaluator: all 14 rules + unknown + disabled + sustain + cooldown + meeting_guard + protect/dry_run
    ev = guardrails.PolicyEvaluator(
        kill_fn=lambda p, s: sent.append((p, s)),
        setpriority_fn=lambda w, p, v: prios.append((w, p, v)),
        getpriority_fn=lambda w, p: 0,
        self_pid=10, parent_pid=9, current_uid=501,
    )
    col = TelemetryCollector(StubPlatform([make_raw_sample(free_pct=8.0, swap_used=5 * GIB)]))
    snap, _, _ = col.collect(ts_ms=100_000)
    snap["cpu"]["total_pct"] = 60.0  # < 75, but >= 75 * 0.75 = 56.25 with meeting_guard!
    pols = store.list_policies()
    for p in pols:
        if p["rule_id"] == "ssd_temp_c":
            p["enabled"] = False
        if p["rule_id"] == "proc_footprint_gib":
            p["action_mode"] = "graceful_stop"
            p["sustain_sec"] = 10
            p["cooldown_sec"] = 60
        if p["rule_id"] == "cpu_total_pct":
            p["sustain_sec"] = 0
    pols.append({"rule_id": "unknown_rule", "enabled": True, "warn_threshold": 1, "crit_threshold": 2, "sustain_sec": 0, "cooldown_sec": 0, "action_mode": "notify", "unit": "", "label": "u", "category": "system"})

    # Empty processes exercises None return on proc_* rules
    ev.evaluate(snapshot=snap, processes=[], policies=pols, settings={"guard_mode": "observe", "meeting_guard": True}, store=store, ts_ms=100_000)
    # Big process breaches proc_footprint_gib: first call starts sustain timer, second fires in protect mode, third hits cooldown
    big_proc = [{"pid": 500, "uid": 501, "name": "agy", "footprint_bytes": 30 * GIB, "write_bps": 10.0}]
    agy_rep = {"task_logs": {"items": [{"size_bytes": 10 * MIB}]}}
    ev.evaluate(snapshot=snap, processes=big_proc, policies=pols, settings={"guard_mode": "protect"}, store=store, agy_report=agy_rep, ts_ms=100_000)
    before_sent = len(sent)
    ev.evaluate(snapshot=snap, processes=big_proc, policies=pols, settings={"guard_mode": "protect"}, store=store, agy_report=agy_rep, ts_ms=115_000)
    assert len(sent) == before_sent + 1 and sent[-1] == (500, signal.SIGTERM)
    # Also evaluate ssd_temp_c enabled
    for p in pols:
        if p["rule_id"] == "ssd_temp_c":
            p["enabled"] = True
    ev.evaluate(snapshot=snap, processes=big_proc, policies=pols, settings={"guard_mode": "protect"}, store=store, agy_report=agy_rep, ts_ms=120_000)
    assert len(sent) == before_sent + 1

    # Protected #1 does NOT mask unprotected #2 when action_mode targets a process;
    # and state is keyed by (rule_id, target_key) so PID 502 gets its own sustain/cooldown.
    mixed_procs = [
        {"pid": 501, "uid": 0, "name": "rootproc", "footprint_bytes": 60 * GIB, "write_bps": 500 * MIB},
        {"pid": 502, "uid": 501, "name": "runaway", "footprint_bytes": 30 * GIB, "write_bps": 150 * MIB},
    ]
    for p in pols:
        if p["rule_id"] == "proc_write_rate_mibs":
            p["action_mode"] = "pause"
            p["sustain_sec"] = 0
            p["cooldown_sec"] = 60
    ev.evaluate(snapshot=snap, processes=mixed_procs, policies=pols, settings={"guard_mode": "protect"}, store=store, ts_ms=125_000)
    assert (502, signal.SIGSTOP) in sent
    # PID 500 stopped breaching -> pruned from _breach_started_ms; PID 502 started fresh sustain
    assert ("proc_footprint_gib", "pid:500") not in ev._breach_started_ms
    assert ("proc_footprint_gib", "pid:502") in ev._breach_started_ms
    assert ("proc_footprint_gib", "pid:500") in ev._last_fired_ms
    # After cooldown expires, stale _last_fired_ms key is pruned
    ev.evaluate(snapshot=snap, processes=[], policies=pols, settings={"guard_mode": "observe"}, store=store, ts_ms=200_000)
    assert ("proc_footprint_gib", "pid:500") not in ev._last_fired_ms

    # ssd_daily_write_gib is suppressed when uptime_sec < 300
    boot_snap = {**snap, "host": {**snap["host"], "uptime_sec": 120}, "ssd": {**snap["ssd"], "endurance": {"boot_gb_per_day": 9999.0}}}
    assert ev._extract_metric("ssd_daily_write_gib", boot_snap, [], None) == (None, "host", None)
    warm_snap = {**boot_snap, "host": {**snap["host"], "uptime_sec": 300}}
    assert ev._extract_metric("ssd_daily_write_gib", warm_snap, [], None)[0] is not None

    # CycleManager: missing, protected, busy, force_if_busy, cooldown
    cm = guardrails.CycleManager(cooldown_sec=60, kill_fn=lambda p, s: sent.append((p, s)), self_pid=10, parent_pid=9, current_uid=501)
    busy_rep = {"task_logs": {"hot_count": 1}, "sqlite_audit": {"total_wal_bytes": 20 * MIB}, "daemons": [{"pid": 502, "ls_version": "2.40.0"}]}
    pf = cm.preflight([999, 501, 502], processes_by_pid=procs, agy_report=busy_rep, ts_ms=1000)
    assert pf["plans"][0]["alive"] is False
    assert pf["plans"][1]["eligible"] is False
    assert pf["plans"][2]["busy"] is True and len(pf["plans"][2]["busy_reasons"]) == 3
    ex1 = cm.execute([999, 502], store=store, processes_by_pid=procs, agy_report=busy_rep, dry_run=False, force_if_busy=False, ts_ms=1000)
    assert [r["outcome"] for r in ex1["results"]] == ["denied", "denied"]
    ex2 = cm.execute([502], store=store, processes_by_pid=procs, agy_report=busy_rep, dry_run=False, force_if_busy=True, ts_ms=2000)
    assert ex2["results"][0]["ok"] is True and sent[-1] == (502, signal.SIGTERM)
    pf_cd = cm.preflight([502], processes_by_pid=procs, agy_report=empty_antigravity_report(), ts_ms=5000)
    assert pf_cd["plans"][0]["eligible"] is False and pf_cd["plans"][0]["cooldown_remaining_sec"] > 0

    # CycleManager: duplicate PIDs deduplicated preserving order; dry_run and failed kill roll back reservation
    sent_before_dup = len(sent)
    ex_dry = cm.execute([500, 500], store=store, processes_by_pid=procs, agy_report=empty_antigravity_report(), dry_run=True, ts_ms=5000)
    assert [r["pid"] for r in ex_dry["results"]] == [500]
    assert 500 not in cm._last_cycled_ms
    # Post-cooldown dry_run restores previous timestamp (not cur_ms and not deleted)
    cm.execute([502], store=store, processes_by_pid=procs, agy_report=empty_antigravity_report(), dry_run=True, force_if_busy=True, ts_ms=100_000)
    assert cm._last_cycled_ms[502] == 2000
    # Duplicate PIDs on live execute signal once and preserve order
    ex_dup = cm.execute([500, 502, 500], store=store, processes_by_pid=procs, agy_report=empty_antigravity_report(), dry_run=False, force_if_busy=True, ts_ms=100_000)
    assert [r["pid"] for r in ex_dup["results"]] == [500, 502]
    assert len(sent) == sent_before_dup + 2
    # Failed kill rolls back reservation
    cm_fail = guardrails.CycleManager(cooldown_sec=60, kill_fn=lambda _p, _s: (_ for _ in ()).throw(ProcessLookupError()), self_pid=10, parent_pid=9, current_uid=501)
    ex_fail = cm_fail.execute([500], store=store, processes_by_pid=procs, agy_report=empty_antigravity_report(), dry_run=False, ts_ms=1000)
    assert ex_fail["results"][0]["ok"] is False and 500 not in cm_fail._last_cycled_ms
    store.close()


def test_remediate_and_restore(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = GuardStore(memory_only=True)
    root = tmp_path / "gemini"
    qdir = tmp_path / "quarantine"
    tdir = root / "antigravity" / "brain" / "c1" / ".system_generated" / "tasks"
    ddir = root / "antigravity" / "daemon"
    cdir = root / "antigravity" / "crashes"
    tdir.mkdir(parents=True)
    ddir.mkdir(parents=True)
    cdir.mkdir(parents=True)

    old_log = tdir / "task-1.log"
    old_log.write_bytes(b"hello world\n" * 100)
    old_t = time.time() - 3600
    os.utime(old_log, (old_t, old_t))
    hot_log = tdir / "task-2.log"
    hot_log.write_bytes(b"hot")
    wrong_log = root / "task-3.log"
    wrong_log.write_bytes(b"x")
    sym_log = tdir / "task-sym.log"
    sym_log.symlink_to(old_log)
    dir_log = tdir / "task-dir.log"
    dir_log.mkdir()

    with pytest.raises(ValueError):
        guardrails.remediate_paths("bad", [], store=store, gemini_roots=[str(root)], quarantine_dir=str(qdir))

    # Denied cases + dry run
    res = guardrails.remediate_paths(
        "quarantine_task_log",
        ["", str(sym_log), "/etc/passwd", str(tdir / "task-missing.log"), str(dir_log), str(wrong_log), str(hot_log), str(old_log)],
        store=store, gemini_roots=[str(root)], quarantine_dir=str(qdir), dry_run=True,
    )
    assert [r["ok"] for r in res["results"]] == [False] * 7 + [True]

    # Daemon & crash validations
    hub_bad = ddir / "hub_bad.json"
    hub_bad.write_text("{", encoding="utf-8")
    hub_live = ddir / "hub_live.json"
    hub_live.write_text('{"pid": 10}', encoding="utf-8")
    hub_dead = ddir / "hub_dead.json"
    hub_dead.write_text('{"pid": 20}', encoding="utf-8")
    rd = guardrails.remediate_paths(
        "quarantine_stale_daemon",
        [str(wrong_log), str(hub_bad), str(hub_live), str(hub_dead)],
        store=store, gemini_roots=[str(root)], quarantine_dir=str(qdir),
        compress=False, dry_run=False, pid_alive_fn=lambda p: p == 10,
    )
    assert [r["ok"] for r in rd["results"]] == [False, False, False, True]

    cr_live = cdir / "crash_10_a.log"
    cr_live.write_text("x", encoding="utf-8")
    cr_dead = cdir / "crash_20_b.log"
    cr_dead.write_text("y", encoding="utf-8")
    rc = guardrails.remediate_paths(
        "quarantine_crash_log",
        [str(wrong_log), str(cr_live), str(cr_dead)],
        store=store, gemini_roots=[str(root)], quarantine_dir=str(qdir),
        dry_run=True, pid_alive_fn=lambda p: p == 10,
    )
    assert [r["ok"] for r in rc["results"]] == [False, False, True]

    # Dry-run OSError on sha256_file records "failed" (not 500) and overall_outcome == "failed"
    monkeypatch.setattr(guardrails, "sha256_file", lambda _p: (_ for _ in ()).throw(OSError("eio")))
    r_dry_err = guardrails.remediate_paths("quarantine_task_log", [str(old_log)], store=store, gemini_roots=[str(root)], quarantine_dir=str(qdir), dry_run=True)
    assert r_dry_err["results"][0]["outcome"] == "failed"
    assert store.list_audit(limit=1)["entries"][0]["outcome"] == "failed"
    monkeypatch.undo()

    # DB insert sqlite3.Error unlinks archive and records "failed"
    q_before = set(os.listdir(qdir))
    rows_before = len(store.list_quarantine_items())
    monkeypatch.setattr(store, "add_quarantine_item", lambda **kw: (_ for _ in ()).throw(sqlite3.OperationalError("locked")))
    r_db_err = guardrails.remediate_paths("quarantine_task_log", [str(old_log)], store=store, gemini_roots=[str(root)], quarantine_dir=str(qdir), dry_run=False)
    assert r_db_err["results"][0]["outcome"] == "failed"
    assert set(os.listdir(qdir)) == q_before and old_log.exists()
    assert store.list_audit(limit=1)["entries"][0]["outcome"] == "failed"
    monkeypatch.undo()

    # Archive failure path (unlink raises OSError -> deletes orphan DB row AND unlinks archive)
    real_unlink = os.unlink
    def _fail_unlink(p):
        if str(p) == os.path.realpath(old_log):
            raise OSError("eperm")
        return real_unlink(p)
    monkeypatch.setattr(os, "unlink", _fail_unlink)
    rf = guardrails.remediate_paths("quarantine_task_log", [str(old_log)], store=store, gemini_roots=[str(root)], quarantine_dir=str(qdir), dry_run=False)
    assert rf["results"][0]["outcome"] == "failed"
    assert len(store.list_quarantine_items()) == rows_before
    assert set(os.listdir(qdir)) == q_before
    assert store.list_audit(limit=1)["entries"][0]["outcome"] == "failed"
    monkeypatch.undo()

    # Real compressed quarantine (0o600 archive) + restore (dry_run, overwrite refusal, ok, already restored)
    orig_data = old_log.read_bytes()
    rq = guardrails.remediate_paths("quarantine_task_log", [str(old_log)], store=store, gemini_roots=[str(root)], quarantine_dir=str(qdir), compress=True, dry_run=False)
    item_id = rq["results"][0]["item_id"]
    assert not old_log.exists()
    q_rec = store.get_quarantine_item(item_id)
    assert q_rec is not None and stat.S_IMODE(os.stat(q_rec["archive_path"]).st_mode) == 0o600

    assert guardrails.restore_quarantine_item("bad/id", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir))[0] == 400
    assert guardrails.restore_quarantine_item("missing", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir))[0] == 404
    assert guardrails.restore_quarantine_item(item_id, store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir), dry_run=True)[0] == 200

    # Outside allowed roots
    assert guardrails.restore_quarantine_item(item_id, store=store, allowed_roots=[str(tmp_path / "other")], quarantine_dir=str(qdir))[0] == 403

    # Overwrite refused
    old_log.write_bytes(b"exists")
    assert guardrails.restore_quarantine_item(item_id, store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir))[0] == 409
    old_log.unlink()

    # Restore success + already restored
    st_code, rr = guardrails.restore_quarantine_item(item_id, store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir))
    assert st_code == 200 and rr["sha256_verified"] is True and old_log.read_bytes() == orig_data
    assert guardrails.restore_quarantine_item(item_id, store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir))[0] == 409

    # Restore edge cases: symlink archive, missing archive, missing parent, corrupt gzip, sha mismatch (dry & live)
    raw_arch = qdir / "raw.bin"
    raw_arch.write_bytes(b"corrupt")
    sym_arch = qdir / "sym.bin"
    sym_arch.symlink_to(raw_arch)
    store.add_quarantine_item(item_id="q-sym", item_kind="task_log", original_path=str(tdir / "a.log"), archive_path=str(sym_arch), original_bytes=1, archive_bytes=1, sha256_hex="0" * 64, compressed=False, reason="r")
    assert guardrails.restore_quarantine_item("q-sym", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir))[0] == 403

    store.add_quarantine_item(item_id="q-miss", item_kind="task_log", original_path=str(tdir / "a.log"), archive_path=str(qdir / "nope"), original_bytes=1, archive_bytes=1, sha256_hex="0" * 64, compressed=False, reason="r")
    assert guardrails.restore_quarantine_item("q-miss", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir))[0] == 404

    store.add_quarantine_item(item_id="q-nopar", item_kind="task_log", original_path=str(root / "gone_dir" / "a.log"), archive_path=str(raw_arch), original_bytes=1, archive_bytes=1, sha256_hex="0" * 64, compressed=False, reason="r")
    assert guardrails.restore_quarantine_item("q-nopar", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir))[0] == 409

    store.add_quarantine_item(item_id="q-badsha", item_kind="task_log", original_path=str(tdir / "b.log"), archive_path=str(raw_arch), original_bytes=7, archive_bytes=7, sha256_hex="0" * 64, compressed=False, reason="r")
    assert guardrails.restore_quarantine_item("q-badsha", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir), dry_run=True)[0] == 409
    assert guardrails.restore_quarantine_item("q-badsha", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir), dry_run=False)[0] == 409

    store.add_quarantine_item(item_id="q-badgz", item_kind="task_log", original_path=str(tdir / "c.log"), archive_path=str(raw_arch), original_bytes=7, archive_bytes=7, sha256_hex="0" * 64, compressed=True, reason="r")
    assert guardrails.restore_quarantine_item("q-badgz", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir), dry_run=True)[0] == 500
    assert guardrails.restore_quarantine_item("q-badgz", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir), dry_run=False)[0] == 500

    # Sensitive path refusal, original_bytes > cap, gzip decompression bomb > cap, and os.link race -> 409
    ssh_dir = root / ".ssh"
    ssh_dir.mkdir()
    store.add_quarantine_item(item_id="q-sens", item_kind="workspace_backup", original_path=str(ssh_dir / "config"), archive_path=str(raw_arch), original_bytes=7, archive_bytes=7, sha256_hex=hashlib.sha256(b"corrupt").hexdigest(), compressed=False, reason="r")
    assert guardrails.restore_quarantine_item("q-sens", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir), home_dir=str(root))[0] == 403

    bomb_arch = qdir / "bomb.gz"
    bomb_payload = b"A" * 1024
    with gzip.open(bomb_arch, "wb") as gz:
        gz.write(bomb_payload)
    store.add_quarantine_item(item_id="q-bigmeta", item_kind="task_log", original_path=str(tdir / "big.log"), archive_path=str(bomb_arch), original_bytes=1024, archive_bytes=bomb_arch.stat().st_size, sha256_hex=hashlib.sha256(bomb_payload).hexdigest(), compressed=True, reason="r")
    store.add_quarantine_item(item_id="q-bomb", item_kind="task_log", original_path=str(tdir / "bomb.log"), archive_path=str(bomb_arch), original_bytes=10, archive_bytes=bomb_arch.stat().st_size, sha256_hex=hashlib.sha256(bomb_payload).hexdigest(), compressed=True, reason="r")
    monkeypatch.setattr(guardrails, "MAX_QUARANTINE_FILE_BYTES", 64)
    assert guardrails.restore_quarantine_item("q-bigmeta", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir))[0] == 413
    assert guardrails.restore_quarantine_item("q-bomb", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir), dry_run=True)[0] == 413
    assert guardrails.restore_quarantine_item("q-bomb", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir), dry_run=False)[0] == 413
    assert not list(tdir.glob(".agy-restore-*"))
    monkeypatch.undo()

    race_target = tdir / "race.log"
    store.add_quarantine_item(item_id="q-race", item_kind="task_log", original_path=str(race_target), archive_path=str(raw_arch), original_bytes=7, archive_bytes=7, sha256_hex=hashlib.sha256(b"corrupt").hexdigest(), compressed=False, reason="r")
    monkeypatch.setattr(os, "link", lambda _s, _d: (_ for _ in ()).throw(FileExistsError("exists")))
    assert guardrails.restore_quarantine_item("q-race", store=store, allowed_roots=[str(root)], quarantine_dir=str(qdir))[0] == 409
    assert not list(tdir.glob(".agy-restore-*"))
    monkeypatch.undo()
    store.close()


def test_exporter_and_doctor(tmp_path: Path) -> None:
    store = GuardStore(memory_only=True)
    proc = make_raw_process(name="=CMD()", exe_path="/home/example/bin/app", user="tester")
    col = TelemetryCollector(StubPlatform([make_raw_sample(free_pct=15.0, processes=[proc], smart_overrides={"temperature_c": None})]))
    snap, _, _ = col.collect(ts_ms=1_700_000_000_000)
    rep = empty_antigravity_report()
    rep["roots_scanned"] = ["/home/example/.gemini"]

    with pytest.raises(ValueError):
        exporter.build_export("xml", snapshot=snap, agy_report=rep, alerts={}, audit_verify=store.verify_audit_chain(), storage_stats=store.get_storage_stats())

    for fmt in ("json", "csv", "markdown"):
        raw, mime, fname, sha = exporter.build_export(
            fmt, snapshot=snap, agy_report=rep, alerts=store.list_alerts(),
            audit_verify=store.verify_audit_chain(), storage_stats=store.get_storage_stats(),
            redact=True, home_dir="/home/example", ts_ms=1_700_000_000_000,
        )
        assert hashlib.sha256(raw).hexdigest() == sha
        txt = raw.decode("utf-8")
        assert "/home/example" not in txt and "devbox-local" not in txt
        if fmt == "json":
            assert json.loads(txt)["schema_version"] == SCHEMA_VERSION
        if fmt == "csv":
            assert "'=CMD()" in txt
        if fmt == "markdown":
            assert "Active Health Factors" in txt and "Unavailable" in txt

    # Path-boundary + realpath(home_dir) redaction (/home/al must not corrupt /home/alice)
    real_home = tmp_path / "real_al"
    real_home.mkdir()
    link_home = tmp_path / "al"
    link_home.symlink_to(real_home)
    red_txt = exporter._redact_string(
        f"/home/al/a /home/alice/b {link_home}/c {os.path.realpath(link_home)}/d",
        home_dir=str(link_home),
        hostname="",
        username="",
    )
    assert f"{link_home}" not in red_txt and os.path.realpath(link_home) not in red_txt
    assert "~/c ~/d" in red_txt
    assert exporter._redact_string("/home/al/x /home/alice/y /home/al", home_dir="/home/al", hostname="", username="al") == "~/x /home/alice/y ~"

    # Markdown table cell escaping for '|' and newlines
    md_snap = {
        **snap,
        "health": {
            **snap["health"],
            "factors": [{"label": "A|B", "severity": "warn\ning", "penalty": 5, "detail": "line1\r\nline2|end"}],
        },
    }
    md_raw, _, _, _ = exporter.build_export(
        "markdown", snapshot=md_snap, agy_report=rep, alerts=store.list_alerts(),
        audit_verify=store.verify_audit_chain(), storage_stats=store.get_storage_stats(),
        redact=False, ts_ms=1_700_000_000_000,
    )
    assert r"| A\|B | warn ing | -5 | line1 line2\|end |" in md_raw.decode("utf-8")

    assert exporter._csv_safe("-12.5") == "-12.5"
    assert exporter._csv_safe("+cmd") == "'+cmd"

    # Doctor: with store, without store (db_path), and without primary volume
    sc = AntigravityScanner(app_dirs=[], linux_app_dirs=[], vscode_ext_dirs=[])
    d1 = exporter.run_doctor(db_path=None, gemini_roots=[str(tmp_path)], collector=col, scanner=sc, store=store)
    assert d1["ok"] is True
    col_novol = TelemetryCollector(StubPlatform([make_raw_sample(volumes=[], smart_available=False)]))
    d2 = exporter.run_doctor(db_path=str(tmp_path / "new.db"), gemini_roots=[str(tmp_path / "missing")], collector=col_novol, scanner=sc, store=None)
    assert any(c["id"] == "disk_free" and c["status"] == "warn" for c in d2["checks"])
    assert any(c["id"] == "database" for c in d2["checks"])
    store.close()
