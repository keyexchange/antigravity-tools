"""Tests for agy_guard.store (4-tier SQLite, audit chain, budget, benchmark)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from agy_guard.collector import TelemetryCollector
from agy_guard.config import GENESIS_HASH, MIB, default_settings, now_ms
from agy_guard.store import GuardStore, _clamp_i64, _file_size, compute_audit_hash, run_storage_benchmark
from tests.conftest import StubPlatform, make_raw_sample


def _snap(ts_ms: int, **kw):
    col = TelemetryCollector(StubPlatform([make_raw_sample(**kw)]))
    snap, _p, deltas = col.collect(ts_ms=ts_ms)
    return snap, deltas


def test_store_file_db_rollups_smart_budget_and_ro(tmp_path: Path) -> None:
    assert _clamp_i64(None) is None
    assert _clamp_i64(True) is None
    assert _clamp_i64(1 << 100) == (1 << 63) - 1
    assert _file_size(str(tmp_path / "does-not-exist")) == 0

    db_path = tmp_path / "sub" / "guard.db"
    st = GuardStore(str(db_path), ring_capacity=50, daily_write_budget_bytes=10 * MIB)
    # Reader connection must be strictly query_only / read-only
    with pytest.raises(sqlite3.OperationalError):
        st._reader.execute("DELETE FROM policies")

    t0 = ((now_ms() // 86_400_000) - 1) * 86_400_000 + 3_600_000
    assert st.should_flush(300, ts_ms=t0) is False

    s1, d1 = _snap(t0, power_watts=10.0)
    d1["app_deltas"] = {
        "agy": {"category": "antigravity", "phys_written_bytes": 1000, "logical_written_bytes": 2000, "phys_read_bytes": 500, "peak_footprint_bytes": 100, "peak_cpu_pct": 5.0}
    }
    st.record_sample(s1, d1)

    # First should_flush initializes _last_flush_ms and returns False
    assert st.should_flush(300, ts_ms=t0) is False
    assert st.should_flush(300, ts_ms=t0 + 300_000) is True

    # Same 1m bucket + same SMART (delta-suppressed!) + None battery/temp merge
    s2, d2 = _snap(t0 + 2000, power_watts=None, smart_overrides={"temperature_c": None})
    d2["app_deltas"] = {
        "agy": {"category": "antigravity", "phys_written_bytes": 500, "logical_written_bytes": 500, "phys_read_bytes": 0, "peak_footprint_bytes": 200, "peak_cpu_pct": 9.0}
    }
    st.record_sample(s2, d2)

    # Pending 1m visible in 6h history and pending smart/writers visible
    h_6h = st.get_history("6h", ts_ms=t0 + 2000)
    assert h_6h["tier"] == "1m" and len(h_6h["points"]) == 1 and h_6h["points"][0]["sample_count"] == 2
    assert len(h_6h["smart_points"]) == 1
    assert h_6h["daily_writers"][0]["phys_written_bytes"] == 1500
    assert st.get_daily_writers(day_utc="1999-01-01") == []

    # Flush, then add another sample in same 1m bucket (with battery_watts float) to test DB+pending merge
    fl = st.flush(self_io=(1000, 2000), ts_ms=t0 + 2000)
    assert fl["flushed_smart"] == 1 and fl["flushed_writers"] == 1 and fl["flushed_rollups"] == 3
    assert st.flush(ts_ms=t0 + 2000)["flushed_rollups"] == 0

    s3, d3 = _snap(t0 + 4000, power_watts=20.0, smart_overrides={"bytes_written_total": 5_120_000_000_000 + 200 * MIB})
    d3["app_deltas"] = {
        "agy": {"category": "antigravity", "phys_written_bytes": 250, "logical_written_bytes": 250, "phys_read_bytes": 10, "peak_footprint_bytes": 300, "peak_cpu_pct": 12.0}
    }
    st.record_sample(s3, d3)
    h_merged = st.get_history("24h", ts_ms=t0 + 4000)
    assert h_merged["points"][0]["sample_count"] == 3
    assert h_merged["daily_writers"][0]["phys_written_bytes"] == 1750
    # Pending bucket older than since_ms is skipped
    assert st.get_history("6h", ts_ms=t0 + 10 * 3_600_000)["points"] == []
    assert st.get_history("30d", ts_ms=t0 + 4000)["tier"] == "1h"
    assert st.get_history("all", ts_ms=t0 + 4000)["tier"] == "1d"
    with pytest.raises(ValueError):
        st.get_history("99y")

    # Flush merging into existing SQLite bucket + write budget throttle + critical warning throttle
    st.flush(self_io=(5000, 6000), ts_ms=t0 + 4000)
    assert st.get_history("24h", ts_ms=t0 + 4000)["points"][0]["sample_count"] == 3
    st.set_budget_bytes(100)
    assert st.is_throttled() is True
    assert st.effective_flush_interval_sec(300) == 1800

    # Day rollover resets daily bytes; critical warning still throttles
    st.set_budget_bytes(10 * MIB)
    next_day = t0 + 86_400_000
    sb = st.get_self_budget(self_io=(5000, 6000), ts_ms=next_day)
    assert sb["physical_bytes_today"] == 0 and sb["throttled"] is False
    s_cw, d_cw = _snap(next_day, smart_overrides={"critical_warning": 1})
    st.record_sample(s_cw, d_cw)
    assert st.is_throttled() is True

    # Stats, compact, integrity, prune, rollback
    stats = st.get_storage_stats()
    assert stats["pragmas"]["page_size"] == 4096
    assert stats["pragmas"]["journal_mode"].lower() == "wal"
    assert stats["schema_version"] == 1
    st.set_last_benchmark({"sample_count": 10})
    assert st.get_storage_stats()["last_benchmark"] == {"sample_count": 10}
    assert st.integrity_check()["ok"] is True
    assert st.compact()["checkpoint"] is not None

    with pytest.raises(RuntimeError):
        with st._write_tx():
            st._writer.execute("INSERT INTO settings VALUES ('tmp', '1', 0)")
            raise RuntimeError("abort")
    assert st._reader.execute("SELECT * FROM settings WHERE setting_key='tmp'").fetchone() is None

    # Record a flush on current UTC day so reopen loads _day_* counters
    st.flush(ts_ms=None)
    st.close()
    st.close()  # idempotent
    assert st.flush()["flushed_rollups"] == 0

    # Reopen: loads initial state and ring-empty fallback queries 1m rollups
    st2 = GuardStore(str(db_path))
    assert st2._day_flush_count >= 1
    assert "disk0" in st2._last_smart_by_dev
    h_fb = st2.get_history("1h", ts_ms=next_day + 10_000)
    assert h_fb["tier"] == "ring" and len(h_fb["points"]) == 1
    deleted = st2.prune_retention(ts_ms=t0 + 4000 * 86_400_000)
    assert deleted >= 1
    st2.close()


def test_store_alerts_policies_settings_quarantine_audit_and_bench() -> None:
    st = GuardStore(memory_only=True)
    assert st.is_throttled() is False
    assert st.get_self_budget()["memory_only"] is True
    assert st.compact()["checkpoint"] is None

    # Alerts lifecycle: create, dedup, escalate, mute, expire mute, ack, resolve, reopen
    a1, n1 = st.upsert_alert(fingerprint="r:1", rule_id="cpu_total_pct", category="cpu", severity="warning", title="t", summary="s", remediation_hint="h", evidence={"x": 1}, ts_ms=1000)
    assert n1 is True
    a2, n2 = st.upsert_alert(fingerprint="r:1", rule_id="cpu_total_pct", category="cpu", severity="warning", title="t", summary="s", remediation_hint="h", evidence={"x": 2}, ts_ms=2000)
    assert n2 is False and a2["occurrence_count"] == 2
    a3, n3 = st.upsert_alert(fingerprint="r:1", rule_id="cpu_total_pct", category="cpu", severity="critical", title="t", summary="s", remediation_hint="h", evidence={"x": 3}, ts_ms=3000)
    assert n3 is True and a3["severity"] == "critical"

    st.upsert_alert(fingerprint="r:2", rule_id="wal_ratio", category="antigravity", severity="warning", title="w", summary="s", remediation_hint="h", evidence={}, ts_ms=3000)
    assert st.alerts_summary()["critical_open"] == 1
    assert st.alerts_summary()["warning_open"] == 1

    st.set_alert_state(a1["alert_id"], "muted", mute_minutes=10, ts_ms=3000)
    assert st.alert_counts()["muted_count"] == 1
    _, nm = st.upsert_alert(fingerprint="r:1", rule_id="cpu_total_pct", category="cpu", severity="critical", title="t", summary="s", remediation_hint="h", evidence={}, ts_ms=4000)
    assert nm is False
    _, ne = st.upsert_alert(fingerprint="r:1", rule_id="cpu_total_pct", category="cpu", severity="critical", title="t", summary="s", remediation_hint="h", evidence={}, ts_ms=3000 + 11 * 60_000)
    assert ne is True

    st.set_alert_state(a1["alert_id"], "acknowledged")
    assert st.alert_counts()["ack_count"] == 1
    st.set_alert_state(a1["alert_id"], "resolved")
    assert st.alert_counts()["resolved_count"] == 1
    assert st.list_alerts(state="resolved")["alerts"][0]["alert_id"] == a1["alert_id"]
    assert st.set_alert_state("missing", "open") is None
    with pytest.raises(ValueError):
        st.set_alert_state(a1["alert_id"], "bogus")
    with pytest.raises(ValueError):
        st.set_alert_state(a1["alert_id"], "muted", mute_minutes=0)

    # Policies diff-only + validation
    assert len(st.list_policies()) == 14
    assert st.update_policies([{"rule_id": "cpu_total_pct", "warn_threshold": 75.0}]) == 0
    assert st.update_policies([{"rule_id": "cpu_total_pct", "warn_threshold": 70.0, "enabled": False}]) == 1
    for bad in (
        [{"rule_id": "nope"}],
        [{"rule_id": "cpu_total_pct", "enabled": "yes"}],
        [{"rule_id": "cpu_total_pct", "warn_threshold": -1}],
        [{"rule_id": "cpu_total_pct", "warn_threshold": float("nan")}],
        [{"rule_id": "cpu_total_pct", "warn_threshold": float("inf")}],
        [{"rule_id": "cpu_total_pct", "crit_threshold": float("-inf")}],
        [{"rule_id": "cpu_total_pct", "crit_threshold": float("nan")}],
        [{"rule_id": "cpu_total_pct", "crit_threshold": True}],
        [{"rule_id": "cpu_total_pct", "action_mode": "explode"}],
        [{"rule_id": "cpu_total_pct", "cooldown_sec": -5}],
        [{"rule_id": "cpu_total_pct", "sustain_sec": 99999}],
    ):
        with pytest.raises(ValueError):
            st.update_policies(bad)

    # Settings diff-only + corrupt JSON tolerance
    assert st.save_settings({"rated_tbw": 600, "daily_write_budget_bytes": 2 * MIB}) == ["rated_tbw", "daily_write_budget_bytes"]
    assert st.save_settings({"rated_tbw": 600}) == []
    st._writer.execute("INSERT INTO settings VALUES ('guard_mode', '{bad', 0)")
    loaded = st.load_settings(default_settings())
    assert loaded["rated_tbw"] == 600 and loaded["guard_mode"] == "observe"

    # Quarantine CRUD
    qi = st.add_quarantine_item(item_id="q-1", item_kind="task_log", original_path="/a", archive_path="/b", original_bytes=10, archive_bytes=5, sha256_hex="0" * 64, compressed=True, reason="r")
    assert qi["compressed"] is True
    assert len(st.list_quarantine_items()) == 1
    assert st.get_quarantine_item("q-1")["status"] == "quarantined"
    assert st.get_quarantine_item("none") is None
    st.update_quarantine_status("q-1", "restored")
    assert st.get_quarantine_item("q-1")["status"] == "restored"
    st.delete_quarantine_item("q-1")
    assert st.get_quarantine_item("q-1") is None

    # Scan runs
    st.record_scan_run(scan_id="s1", started_at_ms=1, finished_at_ms=2, duration_ms=1, summary={"ok": True})
    assert st.get_storage_stats()["tiers"]["scan_runs_count"] == 1

    # Audit hash chain + all 3 tamper modes
    e1 = st.append_audit(actor="a\nb", action="act", target="t\r1", outcome="ok", detail={"b": 2, "a": 1}, created_at_ms=100)
    assert e1["prev_hash"] == GENESIS_HASH and e1["actor"] == "a b" and e1["detail_json"] == '{"a":1,"b":2}'
    assert e1["entry_hash"] == compute_audit_hash(seq=1, created_at_ms=100, actor="a b", action="act", target="t 1", outcome="ok", detail_json='{"a":1,"b":2}', prev_hash=GENESIS_HASH)
    e2 = st.append_audit(actor="a", action="act2", target="t2", outcome="dry_run", created_at_ms=200)
    assert st.list_audit()["total_entries"] == 2
    assert st.verify_audit_chain() == {"valid": True, "checked_entries": 2, "head_hash": e2["entry_hash"], "broken_seq": None, "reason": None}

    st._writer.execute("UPDATE audit_log SET detail_json = '{\"tampered\":1}' WHERE seq = 2")
    assert st.verify_audit_chain()["broken_seq"] == 2
    st._writer.execute("UPDATE audit_log SET prev_hash = ? WHERE seq = 2", ("f" * 64,))
    assert "Previous hash" in st.verify_audit_chain()["reason"]
    st._writer.execute("DELETE FROM audit_log WHERE seq = 1")
    assert "Sequence gap" in st.verify_audit_chain()["reason"]
    st.close()

    # Benchmark
    bench = run_storage_benchmark(sample_count=30, flush_batch_size=15)
    assert [m["mode"] for m in bench["modes"]] == ["naive_json_rewrite", "naive_sqlite_32k_full", "coalesced_sqlite_4k_strict"]
    assert bench["modes"][2]["amp_vs_coalesced"] == 1.0
    assert bench["modes"][1]["bytes_written_est"] > bench["modes"][2]["bytes_written_est"]


def test_store_v11_lifecycle_and_integrity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # __init__ failure closes both _writer and _reader
    opened: list[sqlite3.Connection] = []
    real_connect = sqlite3.connect

    def _track_connect(*a, **kw):
        conn = real_connect(*a, **kw)
        opened.append(conn)
        return conn

    monkeypatch.setattr(sqlite3, "connect", _track_connect)
    monkeypatch.setattr(GuardStore, "_load_initial_state", lambda self: (_ for _ in ()).throw(RuntimeError("init fail")))
    with pytest.raises(RuntimeError, match="init fail"):
        GuardStore(str(tmp_path / "fail.db"))
    assert len(opened) == 2
    for conn in opened:
        with pytest.raises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")
    monkeypatch.undo()

    # get_self_budget(self_io=None) preserves _last_self_io; WAL shrink does not add bytes
    db_path = tmp_path / "life.db"
    st = GuardStore(str(db_path))
    t0 = now_ms()
    st.get_self_budget(self_io=(10_000, 20_000), ts_ms=t0)
    sb_none = st.get_self_budget(ts_ms=t0 + 1000)
    assert sb_none["proc_phys_written_bytes"] == 10_000
    assert sb_none["proc_logical_written_bytes"] == 20_000
    assert st._last_self_io == (10_000, 20_000)
    assert st.get_storage_stats()["self_budget"]["proc_phys_written_bytes"] == 10_000

    # WAL shrink: ensure WAL is non-empty, set previous WAL larger than current, verify no growth added
    st.append_audit(actor="test", action="wal.seed", target="db", outcome="ok")
    cur_db = _file_size(st.db_path)
    cur_wal = _file_size(f"{st.db_path}-wal")
    assert cur_wal > 0
    st._last_file_bytes = (cur_db, cur_wal + 100_000)
    before_phys = st._day_phys_bytes
    st._observe_self_writes(None, t0 + 2000)
    assert st._day_phys_bytes == before_phys

    # _write_tx does not fail if transaction was already rolled back
    with pytest.raises(RuntimeError, match="already"):
        with st._write_tx():
            st._writer.execute("ROLLBACK")
            raise RuntimeError("already")

    # flush() rollback does NOT advance _last_prune_ms or _day_flush_count
    s1, d1 = _snap(t0)
    st.record_sample(s1, d1)
    assert st._last_prune_ms == 0 and st._day_flush_count == 0
    monkeypatch.setattr(st, "_prune_locked", lambda *a: (_ for _ in ()).throw(sqlite3.OperationalError("prune boom")))
    with pytest.raises(sqlite3.OperationalError, match="prune boom"):
        st.flush(ts_ms=t0)
    assert st._last_prune_ms == 0 and st._day_flush_count == 0
    assert len(st._pending["1m"]) == 1
    monkeypatch.undo()

    # Also test failure AFTER _prune_locked succeeded inside the same tx (on self_write_daily / COMMIT)
    st._writer.execute(
        "CREATE TRIGGER fail_swd BEFORE INSERT ON self_write_daily BEGIN SELECT RAISE(ABORT, 'swd fail'); END"
    )
    with pytest.raises(sqlite3.IntegrityError, match="swd fail"):
        st.flush(ts_ms=t0)
    assert st._last_prune_ms == 0 and st._day_flush_count == 0
    st._writer.execute("DROP TRIGGER fail_swd")
    st.flush(ts_ms=t0)
    assert st._last_prune_ms == t0 and st._day_flush_count == 1

    # get_smart_history clamps to limit even when _pending_smart is non-empty
    s2, d2 = _snap(t0 + 5000, smart_overrides={"percentage_used": 9})
    s3, d3 = _snap(t0 + 6000, smart_overrides={"percentage_used": 10})
    st.record_sample(s2, d2)
    st.record_sample(s3, d3)
    assert len(st.get_smart_history(limit=2)) == 2
    assert len(st.get_smart_history(limit=1)) == 1

    # close() forwards custom retention days and still closes on flush() error
    seen_ret: list[tuple[int, int, int]] = []

    def _boom_flush(**kw):
        seen_ret.append((kw["retention_1m_days"], kw["retention_1h_days"], kw["retention_1d_days"]))
        raise RuntimeError("flush boom")

    monkeypatch.setattr(st, "flush", _boom_flush)
    with pytest.raises(RuntimeError, match="flush boom"):
        st.close(retention_1m_days=3, retention_1h_days=30, retention_1d_days=90)
    assert seen_ret == [(3, 30, 90)]
    assert st._closed is True
    with pytest.raises(sqlite3.ProgrammingError):
        st._reader.execute("SELECT 1")
    with pytest.raises(sqlite3.ProgrammingError):
        st._writer.execute("SELECT 1")
    monkeypatch.undo()

    # verify_audit_chain detects CR/LF tampering in actor/action/target/outcome even if hash recomputed
    for field in ("actor", "action", "target", "outcome"):
        for ch in ("\n", "\r"):
            ms = GuardStore(memory_only=True)
            e = ms.append_audit(actor="adm", action="act", target="tgt", outcome="ok", created_at_ms=10)
            vals = {"actor": "adm", "action": "act", "target": "tgt", "outcome": "ok"}
            vals[field] = f"x{ch}y"
            forged = compute_audit_hash(
                seq=1, created_at_ms=10, detail_json=e["detail_json"], prev_hash=GENESIS_HASH, **vals
            )
            if field == "outcome":
                # Simulate raw-file tampering bypassing the SQLite CHECK constraint on outcome.
                ms._writer.execute("PRAGMA ignore_check_constraints = ON")
            ms._writer.execute(
                "UPDATE audit_log SET actor=?, action=?, target=?, outcome=?, entry_hash=? WHERE seq=1",
                (vals["actor"], vals["action"], vals["target"], vals["outcome"], forged),
            )
            res = ms.verify_audit_chain()
            assert res["valid"] is False and res["broken_seq"] == 1 and field in res["reason"]
            ms.close()

    # verify_audit_chain streams cleanly across multiple fetchmany(500) batches
    ms_big = GuardStore(memory_only=True)
    for idx in range(505):
        ms_big.append_audit(actor="adm", action="tick", target=f"t{idx}", outcome="ok", created_at_ms=1000 + idx)
    big_res = ms_big.verify_audit_chain()
    assert big_res["valid"] is True and big_res["checked_entries"] == 505
    ms_big.close()
