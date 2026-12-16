"""Four-tier low-write SQLite persistence, audit hash chain, and storage benchmark.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
import tempfile
import threading
import time
import uuid
from collections import deque
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any
from urllib.parse import quote

from .config import (
    ALLOWED_ACTION_MODES,
    ALLOWED_ALERT_STATES,
    DB_SCHEMA_VERSION,
    DEFAULT_DAILY_WRITE_BUDGET_BYTES,
    DEFAULT_FLUSH_INTERVAL_SEC,
    DEFAULT_POLICIES,
    DEFAULT_RETENTION_1D_DAYS,
    DEFAULT_RETENTION_1H_DAYS,
    DEFAULT_RETENTION_1M_DAYS,
    DEFAULT_RING_CAPACITY,
    EDITION,
    GENESIS_HASH,
    MIB,
    VERSION,
    canonical_json,
    load_schema_sql,
    now_ms,
    sanitize_single_line,
    utc_day_str,
)

_MAX_I64 = (1 << 63) - 1
_BUCKET_1M_MS = 60_000
_BUCKET_1H_MS = 3_600_000
_BUCKET_1D_MS = 86_400_000
_SMART_MIN_DELTA_BYTES = 100 * MIB
_SMART_MAX_INTERVAL_MS = 3_600_000

_RANGE_WINDOWS_MS: dict[str, tuple[str, int | None]] = {
    "1m": ("ring", 60_000),
    "5m": ("ring", 5 * 60_000),
    "15m": ("ring", 15 * 60_000),
    "1h": ("ring", 60 * 60_000),
    "6h": ("1m", 6 * 3_600_000),
    "24h": ("1m", 24 * 3_600_000),
    "7d": ("1m", 7 * 86_400_000),
    "30d": ("1h", 30 * 86_400_000),
    "1y": ("1h", 365 * 86_400_000),
    "all": ("1d", None),
}

_ROLLUP_COLS = (
    "bucket_ts_ms, sample_count, cpu_avg_pct, cpu_max_pct, load_1m_avg, "
    "mem_used_avg_bytes, mem_used_max_bytes, mem_pressure_max, swap_used_max_bytes, "
    "swapout_delta_bytes, disk_read_delta_bytes, disk_write_delta_bytes, "
    "disk_write_max_bps, disk_read_max_bps, agy_write_delta_bytes, "
    "agy_footprint_max_bytes, agy_cpu_avg_pct, nvme_temp_max_c, battery_watts_avg, "
    "net_rx_delta_bytes, net_tx_delta_bytes, open_fds_max, health_score_min"
)

# Hardcoded literal SQL maps (zero dynamic table interpolation).
_SELECT_ROLLUP_SQL: dict[str, str] = {
    "1m": f"SELECT {_ROLLUP_COLS} FROM rollups_1m WHERE bucket_ts_ms >= ? ORDER BY bucket_ts_ms ASC",
    "1h": f"SELECT {_ROLLUP_COLS} FROM rollups_1h WHERE bucket_ts_ms >= ? ORDER BY bucket_ts_ms ASC",
    "1d": f"SELECT {_ROLLUP_COLS} FROM rollups_1d WHERE bucket_ts_ms >= ? ORDER BY bucket_ts_ms ASC",
}

_SELECT_ONE_ROLLUP_SQL: dict[str, str] = {
    "1m": f"SELECT {_ROLLUP_COLS} FROM rollups_1m WHERE bucket_ts_ms = ?",
    "1h": f"SELECT {_ROLLUP_COLS} FROM rollups_1h WHERE bucket_ts_ms = ?",
    "1d": f"SELECT {_ROLLUP_COLS} FROM rollups_1d WHERE bucket_ts_ms = ?",
}

_UPSERT_ROLLUP_SQL: dict[str, str] = {
    "1m": f"INSERT OR REPLACE INTO rollups_1m ({_ROLLUP_COLS}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    "1h": f"INSERT OR REPLACE INTO rollups_1h ({_ROLLUP_COLS}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    "1d": f"INSERT OR REPLACE INTO rollups_1d ({_ROLLUP_COLS}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
}

_COUNT_SQL: dict[str, str] = {
    "rollups_1m_count": "SELECT COUNT(*) FROM rollups_1m",
    "rollups_1h_count": "SELECT COUNT(*) FROM rollups_1h",
    "rollups_1d_count": "SELECT COUNT(*) FROM rollups_1d",
    "smart_snapshots_count": "SELECT COUNT(*) FROM smart_snapshots",
    "process_writes_daily_count": "SELECT COUNT(*) FROM process_writes_daily",
    "alerts_count": "SELECT COUNT(*) FROM alerts",
    "policies_count": "SELECT COUNT(*) FROM policies",
    "quarantine_count": "SELECT COUNT(*) FROM quarantine_items",
    "audit_count": "SELECT COUNT(*) FROM audit_log",
    "scan_runs_count": "SELECT COUNT(*) FROM scan_runs",
}


def _clamp_i64(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    iv = int(val)
    return min(_MAX_I64, max(0, iv))


def _file_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def compute_audit_hash(
    *,
    seq: int,
    created_at_ms: int,
    actor: str,
    action: str,
    target: str,
    outcome: str,
    detail_json: str,
    prev_hash: str,
) -> str:
    """Compute the canonical SHA-256 hash for an audit_log row (CONTRACT section 2)."""
    payload = (
        f"{seq}\n{created_at_ms}\n{actor}\n{action}\n"
        f"{target}\n{outcome}\n{detail_json}\n{prev_hash}"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def snapshot_to_history_point(snapshot: Mapping[str, Any], deltas: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a live Snapshot and tick deltas into a single HistoryPoint."""
    cpu = snapshot["cpu"]
    mem = snapshot["memory"]
    io_s = snapshot["ssd"]["io"]
    smart = snapshot["ssd"]["smart"]
    ps = snapshot["processes_summary"]
    batt = snapshot["battery"]
    fds = snapshot["fds"]
    nvme_t = smart.get("temperature_c")
    batt_w = batt.get("power_watts")
    return {
        "ts_ms": int(snapshot["captured_at_ms"]),
        "sample_count": 1,
        "cpu_avg_pct": float(cpu["total_pct"]),
        "cpu_max_pct": float(cpu["total_pct"]),
        "load_1m_avg": float(cpu["load_1m"]),
        "mem_used_avg_bytes": int(mem["used_bytes"]),
        "mem_used_max_bytes": int(mem["used_bytes"]),
        "mem_pressure_max": int(mem["pressure_level"]),
        "swap_used_max_bytes": int(mem["swap_used_bytes"]),
        "swapout_delta_bytes": int(deltas.get("swapout_delta_bytes", 0)),
        "disk_read_delta_bytes": int(deltas.get("disk_read_delta_bytes", 0)),
        "disk_write_delta_bytes": int(deltas.get("disk_write_delta_bytes", 0)),
        "disk_write_max_bps": float(io_s["write_bps"]),
        "disk_read_max_bps": float(io_s["read_bps"]),
        "agy_write_delta_bytes": int(deltas.get("agy_write_delta_bytes", 0)),
        "agy_footprint_max_bytes": int(ps["agy_footprint_bytes"]),
        "agy_cpu_avg_pct": float(ps["agy_cpu_pct"]),
        "nvme_temp_max_c": float(nvme_t) if isinstance(nvme_t, int | float) else None,
        "battery_watts_avg": float(batt_w) if isinstance(batt_w, int | float) else None,
        "net_rx_delta_bytes": int(deltas.get("net_rx_delta_bytes", 0)),
        "net_tx_delta_bytes": int(deltas.get("net_tx_delta_bytes", 0)),
        "open_fds_max": int(fds["open_fds"]),
        "health_score_min": int(snapshot["health"]["score"]),
    }


def merge_history_points(base: Mapping[str, Any], incoming: Mapping[str, Any], bucket_ts_ms: int) -> dict[str, Any]:
    """Merge two HistoryPoint records into one weighted rollup bucket."""
    n1 = int(base["sample_count"])
    n2 = int(incoming["sample_count"])
    nt = n1 + n2

    def _wavg(k: str) -> float:
        return round((float(base[k]) * n1 + float(incoming[k]) * n2) / nt, 3)

    t1, t2 = base["nvme_temp_max_c"], incoming["nvme_temp_max_c"]
    temp_max = max(t1, t2) if (t1 is not None and t2 is not None) else (t1 if t1 is not None else t2)

    b1, b2 = base["battery_watts_avg"], incoming["battery_watts_avg"]
    if b1 is not None and b2 is not None:
        batt_avg: float | None = round((float(b1) * n1 + float(b2) * n2) / nt, 3)
    else:
        batt_avg = b1 if b1 is not None else b2

    return {
        "ts_ms": bucket_ts_ms,
        "sample_count": nt,
        "cpu_avg_pct": _wavg("cpu_avg_pct"),
        "cpu_max_pct": max(float(base["cpu_max_pct"]), float(incoming["cpu_max_pct"])),
        "load_1m_avg": _wavg("load_1m_avg"),
        "mem_used_avg_bytes": int(round((int(base["mem_used_avg_bytes"]) * n1 + int(incoming["mem_used_avg_bytes"]) * n2) / nt)),
        "mem_used_max_bytes": max(int(base["mem_used_max_bytes"]), int(incoming["mem_used_max_bytes"])),
        "mem_pressure_max": max(int(base["mem_pressure_max"]), int(incoming["mem_pressure_max"])),
        "swap_used_max_bytes": max(int(base["swap_used_max_bytes"]), int(incoming["swap_used_max_bytes"])),
        "swapout_delta_bytes": int(base["swapout_delta_bytes"]) + int(incoming["swapout_delta_bytes"]),
        "disk_read_delta_bytes": int(base["disk_read_delta_bytes"]) + int(incoming["disk_read_delta_bytes"]),
        "disk_write_delta_bytes": int(base["disk_write_delta_bytes"]) + int(incoming["disk_write_delta_bytes"]),
        "disk_write_max_bps": max(float(base["disk_write_max_bps"]), float(incoming["disk_write_max_bps"])),
        "disk_read_max_bps": max(float(base["disk_read_max_bps"]), float(incoming["disk_read_max_bps"])),
        "agy_write_delta_bytes": int(base["agy_write_delta_bytes"]) + int(incoming["agy_write_delta_bytes"]),
        "agy_footprint_max_bytes": max(int(base["agy_footprint_max_bytes"]), int(incoming["agy_footprint_max_bytes"])),
        "agy_cpu_avg_pct": _wavg("agy_cpu_avg_pct"),
        "nvme_temp_max_c": temp_max,
        "battery_watts_avg": batt_avg,
        "net_rx_delta_bytes": int(base["net_rx_delta_bytes"]) + int(incoming["net_rx_delta_bytes"]),
        "net_tx_delta_bytes": int(base["net_tx_delta_bytes"]) + int(incoming["net_tx_delta_bytes"]),
        "open_fds_max": max(int(base["open_fds_max"]), int(incoming["open_fds_max"])),
        "health_score_min": min(int(base["health_score_min"]), int(incoming["health_score_min"])),
    }


def _row_to_history_point(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["ts_ms"] = d.pop("bucket_ts_ms")
    return d


def _point_to_tuple(pt: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        int(pt["ts_ms"]),
        int(pt["sample_count"]),
        float(pt["cpu_avg_pct"]),
        float(pt["cpu_max_pct"]),
        float(pt["load_1m_avg"]),
        int(pt["mem_used_avg_bytes"]),
        int(pt["mem_used_max_bytes"]),
        int(pt["mem_pressure_max"]),
        int(pt["swap_used_max_bytes"]),
        int(pt["swapout_delta_bytes"]),
        int(pt["disk_read_delta_bytes"]),
        int(pt["disk_write_delta_bytes"]),
        float(pt["disk_write_max_bps"]),
        float(pt["disk_read_max_bps"]),
        int(pt["agy_write_delta_bytes"]),
        int(pt["agy_footprint_max_bytes"]),
        float(pt["agy_cpu_avg_pct"]),
        pt["nvme_temp_max_c"],
        pt["battery_watts_avg"],
        int(pt["net_rx_delta_bytes"]),
        int(pt["net_tx_delta_bytes"]),
        int(pt["open_fds_max"]),
        int(pt["health_score_min"]),
    )


def _row_to_policy(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["enabled"] = bool(d["enabled"])
    return d


def _row_to_quarantine(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["compressed"] = bool(d["compressed"])
    return d


class GuardStore:
    """Thread-safe 4-tier persistence store with separate read-only SQLite connection."""

    def __init__(
        self,
        db_path: str | None = None,
        *,
        memory_only: bool = False,
        ring_capacity: int = DEFAULT_RING_CAPACITY,
        daily_write_budget_bytes: int = DEFAULT_DAILY_WRITE_BUDGET_BYTES,
    ) -> None:
        self.memory_only = memory_only or not db_path or db_path == ":memory:"
        self.db_path = ":memory:" if self.memory_only else os.path.realpath(os.path.expanduser(str(db_path)))
        self._lock = threading.RLock()
        self._closed = False
        self._ring: deque[dict[str, Any]] = deque(maxlen=max(10, int(ring_capacity)))
        self._pending: dict[str, dict[int, dict[str, Any]]] = {"1m": {}, "1h": {}, "1d": {}}
        self._pending_writers: dict[tuple[str, str], dict[str, Any]] = {}
        self._pending_smart: list[dict[str, Any]] = []
        self._last_smart_by_dev: dict[str, dict[str, Any]] = {}
        self._budget_bytes = int(daily_write_budget_bytes)
        self._critical_warning_active = False
        self._last_flush_ms: int | None = None
        self._last_prune_ms: int = 0
        self._last_benchmark: dict[str, Any] | None = None
        self._last_self_io: tuple[int, int] | None = None
        self._last_file_bytes: tuple[int, int] = (0, 0)
        self._day_utc = utc_day_str(now_ms())
        self._day_phys_bytes = 0
        self._day_logical_bytes = 0
        self._day_flush_count = 0

        writer: sqlite3.Connection | None = None
        reader: sqlite3.Connection | None = None
        try:
            if not self.memory_only:
                parent = os.path.dirname(self.db_path)
                if parent:
                    os.makedirs(parent, mode=0o700, exist_ok=True)
                existed = os.path.exists(self.db_path)
                writer = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
                if not existed:
                    os.chmod(self.db_path, 0o600)
            else:
                writer = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
            writer.row_factory = sqlite3.Row
            self._writer = writer
            self._apply_writer_pragmas()
            self._init_schema()

            if not self.memory_only:
                ro_uri = f"file:{quote(self.db_path, safe='/')}?mode=ro"
                reader = sqlite3.connect(ro_uri, uri=True, check_same_thread=False, isolation_level=None)
                reader.row_factory = sqlite3.Row
                reader.execute("PRAGMA query_only = ON")
                reader.execute("PRAGMA temp_store = MEMORY")
                reader.execute("PRAGMA busy_timeout = 5000")
                self._reader = reader
                self._last_file_bytes = (_file_size(self.db_path), _file_size(f"{self.db_path}-wal"))
            else:
                # In-memory SQLite has no separate file descriptor; guarded by self._lock.
                self._reader = writer

            self._load_initial_state()
        except BaseException:
            if reader is not None:
                reader.close()
            if writer is not None:
                writer.close()
            self._closed = True
            raise

    def _apply_writer_pragmas(self) -> None:
        self._writer.execute("PRAGMA page_size = 4096")
        self._writer.execute("PRAGMA auto_vacuum = INCREMENTAL")
        if not self.memory_only:
            self._writer.execute("PRAGMA journal_mode = WAL")
        self._writer.execute("PRAGMA synchronous = NORMAL")
        self._writer.execute("PRAGMA temp_store = MEMORY")
        self._writer.execute("PRAGMA wal_autocheckpoint = 256")
        self._writer.execute("PRAGMA journal_size_limit = 4194304")
        self._writer.execute("PRAGMA busy_timeout = 5000")
        self._writer.execute("PRAGMA foreign_keys = ON")
        self._writer.execute("PRAGMA cache_size = -4096")

    @contextmanager
    def _write_tx(self) -> Iterator[None]:
        self._writer.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            if self._writer.in_transaction:
                self._writer.execute("ROLLBACK")
            raise
        self._writer.execute("COMMIT")

    def _init_schema(self) -> None:
        self._writer.executescript(load_schema_sql())
        ts = now_ms()
        with self._write_tx():
            self._writer.execute(
                "INSERT OR IGNORE INTO schema_migrations (schema_version, applied_at_ms, applied_by, description) "
                "VALUES (?, ?, ?, ?)",
                (DB_SCHEMA_VERSION, ts, f"agy-guard-{EDITION}/{VERSION}", "Initial canonical v1 schema"),
            )
            for pol in DEFAULT_POLICIES:
                self._writer.execute(
                    "INSERT OR IGNORE INTO policies "
                    "(rule_id, label, category, enabled, warn_threshold, crit_threshold, unit, "
                    "action_mode, cooldown_sec, sustain_sec, updated_at_ms) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        pol["rule_id"],
                        pol["label"],
                        pol["category"],
                        1 if pol["enabled"] else 0,
                        float(pol["warn_threshold"]),
                        float(pol["crit_threshold"]),
                        pol["unit"],
                        pol["action_mode"],
                        int(pol["cooldown_sec"]),
                        int(pol["sustain_sec"]),
                        ts,
                    ),
                )

    def _load_initial_state(self) -> None:
        row = self._reader.execute(
            "SELECT flush_count, logical_bytes, physical_bytes FROM self_write_daily WHERE day_utc = ?",
            (self._day_utc,),
        ).fetchone()
        if row is not None:
            self._day_flush_count = int(row["flush_count"])
            self._day_logical_bytes = int(row["logical_bytes"])
            self._day_phys_bytes = int(row["physical_bytes"])
        smart_rows = self._reader.execute(
            "SELECT * FROM smart_snapshots ORDER BY captured_at_ms DESC LIMIT 16"
        ).fetchall()
        for srow in smart_rows:
            dev = srow["device_id"]
            if dev not in self._last_smart_by_dev:
                self._last_smart_by_dev[dev] = dict(srow)

    def set_budget_bytes(self, budget_bytes: int) -> None:
        with self._lock:
            self._budget_bytes = max(1, int(budget_bytes))

    def _roll_day_if_needed(self, ts_ms: int) -> None:
        day = utc_day_str(ts_ms)
        if day != self._day_utc:
            self._day_utc = day
            self._day_phys_bytes = 0
            self._day_logical_bytes = 0
            self._day_flush_count = 0

    def _observe_self_writes(self, self_io: tuple[int, int] | None, ts_ms: int) -> None:
        self._roll_day_if_needed(ts_ms)
        if self.memory_only:
            return
        phys_delta = 0
        log_delta = 0
        if self_io is not None:
            if self._last_self_io is not None:
                phys_delta = max(0, self_io[0] - self._last_self_io[0])
                log_delta = max(0, self_io[1] - self._last_self_io[1])
            self._last_self_io = self_io
        db_b = _file_size(self.db_path)
        wal_b = _file_size(f"{self.db_path}-wal")
        prev_db, prev_wal = self._last_file_bytes
        file_delta = max(0, db_b - prev_db) + max(0, wal_b - prev_wal)
        self._last_file_bytes = (db_b, wal_b)
        self._day_phys_bytes += max(phys_delta, file_delta)
        self._day_logical_bytes += max(log_delta, file_delta)

    def is_throttled(self) -> bool:
        with self._lock:
            if self.memory_only:
                return False
            return self._critical_warning_active or self._day_phys_bytes >= self._budget_bytes

    def effective_flush_interval_sec(self, configured_sec: int) -> int:
        if self.is_throttled():
            return max(configured_sec * 4, 1800)
        return configured_sec

    def should_flush(self, configured_sec: int, ts_ms: int | None = None) -> bool:
        cur_ms = now_ms() if ts_ms is None else ts_ms
        with self._lock:
            has_pending = bool(
                self._pending["1m"] or self._pending_writers or self._pending_smart
            )
            if not has_pending:
                return False
            interval_ms = self.effective_flush_interval_sec(configured_sec) * 1000
            if self._last_flush_ms is None:
                self._last_flush_ms = cur_ms
                return False
            return (cur_ms - self._last_flush_ms) >= interval_ms

    def record_sample(self, snapshot: Mapping[str, Any], deltas: Mapping[str, Any]) -> None:
        """Append a live sample to Tier 0 RAM ring and accumulate Tier 1/2/3 rollups."""
        pt = snapshot_to_history_point(snapshot, deltas)
        ts_ms = pt["ts_ms"]
        day = utc_day_str(ts_ms)
        with self._lock:
            self._ring.append(pt)
            for tier, width in (("1m", _BUCKET_1M_MS), ("1h", _BUCKET_1H_MS), ("1d", _BUCKET_1D_MS)):
                b_ts = (ts_ms // width) * width
                cur = self._pending[tier].get(b_ts)
                if cur is None:
                    copied = dict(pt)
                    copied["ts_ms"] = b_ts
                    self._pending[tier][b_ts] = copied
                else:
                    self._pending[tier][b_ts] = merge_history_points(cur, pt, b_ts)

            for app_group, ad in (deltas.get("app_deltas") or {}).items():
                key = (day, app_group)
                existing = self._pending_writers.get(key)
                if existing is None:
                    self._pending_writers[key] = {
                        "day_utc": day,
                        "app_group": app_group,
                        "category": ad["category"],
                        "phys_written_bytes": int(ad["phys_written_bytes"]),
                        "logical_written_bytes": int(ad["logical_written_bytes"]),
                        "phys_read_bytes": int(ad["phys_read_bytes"]),
                        "peak_footprint_bytes": int(ad["peak_footprint_bytes"]),
                        "peak_cpu_pct": float(ad["peak_cpu_pct"]),
                        "updated_at_ms": ts_ms,
                    }
                else:
                    existing["phys_written_bytes"] += int(ad["phys_written_bytes"])
                    existing["logical_written_bytes"] += int(ad["logical_written_bytes"])
                    existing["phys_read_bytes"] += int(ad["phys_read_bytes"])
                    existing["peak_footprint_bytes"] = max(existing["peak_footprint_bytes"], int(ad["peak_footprint_bytes"]))
                    existing["peak_cpu_pct"] = max(existing["peak_cpu_pct"], float(ad["peak_cpu_pct"]))
                    existing["updated_at_ms"] = ts_ms

            ssd = snapshot["ssd"]
            smart = ssd["smart"]
            self._critical_warning_active = int(smart.get("critical_warning") or 0) != 0
            if ssd.get("available"):
                self._maybe_queue_smart(ssd, ts_ms)

    def _maybe_queue_smart(self, ssd: Mapping[str, Any], ts_ms: int) -> None:
        dev = str(ssd["device_id"])
        smart = ssd["smart"]
        candidate = {
            "device_id": dev,
            "captured_at_ms": ts_ms,
            "model_name": str(ssd.get("model_name") or ""),
            "firmware_rev": str(ssd.get("firmware_rev") or ""),
            "serial_masked": str(ssd.get("serial_masked") or "****"),
            "capacity_bytes": int(ssd.get("capacity_bytes") or 0),
            "critical_warning": int(smart.get("critical_warning") or 0),
            "temperature_c": smart.get("temperature_c"),
            "available_spare_pct": _clamp_i64(smart.get("available_spare_pct")),
            "spare_threshold_pct": _clamp_i64(smart.get("spare_threshold_pct")),
            "percentage_used": _clamp_i64(smart.get("percentage_used")),
            "bytes_read_total": _clamp_i64(smart.get("bytes_read_total")),
            "bytes_written_total": _clamp_i64(smart.get("bytes_written_total")),
            "host_read_cmds": _clamp_i64(smart.get("host_read_cmds")),
            "host_write_cmds": _clamp_i64(smart.get("host_write_cmds")),
            "power_cycles": _clamp_i64(smart.get("power_cycles")),
            "power_on_hours": _clamp_i64(smart.get("power_on_hours")),
            "unsafe_shutdowns": _clamp_i64(smart.get("unsafe_shutdowns")),
            "media_errors": _clamp_i64(smart.get("media_errors")),
            "error_log_entries": _clamp_i64(smart.get("error_log_entries")),
            "source_kind": str(ssd.get("source_kind") or "unknown"),
        }
        prev = self._last_smart_by_dev.get(dev)
        if prev is not None:
            changed = any(
                candidate[k] != prev.get(k)
                for k in (
                    "critical_warning",
                    "percentage_used",
                    "media_errors",
                    "unsafe_shutdowns",
                    "available_spare_pct",
                )
            )
            bw_cur = candidate["bytes_written_total"]
            bw_prev = prev.get("bytes_written_total")
            wrote_enough = (
                bw_cur is not None and bw_prev is not None and (bw_cur - bw_prev) >= _SMART_MIN_DELTA_BYTES
            )
            elapsed_enough = (ts_ms - int(prev["captured_at_ms"])) >= _SMART_MAX_INTERVAL_MS
            if not (changed or wrote_enough or elapsed_enough):
                return
        self._last_smart_by_dev[dev] = candidate
        self._pending_smart.append(candidate)

    def flush(
        self,
        *,
        self_io: tuple[int, int] | None = None,
        ts_ms: int | None = None,
        retention_1m_days: int = DEFAULT_RETENTION_1M_DAYS,
        retention_1h_days: int = DEFAULT_RETENTION_1H_DAYS,
        retention_1d_days: int = DEFAULT_RETENTION_1D_DAYS,
    ) -> dict[str, Any]:
        """Flush all pending RAM rollups, daily writers, and SMART snapshots in one transaction."""
        cur_ms = now_ms() if ts_ms is None else ts_ms
        with self._lock:
            if self._closed:
                return {"flushed_rollups": 0, "flushed_writers": 0, "flushed_smart": 0}
            rollup_total = sum(len(v) for v in self._pending.values())
            writer_total = len(self._pending_writers)
            smart_total = len(self._pending_smart)
            if rollup_total == 0 and writer_total == 0 and smart_total == 0:
                self._last_flush_ms = cur_ms
                return {"flushed_rollups": 0, "flushed_writers": 0, "flushed_smart": 0}

            self._roll_day_if_needed(cur_ms)
            did_prune = False
            next_flush_count = self._day_flush_count + 1
            with self._write_tx():
                for tier in ("1m", "1h", "1d"):
                    sel_sql = _SELECT_ONE_ROLLUP_SQL[tier]
                    ups_sql = _UPSERT_ROLLUP_SQL[tier]
                    for b_ts, pt in self._pending[tier].items():
                        existing_row = self._writer.execute(sel_sql, (b_ts,)).fetchone()
                        merged = (
                            merge_history_points(_row_to_history_point(existing_row), pt, b_ts)
                            if existing_row is not None
                            else pt
                        )
                        self._writer.execute(ups_sql, _point_to_tuple(merged))

                for item in self._pending_writers.values():
                    self._writer.execute(
                        "INSERT INTO process_writes_daily "
                        "(day_utc, app_group, category, phys_written_bytes, logical_written_bytes, "
                        "phys_read_bytes, peak_footprint_bytes, peak_cpu_pct, updated_at_ms) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(day_utc, app_group) DO UPDATE SET "
                        "category = excluded.category, "
                        "phys_written_bytes = process_writes_daily.phys_written_bytes + excluded.phys_written_bytes, "
                        "logical_written_bytes = process_writes_daily.logical_written_bytes + excluded.logical_written_bytes, "
                        "phys_read_bytes = process_writes_daily.phys_read_bytes + excluded.phys_read_bytes, "
                        "peak_footprint_bytes = MAX(process_writes_daily.peak_footprint_bytes, excluded.peak_footprint_bytes), "
                        "peak_cpu_pct = MAX(process_writes_daily.peak_cpu_pct, excluded.peak_cpu_pct), "
                        "updated_at_ms = excluded.updated_at_ms",
                        (
                            item["day_utc"],
                            item["app_group"],
                            item["category"],
                            item["phys_written_bytes"],
                            item["logical_written_bytes"],
                            item["phys_read_bytes"],
                            item["peak_footprint_bytes"],
                            item["peak_cpu_pct"],
                            item["updated_at_ms"],
                        ),
                    )

                for sm in self._pending_smart:
                    self._writer.execute(
                        "INSERT OR REPLACE INTO smart_snapshots "
                        "(device_id, captured_at_ms, model_name, firmware_rev, serial_masked, capacity_bytes, "
                        "critical_warning, temperature_c, available_spare_pct, spare_threshold_pct, "
                        "percentage_used, bytes_read_total, bytes_written_total, host_read_cmds, "
                        "host_write_cmds, power_cycles, power_on_hours, unsafe_shutdowns, media_errors, "
                        "error_log_entries, source_kind) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            sm["device_id"],
                            sm["captured_at_ms"],
                            sm["model_name"],
                            sm["firmware_rev"],
                            sm["serial_masked"],
                            sm["capacity_bytes"],
                            sm["critical_warning"],
                            sm["temperature_c"],
                            sm["available_spare_pct"],
                            sm["spare_threshold_pct"],
                            sm["percentage_used"],
                            sm["bytes_read_total"],
                            sm["bytes_written_total"],
                            sm["host_read_cmds"],
                            sm["host_write_cmds"],
                            sm["power_cycles"],
                            sm["power_on_hours"],
                            sm["unsafe_shutdowns"],
                            sm["media_errors"],
                            sm["error_log_entries"],
                            sm["source_kind"],
                        ),
                    )

                if cur_ms - self._last_prune_ms >= _BUCKET_1H_MS:
                    self._prune_locked(cur_ms, retention_1m_days, retention_1h_days, retention_1d_days)
                    did_prune = True

                self._writer.execute(
                    "INSERT INTO self_write_daily "
                    "(day_utc, flush_count, logical_bytes, physical_bytes, budget_bytes, throttled, updated_at_ms) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(day_utc) DO UPDATE SET "
                    "flush_count = excluded.flush_count, "
                    "logical_bytes = excluded.logical_bytes, "
                    "physical_bytes = excluded.physical_bytes, "
                    "budget_bytes = excluded.budget_bytes, "
                    "throttled = excluded.throttled, "
                    "updated_at_ms = excluded.updated_at_ms",
                    (
                        self._day_utc,
                        next_flush_count,
                        self._day_logical_bytes,
                        self._day_phys_bytes,
                        self._budget_bytes,
                        1 if self.is_throttled() else 0,
                        cur_ms,
                    ),
                )

            if did_prune:
                self._last_prune_ms = cur_ms
            self._day_flush_count = next_flush_count
            self._pending = {"1m": {}, "1h": {}, "1d": {}}
            self._pending_writers.clear()
            self._pending_smart.clear()
            self._last_flush_ms = cur_ms
            self._observe_self_writes(self_io, cur_ms)
            return {
                "flushed_rollups": rollup_total,
                "flushed_writers": writer_total,
                "flushed_smart": smart_total,
            }

    def _prune_locked(self, cur_ms: int, r1m_days: int, r1h_days: int, r1d_days: int) -> int:
        deleted = 0
        deleted += self._writer.execute(
            "DELETE FROM rollups_1m WHERE bucket_ts_ms < ?", (cur_ms - r1m_days * _BUCKET_1D_MS,)
        ).rowcount
        deleted += self._writer.execute(
            "DELETE FROM rollups_1h WHERE bucket_ts_ms < ?", (cur_ms - r1h_days * _BUCKET_1D_MS,)
        ).rowcount
        deleted += self._writer.execute(
            "DELETE FROM rollups_1d WHERE bucket_ts_ms < ?", (cur_ms - r1d_days * _BUCKET_1D_MS,)
        ).rowcount
        deleted += self._writer.execute(
            "DELETE FROM smart_snapshots WHERE captured_at_ms < ?", (cur_ms - r1d_days * _BUCKET_1D_MS,)
        ).rowcount
        return max(0, deleted)

    def prune_retention(
        self,
        *,
        ts_ms: int | None = None,
        retention_1m_days: int = DEFAULT_RETENTION_1M_DAYS,
        retention_1h_days: int = DEFAULT_RETENTION_1H_DAYS,
        retention_1d_days: int = DEFAULT_RETENTION_1D_DAYS,
    ) -> int:
        """Delete expired rollup and SMART rows according to configured retention."""
        cur_ms = now_ms() if ts_ms is None else ts_ms
        with self._lock:
            with self._write_tx():
                deleted = self._prune_locked(cur_ms, retention_1m_days, retention_1h_days, retention_1d_days)
            self._last_prune_ms = cur_ms
            return deleted

    def compact(self) -> dict[str, Any]:
        """Run bounded incremental vacuum and truncate the WAL file."""
        with self._lock:
            before_db = 0 if self.memory_only else _file_size(self.db_path)
            before_wal = 0 if self.memory_only else _file_size(f"{self.db_path}-wal")
            self._writer.execute("PRAGMA incremental_vacuum(64)")
            ckpt = None
            if not self.memory_only:
                row = self._writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                ckpt = list(row) if row is not None else None
            after_db = 0 if self.memory_only else _file_size(self.db_path)
            after_wal = 0 if self.memory_only else _file_size(f"{self.db_path}-wal")
            self._last_file_bytes = (after_db, after_wal)
            return {
                "before_db_bytes": before_db,
                "after_db_bytes": after_db,
                "before_wal_bytes": before_wal,
                "after_wal_bytes": after_wal,
                "checkpoint": ckpt,
            }

    def integrity_check(self) -> dict[str, Any]:
        """Run ``PRAGMA quick_check(10)`` on the read-only connection."""
        with self._lock:
            res_rows = self._reader.execute("PRAGMA quick_check(10)").fetchall()
            messages = [str(r[0]) for r in res_rows]
            return {"ok": messages == ["ok"], "messages": messages}

    def get_self_budget(
        self,
        *,
        self_io: tuple[int, int] | None = None,
        flush_interval_sec: int = DEFAULT_FLUSH_INTERVAL_SEC,
        ts_ms: int | None = None,
    ) -> dict[str, Any]:
        """Return the contract ``self_budget`` dictionary."""
        cur_ms = now_ms() if ts_ms is None else ts_ms
        with self._lock:
            self._observe_self_writes(self_io, cur_ms)
            reported_io = self_io if self_io is not None else (self._last_self_io or (0, 0))
            db_b = 0 if self.memory_only else _file_size(self.db_path)
            wal_b = 0 if self.memory_only else _file_size(f"{self.db_path}-wal")
            used_pct = (
                round(self._day_phys_bytes / self._budget_bytes * 100.0, 2)
                if (not self.memory_only and self._budget_bytes > 0)
                else 0.0
            )
            return {
                "memory_only": self.memory_only,
                "day_utc": self._day_utc,
                "budget_bytes": self._budget_bytes,
                "physical_bytes_today": 0 if self.memory_only else self._day_phys_bytes,
                "logical_bytes_today": 0 if self.memory_only else self._day_logical_bytes,
                "proc_phys_written_bytes": int(reported_io[0]),
                "proc_logical_written_bytes": int(reported_io[1]),
                "db_bytes": db_b,
                "wal_bytes": wal_b,
                "flush_count_today": self._day_flush_count,
                "used_pct": used_pct,
                "throttled": self.is_throttled(),
                "flush_interval_sec": self.effective_flush_interval_sec(flush_interval_sec),
                "pending_rollups": len(self._pending["1m"]),
                "ring_len": len(self._ring),
                "ring_capacity": self._ring.maxlen or DEFAULT_RING_CAPACITY,
            }

    def get_storage_stats(
        self,
        *,
        self_io: tuple[int, int] | None = None,
        flush_interval_sec: int = DEFAULT_FLUSH_INTERVAL_SEC,
    ) -> dict[str, Any]:
        """Return full ``GET /api/v1/storage`` diagnostics."""
        with self._lock:
            page_size = int(self._reader.execute("PRAGMA page_size").fetchone()[0])
            page_count = int(self._reader.execute("PRAGMA page_count").fetchone()[0])
            freelist_count = int(self._reader.execute("PRAGMA freelist_count").fetchone()[0])
            pragmas = {
                "page_size": page_size,
                "journal_mode": str(self._reader.execute("PRAGMA journal_mode").fetchone()[0]),
                "synchronous": int(self._writer.execute("PRAGMA synchronous").fetchone()[0]),
                "temp_store": int(self._reader.execute("PRAGMA temp_store").fetchone()[0]),
                "wal_autocheckpoint": int(self._writer.execute("PRAGMA wal_autocheckpoint").fetchone()[0]),
                "journal_size_limit": int(self._writer.execute("PRAGMA journal_size_limit").fetchone()[0]),
                "auto_vacuum": int(self._reader.execute("PRAGMA auto_vacuum").fetchone()[0]),
            }
            user_ver = int(self._reader.execute("PRAGMA user_version").fetchone()[0])
            tiers: dict[str, int] = {
                "ring_len": len(self._ring),
                "ring_capacity": self._ring.maxlen or DEFAULT_RING_CAPACITY,
                "pending_1m": len(self._pending["1m"]),
            }
            for key, sql in _COUNT_SQL.items():
                tiers[key] = int(self._reader.execute(sql).fetchone()[0])

            db_b = 0 if self.memory_only else _file_size(self.db_path)
            wal_b = 0 if self.memory_only else _file_size(f"{self.db_path}-wal")
            shm_b = 0 if self.memory_only else _file_size(f"{self.db_path}-shm")
            return {
                "edition": EDITION,
                "sqlite_version": sqlite3.sqlite_version,
                "schema_version": user_ver,
                "db_path": self.db_path,
                "memory_only": self.memory_only,
                "pragmas": pragmas,
                "sizes": {
                    "db_bytes": db_b,
                    "wal_bytes": wal_b,
                    "shm_bytes": shm_b,
                    "page_count": page_count,
                    "freelist_count": freelist_count,
                    "freelist_bytes": freelist_count * page_size,
                },
                "tiers": tiers,
                "self_budget": self.get_self_budget(self_io=self_io, flush_interval_sec=flush_interval_sec),
                "last_flush_ms": self._last_flush_ms,
                "last_benchmark": self._last_benchmark,
            }

    def set_last_benchmark(self, result: dict[str, Any]) -> None:
        with self._lock:
            self._last_benchmark = result

    # --- History, SMART, daily writers ----------------------------------------

    def get_smart_history(self, *, since_ms: int = 0, limit: int = 500) -> list[dict[str, Any]]:
        capped = max(1, min(2000, limit))
        with self._lock:
            db_rows = self._reader.execute(
                "SELECT * FROM smart_snapshots WHERE captured_at_ms >= ? ORDER BY captured_at_ms ASC LIMIT ?",
                (since_ms, capped),
            ).fetchall()
            items = [dict(r) for r in db_rows]
            for sm in self._pending_smart:
                if sm["captured_at_ms"] >= since_ms:
                    items.append(dict(sm))
            return items[:capped]

    def get_daily_writers(self, *, day_utc: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            if day_utc:
                db_rows = self._reader.execute(
                    "SELECT * FROM process_writes_daily WHERE day_utc = ? ORDER BY phys_written_bytes DESC LIMIT ?",
                    (day_utc, max(1, min(500, limit))),
                ).fetchall()
            else:
                db_rows = self._reader.execute(
                    "SELECT * FROM process_writes_daily ORDER BY day_utc DESC, phys_written_bytes DESC LIMIT ?",
                    (max(1, min(500, limit)),),
                ).fetchall()
            merged: dict[tuple[str, str], dict[str, Any]] = {
                (r["day_utc"], r["app_group"]): dict(r) for r in db_rows
            }
            for key, pend in self._pending_writers.items():
                if day_utc and key[0] != day_utc:
                    continue
                cur = merged.get(key)
                if cur is None:
                    merged[key] = dict(pend)
                else:
                    cur["phys_written_bytes"] += pend["phys_written_bytes"]
                    cur["logical_written_bytes"] += pend["logical_written_bytes"]
                    cur["phys_read_bytes"] += pend["phys_read_bytes"]
                    cur["peak_footprint_bytes"] = max(cur["peak_footprint_bytes"], pend["peak_footprint_bytes"])
                    cur["peak_cpu_pct"] = max(cur["peak_cpu_pct"], pend["peak_cpu_pct"])
                    cur["updated_at_ms"] = max(cur["updated_at_ms"], pend["updated_at_ms"])
            out = sorted(
                merged.values(),
                key=lambda x: (x["day_utc"], x["phys_written_bytes"]),
                reverse=True,
            )
            return out[:limit]

    def _query_tier_merged(self, tier: str, since_ms: int) -> list[dict[str, Any]]:
        db_rows = self._reader.execute(_SELECT_ROLLUP_SQL[tier], (since_ms,)).fetchall()
        by_ts: dict[int, dict[str, Any]] = {}
        for r in db_rows:
            pt = _row_to_history_point(r)
            by_ts[pt["ts_ms"]] = pt
        for b_ts, pend in self._pending[tier].items():
            if b_ts < since_ms:
                continue
            if b_ts in by_ts:
                by_ts[b_ts] = merge_history_points(by_ts[b_ts], pend, b_ts)
            else:
                by_ts[b_ts] = dict(pend)
        return [by_ts[k] for k in sorted(by_ts)]

    def get_history(self, range_key: str = "1h", *, ts_ms: int | None = None) -> dict[str, Any]:
        """Return multi-resolution history matching CONTRACT section 9."""
        if range_key not in _RANGE_WINDOWS_MS:
            raise ValueError(f"Unsupported history range: {range_key}.")
        cur_ms = now_ms() if ts_ms is None else ts_ms
        tier, window_ms = _RANGE_WINDOWS_MS[range_key]
        since_ms = 0 if window_ms is None else max(0, cur_ms - window_ms)
        with self._lock:
            if tier == "ring":
                points = [dict(p) for p in self._ring if p["ts_ms"] >= since_ms]
                if not points:
                    points = self._query_tier_merged("1m", since_ms)
            else:
                points = self._query_tier_merged(tier, since_ms)
            smart_points = self.get_smart_history(since_ms=since_ms)
            daily_writers = self.get_daily_writers(limit=100)
        return {
            "range": range_key,
            "tier": tier,
            "points": points,
            "smart_points": smart_points,
            "daily_writers": daily_writers,
        }

    # --- Alerts ---------------------------------------------------------------

    def upsert_alert(
        self,
        *,
        fingerprint: str,
        rule_id: str,
        category: str,
        severity: str,
        title: str,
        summary: str,
        remediation_hint: str,
        evidence: Mapping[str, Any],
        ts_ms: int | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Insert or deduplicate an alert by fingerprint. Returns ``(alert, notify)``."""
        cur_ms = now_ms() if ts_ms is None else ts_ms
        ev_json = canonical_json(dict(evidence))
        with self._lock, self._write_tx():
            row = self._writer.execute(
                "SELECT * FROM alerts WHERE fingerprint = ? ORDER BY last_seen_ms DESC LIMIT 1",
                (fingerprint,),
            ).fetchone()
            if row is not None:
                state = row["state"]
                muted_until = row["muted_until_ms"]
                if state == "muted" and muted_until is not None and muted_until > cur_ms:
                    return dict(row), False
                new_state = "open" if state in {"resolved", "muted"} else state
                new_count = int(row["occurrence_count"]) + 1
                notify = new_state == "open" and (state != "open" or row["severity"] != severity)
                self._writer.execute(
                    "UPDATE alerts SET severity = ?, state = ?, title = ?, summary = ?, "
                    "remediation_hint = ?, evidence_json = ?, last_seen_ms = ?, "
                    "occurrence_count = ?, muted_until_ms = CASE WHEN ? = 'open' THEN NULL ELSE muted_until_ms END, "
                    "resolved_at_ms = CASE WHEN ? = 'open' THEN NULL ELSE resolved_at_ms END "
                    "WHERE alert_id = ?",
                    (
                        severity,
                        new_state,
                        title,
                        summary,
                        remediation_hint,
                        ev_json,
                        cur_ms,
                        new_count,
                        new_state,
                        new_state,
                        row["alert_id"],
                    ),
                )
                updated = self._writer.execute(
                    "SELECT * FROM alerts WHERE alert_id = ?", (row["alert_id"],)
                ).fetchone()
                return dict(updated), notify

            alert_id = f"al-{uuid.uuid4().hex[:16]}"
            self._writer.execute(
                "INSERT INTO alerts "
                "(alert_id, fingerprint, rule_id, category, severity, state, title, summary, "
                "remediation_hint, evidence_json, first_seen_ms, last_seen_ms, occurrence_count, "
                "muted_until_ms, resolved_at_ms) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    alert_id,
                    fingerprint,
                    rule_id,
                    category,
                    severity,
                    "open",
                    title,
                    summary,
                    remediation_hint,
                    ev_json,
                    cur_ms,
                    cur_ms,
                    1,
                    None,
                    None,
                ),
            )
            created = self._writer.execute(
                "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            return dict(created), True

    def alert_counts(self) -> dict[str, int]:
        with self._lock:
            db_rows = self._reader.execute(
                "SELECT state, severity, COUNT(*) AS cnt FROM alerts GROUP BY state, severity"
            ).fetchall()
        counts = {
            "open_count": 0,
            "ack_count": 0,
            "muted_count": 0,
            "resolved_count": 0,
            "critical_open": 0,
            "warning_open": 0,
        }
        for r in db_rows:
            st = r["state"]
            sev = r["severity"]
            cnt = int(r["cnt"])
            if st == "open":
                counts["open_count"] += cnt
                if sev == "critical":
                    counts["critical_open"] += cnt
                elif sev == "warning":
                    counts["warning_open"] += cnt
            elif st == "acknowledged":
                counts["ack_count"] += cnt
            elif st == "muted":
                counts["muted_count"] += cnt
            elif st == "resolved":
                counts["resolved_count"] += cnt
        return counts

    def alerts_summary(self) -> dict[str, Any]:
        with self._lock:
            counts = self.alert_counts()
            top_rows = self._reader.execute(
                "SELECT * FROM alerts WHERE state = 'open' ORDER BY "
                "CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, "
                "last_seen_ms DESC LIMIT 5"
            ).fetchall()
            return {**counts, "top_open": [dict(r) for r in top_rows]}

    def list_alerts(
        self,
        *,
        state: str = "",
        severity: str = "",
        category: str = "",
        limit: int = 200,
    ) -> dict[str, Any]:
        capped = max(1, min(1000, int(limit)))
        with self._lock:
            db_rows = self._reader.execute(
                "SELECT * FROM alerts "
                "WHERE (? = '' OR state = ?) "
                "AND (? = '' OR severity = ?) "
                "AND (? = '' OR category = ?) "
                "ORDER BY last_seen_ms DESC LIMIT ?",
                (state, state, severity, severity, category, category, capped),
            ).fetchall()
            return {"alerts": [dict(r) for r in db_rows], "counts": self.alert_counts()}

    def set_alert_state(
        self,
        alert_id: str,
        state: str,
        *,
        mute_minutes: int | None = None,
        ts_ms: int | None = None,
    ) -> dict[str, Any] | None:
        if state not in ALLOWED_ALERT_STATES:
            raise ValueError("Invalid alert state.")
        cur_ms = now_ms() if ts_ms is None else ts_ms
        muted_until: int | None = None
        if state == "muted":
            mins = 60 if mute_minutes is None else mute_minutes
            if isinstance(mins, bool) or not isinstance(mins, int) or not (1 <= mins <= 43_200):
                raise ValueError("mute_minutes must be between 1 and 43200.")
            muted_until = cur_ms + mins * 60_000
        resolved_at = cur_ms if state == "resolved" else None
        with self._lock, self._write_tx():
            existing = self._writer.execute(
                "SELECT alert_id FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            if existing is None:
                return None
            self._writer.execute(
                "UPDATE alerts SET state = ?, muted_until_ms = ?, resolved_at_ms = ? WHERE alert_id = ?",
                (state, muted_until, resolved_at, alert_id),
            )
            row = self._writer.execute(
                "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
            return dict(row)

    # --- Policies & Settings (diff-only writes) -------------------------------

    def list_policies(self) -> list[dict[str, Any]]:
        with self._lock:
            db_rows = self._reader.execute("SELECT * FROM policies ORDER BY rule_id ASC").fetchall()
            return [_row_to_policy(r) for r in db_rows]

    def update_policies(self, updates: Sequence[Mapping[str, Any]], *, ts_ms: int | None = None) -> int:
        """Validate and apply diff-only updates to guardrail policies."""
        cur_ms = now_ms() if ts_ms is None else ts_ms
        changed = 0
        with self._lock:
            current = {p["rule_id"]: p for p in self.list_policies()}
            prepared: list[tuple[Any, ...]] = []
            for upd in updates:
                rid = upd.get("rule_id")
                if not isinstance(rid, str) or rid not in current:
                    raise ValueError(f"Unknown policy rule_id: {rid!r}.")
                cur = current[rid]
                enabled = upd.get("enabled", cur["enabled"])
                if not isinstance(enabled, bool):
                    raise ValueError(f"enabled for {rid} must be a boolean.")
                warn_t = upd.get("warn_threshold", cur["warn_threshold"])
                crit_t = upd.get("crit_threshold", cur["crit_threshold"])
                if (
                    isinstance(warn_t, bool)
                    or not isinstance(warn_t, int | float)
                    or not math.isfinite(warn_t)
                    or warn_t < 0
                ):
                    raise ValueError(f"warn_threshold for {rid} must be a finite non-negative number.")
                if (
                    isinstance(crit_t, bool)
                    or not isinstance(crit_t, int | float)
                    or not math.isfinite(crit_t)
                    or crit_t < 0
                ):
                    raise ValueError(f"crit_threshold for {rid} must be a finite non-negative number.")
                amode = upd.get("action_mode", cur["action_mode"])
                if not isinstance(amode, str) or amode not in ALLOWED_ACTION_MODES:
                    raise ValueError(f"Invalid action_mode for {rid}.")
                cooldown = upd.get("cooldown_sec", cur["cooldown_sec"])
                sustain = upd.get("sustain_sec", cur["sustain_sec"])
                if isinstance(cooldown, bool) or not isinstance(cooldown, int) or not (0 <= cooldown <= 604_800):
                    raise ValueError(f"cooldown_sec for {rid} must be between 0 and 604800.")
                if isinstance(sustain, bool) or not isinstance(sustain, int) or not (0 <= sustain <= 3600):
                    raise ValueError(f"sustain_sec for {rid} must be between 0 and 3600.")
                if (
                    enabled == cur["enabled"]
                    and float(warn_t) == float(cur["warn_threshold"])
                    and float(crit_t) == float(cur["crit_threshold"])
                    and amode == cur["action_mode"]
                    and cooldown == cur["cooldown_sec"]
                    and sustain == cur["sustain_sec"]
                ):
                    continue
                prepared.append(
                    (1 if enabled else 0, float(warn_t), float(crit_t), amode, cooldown, sustain, cur_ms, rid)
                )
            if prepared:
                with self._write_tx():
                    for params in prepared:
                        self._writer.execute(
                            "UPDATE policies SET enabled = ?, warn_threshold = ?, crit_threshold = ?, "
                            "action_mode = ?, cooldown_sec = ?, sustain_sec = ?, updated_at_ms = ? "
                            "WHERE rule_id = ?",
                            params,
                        )
                changed = len(prepared)
        return changed

    def load_settings(self, defaults: Mapping[str, Any]) -> dict[str, Any]:
        merged = dict(defaults)
        with self._lock:
            db_rows = self._reader.execute("SELECT setting_key, setting_json FROM settings").fetchall()
        for r in db_rows:
            if r["setting_key"] in merged:
                try:
                    merged[r["setting_key"]] = json.loads(r["setting_json"])
                except ValueError:
                    continue
        return merged

    def save_settings(self, patch: Mapping[str, Any], *, ts_ms: int | None = None) -> list[str]:
        """Persist only setting keys whose canonical JSON actually changed."""
        cur_ms = now_ms() if ts_ms is None else ts_ms
        changed_keys: list[str] = []
        with self._lock:
            existing = {
                r["setting_key"]: r["setting_json"]
                for r in self._reader.execute("SELECT setting_key, setting_json FROM settings").fetchall()
            }
            to_write: list[tuple[str, str, int]] = []
            for key, val in patch.items():
                encoded = canonical_json(val)
                if existing.get(key) != encoded:
                    to_write.append((key, encoded, cur_ms))
                    changed_keys.append(key)
            if to_write:
                with self._write_tx():
                    self._writer.executemany(
                        "INSERT INTO settings (setting_key, setting_json, updated_at_ms) VALUES (?, ?, ?) "
                        "ON CONFLICT(setting_key) DO UPDATE SET "
                        "setting_json = excluded.setting_json, updated_at_ms = excluded.updated_at_ms",
                        to_write,
                    )
            if "daily_write_budget_bytes" in patch:
                self._budget_bytes = int(patch["daily_write_budget_bytes"])
        return changed_keys

    # --- Quarantine -----------------------------------------------------------

    def add_quarantine_item(
        self,
        *,
        item_id: str,
        item_kind: str,
        original_path: str,
        archive_path: str,
        original_bytes: int,
        archive_bytes: int,
        sha256_hex: str,
        compressed: bool,
        reason: str,
        ts_ms: int | None = None,
    ) -> dict[str, Any]:
        cur_ms = now_ms() if ts_ms is None else ts_ms
        with self._lock:
            self._writer.execute(
                "INSERT INTO quarantine_items "
                "(item_id, item_kind, original_path, archive_path, original_bytes, archive_bytes, "
                "sha256_hex, compressed, status, created_at_ms, updated_at_ms, reason) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    item_id,
                    item_kind,
                    original_path,
                    archive_path,
                    int(original_bytes),
                    int(archive_bytes),
                    sha256_hex,
                    1 if compressed else 0,
                    "quarantined",
                    cur_ms,
                    cur_ms,
                    reason,
                ),
            )
            row = self._writer.execute(
                "SELECT * FROM quarantine_items WHERE item_id = ?", (item_id,)
            ).fetchone()
            return _row_to_quarantine(row)

    def list_quarantine_items(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            db_rows = self._reader.execute(
                "SELECT * FROM quarantine_items ORDER BY created_at_ms DESC LIMIT ?",
                (max(1, min(1000, limit)),),
            ).fetchall()
            return [_row_to_quarantine(r) for r in db_rows]

    def get_quarantine_item(self, item_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._reader.execute(
                "SELECT * FROM quarantine_items WHERE item_id = ?", (item_id,)
            ).fetchone()
            return _row_to_quarantine(row) if row is not None else None

    def update_quarantine_status(self, item_id: str, status: str, *, ts_ms: int | None = None) -> None:
        cur_ms = now_ms() if ts_ms is None else ts_ms
        with self._lock:
            self._writer.execute(
                "UPDATE quarantine_items SET status = ?, updated_at_ms = ? WHERE item_id = ?",
                (status, cur_ms, item_id),
            )

    def delete_quarantine_item(self, item_id: str) -> None:
        """Delete a quarantine record (used to roll back failed source unlinks)."""
        with self._lock, self._write_tx():
            self._writer.execute("DELETE FROM quarantine_items WHERE item_id = ?", (item_id,))

    # --- Tamper-evident audit ledger ------------------------------------------

    def append_audit(
        self,
        *,
        actor: str,
        action: str,
        target: str,
        outcome: str,
        detail: Mapping[str, Any] | None = None,
        created_at_ms: int | None = None,
    ) -> dict[str, Any]:
        """Append a SHA-256 hash-chained row to ``audit_log``."""
        ts = now_ms() if created_at_ms is None else int(created_at_ms)
        s_actor = sanitize_single_line(str(actor))
        s_action = sanitize_single_line(str(action))
        s_target = sanitize_single_line(str(target))
        s_outcome = sanitize_single_line(str(outcome))
        detail_json = canonical_json(dict(detail) if detail is not None else {})
        with self._lock:
            with self._write_tx():
                last = self._writer.execute(
                    "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                seq = 1 if last is None else int(last["seq"]) + 1
                prev_hash = GENESIS_HASH if last is None else str(last["entry_hash"])
                entry_hash = compute_audit_hash(
                    seq=seq,
                    created_at_ms=ts,
                    actor=s_actor,
                    action=s_action,
                    target=s_target,
                    outcome=s_outcome,
                    detail_json=detail_json,
                    prev_hash=prev_hash,
                )
                self._writer.execute(
                    "INSERT INTO audit_log "
                    "(seq, created_at_ms, actor, action, target, outcome, detail_json, prev_hash, entry_hash) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (seq, ts, s_actor, s_action, s_target, s_outcome, detail_json, prev_hash, entry_hash),
                )
        return {
            "seq": seq,
            "created_at_ms": ts,
            "actor": s_actor,
            "action": s_action,
            "target": s_target,
            "outcome": s_outcome,
            "detail_json": detail_json,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def list_audit(self, *, limit: int = 200, offset: int = 0) -> dict[str, Any]:
        capped_limit = max(1, min(1000, int(limit)))
        safe_offset = max(0, int(offset))
        with self._lock:
            total_entries = int(self._reader.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0])
            db_rows = self._reader.execute(
                "SELECT * FROM audit_log ORDER BY seq DESC LIMIT ? OFFSET ?",
                (capped_limit, safe_offset),
            ).fetchall()
            return {"entries": [dict(r) for r in db_rows], "total_entries": total_entries}

    def verify_audit_chain(self) -> dict[str, Any]:
        """Verify every row in ``audit_log`` in ascending ``seq`` order."""
        expected_seq = 1
        expected_prev = GENESIS_HASH
        checked = 0
        with self._lock:
            cur = self._reader.execute("SELECT * FROM audit_log ORDER BY seq ASC")
            try:
                while batch := cur.fetchmany(500):
                    for row in batch:
                        seq = int(row["seq"])
                        if seq != expected_seq:
                            return {
                                "valid": False,
                                "checked_entries": checked,
                                "head_hash": expected_prev,
                                "broken_seq": seq,
                                "reason": f"Sequence gap: expected {expected_seq}, found {seq}.",
                            }
                        if row["prev_hash"] != expected_prev:
                            return {
                                "valid": False,
                                "checked_entries": checked,
                                "head_hash": expected_prev,
                                "broken_seq": seq,
                                "reason": "Previous hash link does not match preceding entry.",
                            }
                        for field in ("actor", "action", "target", "outcome"):
                            field_val = str(row[field])
                            if "\r" in field_val or "\n" in field_val:
                                return {
                                    "valid": False,
                                    "checked_entries": checked,
                                    "head_hash": expected_prev,
                                    "broken_seq": seq,
                                    "reason": f"Newline tampering detected in audit {field} field.",
                                }
                        recomputed = compute_audit_hash(
                            seq=seq,
                            created_at_ms=int(row["created_at_ms"]),
                            actor=row["actor"],
                            action=row["action"],
                            target=row["target"],
                            outcome=row["outcome"],
                            detail_json=row["detail_json"],
                            prev_hash=row["prev_hash"],
                        )
                        if recomputed != row["entry_hash"]:
                            return {
                                "valid": False,
                                "checked_entries": checked,
                                "head_hash": expected_prev,
                                "broken_seq": seq,
                                "reason": "Entry SHA-256 digest mismatch.",
                            }
                        expected_prev = row["entry_hash"]
                        expected_seq += 1
                        checked += 1
            finally:
                cur.close()
        return {
            "valid": True,
            "checked_entries": checked,
            "head_hash": expected_prev,
            "broken_seq": None,
            "reason": None,
        }

    # --- Scan runs ------------------------------------------------------------

    def record_scan_run(
        self,
        *,
        scan_id: str,
        started_at_ms: int,
        finished_at_ms: int,
        duration_ms: int,
        summary: Mapping[str, Any],
    ) -> None:
        with self._lock, self._write_tx():
            self._writer.execute(
                "INSERT OR REPLACE INTO scan_runs (scan_id, started_at_ms, finished_at_ms, duration_ms, summary_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (scan_id, started_at_ms, finished_at_ms, duration_ms, canonical_json(dict(summary))),
            )
            self._writer.execute(
                "DELETE FROM scan_runs WHERE scan_id NOT IN "
                "(SELECT scan_id FROM scan_runs ORDER BY finished_at_ms DESC LIMIT 50)"
            )

    def close(
        self,
        *,
        self_io: tuple[int, int] | None = None,
        retention_1m_days: int = DEFAULT_RETENTION_1M_DAYS,
        retention_1h_days: int = DEFAULT_RETENTION_1H_DAYS,
        retention_1d_days: int = DEFAULT_RETENTION_1D_DAYS,
    ) -> None:
        """Flush pending rollups, truncate WAL on file DBs, and close connections."""
        with self._lock:
            if self._closed:
                return
            try:
                if not self.memory_only:
                    try:
                        self.flush(
                            self_io=self_io,
                            retention_1m_days=retention_1m_days,
                            retention_1h_days=retention_1h_days,
                            retention_1d_days=retention_1d_days,
                        )
                    finally:
                        try:
                            self._reader.close()
                        finally:
                            self._writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                try:
                    self._writer.close()
                finally:
                    self._closed = True


def run_storage_benchmark(sample_count: int = 120, flush_batch_size: int = 60) -> dict[str, Any]:
    """Measure real file-level write amplification across 3 persistence strategies in a temp dir."""
    n_samples = max(10, min(5000, int(sample_count)))
    batch_sz = max(1, min(n_samples, int(flush_batch_size)))
    base_ts = 1_700_000_000_000

    with tempfile.TemporaryDirectory(prefix="agy-guard-bench-") as tmp:
        # 1. Naive full-file JSON rewrite on every sample
        json_path = os.path.join(tmp, "naive.json")
        json_records: list[dict[str, Any]] = []
        json_written = 0
        t0 = time.perf_counter()
        for idx in range(n_samples):
            json_records.append(
                {
                    "ts_ms": base_ts + idx * 2000,
                    "cpu_avg_pct": 12.5 + (idx % 17),
                    "mem_used_bytes": 8_000_000_000 + idx * 4096,
                    "disk_write_delta_bytes": 65536 + (idx % 9) * 4096,
                    "note": f"sample-record-{idx:06d}-telemetry-payload",
                }
            )
            encoded = json.dumps(json_records, separators=(",", ":")).encode("utf-8")
            with open(json_path, "wb") as fh:
                fh.write(encoded)
                fh.flush()
            json_written += len(encoded)
        json_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        json_final = _file_size(json_path)

        # 2. Naive SQLite 32 KiB page, FULL sync, 1 tx/sample + secondary index
        db32_path = os.path.join(tmp, "naive32k.db")
        wal32_path = f"{db32_path}-wal"
        t1 = time.perf_counter()
        c32 = sqlite3.connect(db32_path, isolation_level=None)
        try:
            c32.execute("PRAGMA page_size = 32768")
            c32.execute("PRAGMA journal_mode = WAL")
            c32.execute("PRAGMA synchronous = FULL")
            c32.execute("PRAGMA wal_autocheckpoint = 0")
            c32.execute(
                "CREATE TABLE samples (id INTEGER PRIMARY KEY, ts_ms INTEGER, cpu_pct REAL, "
                "mem_bytes INTEGER, disk_w INTEGER, payload TEXT)"
            )
            c32.execute("CREATE INDEX idx_samples_ts ON samples (ts_ms)")
            prev_wal32 = _file_size(wal32_path)
            prev_db32 = _file_size(db32_path)
            written32 = prev_db32 + prev_wal32
            peak_wal32 = prev_wal32
            for idx in range(n_samples):
                c32.execute("BEGIN")
                c32.execute(
                    "INSERT INTO samples (ts_ms, cpu_pct, mem_bytes, disk_w, payload) VALUES (?,?,?,?,?)",
                    (
                        base_ts + idx * 2000,
                        12.5 + (idx % 17),
                        8_000_000_000 + idx * 4096,
                        65536 + (idx % 9) * 4096,
                        f"sample-record-{idx:06d}-telemetry-payload",
                    ),
                )
                c32.execute("COMMIT")
                cur_wal = _file_size(wal32_path)
                cur_db = _file_size(db32_path)
                written32 += (cur_wal - prev_wal32) if cur_wal >= prev_wal32 else cur_wal
                written32 += max(0, cur_db - prev_db32)
                peak_wal32 = max(peak_wal32, cur_wal)
                prev_wal32, prev_db32 = cur_wal, cur_db
            c32.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            final_db32 = _file_size(db32_path)
            written32 += max(0, final_db32 - prev_db32)
        finally:
            c32.close()
        ms32 = round((time.perf_counter() - t1) * 1000.0, 2)

        # 3. Coalesced SQLite 4 KiB STRICT WITHOUT ROWID, batched 1m rollups
        db4_path = os.path.join(tmp, "coalesced4k.db")
        wal4_path = f"{db4_path}-wal"
        t2 = time.perf_counter()
        c4 = sqlite3.connect(db4_path, isolation_level=None)
        try:
            c4.execute("PRAGMA page_size = 4096")
            c4.execute("PRAGMA journal_mode = WAL")
            c4.execute("PRAGMA synchronous = NORMAL")
            c4.execute("PRAGMA temp_store = MEMORY")
            c4.execute("PRAGMA wal_autocheckpoint = 0")
            c4.execute(
                "CREATE TABLE rollups (bucket_ts_ms INTEGER PRIMARY KEY, sample_count INTEGER NOT NULL, "
                "cpu_avg REAL NOT NULL, mem_avg INTEGER NOT NULL, disk_w INTEGER NOT NULL) STRICT, WITHOUT ROWID"
            )
            prev_wal4 = _file_size(wal4_path)
            prev_db4 = _file_size(db4_path)
            written4 = prev_db4 + prev_wal4
            peak_wal4 = prev_wal4
            tx4 = 0
            buckets: dict[int, list[float]] = {}
            for idx in range(n_samples):
                b_ts = ((base_ts + idx * 2000) // _BUCKET_1M_MS) * _BUCKET_1M_MS
                acc = buckets.get(b_ts)
                cpu_v = 12.5 + (idx % 17)
                mem_v = 8_000_000_000 + idx * 4096
                dw_v = 65536 + (idx % 9) * 4096
                if acc is None:
                    buckets[b_ts] = [1, cpu_v, mem_v, dw_v]
                else:
                    acc[0] += 1
                    acc[1] += cpu_v
                    acc[2] += mem_v
                    acc[3] += dw_v
                if (idx + 1) % batch_sz == 0 or idx + 1 == n_samples:
                    c4.execute("BEGIN")
                    for b_key, vals in buckets.items():
                        cnt = int(vals[0])
                        c4.execute(
                            "INSERT OR REPLACE INTO rollups (bucket_ts_ms, sample_count, cpu_avg, mem_avg, disk_w) "
                            "VALUES (?,?,?,?,?)",
                            (b_key, cnt, vals[1] / cnt, int(vals[2] / cnt), int(vals[3])),
                        )
                    c4.execute("COMMIT")
                    tx4 += 1
                    buckets.clear()
                    cur_wal = _file_size(wal4_path)
                    cur_db = _file_size(db4_path)
                    written4 += (cur_wal - prev_wal4) if cur_wal >= prev_wal4 else cur_wal
                    written4 += max(0, cur_db - prev_db4)
                    peak_wal4 = max(peak_wal4, cur_wal)
                    prev_wal4, prev_db4 = cur_wal, cur_db
            c4.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            final_db4 = _file_size(db4_path)
            written4 += max(0, final_db4 - prev_db4)
        finally:
            c4.close()
        ms4 = round((time.perf_counter() - t2) * 1000.0, 2)

    baseline = max(1, written4)
    modes = [
        {
            "mode": "naive_json_rewrite",
            "label": "Naive JSON full-file rewrite",
            "page_size": 0,
            "transactions": n_samples,
            "bytes_written_est": json_written,
            "final_file_bytes": json_final,
            "wal_peak_bytes": 0,
            "elapsed_ms": json_ms,
            "bytes_per_sample": round(json_written / n_samples, 1),
            "amp_vs_coalesced": round(json_written / baseline, 2),
        },
        {
            "mode": "naive_sqlite_32k_full",
            "label": "Naive SQLite 32 KiB (FULL, per-sample tx)",
            "page_size": 32768,
            "transactions": n_samples,
            "bytes_written_est": written32,
            "final_file_bytes": final_db32,
            "wal_peak_bytes": peak_wal32,
            "elapsed_ms": ms32,
            "bytes_per_sample": round(written32 / n_samples, 1),
            "amp_vs_coalesced": round(written32 / baseline, 2),
        },
        {
            "mode": "coalesced_sqlite_4k_strict",
            "label": "Coalesced SQLite 4 KiB STRICT (batched)",
            "page_size": 4096,
            "transactions": tx4,
            "bytes_written_est": written4,
            "final_file_bytes": final_db4,
            "wal_peak_bytes": peak_wal4,
            "elapsed_ms": ms4,
            "bytes_per_sample": round(written4 / n_samples, 1),
            "amp_vs_coalesced": 1.0,
        },
    ]
    return {
        "sample_count": n_samples,
        "flush_batch_size": batch_sz,
        "modes": modes,
    }
