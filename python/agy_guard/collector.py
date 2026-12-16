"""Unified telemetry collector: rolling deltas, process heuristics, snapshots, and OpenMetrics.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import os
import sys
import threading
from collections import deque
from collections.abc import Mapping, Sequence
from typing import Any

from .config import (
    ALLOWED_PROCESS_ACTIONS,
    DEFAULT_DAILY_WRITE_BUDGET_BYTES,
    DEFAULT_FLUSH_INTERVAL_SEC,
    DEFAULT_RATED_TBW,
    DEFAULT_RING_CAPACITY,
    DEFAULT_SAMPLE_INTERVAL_SEC,
    EDITION,
    MIB,
    PROTECTED_PROCESS_NAMES,
    SCHEMA_VERSION,
    VERSION,
    now_ms,
    utc_day_str,
)
from .parsers import (
    CATEGORY_LABELS,
    CATEGORY_ORDER,
    categorize_process,
    compute_cpu_delta,
    compute_endurance,
    compute_health_score,
    compute_linear_slope_mib_per_min,
)
from .platform_linux import LinuxCollector
from .platform_macos import MacOSCollector

ALLOWED_PROCESS_SORTS: frozenset[str] = frozenset(
    {
        "pid",
        "name",
        "app_group",
        "category",
        "cpu_pct",
        "mem_pct",
        "rss_bytes",
        "footprint_bytes",
        "peak_footprint_bytes",
        "phys_read_bytes",
        "phys_written_bytes",
        "logical_written_bytes",
        "read_bps",
        "write_bps",
        "logical_write_bps",
        "open_fds",
        "elapsed_sec",
        "pageins",
        "interrupt_wakeups",
        "leak_slope_mib_per_min",
    }
)

_MAIN_GUI_NAMES: frozenset[str] = frozenset({"antigravity", "antigravity ide", "electron"})


def create_platform_collector(platform_name: str | None = None) -> Any:
    """Instantiate the native collector for the current operating system."""
    plat = sys.platform if platform_name is None else platform_name
    if plat == "darwin":
        return MacOSCollector()
    if plat.startswith("linux"):
        return LinuxCollector()
    raise RuntimeError(f"Unsupported platform: {plat}")


def check_process_protection(
    pid: int,
    uid: int,
    name: str,
    *,
    self_pid: int,
    parent_pid: int,
    current_uid: int,
    extra_protected: Sequence[str] = (),
) -> tuple[bool, str | None]:
    """Evaluate mandatory process safety interlocks (CONTRACT section 8)."""
    if pid <= 1:
        return True, "Kernel and init processes (PID <= 1) are protected."
    if pid == self_pid:
        return True, "Cannot signal the Antigravity Guard process itself."
    if pid == parent_pid:
        return True, "Cannot signal the parent process of Antigravity Guard."
    n_low = name.strip().lower()
    if n_low in PROTECTED_PROCESS_NAMES:
        return True, f"System process '{name}' is on the protected list."
    extra_low = {item.strip().lower() for item in extra_protected if item}
    if n_low in extra_low:
        return True, f"Process '{name}' is on the user-configured protected list."
    if current_uid != 0 and uid != current_uid:
        return True, "Process is owned by a different user."
    return False, None


def empty_agy_summary(*, scan_in_progress: bool = False) -> dict[str, Any]:
    """Return a zeroed Antigravity summary prior to the first forensic scan."""
    return {
        "last_scan_ms": None,
        "scan_in_progress": scan_in_progress,
        "total_profile_bytes": 0,
        "task_log_count": 0,
        "task_log_bytes": 0,
        "oversized_log_count": 0,
        "critical_log_count": 0,
        "hot_log_count": 0,
        "truncation_events": 0,
        "sqlite_db_count": 0,
        "sqlite_total_bytes": 0,
        "sqlite_wal_bytes": 0,
        "sqlite_freelist_bytes": 0,
        "sqlite_32k_count": 0,
        "max_wal_ratio": 0.0,
        "live_daemon_count": 0,
        "stale_daemon_count": 0,
        "vulnerable_live_daemon_count": 0,
        "vulnerable_install_count": 0,
        "unannotated_backlog": 0,
        "duplicate_bytes_est": 0,
        "idle_churn_detected": False,
    }


def empty_self_budget(ts_ms: int, *, memory_only: bool = True) -> dict[str, Any]:
    """Return a default self-write budget payload when no store is attached."""
    return {
        "memory_only": memory_only,
        "day_utc": utc_day_str(ts_ms),
        "budget_bytes": DEFAULT_DAILY_WRITE_BUDGET_BYTES,
        "physical_bytes_today": 0,
        "logical_bytes_today": 0,
        "proc_phys_written_bytes": 0,
        "proc_logical_written_bytes": 0,
        "db_bytes": 0,
        "wal_bytes": 0,
        "flush_count_today": 0,
        "used_pct": 0.0,
        "throttled": False,
        "flush_interval_sec": DEFAULT_FLUSH_INTERVAL_SEC,
        "pending_rollups": 0,
        "ring_len": 0,
        "ring_capacity": DEFAULT_RING_CAPACITY,
    }


def empty_alerts_summary() -> dict[str, Any]:
    """Return an empty alert summary dictionary."""
    return {
        "open_count": 0,
        "ack_count": 0,
        "muted_count": 0,
        "resolved_count": 0,
        "critical_open": 0,
        "warning_open": 0,
        "top_open": [],
    }


def _is_binary_newer_than_start(exe_path: str, start_time_ms: int) -> bool:
    if not exe_path or not exe_path.startswith("/"):
        return False
    try:
        mtime_ms = int(os.stat(exe_path).st_mtime * 1000)
    except OSError:
        return False
    return mtime_ms > start_time_ms + 5000


class TelemetryCollector:
    """Stateful collector computing rolling rates, process heuristics, and snapshots."""

    def __init__(
        self,
        platform_collector: Any | None = None,
        *,
        proc_history_len: int = 60,
        self_pid: int | None = None,
        parent_pid: int | None = None,
        current_uid: int | None = None,
    ) -> None:
        self.platform = (
            platform_collector if platform_collector is not None else create_platform_collector()
        )
        self._lock = threading.RLock()
        self._sample_seq = 0
        self._proc_history_len = max(5, proc_history_len)
        self._self_pid = os.getpid() if self_pid is None else self_pid
        self._parent_pid = os.getppid() if parent_pid is None else parent_pid
        self._current_uid = os.geteuid() if current_uid is None else current_uid

        self._prev_ts_ms: int | None = None
        self._prev_proc_ts_ms: int | None = None
        self._prev_cpu_ticks: list[tuple[int, int, int, int]] | None = None
        self._prev_disk: dict[str, int] | None = None
        self._prev_net: dict[str, int] | None = None
        self._prev_swap: tuple[int, int] | None = None
        self._prev_proc_io: dict[int, tuple[int, int, int, int]] = {}
        self._proc_hist: dict[int, deque[dict[str, Any]]] = {}
        self._rolling_writes: deque[tuple[int, int]] = deque(maxlen=60)

        self._latest_snapshot: dict[str, Any] | None = None
        self._latest_processes: list[dict[str, Any]] = []
        self._latest_by_pid: dict[int, dict[str, Any]] = {}
        self._latest_captured_ms: int = 0

    def read_self_io(self) -> tuple[int, int]:
        """Read this monitor process's own physical and logical write byte totals."""
        return self.platform.read_self_io()

    def get_latest_snapshot(self) -> dict[str, Any] | None:
        """Return the most recently captured snapshot, if any."""
        with self._lock:
            return self._latest_snapshot

    def set_latest_snapshot(self, snapshot: dict[str, Any]) -> None:
        """Atomically replace the cached latest snapshot reference."""
        with self._lock:
            self._latest_snapshot = snapshot

    def get_processes_by_pid(self) -> dict[int, dict[str, Any]]:
        """Return a shallow copy of the latest PID-to-ProcessItem map."""
        with self._lock:
            return dict(self._latest_by_pid)

    def get_agy_write_totals(self) -> tuple[int, int]:
        """Return current sum of ``(phys_written_bytes, logical_written_bytes)`` for Antigravity."""
        with self._lock:
            phys = sum(
                p["phys_written_bytes"] for p in self._latest_processes if p["category"] == "antigravity"
            )
            logical = sum(
                p["logical_written_bytes"] for p in self._latest_processes if p["category"] == "antigravity"
            )
            return (phys, logical)

    def collect(
        self,
        *,
        ts_ms: int | None = None,
        include_processes: bool = True,
        agy_summary: Mapping[str, Any] | None = None,
        self_budget: Mapping[str, Any] | None = None,
        alerts_summary: Mapping[str, Any] | None = None,
        settings: Mapping[str, Any] | None = None,
        rated_tbw_source: str = "nominal_reference",
        write_warn_mibs: float = 50.0,
        write_crit_mibs: float = 200.0,
        severe_wal_churn: bool = False,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
        """Sample the host, compute deltas, and return ``(snapshot, processes, deltas)``."""
        captured_ms = now_ms() if ts_ms is None else ts_ms
        raw = self.platform.collect_raw(captured_ms, include_processes=include_processes)
        cfg = settings or {}
        rated_tbw = int(cfg.get("rated_tbw", DEFAULT_RATED_TBW))
        extra_protected = list(cfg.get("protected_names", ()))

        with self._lock:
            self._sample_seq += 1
            dt_sec = (
                (captured_ms - self._prev_ts_ms) / 1000.0
                if self._prev_ts_ms is not None and captured_ms > self._prev_ts_ms
                else 0.0
            )

            cpu = compute_cpu_delta(
                self._prev_cpu_ticks,
                raw["cpu_ticks"],
                raw["cpu_clusters"],
                raw["load_avg"],
                perf_hint=raw.get("perf_hint", 0),
                eff_hint=raw.get("eff_hint", 0),
            )
            self._prev_cpu_ticks = list(raw["cpu_ticks"])

            memory = dict(raw["memory"])
            swapin_total = int(memory["swapins_total_bytes"])
            swapout_total = int(memory["swapouts_total_bytes"])
            swapout_delta = 0
            if self._prev_swap is not None and dt_sec > 0:
                swapin_delta = max(0, swapin_total - self._prev_swap[0])
                swapout_delta = max(0, swapout_total - self._prev_swap[1])
                memory["swapin_bps"] = round(swapin_delta / dt_sec, 1)
                memory["swapout_bps"] = round(swapout_delta / dt_sec, 1)
            self._prev_swap = (swapin_total, swapout_total)

            blk = raw["block_io"]
            disk_r_delta = 0
            disk_w_delta = 0
            read_bps = 0.0
            write_bps = 0.0
            read_iops = 0.0
            write_iops = 0.0
            if self._prev_disk is not None and dt_sec > 0:
                disk_r_delta = max(0, blk["boot_read_bytes"] - self._prev_disk["boot_read_bytes"])
                disk_w_delta = max(0, blk["boot_write_bytes"] - self._prev_disk["boot_write_bytes"])
                r_ops_d = max(0, blk["boot_read_ops"] - self._prev_disk["boot_read_ops"])
                w_ops_d = max(0, blk["boot_write_ops"] - self._prev_disk["boot_write_ops"])
                read_bps = round(disk_r_delta / dt_sec, 1)
                write_bps = round(disk_w_delta / dt_sec, 1)
                read_iops = round(r_ops_d / dt_sec, 1)
                write_iops = round(w_ops_d / dt_sec, 1)
                self._rolling_writes.append((captured_ms, disk_w_delta))
            else:
                self._rolling_writes.append((captured_ms, 0))
            self._prev_disk = dict(blk)

            rolling_write_bps: float | None = None
            if len(self._rolling_writes) >= 2:
                span_s = (self._rolling_writes[-1][0] - self._rolling_writes[0][0]) / 1000.0
                if span_s > 0:
                    total_rw = sum(w for _, w in list(self._rolling_writes)[1:])
                    rolling_write_bps = total_rw / span_s

            boot_r = int(blk["boot_read_bytes"])
            boot_w = int(blk["boot_write_bytes"])
            io_obj = {
                "boot_read_bytes": boot_r,
                "boot_write_bytes": boot_w,
                "boot_read_ops": int(blk["boot_read_ops"]),
                "boot_write_ops": int(blk["boot_write_ops"]),
                "read_bps": read_bps,
                "write_bps": write_bps,
                "read_iops": read_iops,
                "write_iops": write_iops,
                "write_to_read_ratio": round(boot_w / boot_r, 3) if boot_r > 0 else None,
                "read_errors": int(blk["read_errors"]),
                "write_errors": int(blk["write_errors"]),
            }

            volumes = list(raw["volumes"])
            primary_vol = next((v for v in volumes if v.get("is_primary_data")), None)
            primary_free_pct = float(primary_vol["free_pct"]) if primary_vol is not None else None

            ssd_meta = raw["ssd_meta"]
            smart = dict(raw["smart"])
            endurance = compute_endurance(
                smart,
                io_obj,
                capacity_bytes=int(ssd_meta["capacity_bytes"]),
                rated_tbw=rated_tbw,
                rated_tbw_source=rated_tbw_source,
                uptime_sec=float(raw["host"]["uptime_sec"]),
                primary_free_pct=primary_free_pct,
                rolling_write_bps=rolling_write_bps,
            )
            ssd = {
                "available": bool(raw["smart_available"]),
                "source_kind": raw["smart_source"],
                "unavailable_reason": raw["smart_unavailable_reason"],
                "device_id": ssd_meta["device_id"],
                "model_name": ssd_meta["model_name"],
                "firmware_rev": ssd_meta["firmware_rev"],
                "serial_masked": ssd_meta["serial_masked"],
                "capacity_bytes": int(ssd_meta["capacity_bytes"]),
                "block_size_bytes": int(ssd_meta["block_size_bytes"]),
                "trim_supported": ssd_meta["trim_supported"],
                "smart_status": ssd_meta["smart_status"],
                "nand_info": dict(ssd_meta["nand_info"]),
                "smart": smart,
                "io": io_obj,
                "endurance": endurance,
            }

            net_raw = raw["network"]
            net_rx_delta = 0
            net_tx_delta = 0
            rx_bps = 0.0
            tx_bps = 0.0
            if self._prev_net is not None and dt_sec > 0:
                net_rx_delta = max(0, net_raw["rx_total_bytes"] - self._prev_net["rx_total_bytes"])
                net_tx_delta = max(0, net_raw["tx_total_bytes"] - self._prev_net["tx_total_bytes"])
                rx_bps = round(net_rx_delta / dt_sec, 1)
                tx_bps = round(net_tx_delta / dt_sec, 1)
            self._prev_net = dict(net_raw)
            network = {
                "rx_total_bytes": int(net_raw["rx_total_bytes"]),
                "tx_total_bytes": int(net_raw["tx_total_bytes"]),
                "rx_bps": rx_bps,
                "tx_bps": tx_bps,
                "rx_errors": int(net_raw["rx_errors"]),
                "tx_errors": int(net_raw["tx_errors"]),
            }

            proc_dt_sec = (
                (captured_ms - self._prev_proc_ts_ms) / 1000.0
                if include_processes
                and self._prev_proc_ts_ms is not None
                and captured_ms > self._prev_proc_ts_ms
                else 0.0
            )
            raw_procs = raw["processes"] if include_processes else []
            processes, proc_summary, agy_w_delta, app_deltas = self._enrich_processes(
                raw_procs, captured_ms, proc_dt_sec, extra_protected
            )
            if include_processes and raw_procs:
                self._prev_proc_ts_ms = captured_ms
            self._prev_ts_ms = captured_ms

            agy_sum = dict(agy_summary) if agy_summary is not None else empty_agy_summary()
            budget = dict(self_budget) if self_budget is not None else empty_self_budget(captured_ms)
            alerts_sum = dict(alerts_summary) if alerts_summary is not None else empty_alerts_summary()
            fds = dict(raw["fds"])

            health = compute_health_score(
                cpu=cpu,
                memory=memory,
                ssd=ssd,
                volumes=volumes,
                fds=fds,
                agy_summary=agy_sum,
                self_budget=budget,
                rated_tbw=rated_tbw,
                write_warn_mibs=write_warn_mibs,
                write_crit_mibs=write_crit_mibs,
                severe_wal_churn=severe_wal_churn,
            )

            top_writers = sorted(
                processes,
                key=lambda p: (p["write_bps"], p["phys_written_bytes"]),
                reverse=True,
            )[:15]
            top_memory = sorted(processes, key=lambda p: p["footprint_bytes"], reverse=True)[:15]
            top_cpu = sorted(processes, key=lambda p: p["cpu_pct"], reverse=True)[:15]
            leak_suspects = [p for p in processes if p["is_leak_suspect"]][:15]

            snapshot = {
                "schema_version": SCHEMA_VERSION,
                "edition": EDITION,
                "version": VERSION,
                "captured_at_ms": captured_ms,
                "sample_seq": self._sample_seq,
                "host": dict(raw["host"]),
                "health": health,
                "cpu": cpu,
                "memory": memory,
                "ssd": ssd,
                "volumes": volumes,
                "thermal": dict(raw["thermal"]),
                "battery": dict(raw["battery"]),
                "network": network,
                "fds": fds,
                "processes_summary": proc_summary,
                "top_writers": top_writers,
                "top_memory": top_memory,
                "top_cpu": top_cpu,
                "leak_suspects": leak_suspects,
                "agy_summary": agy_sum,
                "self_budget": budget,
                "alerts_summary": alerts_sum,
                "settings_summary": {
                    "guard_mode": str(cfg.get("guard_mode", "observe")),
                    "meeting_guard": bool(cfg.get("meeting_guard", False)),
                    "sample_interval_sec": int(cfg.get("sample_interval_sec", DEFAULT_SAMPLE_INTERVAL_SEC)),
                    "flush_interval_sec": int(cfg.get("flush_interval_sec", DEFAULT_FLUSH_INTERVAL_SEC)),
                    "rated_tbw": rated_tbw,
                },
            }

            if include_processes:
                self._latest_processes = processes
                self._latest_by_pid = {p["pid"]: p for p in processes}
                self._latest_captured_ms = captured_ms
            self._latest_snapshot = snapshot

            deltas = {
                "swapout_delta_bytes": swapout_delta,
                "disk_read_delta_bytes": disk_r_delta,
                "disk_write_delta_bytes": disk_w_delta,
                "agy_write_delta_bytes": agy_w_delta,
                "net_rx_delta_bytes": net_rx_delta,
                "net_tx_delta_bytes": net_tx_delta,
                "app_deltas": app_deltas,
            }
            return snapshot, processes, deltas

    def _enrich_processes(
        self,
        raw_procs: Sequence[Mapping[str, Any]],
        captured_ms: int,
        dt_sec: float,
        extra_protected: Sequence[str],
    ) -> tuple[list[dict[str, Any]], dict[str, Any], int, dict[str, dict[str, Any]]]:
        live_pids = {int(p["pid"]) for p in raw_procs}
        next_io: dict[int, tuple[int, int, int, int]] = {}
        next_hist: dict[int, deque[dict[str, Any]]] = {}
        enriched: list[dict[str, Any]] = []
        app_deltas: dict[str, dict[str, Any]] = {}

        cat_acc: dict[str, dict[str, Any]] = {
            cat: {
                "category": cat,
                "label": CATEGORY_LABELS[cat],
                "proc_count": 0,
                "cpu_pct": 0.0,
                "footprint_bytes": 0,
                "phys_written_bytes": 0,
                "logical_written_bytes": 0,
                "write_bps": 0.0,
            }
            for cat in CATEGORY_ORDER
        }

        agy_w_delta = 0
        orphan_agy_count = 0
        ls_count = 0
        leak_count = 0
        idx_count = 0

        for rp in raw_procs:
            pid = int(rp["pid"])
            ppid = int(rp["ppid"])
            uid = int(rp["uid"])
            name = str(rp["name"])
            exe_path = str(rp["exe_path"])
            cmdline = str(rp["cmdline_redacted"])
            category, app_group = categorize_process(name, exe_path, cmdline, uid=uid)

            start_ms = int(rp["start_time_ms"])
            start_bucket = start_ms // 5000
            phys_r = int(rp["phys_read_bytes"])
            phys_w = int(rp["phys_written_bytes"])
            log_w = int(rp["logical_written_bytes"])
            footprint = int(rp["footprint_bytes"])
            cpu_pct = float(rp["cpu_pct"])

            prev = self._prev_proc_io.get(pid)
            r_delta = 0
            w_delta = 0
            lw_delta = 0
            r_bps = 0.0
            w_bps = 0.0
            lw_bps = 0.0
            if prev is not None and abs(prev[0] - start_bucket) <= 1 and dt_sec > 0:
                r_delta = max(0, phys_r - prev[1])
                w_delta = max(0, phys_w - prev[2])
                lw_delta = max(0, log_w - prev[3])
                r_bps = round(r_delta / dt_sec, 1)
                w_bps = round(w_delta / dt_sec, 1)
                lw_bps = round(lw_delta / dt_sec, 1)
                hist = self._proc_hist.get(pid) or deque(maxlen=self._proc_history_len)
            else:
                hist = deque(maxlen=self._proc_history_len)
            next_io[pid] = (start_bucket, phys_r, phys_w, log_w)

            hist.append(
                {
                    "ts_ms": captured_ms,
                    "cpu_pct": cpu_pct,
                    "footprint_bytes": footprint,
                    "write_bps": w_bps,
                }
            )
            next_hist[pid] = hist

            slope = compute_linear_slope_mib_per_min(
                [(h["ts_ms"], h["footprint_bytes"]) for h in hist]
            )
            is_leak = slope is not None and slope >= 5.0 and footprint >= 256 * MIB

            n_low = name.lower()
            is_idx_candidate = category == "build_index" or (
                category == "antigravity" and ("language_server" in n_low or "helper" in n_low or n_low == "agy")
            )
            is_indexing = False
            if is_idx_candidate and len(hist) >= 3:
                recent = list(hist)[-3:]
                is_indexing = all(
                    h["cpu_pct"] >= 50.0 or h["write_bps"] >= 5.0 * MIB for h in recent
                )

            is_orphan = False
            if category == "antigravity" and n_low not in _MAIN_GUI_NAMES:
                if ppid == 1 or (ppid > 1 and ppid not in live_pids):
                    is_orphan = True
            elif ppid > 1 and ppid not in live_pids:
                is_orphan = True

            is_stale = bool(rp.get("is_stale_binary", False))
            if not is_stale and category == "antigravity":
                is_stale = _is_binary_newer_than_start(exe_path, start_ms)

            is_prot, prot_reason = check_process_protection(
                pid,
                uid,
                name,
                self_pid=self._self_pid,
                parent_pid=self._parent_pid,
                current_uid=self._current_uid,
                extra_protected=extra_protected,
            )

            waf_ratio = round(phys_w / log_w, 3) if log_w > 0 else None
            w2r_ratio = round(phys_w / phys_r, 3) if phys_r > 0 else None

            item = {
                "pid": pid,
                "ppid": ppid,
                "uid": uid,
                "user": str(rp["user"]),
                "name": name,
                "app_group": app_group,
                "category": category,
                "exe_path": exe_path,
                "cmdline_redacted": cmdline,
                "state": str(rp["state"]),
                "elapsed_sec": int(rp["elapsed_sec"]),
                "start_time_ms": start_ms,
                "cpu_pct": cpu_pct,
                "mem_pct": float(rp["mem_pct"]),
                "rss_bytes": int(rp["rss_bytes"]),
                "vsz_bytes": int(rp["vsz_bytes"]),
                "footprint_bytes": footprint,
                "peak_footprint_bytes": int(rp["peak_footprint_bytes"]),
                "phys_read_bytes": phys_r,
                "phys_written_bytes": phys_w,
                "logical_written_bytes": log_w,
                "read_bps": r_bps,
                "write_bps": w_bps,
                "logical_write_bps": lw_bps,
                "write_amp_ratio": waf_ratio,
                "write_to_read_ratio": w2r_ratio,
                "pageins": int(rp["pageins"]),
                "interrupt_wakeups": int(rp["interrupt_wakeups"]),
                "idle_wakeups": int(rp["idle_wakeups"]),
                "open_fds": rp["open_fds"],
                "leak_slope_mib_per_min": slope,
                "is_orphan": is_orphan,
                "is_stale_binary": is_stale,
                "is_indexing_suspect": is_indexing,
                "is_leak_suspect": is_leak,
                "is_protected": is_prot,
                "protected_reason": prot_reason,
                "io_available": bool(rp["io_available"]),
            }
            enriched.append(item)

            bucket = cat_acc[category]
            bucket["proc_count"] += 1
            bucket["cpu_pct"] += cpu_pct
            bucket["footprint_bytes"] += footprint
            bucket["phys_written_bytes"] += phys_w
            bucket["logical_written_bytes"] += log_w
            bucket["write_bps"] += w_bps

            if category == "antigravity":
                agy_w_delta += w_delta
                if is_orphan:
                    orphan_agy_count += 1
                if "language_server" in n_low or n_low == "agy":
                    ls_count += 1
            if is_leak:
                leak_count += 1
            if is_indexing:
                idx_count += 1

            if w_delta > 0 or lw_delta > 0 or r_delta > 0:
                ad = app_deltas.setdefault(
                    app_group,
                    {
                        "app_group": app_group,
                        "category": category,
                        "phys_written_bytes": 0,
                        "logical_written_bytes": 0,
                        "phys_read_bytes": 0,
                        "peak_footprint_bytes": 0,
                        "peak_cpu_pct": 0.0,
                    },
                )
                ad["phys_written_bytes"] += w_delta
                ad["logical_written_bytes"] += lw_delta
                ad["phys_read_bytes"] += r_delta
                ad["peak_footprint_bytes"] = max(ad["peak_footprint_bytes"], footprint)
                ad["peak_cpu_pct"] = max(ad["peak_cpu_pct"], cpu_pct)

        if raw_procs:
            self._prev_proc_io = next_io
            self._proc_hist = next_hist

        by_cat: list[dict[str, Any]] = []
        for cat in CATEGORY_ORDER:
            b = cat_acc[cat]
            b["cpu_pct"] = round(b["cpu_pct"], 2)
            b["write_bps"] = round(b["write_bps"], 1)
            by_cat.append(b)

        agy_b = cat_acc["antigravity"]
        summary = {
            "total_processes": len(enriched),
            "agy_process_count": agy_b["proc_count"],
            "agy_cpu_pct": agy_b["cpu_pct"],
            "agy_footprint_bytes": agy_b["footprint_bytes"],
            "agy_phys_written_bytes": agy_b["phys_written_bytes"],
            "agy_logical_written_bytes": agy_b["logical_written_bytes"],
            "agy_write_bps": agy_b["write_bps"],
            "orphan_agy_count": orphan_agy_count,
            "duplicate_ls_count": max(0, ls_count - 1),
            "leak_suspect_count": leak_count,
            "indexing_loop_suspect_count": idx_count,
            "by_category": by_cat,
        }
        return enriched, summary, agy_w_delta, app_deltas

    def query_processes(
        self,
        *,
        category: str = "",
        q: str = "",
        sort: str = "phys_written_bytes",
        order: str = "desc",
        limit: int = 250,
        orphans_only: bool = False,
    ) -> dict[str, Any]:
        """Filter, group, and sort the latest captured process list."""
        sort_key = sort if sort in ALLOWED_PROCESS_SORTS else "phys_written_bytes"
        reverse = order.lower() != "asc"
        capped_limit = max(1, min(1000, int(limit)))
        cat_filter = category.strip().lower()
        q_low = q.strip().lower()

        with self._lock:
            all_procs = list(self._latest_processes)
            captured_ms = self._latest_captured_ms
            snap = self._latest_snapshot

        filtered: list[dict[str, Any]] = []
        for proc in all_procs:
            if cat_filter and proc["category"] != cat_filter:
                continue
            if orphans_only and not proc["is_orphan"]:
                continue
            if q_low and not (
                q_low in proc["name"].lower()
                or q_low in proc["app_group"].lower()
                or q_low in proc["cmdline_redacted"].lower()
                or q_low == str(proc["pid"])
            ):
                continue
            filtered.append(proc)

        def _sort_val(item: dict[str, Any]) -> Any:
            raw_v = item.get(sort_key)
            if raw_v is None:
                return "" if sort_key in {"name", "app_group", "category"} else -1
            return raw_v.lower() if isinstance(raw_v, str) else raw_v

        filtered.sort(key=_sort_val, reverse=reverse)

        groups_map: dict[str, dict[str, Any]] = {}
        for proc in filtered:
            grp = proc["app_group"]
            entry = groups_map.setdefault(
                grp,
                {
                    "app_group": grp,
                    "category": proc["category"],
                    "proc_count": 0,
                    "cpu_pct": 0.0,
                    "footprint_bytes": 0,
                    "phys_written_bytes": 0,
                    "logical_written_bytes": 0,
                    "write_bps": 0.0,
                },
            )
            entry["proc_count"] += 1
            entry["cpu_pct"] += proc["cpu_pct"]
            entry["footprint_bytes"] += proc["footprint_bytes"]
            entry["phys_written_bytes"] += proc["phys_written_bytes"]
            entry["logical_written_bytes"] += proc["logical_written_bytes"]
            entry["write_bps"] += proc["write_bps"]

        groups = sorted(groups_map.values(), key=lambda g: g["phys_written_bytes"], reverse=True)
        for grp_item in groups:
            grp_item["cpu_pct"] = round(grp_item["cpu_pct"], 2)
            grp_item["write_bps"] = round(grp_item["write_bps"], 1)

        sliced = filtered[:capped_limit]
        categories = snap["processes_summary"]["by_category"] if snap is not None else []
        return {
            "captured_at_ms": captured_ms,
            "total_processes": len(all_procs),
            "returned_processes": len(sliced),
            "categories": categories,
            "groups": groups[:100],
            "processes": sliced,
        }

    def get_process_detail(self, pid: int) -> dict[str, Any] | None:
        """Return detailed single-process lineage, interlocks, and rolling history."""
        with self._lock:
            proc = self._latest_by_pid.get(pid)
            if proc is None:
                return None
            by_pid = dict(self._latest_by_pid)
            history = list(self._proc_hist.get(pid, ()))

        parent_chain: list[dict[str, Any]] = []
        visited = {pid}
        cur_ppid = proc["ppid"]
        while cur_ppid in by_pid and cur_ppid not in visited and len(parent_chain) < 16:
            visited.add(cur_ppid)
            parent = by_pid[cur_ppid]
            parent_chain.append(
                {"pid": parent["pid"], "name": parent["name"], "app_group": parent["app_group"]}
            )
            cur_ppid = parent["ppid"]

        children = [
            {
                "pid": child["pid"],
                "name": child["name"],
                "cpu_pct": child["cpu_pct"],
                "footprint_bytes": child["footprint_bytes"],
                "phys_written_bytes": child["phys_written_bytes"],
            }
            for child in by_pid.values()
            if child["ppid"] == pid and child["pid"] != pid
        ]
        children.sort(key=lambda c: c["footprint_bytes"], reverse=True)

        allowed = [] if proc["is_protected"] else sorted(ALLOWED_PROCESS_ACTIONS)
        return {
            "process": proc,
            "parent_chain": parent_chain,
            "children": children,
            "allowed_actions": allowed,
            "history": history,
        }


def _escape_prom_label(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def format_openmetrics(snapshot: Mapping[str, Any]) -> str:
    """Render a Snapshot into Prometheus/OpenMetrics text exposition format."""
    lines: list[str] = []

    def _metric(name: str, mtype: str, help_text: str, sample_val: int | float | None) -> None:
        if sample_val is None:
            return
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {mtype}")
        lines.append(f"{name} {sample_val}")

    mem = snapshot["memory"]
    ssd = snapshot["ssd"]
    smart = ssd["smart"]
    io_s = ssd["io"]
    fds = snapshot["fds"]
    ps = snapshot["processes_summary"]
    agy = snapshot["agy_summary"]
    sb = snapshot["self_budget"]
    alerts = snapshot["alerts_summary"]

    _metric("agy_guard_health_score", "gauge", "Overall host health score (0-100).", snapshot["health"]["score"])
    _metric("agy_guard_cpu_total_pct", "gauge", "Total CPU utilization percentage.", snapshot["cpu"]["total_pct"])
    _metric("agy_guard_memory_used_bytes", "gauge", "Used physical memory in bytes.", mem["used_bytes"])
    _metric("agy_guard_memory_total_bytes", "gauge", "Total physical memory in bytes.", mem["total_bytes"])
    _metric("agy_guard_swap_used_bytes", "gauge", "Used swap space in bytes.", mem["swap_used_bytes"])
    _metric("agy_guard_swapout_bytes_per_sec", "gauge", "Swap-out write rate in bytes per second.", mem["swapout_bps"])
    _metric("agy_guard_disk_read_bytes_per_sec", "gauge", "Primary disk read rate in bytes per second.", io_s["read_bps"])
    _metric("agy_guard_disk_write_bytes_per_sec", "gauge", "Primary disk write rate in bytes per second.", io_s["write_bps"])
    if snapshot["ssd"].get("available"):
        _metric("agy_guard_nvme_percentage_used", "gauge", "NVMe controller reported wear percentage.", smart.get("percentage_used"))
        _metric("agy_guard_nvme_bytes_written_total", "counter", "NVMe lifetime host bytes written.", smart.get("bytes_written_total"))
        _metric("agy_guard_nvme_bytes_read_total", "counter", "NVMe lifetime host bytes read.", smart.get("bytes_read_total"))
        _metric("agy_guard_nvme_temperature_celsius", "gauge", "NVMe composite temperature in Celsius.", smart.get("temperature_c"))
        _metric("agy_guard_nvme_available_spare_pct", "gauge", "NVMe available spare percentage.", smart.get("available_spare_pct"))
        _metric("agy_guard_nvme_media_errors_total", "counter", "NVMe media and data integrity errors.", smart.get("media_errors"))
        _metric("agy_guard_nvme_critical_warning", "gauge", "NVMe critical warning bitmask.", smart.get("critical_warning"))

    if snapshot["volumes"]:
        lines.append("# HELP agy_guard_volume_free_pct Free space percentage per mounted volume.")
        lines.append("# TYPE agy_guard_volume_free_pct gauge")
        for vol in snapshot["volumes"]:
            mnt = _escape_prom_label(str(vol["mount_point"]))
            lines.append(f'agy_guard_volume_free_pct{{mount="{mnt}"}} {vol["free_pct"]}')

    _metric("agy_guard_open_fds", "gauge", "System-wide open file descriptors.", fds["open_fds"])
    _metric("agy_guard_max_fds", "gauge", "System-wide maximum file descriptors.", fds["max_fds"])
    _metric("agy_guard_antigravity_processes", "gauge", "Running Antigravity process count.", ps["agy_process_count"])
    _metric("agy_guard_antigravity_footprint_bytes", "gauge", "Combined Antigravity memory footprint in bytes.", ps["agy_footprint_bytes"])
    _metric("agy_guard_antigravity_write_bytes_per_sec", "gauge", "Combined Antigravity physical write rate in bytes per second.", ps["agy_write_bps"])
    _metric("agy_guard_vulnerable_live_daemons", "gauge", "Live Antigravity daemons below fixed version.", agy["vulnerable_live_daemon_count"])
    _metric("agy_guard_stale_daemons", "gauge", "Dead or stale Antigravity daemon descriptors.", agy["stale_daemon_count"])
    _metric("agy_guard_task_log_bytes_total", "gauge", "Total bytes across discovered task logs.", agy["task_log_bytes"])
    _metric("agy_guard_task_log_oversized_count", "gauge", "Task logs at or above 5 MiB.", agy["oversized_log_count"])
    _metric("agy_guard_sqlite_bytes_total", "gauge", "Total bytes across discovered SQLite databases.", agy["sqlite_total_bytes"])
    _metric("agy_guard_sqlite_32k_count", "gauge", "SQLite databases using 32 KiB page size.", agy["sqlite_32k_count"])
    _metric("agy_guard_self_write_bytes_today", "gauge", "Monitor physical bytes written today (UTC).", sb["physical_bytes_today"])
    _metric("agy_guard_self_write_throttled", "gauge", "1 when monitor self-write throttling is active.", 1 if sb["throttled"] else 0)

    crit_open = int(alerts["critical_open"])
    warn_open = int(alerts["warning_open"])
    info_open = max(0, int(alerts["open_count"]) - crit_open - warn_open)
    lines.append("# HELP agy_guard_alerts_open Open alerts grouped by severity.")
    lines.append("# TYPE agy_guard_alerts_open gauge")
    lines.append(f'agy_guard_alerts_open{{severity="critical"}} {crit_open}')
    lines.append(f'agy_guard_alerts_open{{severity="warning"}} {warn_open}')
    lines.append(f'agy_guard_alerts_open{{severity="info"}} {info_open}')
    return "\n".join(lines) + "\n"
