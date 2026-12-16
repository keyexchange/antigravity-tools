"""Guardrail policy evaluator, process safety interlocks, daemon cycling, and quarantine.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import os
import re
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import uuid
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .collector import check_process_protection
from .config import (
    ALLOWED_PROCESS_ACTIONS,
    ALLOWED_REMEDIATE_KINDS,
    ALLOWED_UPDATE_COMPONENTS,
    ALLOWED_VSCODE_EXTENSION_ID,
    CYCLE_COOLDOWN_SEC,
    GIB,
    HOT_LOG_WINDOW_SEC,
    LOWER_IS_WORSE_RULES,
    MAX_QUARANTINE_FILE_BYTES,
    MEETING_GUARD_RULES,
    MIB,
    is_sensitive_path,
    now_ms,
    redact_cmdline,
    resolve_within_roots,
)
from .scanner import (
    CRASH_FILE_RE,
    HUB_FILE_RE,
    TASK_LOG_RE,
    is_pid_alive,
    parse_crash_pid_hint,
    read_hub_descriptor,
    sha256_file,
)

_ITEM_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

_SIGNAL_BY_ACTION: dict[str, int] = {
    "pause": signal.SIGSTOP,
    "resume": signal.SIGCONT,
    "term": signal.SIGTERM,
    "kill": signal.SIGKILL,
}

_KIND_TO_ITEM_KIND: dict[str, str] = {
    "quarantine_task_log": "task_log",
    "quarantine_stale_daemon": "stale_daemon",
    "quarantine_crash_log": "crash_log",
}

_ACTION_MODE_TO_PROC_ACTION: dict[str, str] = {
    "renice": "renice",
    "pause": "pause",
    "graceful_stop": "term",
}

_RULE_HINTS: dict[str, str] = {
    "ssd_write_rate_mibs": "Inspect top disk writers and check for active background task log rewrites.",
    "ssd_daily_write_gib": "Review daily per-app write attribution and restart any outdated Antigravity daemons.",
    "ssd_wear_pct": "Back up important data and reduce sustained write amplification.",
    "ssd_temp_c": "Improve laptop airflow and pause sustained heavy disk or build workloads.",
    "disk_free_pct": "Free disk space above 20% to reduce SSD garbage-collection write amplification.",
    "mem_swap_ratio_pct": "Close heavy browser tabs, VMs, or unused agent sessions to lower swap pressure.",
    "swap_used_gib": "Reduce memory footprint of top processes to avoid SSD wear from swapping.",
    "swapout_rate_mibs": "Identify rapidly growing processes and pause or close idle workloads.",
    "proc_footprint_gib": "Check the process for a memory leak and gracefully restart it when idle.",
    "proc_write_rate_mibs": "Inspect the process command line and verify whether it is rewriting a large log.",
    "cpu_total_pct": "Check top CPU consumers for runaway indexing loops or stalled builds.",
    "task_log_size_mib": "Stop verbose background commands and quarantine inactive oversized task logs.",
    "wal_ratio": "Check for uncheckpointed SQLite WAL growth and upgrade past 2.40.1.",
    "fd_used_pct": "Inspect processes holding many open file descriptors and restart leaked helpers.",
}


def execute_process_action(
    pid: int,
    action: str,
    *,
    store: Any,
    processes_by_pid: Mapping[int, Mapping[str, Any]],
    nice_delta: int = 10,
    dry_run: bool = False,
    reason: str = "",
    actor: str = "admin",
    extra_protected: Sequence[str] = (),
    kill_fn: Callable[[int, int], None] = os.kill,
    setpriority_fn: Callable[[int, int, int], None] = os.setpriority,
    getpriority_fn: Callable[[int, int], int] = os.getpriority,
    self_pid: int | None = None,
    parent_pid: int | None = None,
    current_uid: int | None = None,
) -> tuple[int, dict[str, Any]]:
    """Execute a safety-guarded process action and append an audit entry."""
    s_pid = os.getpid() if self_pid is None else self_pid
    p_pid = os.getppid() if parent_pid is None else parent_pid
    c_uid = os.geteuid() if current_uid is None else current_uid
    clean_reason = str(reason or "")[:500]

    def _finish(http_status: int, ok: bool, outcome: str, message: str) -> tuple[int, dict[str, Any]]:
        entry = store.append_audit(
            actor=actor,
            action=f"process.{action}",
            target=f"pid:{pid}",
            outcome=outcome,
            detail={"pid": pid, "action": action, "dry_run": dry_run, "nice_delta": nice_delta, "reason": clean_reason, "message": message},
        )
        return http_status, {
            "ok": ok,
            "pid": pid,
            "action": action,
            "dry_run": dry_run,
            "outcome": outcome,
            "message": message,
            "audit_seq": entry["seq"],
        }

    if not isinstance(action, str) or action not in ALLOWED_PROCESS_ACTIONS:
        return _finish(403, False, "denied", "Action is not in the allowed process action list.")
    if action == "renice" and (isinstance(nice_delta, bool) or not isinstance(nice_delta, int) or not (1 <= nice_delta <= 20)):
        return _finish(400, False, "denied", "nice_delta must be an integer between 1 and 20.")

    # Check PID-only interlocks before looking up the process table.
    if pid <= 1 or pid == s_pid or pid == p_pid:
        _, why = check_process_protection(pid, c_uid, "", self_pid=s_pid, parent_pid=p_pid, current_uid=c_uid)
        return _finish(403, False, "denied", why or "Process is protected.")

    proc = processes_by_pid.get(pid)
    if proc is None:
        return _finish(404, False, "failed", f"Process {pid} is not in the latest process snapshot.")

    blocked, why = check_process_protection(
        pid,
        int(proc["uid"]),
        str(proc["name"]),
        self_pid=s_pid,
        parent_pid=p_pid,
        current_uid=c_uid,
        extra_protected=extra_protected,
    )
    if blocked:
        return _finish(403, False, "denied", why or "Process is protected.")

    if dry_run:
        return _finish(200, True, "dry_run", f"Dry run: would apply '{action}' to PID {pid} ({proc['name']}).")

    try:
        if action == "renice":
            cur_prio = int(getpriority_fn(os.PRIO_PROCESS, pid))
            target_prio = min(20, max(cur_prio, cur_prio + nice_delta))
            setpriority_fn(os.PRIO_PROCESS, pid, target_prio)
            return _finish(200, True, "ok", f"Lowered priority of PID {pid} ({proc['name']}) to nice {target_prio}.")
        sig = _SIGNAL_BY_ACTION[action]
        kill_fn(pid, sig)
        return _finish(200, True, "ok", f"Sent {action} signal to PID {pid} ({proc['name']}).")
    except ProcessLookupError:
        return _finish(404, False, "failed", f"Process {pid} no longer exists.")
    except PermissionError:
        return _finish(403, False, "denied", f"Permission denied applying '{action}' to PID {pid}.")
    except OSError:
        return _finish(500, False, "failed", f"Operating system refused '{action}' on PID {pid}.")


class PolicyEvaluator:
    """Evaluates the 14 guardrail rules with sustain, cooldown, and meeting-guard scaling."""

    def __init__(
        self,
        *,
        kill_fn: Callable[[int, int], None] = os.kill,
        setpriority_fn: Callable[[int, int, int], None] = os.setpriority,
        getpriority_fn: Callable[[int, int], int] = os.getpriority,
        self_pid: int | None = None,
        parent_pid: int | None = None,
        current_uid: int | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._breach_started_ms: dict[tuple[str, str], int] = {}
        self._last_fired_ms: dict[tuple[str, str], int] = {}
        self._kill_fn = kill_fn
        self._setprio_fn = setpriority_fn
        self._getprio_fn = getpriority_fn
        self._self_pid = self_pid
        self._parent_pid = parent_pid
        self._current_uid = current_uid

    @staticmethod
    def _extract_metric(
        rule_id: str,
        snapshot: Mapping[str, Any],
        processes: Sequence[Mapping[str, Any]],
        agy_report: Mapping[str, Any] | None,
    ) -> tuple[float | None, str, int | None]:
        """Return ``(observed_value, target_key, target_pid)`` for a rule."""
        ssd = snapshot["ssd"]
        smart = ssd["smart"]
        mem = snapshot["memory"]
        if rule_id == "ssd_write_rate_mibs":
            return float(ssd["io"]["write_bps"]) / MIB, "host", None
        if rule_id == "ssd_daily_write_gib":
            if int(snapshot.get("host", {}).get("uptime_sec", 0)) < 300:
                return None, "host", None
            b_gbd = ssd["endurance"].get("boot_gb_per_day")
            return (float(b_gbd) * 1e9 / GIB if b_gbd is not None else None), "host", None
        if rule_id == "ssd_wear_pct":
            pu = smart.get("percentage_used")
            return (float(pu) if isinstance(pu, int | float) else None), "host", None
        if rule_id == "ssd_temp_c":
            tc = smart.get("temperature_c")
            return (float(tc) if isinstance(tc, int | float) else None), "host", None
        if rule_id == "disk_free_pct":
            pv = next((v for v in snapshot["volumes"] if v.get("is_primary_data")), None)
            return (float(pv["free_pct"]) if pv is not None else None), "host", None
        if rule_id == "mem_swap_ratio_pct":
            return float(mem["combined_ratio_pct"]), "host", None
        if rule_id == "swap_used_gib":
            return float(mem["swap_used_bytes"]) / GIB, "host", None
        if rule_id == "swapout_rate_mibs":
            return float(mem["swapout_bps"]) / MIB, "host", None
        if rule_id == "proc_footprint_gib":
            if not processes:
                return None, "host", None
            top = max(processes, key=lambda p: p["footprint_bytes"])
            return float(top["footprint_bytes"]) / GIB, f"pid:{top['pid']}", int(top["pid"])
        if rule_id == "proc_write_rate_mibs":
            if not processes:
                return None, "host", None
            top = max(processes, key=lambda p: p["write_bps"])
            return float(top["write_bps"]) / MIB, f"pid:{top['pid']}", int(top["pid"])
        if rule_id == "cpu_total_pct":
            return float(snapshot["cpu"]["total_pct"]), "host", None
        if rule_id == "task_log_size_mib":
            items = (agy_report or {}).get("task_logs", {}).get("items", [])
            if not items:
                return 0.0, "host", None
            max_b = max(int(x["size_bytes"]) for x in items)
            return max_b / MIB, "host", None
        if rule_id == "wal_ratio":
            return float(snapshot["agy_summary"]["max_wal_ratio"]), "host", None
        if rule_id == "fd_used_pct":
            return float(snapshot["fds"]["used_pct"]), "host", None
        return None, "host", None

    def evaluate(
        self,
        *,
        snapshot: Mapping[str, Any],
        processes: Sequence[Mapping[str, Any]],
        policies: Sequence[Mapping[str, Any]],
        settings: Mapping[str, Any],
        store: Any,
        agy_report: Mapping[str, Any] | None = None,
        ts_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        """Evaluate all enabled policies; return newly emitted/escalated alerts."""
        cur_ms = int(snapshot["captured_at_ms"]) if ts_ms is None else ts_ms
        guard_mode = str(settings.get("guard_mode", "observe"))
        meeting_guard = bool(settings.get("meeting_guard", False))
        extra_prot = list(settings.get("protected_names", ()))
        s_pid = os.getpid() if self._self_pid is None else self._self_pid
        p_pid = os.getppid() if self._parent_pid is None else self._parent_pid
        c_uid = os.geteuid() if self._current_uid is None else self._current_uid
        by_pid = {int(p["pid"]): p for p in processes}
        unprotected_procs: list[Mapping[str, Any]] | None = None
        emitted: list[dict[str, Any]] = []
        active_breaches: set[tuple[str, str]] = set()
        cooldowns_by_rule: dict[str, int] = {}

        with self._lock:
            for pol in policies:
                rid = str(pol["rule_id"])
                if not pol.get("enabled", True):
                    continue
                cooldown_ms = int(pol["cooldown_sec"]) * 1000
                cooldowns_by_rule[rid] = cooldown_ms
                action_mode = str(pol["action_mode"])
                proc_pool = processes
                if rid in {"proc_footprint_gib", "proc_write_rate_mibs"} and action_mode in _ACTION_MODE_TO_PROC_ACTION:
                    if unprotected_procs is None:
                        unprotected_procs = [
                            p
                            for p in processes
                            if not check_process_protection(
                                int(p["pid"]),
                                int(p["uid"]),
                                str(p["name"]),
                                self_pid=s_pid,
                                parent_pid=p_pid,
                                current_uid=c_uid,
                                extra_protected=extra_prot,
                            )[0]
                        ]
                    proc_pool = unprotected_procs
                observed, target_key, target_pid = self._extract_metric(rid, snapshot, proc_pool, agy_report)
                if observed is None:
                    continue

                warn_t = float(pol["warn_threshold"])
                crit_t = float(pol["crit_threshold"])
                if meeting_guard and rid in MEETING_GUARD_RULES:
                    warn_t *= 0.75
                    crit_t *= 0.75

                if rid in LOWER_IS_WORSE_RULES:
                    severity = "critical" if observed <= crit_t else ("warning" if observed <= warn_t else None)
                else:
                    severity = "critical" if observed >= crit_t else ("warning" if observed >= warn_t else None)

                if severity is None:
                    continue

                state_key = (rid, target_key)
                active_breaches.add(state_key)
                started = self._breach_started_ms.setdefault(state_key, cur_ms)
                sustain_ms = int(pol["sustain_sec"]) * 1000
                if (cur_ms - started) < sustain_ms:
                    continue

                last_fired = self._last_fired_ms.get(state_key)
                if last_fired is not None and (cur_ms - last_fired) < cooldown_ms:
                    continue
                self._last_fired_ms[state_key] = cur_ms

                if action_mode != "observe":
                    unit = str(pol["unit"])
                    label = str(pol["label"])
                    thresh = crit_t if severity == "critical" else warn_t
                    alert, should_notify = store.upsert_alert(
                        fingerprint=f"{rid}:{target_key}",
                        rule_id=rid,
                        category=str(pol["category"]),
                        severity=severity,
                        title=f"{label} ({severity})",
                        summary=f"{label} reached {observed:.2f} {unit} (threshold {thresh:.2f} {unit}).",
                        remediation_hint=_RULE_HINTS.get(rid, "Inspect the affected subsystem."),
                        evidence={
                            "observed": round(observed, 3),
                            "threshold": round(thresh, 3),
                            "unit": unit,
                            "target": target_key,
                            "meeting_guard": meeting_guard,
                        },
                        ts_ms=cur_ms,
                    )
                    if should_notify:
                        emitted.append(alert)

                proc_action = _ACTION_MODE_TO_PROC_ACTION.get(action_mode)
                if (
                    proc_action is not None
                    and target_pid is not None
                    and guard_mode in {"dry_run", "protect"}
                ):
                    execute_process_action(
                        target_pid,
                        proc_action,
                        store=store,
                        processes_by_pid=by_pid,
                        dry_run=(guard_mode == "dry_run"),
                        reason=f"Policy {rid} ({severity})",
                        actor="guardrail",
                        extra_protected=extra_prot,
                        kill_fn=self._kill_fn,
                        setpriority_fn=self._setprio_fn,
                        getpriority_fn=self._getprio_fn,
                        self_pid=self._self_pid,
                        parent_pid=self._parent_pid,
                        current_uid=self._current_uid,
                    )
            self._breach_started_ms = {
                k: v for k, v in self._breach_started_ms.items() if k in active_breaches
            }
            self._last_fired_ms = {
                k: v
                for k, v in self._last_fired_ms.items()
                if k[0] in cooldowns_by_rule and (cur_ms - v) < cooldowns_by_rule[k[0]]
            }
        return emitted


class CycleManager:
    """Preflight and graceful SIGTERM cycling for stale or runaway Antigravity processes."""

    def __init__(
        self,
        *,
        cooldown_sec: int = CYCLE_COOLDOWN_SEC,
        kill_fn: Callable[[int, int], None] = os.kill,
        self_pid: int | None = None,
        parent_pid: int | None = None,
        current_uid: int | None = None,
    ) -> None:
        self._cooldown_sec = cooldown_sec
        self._kill_fn = kill_fn
        self._self_pid = self_pid
        self._parent_pid = parent_pid
        self._current_uid = current_uid
        self._lock = threading.RLock()
        self._last_cycled_ms: dict[int, int] = {}

    def preflight(
        self,
        pids: Sequence[int],
        *,
        processes_by_pid: Mapping[int, Mapping[str, Any]],
        agy_report: Mapping[str, Any],
        extra_protected: Sequence[str] = (),
        ts_ms: int | None = None,
    ) -> dict[str, Any]:
        """Evaluate active WAL, hot task logs, cooldown, and interlocks for each PID."""
        cur_ms = now_ms() if ts_ms is None else ts_ms
        s_pid = os.getpid() if self._self_pid is None else self._self_pid
        p_pid = os.getppid() if self._parent_pid is None else self._parent_pid
        c_uid = os.geteuid() if self._current_uid is None else self._current_uid

        hot_logs = int(agy_report.get("task_logs", {}).get("hot_count", 0))
        wal_bytes = int(agy_report.get("sqlite_audit", {}).get("total_wal_bytes", 0))
        daemon_by_pid = {int(d["pid"]): d for d in agy_report.get("daemons", [])}

        plans: list[dict[str, Any]] = []
        with self._lock:
            for pid in pids:
                proc = processes_by_pid.get(pid)
                daemon = daemon_by_pid.get(pid)
                ls_ver = daemon.get("ls_version") if daemon else None
                last_ms = self._last_cycled_ms.get(pid)
                cd_rem = 0
                if last_ms is not None:
                    cd_rem = max(0, self._cooldown_sec - (cur_ms - last_ms) // 1000)

                if proc is None:
                    plans.append(
                        {
                            "pid": pid,
                            "name": "",
                            "app_group": "",
                            "alive": False,
                            "eligible": False,
                            "busy": False,
                            "busy_reasons": [],
                            "blocked_reason": "Process is not running.",
                            "cooldown_remaining_sec": cd_rem,
                            "ls_version": ls_ver,
                            "footprint_bytes": 0,
                            "phys_written_bytes": 0,
                            "recommended_action": "none",
                        }
                    )
                    continue

                blocked, why = check_process_protection(
                    pid,
                    int(proc["uid"]),
                    str(proc["name"]),
                    self_pid=s_pid,
                    parent_pid=p_pid,
                    current_uid=c_uid,
                    extra_protected=extra_protected,
                )
                busy_reasons: list[str] = []
                if hot_logs > 0:
                    busy_reasons.append(f"{hot_logs} task log(s) modified within the last 60 seconds.")
                if wal_bytes >= 10 * MIB:
                    busy_reasons.append(f"Active SQLite WAL totals {wal_bytes / MIB:.1f} MiB.")
                if float(proc.get("write_bps", 0.0)) >= 1.0 * MIB:
                    busy_reasons.append("Process is actively writing at 1 MiB/s or higher.")

                blocked_reason = why if blocked else (
                    f"Cooldown active ({cd_rem}s remaining)." if cd_rem > 0 else None
                )
                eligible = blocked_reason is None
                busy = bool(busy_reasons)
                rec = "none" if not eligible else ("wait_or_force" if busy else "term")
                plans.append(
                    {
                        "pid": pid,
                        "name": str(proc["name"]),
                        "app_group": str(proc["app_group"]),
                        "alive": True,
                        "eligible": eligible,
                        "busy": busy,
                        "busy_reasons": busy_reasons,
                        "blocked_reason": blocked_reason,
                        "cooldown_remaining_sec": cd_rem,
                        "ls_version": ls_ver,
                        "footprint_bytes": int(proc["footprint_bytes"]),
                        "phys_written_bytes": int(proc["phys_written_bytes"]),
                        "recommended_action": rec,
                    }
                )
        return {
            "checked_at_ms": cur_ms,
            "active_hot_logs": hot_logs,
            "active_wal_bytes": wal_bytes,
            "plans": plans,
        }

    def execute(
        self,
        pids: Sequence[int],
        *,
        store: Any,
        processes_by_pid: Mapping[int, Mapping[str, Any]],
        agy_report: Mapping[str, Any],
        dry_run: bool = True,
        force_if_busy: bool = False,
        reason: str = "",
        actor: str = "admin",
        extra_protected: Sequence[str] = (),
        ts_ms: int | None = None,
    ) -> dict[str, Any]:
        """Send graceful SIGTERM (never SIGKILL) to eligible PIDs with audit receipts."""
        cur_ms = now_ms() if ts_ms is None else ts_ms
        unique_pids = list(dict.fromkeys(pids))
        reserved_prev: dict[int, int | None] = {}
        with self._lock:
            pf = self.preflight(
                unique_pids,
                processes_by_pid=processes_by_pid,
                agy_report=agy_report,
                extra_protected=extra_protected,
                ts_ms=cur_ms,
            )
            for plan in pf["plans"]:
                if plan["eligible"] and (not plan["busy"] or force_if_busy):
                    r_pid = plan["pid"]
                    reserved_prev[r_pid] = self._last_cycled_ms.get(r_pid)
                    self._last_cycled_ms[r_pid] = cur_ms
        results: list[dict[str, Any]] = []
        for plan in pf["plans"]:
            pid = plan["pid"]
            if not plan["eligible"]:
                msg = plan["blocked_reason"] or "Process is not eligible for cycling."
                entry = store.append_audit(
                    actor=actor,
                    action="cycle.term",
                    target=f"pid:{pid}",
                    outcome="denied",
                    detail={"pid": pid, "dry_run": dry_run, "message": msg},
                )
                results.append({"pid": pid, "ok": False, "outcome": "denied", "message": msg, "audit_seq": entry["seq"]})
                continue
            if plan["busy"] and not force_if_busy:
                msg = "Skipped busy process: " + " ".join(plan["busy_reasons"])
                entry = store.append_audit(
                    actor=actor,
                    action="cycle.term",
                    target=f"pid:{pid}",
                    outcome="denied",
                    detail={"pid": pid, "dry_run": dry_run, "busy": True, "message": msg},
                )
                results.append({"pid": pid, "ok": False, "outcome": "denied", "message": msg, "audit_seq": entry["seq"]})
                continue
            succeeded = False
            try:
                _, res = execute_process_action(
                    pid,
                    "term",
                    store=store,
                    processes_by_pid=processes_by_pid,
                    dry_run=dry_run,
                    reason=reason or "Graceful daemon cycle",
                    actor=actor,
                    extra_protected=extra_protected,
                    kill_fn=self._kill_fn,
                    self_pid=self._self_pid,
                    parent_pid=self._parent_pid,
                    current_uid=self._current_uid,
                )
                succeeded = (not dry_run) and bool(res["ok"])
            finally:
                if not succeeded:
                    with self._lock:
                        prev_ts = reserved_prev[pid]
                        if prev_ts is None:
                            self._last_cycled_ms.pop(pid, None)
                        else:
                            self._last_cycled_ms[pid] = prev_ts
            results.append(
                {
                    "pid": pid,
                    "ok": res["ok"],
                    "outcome": res["outcome"],
                    "message": res["message"],
                    "audit_seq": res["audit_seq"],
                }
            )
        return {"dry_run": dry_run, "results": results}


def _validate_remediate_target(
    kind: str,
    raw_path: str,
    gemini_roots: Sequence[str],
    cur_ms: int,
    pid_alive_fn: Callable[[int], bool],
) -> tuple[str | None, os.stat_result | None, str | None]:
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        return None, None, "Invalid file path."
    expanded = os.path.expanduser(raw_path.strip())
    if os.path.islink(expanded):
        return None, None, "Refusing to quarantine a symbolic link."
    resolved = resolve_within_roots(expanded, gemini_roots, allow_root=False)
    if resolved is None:
        return None, None, "Path is outside configured Gemini roots."
    try:
        st = os.lstat(resolved)
    except OSError:
        return None, None, "Target file does not exist."
    if not stat.S_ISREG(st.st_mode):
        return None, None, "Target is not a regular file."

    fname = os.path.basename(resolved)
    parent = os.path.dirname(resolved)
    parent_name = os.path.basename(parent)
    grand_name = os.path.basename(os.path.dirname(parent))

    if kind == "quarantine_task_log":
        if not (TASK_LOG_RE.match(fname) and parent_name == "tasks" and grand_name == ".system_generated"):
            return None, None, "Path must be a task-*.log file inside .system_generated/tasks/."
        mtime_ms = int(st.st_mtime * 1000)
        if (cur_ms - mtime_ms) < HOT_LOG_WINDOW_SEC * 1000:
            return None, None, "Refusing to quarantine an active task log modified within the last 60 seconds."
    elif kind == "quarantine_stale_daemon":
        if not (HUB_FILE_RE.match(fname) and parent_name == "daemon"):
            return None, None, "Path must be a hub_*.json file inside daemon/."
        desc = read_hub_descriptor(resolved)
        if desc is None:
            return None, None, "Daemon descriptor could not be parsed safely."
        if pid_alive_fn(desc["pid"]):
            return None, None, f"Refusing to quarantine descriptor for live PID {desc['pid']}."
    else:  # quarantine_crash_log
        if not (CRASH_FILE_RE.match(fname) and parent_name == "crashes"):
            return None, None, "Path must be a crash_*.log file inside crashes/."
        pid_hint = parse_crash_pid_hint(fname)
        if pid_hint is not None and pid_alive_fn(pid_hint):
            return None, None, f"Refusing to quarantine crash log for live PID {pid_hint}."

    return resolved, st, None


def _hash_and_copy(src: str, dst: str, *, compress: bool) -> str:
    digest = hashlib.sha256()
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as raw_out, open(src, "rb") as fin:
        if compress:
            with gzip.GzipFile(fileobj=raw_out, mode="wb", compresslevel=6) as fout:
                while chunk := fin.read(65536):
                    digest.update(chunk)
                    fout.write(chunk)
        else:
            while chunk := fin.read(65536):
                digest.update(chunk)
                raw_out.write(chunk)
    return digest.hexdigest()


def _stream_archive_bounded(
    arch_real: str,
    *,
    compressed: bool,
    max_bytes: int,
    out_fh: Any | None = None,
) -> str | None:
    """Hash (and optionally copy) an archive, returning None if it exceeds ``max_bytes``."""
    digest = hashlib.sha256()
    total_read = 0
    read_cap = max_bytes + 1
    opener = gzip.open(arch_real, "rb") if compressed else open(arch_real, "rb")
    with opener as fin:
        while total_read < read_cap:
            chunk = fin.read(min(65536, read_cap - total_read))
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_bytes:
                return None
            digest.update(chunk)
            if out_fh is not None:
                out_fh.write(chunk)
    return digest.hexdigest()


def remediate_paths(
    kind: str,
    paths: Sequence[str],
    *,
    store: Any,
    gemini_roots: Sequence[str],
    quarantine_dir: str,
    compress: bool = True,
    dry_run: bool = True,
    reason: str = "",
    actor: str = "admin",
    ts_ms: int | None = None,
    pid_alive_fn: Callable[[int], bool] = is_pid_alive,
) -> dict[str, Any]:
    """Dry-run or move eligible inactive logs/descriptors into SHA-256 quarantine."""
    if kind not in ALLOWED_REMEDIATE_KINDS:
        raise ValueError("Unsupported remediation kind.")
    cur_ms = now_ms() if ts_ms is None else ts_ms
    item_kind = _KIND_TO_ITEM_KIND[kind]
    clean_reason = str(reason or f"Quarantined via {kind}")[:500]
    results: list[dict[str, Any]] = []
    total_reclaimed = 0
    q_real = os.path.realpath(os.path.expanduser(quarantine_dir))

    for raw_path in paths:
        resolved, st, err = _validate_remediate_target(kind, raw_path, gemini_roots, cur_ms, pid_alive_fn)
        if err is not None or resolved is None or st is None:
            results.append(
                {
                    "path": raw_path,
                    "ok": False,
                    "outcome": "denied",
                    "message": err or "Denied by safety check.",
                    "item_id": None,
                    "original_bytes": 0,
                    "archive_bytes": 0,
                    "sha256_hex": None,
                }
            )
            continue

        orig_bytes = int(st.st_size)
        if dry_run:
            try:
                sha = sha256_file(resolved)
            except OSError:
                results.append(
                    {
                        "path": resolved,
                        "ok": False,
                        "outcome": "failed",
                        "message": "Failed to read file for dry-run check.",
                        "item_id": None,
                        "original_bytes": orig_bytes,
                        "archive_bytes": 0,
                        "sha256_hex": None,
                    }
                )
                continue
            results.append(
                {
                    "path": resolved,
                    "ok": True,
                    "outcome": "dry_run",
                    "message": f"Dry run: eligible to quarantine {os.path.basename(resolved)}.",
                    "item_id": None,
                    "original_bytes": orig_bytes,
                    "archive_bytes": 0,
                    "sha256_hex": sha,
                }
            )
            continue

        item_id = f"q-{uuid.uuid4().hex[:16]}"
        ext = ".gz" if compress else ".raw"
        archive_path = os.path.join(q_real, f"{item_id}{ext}")
        inserted = False
        try:
            os.makedirs(q_real, mode=0o700, exist_ok=True)
            sha = _hash_and_copy(resolved, archive_path, compress=compress)
            arch_bytes = os.path.getsize(archive_path)
            store.add_quarantine_item(
                item_id=item_id,
                item_kind=item_kind,
                original_path=resolved,
                archive_path=archive_path,
                original_bytes=orig_bytes,
                archive_bytes=arch_bytes,
                sha256_hex=sha,
                compressed=compress,
                reason=clean_reason,
                ts_ms=cur_ms,
            )
            inserted = True
            os.unlink(resolved)
        except (OSError, sqlite3.Error):
            if inserted:
                store.delete_quarantine_item(item_id)
            if os.path.exists(archive_path):
                os.unlink(archive_path)
            results.append(
                {
                    "path": resolved,
                    "ok": False,
                    "outcome": "failed",
                    "message": "Failed to archive file into quarantine.",
                    "item_id": None,
                    "original_bytes": orig_bytes,
                    "archive_bytes": 0,
                    "sha256_hex": None,
                }
            )
            continue

        total_reclaimed += max(0, orig_bytes - arch_bytes)
        results.append(
            {
                "path": resolved,
                "ok": True,
                "outcome": "ok",
                "message": f"Quarantined {os.path.basename(resolved)}.",
                "item_id": item_id,
                "original_bytes": orig_bytes,
                "archive_bytes": arch_bytes,
                "sha256_hex": sha,
            }
        )

    ok_count = sum(1 for r in results if r["ok"])
    if ok_count > 0:
        overall_outcome = "dry_run" if dry_run else "ok"
    elif results and all(r["outcome"] == "failed" for r in results):
        overall_outcome = "failed"
    else:
        overall_outcome = "denied"
    audit = store.append_audit(
        actor=actor,
        action=f"remediate.{kind}",
        target=f"{len(paths)} path(s)",
        outcome=overall_outcome,
        detail={
            "kind": kind,
            "dry_run": dry_run,
            "compress": compress,
            "requested_count": len(paths),
            "accepted_count": ok_count,
            "total_reclaimed_bytes": total_reclaimed,
        },
    )
    return {
        "kind": kind,
        "dry_run": dry_run,
        "results": results,
        "total_reclaimed_bytes": total_reclaimed,
        "audit_seq": audit["seq"],
    }


def restore_quarantine_item(
    item_id: str,
    *,
    store: Any,
    allowed_roots: Sequence[str],
    quarantine_dir: str,
    dry_run: bool = False,
    actor: str = "admin",
    home_dir: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Verify SHA-256 and restore a quarantined item without overwriting existing files."""
    def _reply(status: int, ok: bool, outcome: str, orig: str, verified: bool, msg: str) -> tuple[int, dict[str, Any]]:
        entry = store.append_audit(
            actor=actor,
            action="quarantine.restore",
            target=item_id,
            outcome=outcome,
            detail={"item_id": item_id, "dry_run": dry_run, "sha256_verified": verified, "message": msg},
        )
        return status, {
            "ok": ok,
            "item_id": item_id,
            "dry_run": dry_run,
            "original_path": orig,
            "sha256_verified": verified,
            "message": msg,
            "audit_seq": entry["seq"],
        }

    if not _ITEM_ID_RE.match(item_id):
        return _reply(400, False, "denied", "", False, "Invalid quarantine item ID.")
    item = store.get_quarantine_item(item_id)
    if item is None:
        return _reply(404, False, "failed", "", False, "Quarantine item not found.")
    orig_path = str(item["original_path"])
    if item["status"] != "quarantined":
        return _reply(409, False, "denied", orig_path, False, f"Item is already marked '{item['status']}'.")

    arch_raw = str(item["archive_path"])
    if os.path.islink(arch_raw):
        return _reply(403, False, "denied", orig_path, False, "Archive path is a symbolic link.")
    arch_real = resolve_within_roots(arch_raw, [quarantine_dir], allow_root=False)
    if arch_real is None or not os.path.isfile(arch_real):
        return _reply(404, False, "failed", orig_path, False, "Quarantine archive file is missing or outside quarantine root.")

    if os.path.lexists(orig_path):
        return _reply(409, False, "denied", orig_path, False, "Refusing to overwrite an existing file at the original path.")
    orig_real = resolve_within_roots(orig_path, allowed_roots, allow_root=False)
    if orig_real is None:
        return _reply(403, False, "denied", orig_path, False, "Original path is outside allowed roots.")
    if is_sensitive_path(orig_real, home_dir=home_dir):
        return _reply(403, False, "denied", orig_path, False, "Refusing to restore into a sensitive directory.")
    if int(item["original_bytes"]) > MAX_QUARANTINE_FILE_BYTES:
        return _reply(413, False, "denied", orig_path, False, "Quarantine item exceeds maximum allowed restore size.")

    parent_dir = os.path.dirname(orig_real)
    if not os.path.isdir(parent_dir):
        return _reply(409, False, "failed", orig_path, False, "Original parent directory no longer exists.")

    compressed = bool(item["compressed"])
    expected_sha = str(item["sha256_hex"])

    if dry_run:
        try:
            actual_sha = _stream_archive_bounded(
                arch_real, compressed=compressed, max_bytes=MAX_QUARANTINE_FILE_BYTES
            )
        except OSError:
            return _reply(500, False, "failed", orig_path, False, "Could not read quarantine archive.")
        if actual_sha is None:
            return _reply(413, False, "failed", orig_path, False, "Quarantine archive exceeds maximum allowed restore size.")
        if not hmac.compare_digest(actual_sha, expected_sha):
            return _reply(409, False, "failed", orig_path, False, "SHA-256 verification failed; archive may be corrupted.")
        return _reply(200, True, "dry_run", orig_real, True, "Dry run: SHA-256 verified and ready to restore.")

    tmp_name = os.path.join(parent_dir, f".agy-restore-{uuid.uuid4().hex}")
    created_tmp = False
    try:
        fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created_tmp = True
        with os.fdopen(fd, "wb") as fout:
            actual_sha = _stream_archive_bounded(
                arch_real, compressed=compressed, max_bytes=MAX_QUARANTINE_FILE_BYTES, out_fh=fout
            )
        if actual_sha is None:
            return _reply(413, False, "failed", orig_path, False, "Quarantine archive exceeds maximum allowed restore size.")
        if not hmac.compare_digest(actual_sha, expected_sha):
            return _reply(409, False, "failed", orig_path, False, "SHA-256 verification failed; restore aborted.")
        os.link(tmp_name, orig_real)
    except FileExistsError:
        return _reply(409, False, "denied", orig_path, False, "Refusing to overwrite an existing file at the original path.")
    except OSError:
        return _reply(500, False, "failed", orig_path, False, "Failed to restore file from quarantine.")
    finally:
        if created_tmp and os.path.lexists(tmp_name):
            os.unlink(tmp_name)

    store.update_quarantine_status(item_id, "restored")
    return _reply(200, True, "ok", orig_real, True, f"Restored {os.path.basename(orig_real)} with verified SHA-256.")


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_UPDATE_OUTPUT_MAX_BYTES = 16 * 1024
_UPDATE_CLI_TIMEOUT_SEC = 120.0
_UPDATE_OPEN_TIMEOUT_SEC = 10.0

_CODE_CLI_CANDIDATES: tuple[str, ...] = (
    "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
    "/opt/homebrew/bin/code",
    "/usr/local/bin/code",
    "/usr/bin/code",
    "/snap/bin/code",
    "/usr/share/code/bin/code",
)
_AGY_SYSTEM_CANDIDATES: tuple[str, ...] = (
    "/opt/homebrew/bin/agy",
    "/usr/local/bin/agy",
    "/usr/bin/agy",
)
_BREW_PAIRS: tuple[tuple[str, str], ...] = (
    ("/opt/homebrew/bin/brew", "/opt/homebrew/Caskroom"),
    ("/usr/local/bin/brew", "/usr/local/Caskroom"),
)
_COMPONENT_META: dict[str, tuple[str, str | None, str]] = {
    "antigravity_desktop": ("Antigravity Desktop", "2.40.1", "https://antigravity.google/"),
    "antigravity_ide": ("Antigravity IDE", None, "https://antigravity.google/"),
    "agy_cli": (
        "Antigravity CLI (agy)",
        "1.5.31",
        "https://antigravity.google/docs/changelog/?tab=cli#rel-cli-1.5.31",
    ),
    "vscode_extension": ("Antigravity VS Code Extension", None, "https://antigravity.google/"),
    "language_server": ("Antigravity Language Server", "2.40.1", "https://antigravity.google/"),
}


def _is_safe_executable(path: str, *, euid: int | None = None) -> bool:
    """Return True if path is a regular, non-world-writable executable owned by uid or root."""
    try:
        st = os.stat(path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o111) == 0 or (st.st_mode & 0o002) != 0:
        return False
    uid = os.geteuid() if euid is None else euid
    return st.st_uid in (0, uid)


def sanitize_update_output(raw: str) -> str:
    """Strip ANSI escapes, redact secret tokens line by line, and cap output to 16 KiB."""
    stripped = _ANSI_RE.sub("", raw)
    redacted = "\n".join(redact_cmdline(line) for line in stripped.splitlines())
    encoded = redacted.encode("utf-8", errors="replace")
    if len(encoded) > _UPDATE_OUTPUT_MAX_BYTES:
        clipped = encoded[:_UPDATE_OUTPUT_MAX_BYTES].decode("utf-8", errors="ignore").rstrip()
        return f"{clipped}\n... [truncated]"
    return redacted.strip()


def _build_updater_env(home_dir: str) -> dict[str, str]:
    """Construct a minimal environment excluding monitor credentials."""
    env: dict[str, str] = {
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": home_dir,
        "TMPDIR": os.environ.get("TMPDIR") or "/tmp",
        "LANG": "C.UTF-8",
        "LC_ALL": "C",
        "NO_COLOR": "1",
        "HOMEBREW_NO_AUTO_UPDATE": "1",
        "HOMEBREW_NO_ANALYTICS": "1",
    }
    for key in ("USER", "LOGNAME"):
        val = os.environ.get(key)
        if val:
            env[key] = val
    return env


def default_run_updater(
    argv: Sequence[str], *, timeout_sec: float, home_dir: str
) -> tuple[int | None, str, bool]:
    """Run a server-constructed updater command without a shell."""
    try:
        proc = subprocess.run(
            list(argv),
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=timeout_sec,
            check=False,
            env=_build_updater_env(home_dir),
        )
        return proc.returncode, proc.stdout or "", False
    except subprocess.TimeoutExpired as exc:
        out = exc.output
        text = out.decode("utf-8", errors="replace") if isinstance(out, bytes) else str(out or "")
        return None, text, True
    except OSError as exc:
        return None, str(exc), False


def _stale_daemon_pids(report: Mapping[str, Any], component: str) -> list[int]:
    if component == "vscode_extension":
        return []
    pids = {
        int(d["pid"])
        for d in report.get("daemons", ())
        if isinstance(d, Mapping)
        and d.get("alive")
        and d.get("status") in {"vulnerable_live", "stale_binary"}
        and isinstance(d.get("pid"), int)
    }
    return sorted(pids)


def _find_version_item(report: Mapping[str, Any], component: str) -> Mapping[str, Any] | None:
    for item in report.get("versions", ()):
        if isinstance(item, Mapping) and item.get("component") == component:
            return item
    return None


def _plan_component_update(
    component: str,
    *,
    display_name: str,
    installed: bool,
    fixed_version: str | None,
    detected_path: str | None,
    gemini_roots: Sequence[str],
    home_dir: str,
    platform_name: str,
    open_bin: str,
    code_candidates: Sequence[str],
    agy_system_candidates: Sequence[str],
    brew_pairs: Sequence[tuple[str, str]],
    app_dirs: Sequence[str],
    euid: int | None,
) -> tuple[str, list[str] | None, list[str], str | None]:
    if component == "agy_cli":
        candidates: list[str] = []
        if installed and detected_path:
            resolved = resolve_within_roots(detected_path, gemini_roots)
            if resolved and os.path.basename(resolved) == "agy":
                candidates.append(resolved)
        for root in gemini_roots:
            resolved = resolve_within_roots(os.path.join(os.path.expanduser(root), "bin", "agy"), gemini_roots)
            if resolved and resolved not in candidates:
                candidates.append(resolved)
        candidates.extend(c for c in agy_system_candidates if c not in candidates)
        for cand in candidates:
            if _is_safe_executable(cand, euid=euid):
                return (
                    "cli_update",
                    [cand, "update"],
                    [
                        "Wait for the update command to finish and inspect the output below.",
                        "Restart any running older language server or agy sessions listed for restart.",
                    ],
                    None,
                )
        return (
            "manual_only",
            None,
            [
                "No executable agy binary was found in the configured Gemini roots or standard system paths.",
                "Install or update agy from https://antigravity.google/, then click Rescan.",
            ],
            None,
        )

    if component == "vscode_extension":
        warning = (
            "No fixed version is listed in the bundled advisory catalog yet. Updating installs "
            "the latest available release only if a newer one has been published."
            if installed and fixed_version is None
            else None
        )
        for cand in code_candidates:
            if _is_safe_executable(cand, euid=euid):
                return (
                    "vscode_cli",
                    [cand, "--install-extension", ALLOWED_VSCODE_EXTENSION_ID, "--force"],
                    [
                        "After the extension updates, reload Visual Studio Code windows so the new version activates.",
                        f"If Visual Studio Code is managed separately, open Extensions and update {ALLOWED_VSCODE_EXTENSION_ID} there.",
                    ],
                    warning,
                )
        return (
            "manual_only",
            None,
            [
                "Visual Studio Code CLI (code) was not found in standard installation paths.",
                f"Open Visual Studio Code, go to Extensions, search for {ALLOWED_VSCODE_EXTENSION_ID}, and click Update.",
                "Reload Visual Studio Code, then return here and click Rescan.",
            ],
            warning,
        )

    if component in {"antigravity_desktop", "antigravity_ide"}:
        bundle_name = "Antigravity.app" if component == "antigravity_desktop" else "Antigravity IDE.app"
        cask_name = "antigravity" if component == "antigravity_desktop" else "antigravity-ide"
        for brew_bin, caskroom in brew_pairs:
            if os.path.isdir(os.path.join(caskroom, cask_name)) and _is_safe_executable(brew_bin, euid=euid):
                return (
                    "homebrew_cask",
                    [brew_bin, "upgrade", "--cask", cask_name],
                    [
                        f"Quit {display_name} before or after the upgrade if prompted, then relaunch it.",
                        "Restart any older running daemon PIDs once the new release is installed.",
                    ],
                    None,
                )
        if platform_name == "darwin" and _is_safe_executable(open_bin, euid=euid):
            for adir in app_dirs:
                bundle = os.path.join(adir, bundle_name)
                if os.path.isfile(os.path.join(bundle, "Contents", "Info.plist")):
                    return (
                        "open_app",
                        [open_bin, "-a", bundle],
                        [
                            f"In the {display_name} menu bar, open Check for Updates (or allow the built-in updater to finish downloading).",
                            f"Quit and relaunch {display_name} so the new bundle replaces the old one.",
                            "Return here and click Rescan to verify the updated version, then restart any older running daemons.",
                        ],
                        f"{display_name} uses an in-app updater (Squirrel) with no standalone headless CLI. "
                        "Running this action opens the app so you can complete its built-in update.",
                    )
        return (
            "manual_only",
            None,
            [
                f"No automated package-manager or macOS app-bundle updater was found for {display_name}.",
                f"Update {display_name} through your OS package manager or download the latest release from https://antigravity.google/.",
                f"Quit and relaunch {display_name}, then return here and click Rescan.",
            ],
            None,
        )

    return (
        "manual_only",
        None,
        [
            "The language server ships inside Antigravity Desktop, Antigravity IDE, and the agy CLI.",
            "Update the parent application first, then restart any older running daemon PIDs below.",
        ],
        None,
    )


def update_component(
    component: str,
    *,
    dry_run: bool = True,
    store: Any,
    report: Mapping[str, Any],
    gemini_roots: Sequence[str],
    actor: str = "admin",
    home_dir: str | None = None,
    rescan_fn: Callable[[], Mapping[str, Any]] | None = None,
    run_fn: Callable[..., tuple[int | None, str, bool]] = default_run_updater,
    update_lock: threading.Lock | None = None,
    platform_name: str | None = None,
    open_bin: str = "/usr/bin/open",
    code_candidates: Sequence[str] = _CODE_CLI_CANDIDATES,
    agy_system_candidates: Sequence[str] = _AGY_SYSTEM_CANDIDATES,
    brew_pairs: Sequence[tuple[str, str]] = _BREW_PAIRS,
    app_dirs: Sequence[str] | None = None,
    euid: int | None = None,
) -> tuple[int, dict[str, Any]]:
    """Preview or execute a server-constructed, allow-listed updater for one Antigravity component."""
    if component not in ALLOWED_UPDATE_COMPONENTS:
        raise ValueError("Unknown component; expected one of the supported Antigravity components.")
    home = os.path.expanduser(home_dir or "~")
    default_name, default_fixed, docs_url = _COMPONENT_META[component]
    item = _find_version_item(report, component)
    display_name = str(item.get("display_name") or default_name) if item else default_name
    installed = bool(item.get("installed")) if item else False
    installed_version = str(item["version"]) if item and item.get("version") else None
    fixed_version = str(item["fixed_version"]) if item and item.get("fixed_version") else (
        None if item is not None else default_fixed
    )
    detected_path = str(item["path"]) if item and item.get("path") else None
    restart_pids = _stale_daemon_pids(report, component)

    method, argv, manual_steps, warning = _plan_component_update(
        component,
        display_name=display_name,
        installed=installed,
        fixed_version=fixed_version,
        detected_path=detected_path,
        gemini_roots=gemini_roots,
        home_dir=home,
        platform_name=sys.platform if platform_name is None else platform_name,
        open_bin=open_bin,
        code_candidates=code_candidates,
        agy_system_candidates=agy_system_candidates,
        brew_pairs=brew_pairs,
        app_dirs=app_dirs if app_dirs is not None else ("/Applications", os.path.join(home, "Applications")),
        euid=euid,
    )
    supported = method != "manual_only"

    def _finish(
        *,
        ok: bool,
        outcome: str,
        message: str,
        audit_outcome: str,
        exit_code: int | None = None,
        output_excerpt: str = "",
        new_version: str | None = None,
        rescan_recommended: bool = False,
        pids: list[int] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        entry = store.append_audit(
            actor=actor,
            action="component.update",
            target=component,
            outcome=audit_outcome,
            detail={
                "dry_run": dry_run,
                "method": method,
                "result": outcome,
                "exit_code": exit_code,
                "installed_version": installed_version,
                "new_version": new_version,
            },
        )
        return (
            200,
            {
                "ok": ok,
                "component": component,
                "display_name": display_name,
                "installed": installed,
                "installed_version": installed_version,
                "fixed_version": fixed_version,
                "dry_run": dry_run,
                "method": method,
                "supported": supported,
                "outcome": outcome,
                "message": message,
                "command_display": list(argv) if argv is not None else None,
                "manual_steps": manual_steps,
                "docs_url": docs_url,
                "warning": warning,
                "requires_restart_of_pids": restart_pids if pids is None else pids,
                "exit_code": exit_code,
                "output_excerpt": output_excerpt,
                "new_version": new_version,
                "rescan_recommended": rescan_recommended,
                "audit_seq": entry["seq"],
            },
        )

    if dry_run:
        if method == "open_app":
            msg = f"Dry run: ready to open {display_name} so you can run its in-app updater."
        elif supported:
            msg = f"Dry run: ready to update {display_name} using the command shown below."
        else:
            msg = f"Dry run: no automated updater was found for {display_name}; manual steps are listed below."
        return _finish(ok=True, outcome="dry_run", message=msg, audit_outcome="dry_run")

    if update_lock is not None and not update_lock.acquire(blocking=False):
        return 409, {
            "error_code": "update_in_progress",
            "message": "Another component update is already running.",
        }
    try:
        if argv is None:
            return _finish(
                ok=True,
                outcome="manual_required",
                message=f"No automated updater was found for {display_name} on this host. Follow the manual steps below, then click Rescan.",
                audit_outcome="ok",
                rescan_recommended=True,
            )

        timeout_sec = _UPDATE_OPEN_TIMEOUT_SEC if method == "open_app" else _UPDATE_CLI_TIMEOUT_SEC
        exit_code, raw_output, timed_out = run_fn(argv, timeout_sec=timeout_sec, home_dir=home)
        excerpt = sanitize_update_output(raw_output)

        if timed_out:
            return _finish(
                ok=False,
                outcome="timeout",
                message=f"Update command for {display_name} timed out after {int(timeout_sec)} seconds.",
                audit_outcome="failed",
                exit_code=None,
                output_excerpt=excerpt,
                rescan_recommended=True,
            )
        if exit_code != 0:
            code_label = f"exit status {exit_code}" if exit_code is not None else "a launch error"
            return _finish(
                ok=False,
                outcome="failed",
                message=f"Update command for {display_name} failed with {code_label}.",
                audit_outcome="failed",
                exit_code=exit_code,
                output_excerpt=excerpt,
            )
        if method == "open_app":
            return _finish(
                ok=True,
                outcome="opened_app",
                message=f"Opened {display_name}. Complete the update inside the app (Check for Updates, then quit and relaunch), and click Rescan to verify.",
                audit_outcome="ok",
                exit_code=0,
                output_excerpt=excerpt,
                rescan_recommended=True,
            )

        new_version: str | None = None
        new_pids = restart_pids
        if rescan_fn is not None:
            refreshed = rescan_fn()
            new_item = _find_version_item(refreshed, component)
            if new_item and new_item.get("version"):
                new_version = str(new_item["version"])
            new_pids = _stale_daemon_pids(refreshed, component)

        if new_version is not None and new_version != installed_version:
            old_label = installed_version or "not installed"
            return _finish(
                ok=True,
                outcome="updated",
                message=f"Updated {display_name} from {old_label} to {new_version}.",
                audit_outcome="ok",
                exit_code=0,
                output_excerpt=excerpt,
                new_version=new_version,
                pids=new_pids,
            )
        if new_version is not None:
            return _finish(
                ok=True,
                outcome="up_to_date",
                message=f"Updater exited cleanly; {display_name} remains at {new_version} (no newer release installed).",
                audit_outcome="ok",
                exit_code=0,
                output_excerpt=excerpt,
                new_version=new_version,
                pids=new_pids,
            )
        return _finish(
            ok=True,
            outcome="up_to_date",
            message=f"Updater exited cleanly (status 0), but the installed version of {display_name} could not be re-read automatically. Click Rescan to confirm.",
            audit_outcome="ok",
            exit_code=0,
            output_excerpt=excerpt,
            rescan_recommended=True,
            pids=new_pids,
        )
    finally:
        if update_lock is not None:
            update_lock.release()
