"""Read-only Antigravity forensic scanner, O_TRUNC log probe, and workspace auditor.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .config import (
    ALLOWED_WORKSPACE_TARGETS,
    GIB,
    HOT_LOG_WINDOW_SEC,
    KIB,
    MIB,
    compare_semver,
    is_sensitive_path,
    load_advisories,
    now_ms,
    resolve_within_roots,
    resolved_sensitive_paths,
)
from .parsers import parse_sqlite_header, parse_wal_header

_PROFILE_MARKERS: tuple[str, ...] = (
    "brain",
    "conversations",
    "daemon",
    "crashes",
    "conversation_summaries.db",
)
_CRASH_PID_RE = re.compile(r"^crash_(\d+)(?:_.*)?\.log$")
CRASH_FILE_RE = re.compile(r"^crash_.*\.log$")
HUB_FILE_RE = re.compile(r"^hub_.*\.json$")
TASK_LOG_RE = re.compile(r"^task-.*\.log$")

_SINGLE_LINE_HAZARD_BYTES = 256 * KIB
_LOG_SAMPLE_BYTES = 1 * MIB
_WS_MAX_DEPTH = 4
_WS_MAX_ENTRIES = 5000
_WS_LARGE_FILE_BYTES = 1 * MIB
_WS_SAMPLE_BYTES = 4 * MIB
_FIXED_LS_VERSION = "2.40.1"
_FIXED_CLI_VERSION = "1.5.31"
_VSCODE_AFFECTED_MAX = "1.13.0"

RECOMMENDED_IGNORE_PATTERNS: tuple[str, ...] = (
    "node_modules/",
    "target/",
    ".venv/",
    "venv/",
    "dist/",
    "build/",
    ".next/",
    ".nuxt/",
    "__pycache__/",
    ".pytest_cache/",
    ".mypy_cache/",
    ".ruff_cache/",
    ".gradle/",
    "vendor/",
    ".turbo/",
    "coverage/",
    ".cache/",
    "DerivedData/",
    ".git/",
    ".jj/",
    "*.log",
    "*.min.js",
    "*.map",
)

_HEAVY_DIRS: dict[str, tuple[str, str]] = {
    "node_modules": ("dependencies", "Large JavaScript dependency tree triggers watcher churn."),
    "target": ("build", "Rust/JVM build artifacts change rapidly during compilation."),
    ".venv": ("virtualenv", "Python virtual environment contains thousands of third-party files."),
    "venv": ("virtualenv", "Python virtual environment contains thousands of third-party files."),
    "dist": ("build", "Compiled bundle directory often contains large minified files."),
    "build": ("build", "Build output directory generates frequent write bursts."),
    ".next": ("build", "Next.js build cache produces heavy file-watcher traffic."),
    ".nuxt": ("build", "Nuxt build cache produces heavy file-watcher traffic."),
    "__pycache__": ("cache", "Python bytecode cache updates on imports."),
    ".pytest_cache": ("cache", "Test runner cache changes on every test run."),
    ".mypy_cache": ("cache", "Type-checker cache contains many small JSON files."),
    ".ruff_cache": ("cache", "Linter cache changes on every edit."),
    ".gradle": ("cache", "Gradle cache stores large build artifacts."),
    "vendor": ("dependencies", "Vendored dependencies inflate indexing memory and I/O."),
    ".turbo": ("cache", "Turborepo cache contains large build outputs."),
    "coverage": ("build", "Coverage reports churn across test runs."),
    ".cache": ("cache", "Generic tool cache should stay outside indexing."),
    "DerivedData": ("build", "Xcode DerivedData generates gigabytes of transient artifacts."),
    ".jj": ("vcs", "Jujutsu repository store changes on every working-copy snapshot."),
    ".git": ("vcs", "Git object store should be excluded from content indexing."),
}


def is_pid_alive(pid: int) -> bool:
    """Check whether a PID exists using signal 0 (never signals the process)."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def parse_crash_pid_hint(filename: str) -> int | None:
    """Extract the PID embedded in a ``crash_<pid>_*.log`` filename."""
    match = _CRASH_PID_RE.match(filename)
    if not match:
        return None
    return int(match.group(1))


def read_hub_descriptor(path: str) -> dict[str, Any] | None:
    """Read ONLY pid, httpPort, httpsPort, and lsVersion from a daemon hub JSON file.

    Never reads, stores, or returns any authentication or CSRF token field.
    """
    try:
        with open(path, "rb") as fh:
            raw = fh.read(16 * KIB)
        doc = json.loads(raw.decode("utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict):
        return None
    pid_raw = doc.get("pid")
    if isinstance(pid_raw, bool) or not isinstance(pid_raw, int):
        return None
    http_raw = doc.get("httpPort")
    https_raw = doc.get("httpsPort")
    ls_raw = doc.get("lsVersion")
    return {
        "pid": pid_raw,
        "http_port": http_raw if isinstance(http_raw, int) and not isinstance(http_raw, bool) else None,
        "https_port": https_raw if isinstance(https_raw, int) and not isinstance(https_raw, bool) else None,
        "ls_version": str(ls_raw).strip() if isinstance(ls_raw, str) and ls_raw.strip() else None,
    }


def _read_prefix(path: str, num_bytes: int) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(num_bytes)
    except OSError:
        return b""


def _sample_max_line_bytes(path: str, max_read: int) -> int:
    data = _read_prefix(path, max_read)
    if not data:
        return 0
    return max(len(seg) for seg in data.split(b"\n"))


def _dir_size_recursive(root: str) -> int:
    total_bytes = 0
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total_bytes


def _is_profile_dir(path: str) -> bool:
    return any(os.path.lexists(os.path.join(path, marker)) for marker in _PROFILE_MARKERS)


def _discover_profiles(roots: Sequence[str]) -> list[tuple[str, str]]:
    profiles: list[tuple[str, str]] = []
    seen_real: set[str] = set()
    for root in roots:
        expanded = os.path.expanduser(root)
        if not os.path.isdir(expanded) or os.path.islink(expanded):
            continue
        if _is_profile_dir(expanded):
            real = os.path.realpath(expanded)
            if real not in seen_real:
                seen_real.add(real)
                profiles.append((os.path.basename(real) or "default", real))
            continue
        try:
            with os.scandir(expanded) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            if _is_profile_dir(entry.path):
                real = os.path.realpath(entry.path)
                if real not in seen_real:
                    seen_real.add(real)
                    profiles.append((entry.name, real))
    return profiles


def _stat_file_meta(path: str) -> tuple[int | None, int | None]:
    try:
        st = os.stat(path)
        return int(st.st_mtime * 1000), int(st.st_ino)
    except OSError:
        return None, None


def _read_plist_version(plist_path: str) -> str | None:
    try:
        with open(plist_path, "rb") as fh:
            data = plistlib.load(fh)
    except (OSError, plistlib.InvalidFileException, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    ver = data.get("CFBundleShortVersionString") or data.get("CFBundleVersion")
    return str(ver).strip() if ver else None


def _read_json_file(path: str, max_bytes: int = 2 * MIB) -> dict[str, Any] | None:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(max_bytes)
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def empty_antigravity_report(advisories: Sequence[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Return an empty AntigravityReport before the first scan completes."""
    adv_list = list(advisories) if advisories is not None else list(load_advisories().get("advisories", []))
    return {
        "scan_id": None,
        "started_at_ms": None,
        "finished_at_ms": None,
        "duration_ms": 0,
        "roots_scanned": [],
        "versions": [],
        "advisories": adv_list,
        "daemons": [],
        "task_logs": {
            "total_count": 0,
            "total_bytes": 0,
            "oversized_count": 0,
            "critical_count": 0,
            "hot_count": 0,
            "truncation_events": 0,
            "items": [],
        },
        "sqlite_audit": {
            "total_count": 0,
            "total_bytes": 0,
            "total_wal_bytes": 0,
            "total_freelist_bytes": 0,
            "freelist_pct": 0.0,
            "page_size_counts": {},
            "page_size_32k_count": 0,
            "max_wal_ratio": 0.0,
            "high_wal_count": 0,
            "items": [],
        },
        "profiles": [],
        "duplicates": {
            "duplicate_conversation_count": 0,
            "duplicate_bytes_est": 0,
            "items": [],
        },
        "idle_churn": {
            "detected": False,
            "summary_db_mtime_ms": None,
            "summary_wal_bytes": 0,
            "summary_wal_delta_bytes": 0,
            "proto_mtime_ms": None,
            "proto_bytes": 0,
            "recent_annotation_updates": 0,
            "unannotated_backlog": 0,
            "active_task_logs": 0,
            "note": "No scan completed yet.",
        },
        "quota_watch": {
            "configured": False,
            "available": False,
            "source_path": None,
            "last_updated_ms": None,
            "idle_drop_detected": False,
            "note": "No quota cache path configured.",
            "buckets": [],
        },
        "crash_logs": [],
    }


def summarize_report(report: Mapping[str, Any], *, scan_in_progress: bool = False) -> dict[str, Any]:
    """Build the compact ``Snapshot.agy_summary`` object from an AntigravityReport."""
    tlogs = report["task_logs"]
    sq = report["sqlite_audit"]
    daemons = report["daemons"]
    versions = report["versions"]
    profiles = report["profiles"]
    idle = report["idle_churn"]
    dups = report["duplicates"]
    return {
        "last_scan_ms": report.get("finished_at_ms"),
        "scan_in_progress": scan_in_progress,
        "total_profile_bytes": sum(int(p["total_bytes"]) for p in profiles),
        "task_log_count": int(tlogs["total_count"]),
        "task_log_bytes": int(tlogs["total_bytes"]),
        "oversized_log_count": int(tlogs["oversized_count"]),
        "critical_log_count": int(tlogs["critical_count"]),
        "hot_log_count": int(tlogs["hot_count"]),
        "truncation_events": int(tlogs["truncation_events"]),
        "sqlite_db_count": int(sq["total_count"]),
        "sqlite_total_bytes": int(sq["total_bytes"]),
        "sqlite_wal_bytes": int(sq["total_wal_bytes"]),
        "sqlite_freelist_bytes": int(sq["total_freelist_bytes"]),
        "sqlite_32k_count": int(sq["page_size_32k_count"]),
        "max_wal_ratio": float(sq["max_wal_ratio"]),
        "live_daemon_count": sum(1 for d in daemons if d["alive"]),
        "stale_daemon_count": sum(1 for d in daemons if d["status"] in {"dead_stale", "stale_binary"}),
        "vulnerable_live_daemon_count": sum(1 for d in daemons if d["status"] == "vulnerable_live"),
        "vulnerable_install_count": sum(1 for v in versions if v["status"] == "vulnerable"),
        "unannotated_backlog": int(idle["unannotated_backlog"]),
        "duplicate_bytes_est": int(dups["duplicate_bytes_est"]),
        "idle_churn_detected": bool(idle["detected"]),
    }


class AntigravityScanner:
    """Fast, lock-free, read-only scanner for local Antigravity installations and profiles."""

    def __init__(
        self,
        *,
        app_dirs: Sequence[str] | None = None,
        linux_app_dirs: Sequence[str] | None = None,
        vscode_ext_dirs: Sequence[str] | None = None,
        pid_alive_fn: Callable[[int], bool] = is_pid_alive,
        advisories_doc: Mapping[str, Any] | None = None,
    ) -> None:
        home = Path.home()
        self._app_dirs = (
            list(app_dirs)
            if app_dirs is not None
            else ["/Applications", str(home / "Applications")]
        )
        self._linux_app_dirs = (
            list(linux_app_dirs)
            if linux_app_dirs is not None
            else ["/opt/Antigravity", "/usr/share/antigravity"]
        )
        self._vscode_ext_dirs = (
            list(vscode_ext_dirs)
            if vscode_ext_dirs is not None
            else [
                str(home / ".vscode" / "extensions"),
                str(home / ".vscode-insiders" / "extensions"),
            ]
        )
        self._pid_alive = pid_alive_fn
        doc = advisories_doc if advisories_doc is not None else load_advisories()
        self._advisories: list[dict[str, Any]] = list(doc.get("advisories", []))

        self._lock = threading.RLock()
        self._prev_logs: dict[str, tuple[int, int, int, int]] = {}  # path -> (ino, size, ts_ms, trunc_cnt)
        self._prev_wal: dict[str, int] = {}
        self._prev_quota: dict[str, float] = {}
        self._latest_report: dict[str, Any] = empty_antigravity_report(self._advisories)
        self._severe_wal_churn = False
        self._scan_in_progress = False

    @property
    def severe_wal_churn(self) -> bool:
        with self._lock:
            return self._severe_wal_churn

    @property
    def scan_in_progress(self) -> bool:
        with self._lock:
            return self._scan_in_progress

    def get_latest_report(self) -> dict[str, Any]:
        with self._lock:
            return self._latest_report

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            return summarize_report(self._latest_report, scan_in_progress=self._scan_in_progress)

    def _detect_versions(self, gemini_roots: Sequence[str]) -> list[dict[str, Any]]:
        versions: list[dict[str, Any]] = []

        # 1. Antigravity Desktop
        desktop_entry: dict[str, Any] | None = None
        for app_dir in self._app_dirs:
            bundle = os.path.join(app_dir, "Antigravity.app")
            plist = os.path.join(bundle, "Contents", "Info.plist")
            if os.path.isfile(plist):
                ver = _read_plist_version(plist)
                bin_path = os.path.join(bundle, "Contents", "MacOS", "Antigravity")
                mtime_ms, ino = _stat_file_meta(bin_path if os.path.isfile(bin_path) else plist)
                cmp_res = compare_semver(ver, _FIXED_LS_VERSION)
                status = "unknown" if cmp_res is None else ("vulnerable" if cmp_res < 0 else "patched")
                adv_ids = ["AGY-ADV-2026-001", "AGY-ADV-2026-002"] if status == "vulnerable" else []
                desktop_entry = {
                    "component": "antigravity_desktop",
                    "display_name": "Antigravity Desktop",
                    "installed": True,
                    "version": ver,
                    "path": bundle,
                    "fixed_version": _FIXED_LS_VERSION,
                    "status": status,
                    "installed_at_ms": mtime_ms,
                    "binary_mtime_ms": mtime_ms,
                    "binary_inode": ino,
                    "advisory_ids": adv_ids,
                }
                break
        if desktop_entry is None:
            for ldir in self._linux_app_dirs:
                pkg = os.path.join(ldir, "resources", "app", "package.json")
                if os.path.isfile(pkg):
                    doc = _read_json_file(pkg) or {}
                    ver = str(doc.get("version") or "").strip() or None
                    mtime_ms, ino = _stat_file_meta(pkg)
                    cmp_res = compare_semver(ver, _FIXED_LS_VERSION)
                    status = "unknown" if cmp_res is None else ("vulnerable" if cmp_res < 0 else "patched")
                    adv_ids = ["AGY-ADV-2026-001", "AGY-ADV-2026-002"] if status == "vulnerable" else []
                    desktop_entry = {
                        "component": "antigravity_desktop",
                        "display_name": "Antigravity Desktop",
                        "installed": True,
                        "version": ver,
                        "path": ldir,
                        "fixed_version": _FIXED_LS_VERSION,
                        "status": status,
                        "installed_at_ms": mtime_ms,
                        "binary_mtime_ms": mtime_ms,
                        "binary_inode": ino,
                        "advisory_ids": adv_ids,
                    }
                    break
        versions.append(
            desktop_entry
            or {
                "component": "antigravity_desktop",
                "display_name": "Antigravity Desktop",
                "installed": False,
                "version": None,
                "path": None,
                "fixed_version": _FIXED_LS_VERSION,
                "status": "not_installed",
                "installed_at_ms": None,
                "binary_mtime_ms": None,
                "binary_inode": None,
                "advisory_ids": [],
            }
        )

        # 2. Antigravity IDE (separate release track; verify live daemon lsVersion)
        ide_entry: dict[str, Any] | None = None
        for app_dir in self._app_dirs:
            bundle = os.path.join(app_dir, "Antigravity IDE.app")
            plist = os.path.join(bundle, "Contents", "Info.plist")
            if os.path.isfile(plist):
                ver = _read_plist_version(plist)
                mtime_ms, ino = _stat_file_meta(plist)
                ide_entry = {
                    "component": "antigravity_ide",
                    "display_name": "Antigravity IDE",
                    "installed": True,
                    "version": ver,
                    "path": bundle,
                    "fixed_version": None,
                    "status": "check_daemon" if ver else "unknown",
                    "installed_at_ms": mtime_ms,
                    "binary_mtime_ms": mtime_ms,
                    "binary_inode": ino,
                    "advisory_ids": [],
                }
                break
        versions.append(
            ide_entry
            or {
                "component": "antigravity_ide",
                "display_name": "Antigravity IDE",
                "installed": False,
                "version": None,
                "path": None,
                "fixed_version": None,
                "status": "not_installed",
                "installed_at_ms": None,
                "binary_mtime_ms": None,
                "binary_inode": None,
                "advisory_ids": [],
            }
        )

        # 3. Antigravity CLI (agy.version.json)
        cli_entry: dict[str, Any] | None = None
        for root in gemini_roots:
            vfile = os.path.join(os.path.expanduser(root), "bin", "agy.version.json")
            if os.path.isfile(vfile):
                doc = _read_json_file(vfile) or {}
                ver = str(doc.get("version") or "").strip() or None
                bin_path = os.path.join(os.path.expanduser(root), "bin", "agy")
                st_mtime, st_ino = _stat_file_meta(bin_path)
                mtime_ms = st_mtime if st_mtime is not None else (
                    int(doc["mtimeMs"]) if isinstance(doc.get("mtimeMs"), int | float) else None
                )
                ino = st_ino if st_ino is not None else (
                    int(doc["ino"]) if isinstance(doc.get("ino"), int) else None
                )
                installed_at = (
                    int(doc["installedAt"])
                    if isinstance(doc.get("installedAt"), int | float)
                    else mtime_ms
                )
                cmp_res = compare_semver(ver, _FIXED_CLI_VERSION)
                status = "unknown" if cmp_res is None else ("vulnerable" if cmp_res < 0 else "patched")
                adv_ids = ["AGY-ADV-2026-001"] if status == "vulnerable" else []
                cli_entry = {
                    "component": "agy_cli",
                    "display_name": "Antigravity CLI (agy)",
                    "installed": True,
                    "version": ver,
                    "path": bin_path if os.path.isfile(bin_path) else vfile,
                    "fixed_version": _FIXED_CLI_VERSION,
                    "status": status,
                    "installed_at_ms": installed_at,
                    "binary_mtime_ms": mtime_ms,
                    "binary_inode": ino,
                    "advisory_ids": adv_ids,
                }
                break
        versions.append(
            cli_entry
            or {
                "component": "agy_cli",
                "display_name": "Antigravity CLI (agy)",
                "installed": False,
                "version": None,
                "path": None,
                "fixed_version": _FIXED_CLI_VERSION,
                "status": "not_installed",
                "installed_at_ms": None,
                "binary_mtime_ms": None,
                "binary_inode": None,
                "advisory_ids": [],
            }
        )

        # 4. VS Code extension
        ext_entry: dict[str, Any] | None = None
        for ext_root in self._vscode_ext_dirs:
            if not os.path.isdir(ext_root):
                continue
            try:
                with os.scandir(ext_root) as it:
                    candidates = sorted(
                        (e for e in it if "antigravity" in e.name.lower() and not e.is_symlink()),
                        key=lambda e: e.name,
                        reverse=True,
                    )
            except OSError:
                continue
            for cand in candidates:
                pkg = os.path.join(cand.path, "package.json")
                if not os.path.isfile(pkg):
                    continue
                doc = _read_json_file(pkg) or {}
                ver = str(doc.get("version") or "").strip() or None
                mtime_ms, ino = _stat_file_meta(pkg)
                cmp_res = compare_semver(ver, _VSCODE_AFFECTED_MAX)
                status = "unknown" if cmp_res is None else ("vulnerable" if cmp_res <= 0 else "check_daemon")
                adv_ids = ["AGY-ADV-2026-001"] if status == "vulnerable" else []
                ext_entry = {
                    "component": "vscode_extension",
                    "display_name": "Antigravity VS Code Extension",
                    "installed": True,
                    "version": ver,
                    "path": cand.path,
                    "fixed_version": None,
                    "status": status,
                    "installed_at_ms": mtime_ms,
                    "binary_mtime_ms": mtime_ms,
                    "binary_inode": ino,
                    "advisory_ids": adv_ids,
                }
                break
            if ext_entry is not None:
                break
        versions.append(
            ext_entry
            or {
                "component": "vscode_extension",
                "display_name": "Antigravity VS Code Extension",
                "installed": False,
                "version": None,
                "path": None,
                "fixed_version": None,
                "status": "not_installed",
                "installed_at_ms": None,
                "binary_mtime_ms": None,
                "binary_inode": None,
                "advisory_ids": [],
            }
        )
        return versions

    def _audit_sqlite_file(
        self,
        *,
        path: str,
        profile: str,
        filename: str,
        db_bytes: int,
        mtime_ms: int,
        wal_bytes: int,
        shm_bytes: int,
        is_summary_db: bool,
        prev_wal: Mapping[str, int],
        next_wal: dict[str, int],
    ) -> dict[str, Any]:
        hdr = parse_sqlite_header(_read_prefix(path, 100)) if db_bytes >= 100 else None
        page_size = hdr["page_size"] if hdr else 0
        page_count = hdr["page_count"] if hdr else 0
        freelist_count = hdr["freelist_count"] if hdr else 0
        change_counter = hdr["change_counter"] if hdr else 0
        freelist_bytes = freelist_count * page_size
        freelist_pct = round(freelist_bytes / db_bytes * 100.0, 2) if db_bytes > 0 else 0.0

        wal_hdr = parse_wal_header(_read_prefix(f"{path}-wal", 32)) if wal_bytes >= 32 else None
        wal_ckpt = wal_hdr["checkpoint_seq"] if wal_hdr else None
        wal_salt = wal_hdr["salt"] if wal_hdr else None
        wal_ratio = round(wal_bytes / db_bytes, 2) if db_bytes > 0 else 0.0

        old_wal = prev_wal.get(path)
        wal_delta = max(0, wal_bytes - old_wal) if old_wal is not None else 0
        next_wal[path] = wal_bytes

        if wal_ratio >= 100.0:
            severity = "critical"
        elif wal_ratio >= 10.0 or freelist_pct >= 50.0:
            severity = "warning"
        elif page_size >= 32768:
            severity = "info"
        else:
            severity = "ok"

        return {
            "path": path,
            "profile": profile,
            "filename": filename,
            "db_bytes": db_bytes,
            "wal_bytes": wal_bytes,
            "shm_bytes": shm_bytes,
            "page_size": page_size,
            "page_count": page_count,
            "freelist_count": freelist_count,
            "freelist_bytes": freelist_bytes,
            "freelist_pct": freelist_pct,
            "change_counter": change_counter,
            "wal_checkpoint_seq": wal_ckpt,
            "wal_salt": wal_salt,
            "wal_to_db_ratio": wal_ratio,
            "wal_delta_bytes": wal_delta,
            "mtime_ms": mtime_ms,
            "is_summary_db": is_summary_db,
            "is_clone_suspect": False,
            "severity": severity,
        }

    def _read_quota_watch(
        self,
        quota_cache_path: str | None,
        active_task_logs: int,
    ) -> dict[str, Any]:
        if not quota_cache_path:
            return {
                "configured": False,
                "available": False,
                "source_path": None,
                "last_updated_ms": None,
                "idle_drop_detected": False,
                "note": "No quota cache path configured.",
                "buckets": [],
            }
        doc = _read_json_file(quota_cache_path)
        if doc is None:
            return {
                "configured": True,
                "available": False,
                "source_path": quota_cache_path,
                "last_updated_ms": None,
                "idle_drop_detected": False,
                "note": "Configured quota cache file could not be read.",
                "buckets": [],
            }

        raw_ts = doc.get("last_updated_ms") or doc.get("last_updated")
        last_updated_ms: int | None = None
        if isinstance(raw_ts, int | float) and not isinstance(raw_ts, bool):
            last_updated_ms = int(raw_ts * 1000) if raw_ts < 1e12 else int(raw_ts)

        raw_buckets: list[tuple[str, float, str | None]] = []
        if isinstance(doc.get("groups"), list):
            for grp in doc["groups"]:
                if not isinstance(grp, dict):
                    continue
                gname = str(grp.get("displayName") or grp.get("name") or "Group")
                for bkt in grp.get("buckets") or []:
                    if not isinstance(bkt, dict) or bkt.get("disabled"):
                        continue
                    frac = bkt.get("remainingFraction")
                    if isinstance(frac, int | float) and not isinstance(frac, bool):
                        bname = str(bkt.get("window") or bkt.get("displayName") or bkt.get("bucketId") or "quota")
                        reset_hint = bkt.get("resetTime")
                        raw_buckets.append(
                            (
                                f"{gname} ({bname})",
                                round(float(frac) * 100.0, 2),
                                str(reset_hint) if reset_hint else None,
                            )
                        )
        elif isinstance(doc.get("buckets"), list):
            for bkt in doc["buckets"]:
                if not isinstance(bkt, dict):
                    continue
                rem = bkt.get("remaining_pct")
                if isinstance(rem, int | float) and not isinstance(rem, bool):
                    raw_buckets.append(
                        (
                            str(bkt.get("name") or "quota"),
                            round(float(rem), 2),
                            str(bkt["reset_hint"]) if bkt.get("reset_hint") else None,
                        )
                    )

        buckets: list[dict[str, Any]] = []
        next_quota: dict[str, float] = {}
        idle_drop = False
        with self._lock:
            for name, rem_pct, reset_hint in raw_buckets:
                prev_pct = self._prev_quota.get(name)
                delta_pct = round(rem_pct - prev_pct, 2) if prev_pct is not None else 0.0
                if active_task_logs == 0 and delta_pct < -0.1:
                    idle_drop = True
                next_quota[name] = rem_pct
                buckets.append(
                    {
                        "name": name,
                        "remaining_pct": rem_pct,
                        "delta_pct": delta_pct,
                        "reset_hint": reset_hint,
                    }
                )
            self._prev_quota = next_quota
        note = (
            "Quota dropped while no background task logs were active."
            if idle_drop
            else "Quota cache loaded."
        )
        return {
            "configured": True,
            "available": True,
            "source_path": quota_cache_path,
            "last_updated_ms": last_updated_ms,
            "idle_drop_detected": idle_drop,
            "note": note,
            "buckets": buckets,
        }

    def scan(
        self,
        gemini_roots: Sequence[str],
        *,
        processes_by_pid: Mapping[int, Mapping[str, Any]] | None = None,
        include_deep_sizes: bool = False,
        quota_cache_path: str | None = None,
        ts_ms: int | None = None,
    ) -> dict[str, Any]:
        """Run a read-only forensic scan across all configured Antigravity roots."""
        started_ms = now_ms() if ts_ms is None else ts_ms
        t0 = time.monotonic()
        with self._lock:
            self._scan_in_progress = True
            prev_logs = dict(self._prev_logs)
            prev_wal = dict(self._prev_wal)

        try:
            proc_map = processes_by_pid or {}
            versions = self._detect_versions(gemini_roots)
            desktop_ver = next((v["version"] for v in versions if v["component"] == "antigravity_desktop"), None)
            cli_mtime = next((v["binary_mtime_ms"] for v in versions if v["component"] == "agy_cli"), None)
            desktop_mtime = next((v["binary_mtime_ms"] for v in versions if v["component"] == "antigravity_desktop"), None)

            profiles_found = _discover_profiles(gemini_roots)
            profiles_out: list[dict[str, Any]] = []
            daemons_out: list[dict[str, Any]] = []
            crash_out: list[dict[str, Any]] = []
            all_logs: list[dict[str, Any]] = []
            all_dbs: list[dict[str, Any]] = []
            next_logs: dict[str, tuple[int, int, int, int]] = {}
            next_wal: dict[str, int] = {}

            conv_by_id: dict[str, list[tuple[str, int]]] = {}
            log_sig_counts: dict[tuple[str, str, int], int] = {}
            db_sig_counts: dict[tuple[str, int, int], int] = {}

            hot_cutoff_ms = started_ms - HOT_LOG_WINDOW_SEC * 1000
            annot_recent_cutoff_ms = started_ms - 600_000

            summary_db_mtime_ms: int | None = None
            summary_wal_bytes = 0
            summary_wal_delta = 0
            proto_mtime_ms: int | None = None
            proto_bytes = 0
            recent_annot_updates = 0
            total_unannotated = 0

            for prof_name, prof_path in profiles_found:
                brain_bytes = 0
                conv_bytes = 0
                log_bytes = 0
                other_bytes = 0
                brain_count = 0
                annot_count = 0
                prof_db_count = 0
                prof_task_count = 0

                # Top-level files (summary DB + proto snapshots)
                top_files: dict[str, os.stat_result] = {}
                try:
                    with os.scandir(prof_path) as it:
                        for entry in it:
                            try:
                                if entry.is_symlink():
                                    continue
                                if entry.is_file(follow_symlinks=False):
                                    st = entry.stat(follow_symlinks=False)
                                    top_files[entry.name] = st
                                    other_bytes += st.st_size
                                    if entry.name.endswith("_summaries_proto.pb"):
                                        proto_bytes += st.st_size
                                        pm = int(st.st_mtime * 1000)
                                        if proto_mtime_ms is None or pm > proto_mtime_ms:
                                            proto_mtime_ms = pm
                                elif include_deep_sizes and entry.is_dir(follow_symlinks=False) and entry.name not in {
                                    "brain",
                                    "conversations",
                                    "log",
                                }:
                                    other_bytes += _dir_size_recursive(entry.path)
                            except OSError:
                                continue
                except OSError:
                    continue

                if "conversation_summaries.db" in top_files:
                    st = top_files["conversation_summaries.db"]
                    wal_st = top_files.get("conversation_summaries.db-wal")
                    shm_st = top_files.get("conversation_summaries.db-shm")
                    w_b = wal_st.st_size if wal_st else 0
                    s_b = shm_st.st_size if shm_st else 0
                    db_m = int(st.st_mtime * 1000)
                    db_item = self._audit_sqlite_file(
                        path=os.path.join(prof_path, "conversation_summaries.db"),
                        profile=prof_name,
                        filename="conversation_summaries.db",
                        db_bytes=st.st_size,
                        mtime_ms=db_m,
                        wal_bytes=w_b,
                        shm_bytes=s_b,
                        is_summary_db=True,
                        prev_wal=prev_wal,
                        next_wal=next_wal,
                    )
                    all_dbs.append(db_item)
                    prof_db_count += 1
                    summary_wal_bytes += w_b
                    summary_wal_delta += db_item["wal_delta_bytes"]
                    if summary_db_mtime_ms is None or db_m > summary_db_mtime_ms:
                        summary_db_mtime_ms = db_m

                # daemon/hub_*.json (strictly excludes any token field)
                daemon_dir = os.path.join(prof_path, "daemon")
                try:
                    with os.scandir(daemon_dir) as it:
                        for entry in it:
                            if not HUB_FILE_RE.match(entry.name) or entry.is_symlink():
                                continue
                            desc = read_hub_descriptor(entry.path)
                            if desc is None:
                                continue
                            try:
                                mtime_ms = int(entry.stat(follow_symlinks=False).st_mtime * 1000)
                            except OSError:
                                mtime_ms = 0
                            pid = desc["pid"]
                            proc = proc_map.get(pid)
                            alive = proc is not None or self._pid_alive(pid)
                            ls_ver = desc["ls_version"]
                            started_before = False
                            if alive and proc is not None:
                                start_ms = int(proc.get("start_time_ms", 0))
                                exe_low = str(proc.get("exe_path", "")).lower()
                                ref_mtime = cli_mtime if exe_low.endswith("/agy") else desktop_mtime
                                if bool(proc.get("is_stale_binary")) or (
                                    ref_mtime is not None and start_ms > 0 and ref_mtime > start_ms + 5000
                                ):
                                    started_before = True
                            if not alive:
                                d_status = "dead_stale"
                            else:
                                cmp_fix = compare_semver(ls_ver, _FIXED_LS_VERSION)
                                cmp_disk = compare_semver(ls_ver, desktop_ver)
                                if cmp_fix is not None and cmp_fix < 0:
                                    d_status = "vulnerable_live"
                                elif started_before or (cmp_disk is not None and cmp_disk < 0):
                                    d_status = "stale_binary"
                                elif cmp_fix is not None:
                                    d_status = "patched"
                                else:
                                    d_status = "unknown"
                            daemons_out.append(
                                {
                                    "descriptor_path": entry.path,
                                    "profile": prof_name,
                                    "pid": pid,
                                    "http_port": desc["http_port"],
                                    "https_port": desc["https_port"],
                                    "ls_version": ls_ver,
                                    "alive": alive,
                                    "status": d_status,
                                    "disk_version": desktop_ver,
                                    "started_before_update": started_before,
                                    "elapsed_sec": int(proc["elapsed_sec"]) if proc else None,
                                    "footprint_bytes": int(proc["footprint_bytes"]) if proc else 0,
                                    "phys_written_bytes": int(proc["phys_written_bytes"]) if proc else 0,
                                    "logical_written_bytes": int(proc["logical_written_bytes"]) if proc else 0,
                                    "write_bps": float(proc["write_bps"]) if proc else 0.0,
                                    "cpu_pct": float(proc["cpu_pct"]) if proc else 0.0,
                                    "is_orphan": bool(proc["is_orphan"]) if proc else False,
                                    "mtime_ms": mtime_ms,
                                }
                            )
                except OSError:
                    pass

                # crashes/crash_*.log
                crash_dir = os.path.join(prof_path, "crashes")
                try:
                    with os.scandir(crash_dir) as it:
                        for entry in it:
                            if not CRASH_FILE_RE.match(entry.name):
                                continue
                            if entry.is_symlink():
                                continue
                            try:
                                st = entry.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            pid_hint = parse_crash_pid_hint(entry.name)
                            pid_alive = (
                                (pid_hint in proc_map or self._pid_alive(pid_hint))
                                if pid_hint is not None
                                else False
                            )
                            crash_out.append(
                                {
                                    "path": entry.path,
                                    "profile": prof_name,
                                    "filename": entry.name,
                                    "size_bytes": st.st_size,
                                    "mtime_ms": int(st.st_mtime * 1000),
                                    "pid_hint": pid_hint,
                                    "pid_alive": pid_alive,
                                }
                            )
                except OSError:
                    pass

                # annotations/
                annot_dir = os.path.join(prof_path, "annotations")
                try:
                    with os.scandir(annot_dir) as it:
                        for entry in it:
                            if entry.is_symlink():
                                continue
                            try:
                                st = entry.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            if stat.S_ISREG(st.st_mode):
                                annot_count += 1
                                if int(st.st_mtime * 1000) >= annot_recent_cutoff_ms:
                                    recent_annot_updates += 1
                except OSError:
                    pass

                # log/
                log_dir = os.path.join(prof_path, "log")
                try:
                    with os.scandir(log_dir) as it:
                        for entry in it:
                            if entry.is_symlink():
                                continue
                            try:
                                st = entry.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            if stat.S_ISREG(st.st_mode):
                                log_bytes += st.st_size
                except OSError:
                    pass

                # conversations/ (single scandir pass for .db, -wal, -shm)
                conv_dir = os.path.join(prof_path, "conversations")
                conv_stats: dict[str, os.stat_result] = {}
                try:
                    with os.scandir(conv_dir) as it:
                        for entry in it:
                            if entry.is_symlink():
                                continue
                            try:
                                st = entry.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            if stat.S_ISREG(st.st_mode):
                                conv_stats[entry.name] = st
                                conv_bytes += st.st_size
                except OSError:
                    pass

                for fname, st in conv_stats.items():
                    if not fname.endswith(".db"):
                        continue
                    wal_st = conv_stats.get(f"{fname}-wal")
                    shm_st = conv_stats.get(f"{fname}-shm")
                    db_item = self._audit_sqlite_file(
                        path=os.path.join(conv_dir, fname),
                        profile=prof_name,
                        filename=fname,
                        db_bytes=st.st_size,
                        mtime_ms=int(st.st_mtime * 1000),
                        wal_bytes=wal_st.st_size if wal_st else 0,
                        shm_bytes=shm_st.st_size if shm_st else 0,
                        is_summary_db=False,
                        prev_wal=prev_wal,
                        next_wal=next_wal,
                    )
                    all_dbs.append(db_item)
                    prof_db_count += 1
                    cid = fname[:-3]
                    conv_by_id.setdefault(cid, []).append((prof_name, st.st_size))
                    sig = (fname, st.st_size, db_item["change_counter"])
                    db_sig_counts[sig] = db_sig_counts.get(sig, 0) + 1

                # brain/<cid>/.system_generated/tasks/task-*.log
                brain_dir = os.path.join(prof_path, "brain")
                try:
                    with os.scandir(brain_dir) as it:
                        for cid_entry in it:
                            if cid_entry.is_symlink():
                                continue
                            try:
                                if not cid_entry.is_dir(follow_symlinks=False):
                                    continue
                            except OSError:
                                continue
                            brain_count += 1
                            cid = cid_entry.name
                            tasks_dir = os.path.join(cid_entry.path, ".system_generated", "tasks")
                            try:
                                with os.scandir(tasks_dir) as t_it:
                                    for t_entry in t_it:
                                        if not TASK_LOG_RE.match(t_entry.name) or t_entry.is_symlink():
                                            continue
                                        try:
                                            st = t_entry.stat(follow_symlinks=False)
                                        except OSError:
                                            continue
                                        if not stat.S_ISREG(st.st_mode):
                                            continue
                                        sz = int(st.st_size)
                                        ino = int(st.st_ino)
                                        mt_ms = int(st.st_mtime * 1000)
                                        prof_task_count += 1
                                        if not include_deep_sizes:
                                            brain_bytes += sz
                                        prev = prev_logs.get(t_entry.path)
                                        trunc_cnt = 0
                                        est_gib_hr = 0.0
                                        if prev is not None:
                                            prev_ino, prev_sz, prev_ts, prev_tc = prev
                                            trunc_delta = 1 if (prev_ino == ino and sz < prev_sz) else 0
                                            trunc_cnt = prev_tc + trunc_delta
                                            if trunc_delta > 0 and started_ms > prev_ts:
                                                dt_hr = (started_ms - prev_ts) / 3_600_000.0
                                                est_gib_hr = round((max(sz, prev_sz) * (trunc_delta / dt_hr)) / GIB, 3)
                                        next_logs[t_entry.path] = (ino, sz, started_ms, trunc_cnt)
                                        if sz >= 50 * MIB:
                                            sev = "critical"
                                        elif sz >= 5 * MIB:
                                            sev = "warning"
                                        elif sz >= 1 * MIB:
                                            sev = "watch"
                                        else:
                                            sev = "ok"
                                        lsig = (cid, t_entry.name, sz)
                                        log_sig_counts[lsig] = log_sig_counts.get(lsig, 0) + 1
                                        all_logs.append(
                                            {
                                                "path": t_entry.path,
                                                "profile": prof_name,
                                                "conversation_id": cid,
                                                "filename": t_entry.name,
                                                "size_bytes": sz,
                                                "mtime_ms": mt_ms,
                                                "inode": ino,
                                                "severity": sev,
                                                "is_hot": mt_ms >= hot_cutoff_ms,
                                                "is_duplicate": False,
                                                "truncation_count": trunc_cnt,
                                                "max_line_bytes_sampled": 0,
                                                "single_line_hazard": False,
                                                "est_rewrite_gib_per_hr": est_gib_hr,
                                            }
                                        )
                            except OSError:
                                pass
                except OSError:
                    pass

                if include_deep_sizes and os.path.isdir(brain_dir):
                    brain_bytes = _dir_size_recursive(brain_dir)

                unannot_gap = max(0, brain_count - annot_count)
                total_unannotated += unannot_gap
                profiles_out.append(
                    {
                        "profile": prof_name,
                        "path": prof_path,
                        "exists": True,
                        "total_bytes": brain_bytes + conv_bytes + log_bytes + other_bytes,
                        "brain_bytes": brain_bytes,
                        "conversations_bytes": conv_bytes,
                        "log_bytes": log_bytes,
                        "other_bytes": other_bytes,
                        "brain_count": brain_count,
                        "annotation_count": annot_count,
                        "unannotated_gap": unannot_gap,
                        "db_count": prof_db_count,
                        "task_log_count": prof_task_count,
                        "size_estimated": not include_deep_sizes,
                    }
                )

            # Finalize task_logs (top 100 by size + all hot/truncated; sample lines only on kept items)
            for item in all_logs:
                lsig = (item["conversation_id"], item["filename"], item["size_bytes"])
                item["is_duplicate"] = log_sig_counts.get(lsig, 0) > 1
            all_logs.sort(key=lambda x: x["size_bytes"], reverse=True)
            kept_logs_map: dict[str, dict[str, Any]] = {}
            for item in all_logs[:100]:
                kept_logs_map[item["path"]] = item
            for item in all_logs[100:]:
                if item["is_hot"] or item["truncation_count"] > 0:
                    kept_logs_map[item["path"]] = item
            kept_logs = sorted(kept_logs_map.values(), key=lambda x: x["size_bytes"], reverse=True)
            for item in kept_logs:
                if item["size_bytes"] >= _SINGLE_LINE_HAZARD_BYTES:
                    max_line = _sample_max_line_bytes(item["path"], _LOG_SAMPLE_BYTES)
                    item["max_line_bytes_sampled"] = max_line
                    item["single_line_hazard"] = max_line > _SINGLE_LINE_HAZARD_BYTES

            hot_count = sum(1 for x in all_logs if x["is_hot"])
            task_logs_obj = {
                "total_count": len(all_logs),
                "total_bytes": sum(x["size_bytes"] for x in all_logs),
                "oversized_count": sum(1 for x in all_logs if x["size_bytes"] >= 5 * MIB),
                "critical_count": sum(1 for x in all_logs if x["size_bytes"] >= 50 * MIB),
                "hot_count": hot_count,
                "truncation_events": sum(x["truncation_count"] for x in all_logs),
                "items": kept_logs,
            }

            # Finalize sqlite_audit
            page_size_counts: dict[str, int] = {}
            severe_wal = False
            for db_item in all_dbs:
                if not db_item["is_summary_db"]:
                    sig = (db_item["filename"], db_item["db_bytes"], db_item["change_counter"])
                    db_item["is_clone_suspect"] = db_sig_counts.get(sig, 0) > 1
                ps = db_item["page_size"]
                if ps > 0:
                    ps_key = str(ps)
                    page_size_counts[ps_key] = page_size_counts.get(ps_key, 0) + 1
                if db_item["wal_to_db_ratio"] >= 50.0 and db_item["wal_bytes"] >= 10 * MIB:
                    severe_wal = True

            all_dbs.sort(key=lambda d: max(d["db_bytes"], d["wal_bytes"]), reverse=True)
            kept_dbs_map: dict[str, dict[str, Any]] = {d["path"]: d for d in all_dbs[:100]}
            for d in all_dbs[100:]:
                if d["is_summary_db"]:
                    kept_dbs_map[d["path"]] = d
            kept_dbs = sorted(kept_dbs_map.values(), key=lambda d: max(d["db_bytes"], d["wal_bytes"]), reverse=True)
            total_db_bytes = sum(d["db_bytes"] for d in all_dbs)
            total_free_bytes = sum(d["freelist_bytes"] for d in all_dbs)
            sqlite_obj = {
                "total_count": len(all_dbs),
                "total_bytes": total_db_bytes,
                "total_wal_bytes": sum(d["wal_bytes"] for d in all_dbs),
                "total_freelist_bytes": total_free_bytes,
                "freelist_pct": round(total_free_bytes / total_db_bytes * 100.0, 2) if total_db_bytes > 0 else 0.0,
                "page_size_counts": dict(sorted(page_size_counts.items(), key=lambda kv: int(kv[0]))),
                "page_size_32k_count": page_size_counts.get("32768", 0),
                "max_wal_ratio": max((d["wal_to_db_ratio"] for d in all_dbs), default=0.0),
                "high_wal_count": sum(1 for d in all_dbs if d["wal_to_db_ratio"] >= 10.0),
                "items": kept_dbs,
            }

            # Cross-profile duplicates
            dup_items: list[dict[str, Any]] = []
            dup_bytes_est = 0
            for cid, occs in conv_by_id.items():
                if len(occs) < 2:
                    continue
                sizes = sorted(sz for _, sz in occs)
                reclaim = sum(sizes[:-1])
                dup_bytes_est += reclaim
                dup_items.append(
                    {
                        "conversation_id": cid,
                        "profiles": sorted(p for p, _ in occs),
                        "db_bytes_each": sizes[-1],
                        "reclaimable_bytes_est": reclaim,
                    }
                )
            dup_items.sort(key=lambda x: x["reclaimable_bytes_est"], reverse=True)
            duplicates_obj = {
                "duplicate_conversation_count": len(dup_items),
                "duplicate_bytes_est": dup_bytes_est,
                "items": dup_items[:100],
            }

            # Idle churn
            recent_summary = summary_db_mtime_ms is not None and (started_ms - summary_db_mtime_ms) <= 120_000
            idle_detected = hot_count == 0 and (
                summary_wal_delta > 0 or (recent_summary and recent_annot_updates > 0)
            )
            idle_note = (
                "Summary database or annotations changed with no active task logs."
                if idle_detected
                else (
                    f"{hot_count} task log(s) active; idle churn check paused."
                    if hot_count > 0
                    else "No idle summary database churn detected."
                )
            )
            idle_obj = {
                "detected": idle_detected,
                "summary_db_mtime_ms": summary_db_mtime_ms,
                "summary_wal_bytes": summary_wal_bytes,
                "summary_wal_delta_bytes": summary_wal_delta,
                "proto_mtime_ms": proto_mtime_ms,
                "proto_bytes": proto_bytes,
                "recent_annotation_updates": recent_annot_updates,
                "unannotated_backlog": total_unannotated,
                "active_task_logs": hot_count,
                "note": idle_note,
            }

            daemons_out.sort(key=lambda d: (not d["alive"], -d["mtime_ms"]))
            crash_out.sort(key=lambda c: c["mtime_ms"], reverse=True)
            quota_obj = self._read_quota_watch(quota_cache_path, hot_count)

            duration_ms = max(0, int((time.monotonic() - t0) * 1000))
            finished_ms = started_ms + duration_ms
            report = {
                "scan_id": f"scan-{uuid.uuid4().hex[:12]}",
                "started_at_ms": started_ms,
                "finished_at_ms": finished_ms,
                "duration_ms": duration_ms,
                "roots_scanned": [os.path.expanduser(r) for r in gemini_roots],
                "versions": versions,
                "advisories": list(self._advisories),
                "daemons": daemons_out,
                "task_logs": task_logs_obj,
                "sqlite_audit": sqlite_obj,
                "profiles": profiles_out,
                "duplicates": duplicates_obj,
                "idle_churn": idle_obj,
                "quota_watch": quota_obj,
                "crash_logs": crash_out,
            }
            with self._lock:
                self._prev_logs = next_logs
                self._prev_wal = next_wal
                self._latest_report = report
                self._severe_wal_churn = severe_wal
            return report
        finally:
            with self._lock:
                self._scan_in_progress = False


def probe_task_log(
    path: str,
    gemini_roots: Sequence[str],
    *,
    duration_ms: int = 3000,
    interval_ms: int = 20,
    agy_io_fn: Callable[[], tuple[int, int]] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
    home_dir: str | None = None,
) -> dict[str, Any]:
    """Run a bounded high-frequency O_TRUNC and write-amplification probe on a log file."""
    if isinstance(duration_ms, bool) or not (200 <= duration_ms <= 10_000):
        raise ValueError("duration_ms must be between 200 and 10000.")
    if isinstance(interval_ms, bool) or not (5 <= interval_ms <= 200):
        raise ValueError("interval_ms must be between 5 and 200.")
    resolved = resolve_within_roots(path, gemini_roots, allow_root=False)
    if resolved is None:
        raise PermissionError("Path is outside configured Gemini roots.")
    if is_sensitive_path(resolved, home_dir=home_dir):
        raise PermissionError("Path points to a sensitive directory.")
    if not os.path.isfile(resolved):
        raise FileNotFoundError("Target log file does not exist.")

    started_at_ms = now_ms()
    t_start = clock_fn()
    deadline = t_start + duration_ms / 1000.0
    io_before = agy_io_fn() if agy_io_fn is not None else (0, 0)

    st0 = os.lstat(resolved)
    initial_bytes = int(st0.st_size)
    initial_inode = int(st0.st_ino)
    prev_bytes = initial_bytes
    prev_inode = initial_inode
    trunc_count = 0
    zero_drops = 0
    samples: list[dict[str, Any]] = [
        {"elapsed_ms": 0, "size_bytes": initial_bytes, "inode": initial_inode, "truncated": False}
    ]

    while True:
        now_t = clock_fn()
        if now_t >= deadline:
            break
        sleep_fn(min(interval_ms / 1000.0, max(0.0, deadline - now_t)))
        elapsed_ms = int((clock_fn() - t_start) * 1000)
        try:
            st = os.lstat(resolved)
        except OSError:
            break
        if not stat.S_ISREG(st.st_mode):
            break
        cur_bytes = int(st.st_size)
        cur_inode = int(st.st_ino)
        truncated = cur_inode == prev_inode and cur_bytes < prev_bytes
        if truncated:
            trunc_count += 1
            if cur_bytes == 0 and prev_bytes > 0:
                zero_drops += 1
        samples.append(
            {
                "elapsed_ms": elapsed_ms,
                "size_bytes": cur_bytes,
                "inode": cur_inode,
                "truncated": truncated,
            }
        )
        prev_bytes = cur_bytes
        prev_inode = cur_inode

    io_after = agy_io_fn() if agy_io_fn is not None else (0, 0)
    phys_delta = max(0, io_after[0] - io_before[0])
    log_delta = max(0, io_after[1] - io_before[1])
    net_delta = prev_bytes - initial_bytes
    inode_changed = prev_inode != initial_inode
    emp_waf = round(phys_delta / net_delta, 2) if (net_delta > 0 and phys_delta > 0) else None

    if trunc_count > 0:
        verdict = "truncation_detected"
        summary = f"Observed {trunc_count} size drop(s) on the same inode ({zero_drops} to zero bytes)."
    elif emp_waf is not None and emp_waf >= 10.0:
        verdict = "high_amplification"
        summary = f"Antigravity physical writes were {emp_waf:.1f}x the net log growth."
    elif net_delta == 0 and not inode_changed and phys_delta == 0:
        verdict = "idle"
        summary = "No size change, inode change, or Antigravity write delta during the probe."
    else:
        verdict = "clean"
        summary = f"No truncation detected across {len(samples)} samples (net delta {net_delta} bytes)."

    kept_samples = samples
    if len(samples) > 500:
        step = max(1, len(samples) // 400)
        kept_samples = [
            s for idx, s in enumerate(samples) if s["truncated"] or idx % step == 0 or idx == len(samples) - 1
        ][:500]

    return {
        "path": resolved,
        "started_at_ms": started_at_ms,
        "duration_ms": duration_ms,
        "interval_ms": interval_ms,
        "sample_count": len(samples),
        "initial_bytes": initial_bytes,
        "final_bytes": prev_bytes,
        "net_delta_bytes": net_delta,
        "initial_inode": initial_inode,
        "final_inode": prev_inode,
        "inode_changed": inode_changed,
        "truncation_count": trunc_count,
        "zero_drop_count": zero_drops,
        "agy_phys_write_delta_bytes": phys_delta,
        "agy_logical_write_delta_bytes": log_delta,
        "empirical_waf": emp_waf,
        "verdict": verdict,
        "summary": summary,
        "samples": kept_samples,
    }


def _read_ignore_patterns(path: str) -> tuple[bool, list[str]]:
    if not os.path.isfile(path) or os.path.islink(path):
        return False, []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False, []
    pats = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]
    return True, pats


def _is_dir_ignored(name: str, rel_path: str, patterns: Sequence[str]) -> bool:
    for pat in patterns:
        clean = pat.lstrip("/").rstrip("/")
        if clean.startswith("**/"):
            clean = clean[3:]
        if not clean or clean.startswith("!"):
            continue
        if fnmatch.fnmatch(name, clean) or fnmatch.fnmatch(rel_path, clean):
            return True
    return False


def _recommended_vscode_settings() -> dict[str, Any]:
    excludes = {
        f"**/{pat.rstrip('/')}": True
        for pat in RECOMMENDED_IGNORE_PATTERNS
        if pat.endswith("/")
    }
    return {
        "files.watcherExclude": excludes,
        "search.exclude": dict(excludes),
    }


def _validate_workspace_path(path: str, workspace_roots: Sequence[str], home_dir: str | None) -> str:
    resolved = resolve_within_roots(path, workspace_roots, allow_root=True)
    if resolved is None:
        raise PermissionError("Workspace path is outside allowed workspace roots.")
    if is_sensitive_path(resolved, home_dir=home_dir):
        raise PermissionError("Workspace path points to a sensitive directory.")
    return resolved


def audit_workspace(
    path: str,
    workspace_roots: Sequence[str],
    *,
    home_dir: str | None = None,
) -> dict[str, Any]:
    """Audit a workspace for missing watcher exclusions and giant single-line files."""
    resolved = _validate_workspace_path(path, workspace_roots, home_dir)
    scanned_at_ms = now_ms()
    rec_ignore = "\n".join(RECOMMENDED_IGNORE_PATTERNS) + "\n"
    rec_vscode = _recommended_vscode_settings()

    if not os.path.isdir(resolved):
        return {
            "path": resolved,
            "scanned_at_ms": scanned_at_ms,
            "exists": False,
            "ignore_files": [],
            "has_vscode_watcher_exclude": False,
            "unignored_dirs": [],
            "large_single_line_files": [],
            "missing_patterns": list(RECOMMENDED_IGNORE_PATTERNS),
            "risk_level": "low",
            "recommended_ignore_text": rec_ignore,
            "recommended_vscode_settings": rec_vscode,
            "skipped_entries": 0,
            "capped": False,
        }

    ignore_files: list[dict[str, Any]] = []
    all_patterns: list[str] = []
    for fname in (".antigravityignore", ".geminiignore", ".gitignore"):
        exists, pats = _read_ignore_patterns(os.path.join(resolved, fname))
        ignore_files.append({"name": fname, "exists": exists, "pattern_count": len(pats)})
        all_patterns.extend(pats)

    vscode_path = os.path.join(resolved, ".vscode", "settings.json")
    vscode_doc = _read_json_file(vscode_path) if (os.path.isfile(vscode_path) and not os.path.islink(vscode_path)) else None
    watcher_ex = vscode_doc.get("files.watcherExclude") if isinstance(vscode_doc, dict) else None
    has_watcher = isinstance(watcher_ex, dict) and len(watcher_ex) > 0
    if has_watcher:
        all_patterns.extend(k for k, v in watcher_ex.items() if v is True)

    sens_paths = resolved_sensitive_paths(home_dir)
    unignored_dirs: list[dict[str, Any]] = []
    large_files: list[dict[str, Any]] = []
    skipped = 0
    visited = 0
    capped = False
    stack: list[tuple[str, str, int]] = [(resolved, "", 0)]

    while stack:
        cur_dir, rel_prefix, depth = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            skipped += 1
            continue
        for entry in entries:
            visited += 1
            if visited > _WS_MAX_ENTRIES:
                capped = True
                stack.clear()
                break
            rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
            try:
                if entry.is_symlink():
                    skipped += 1
                    continue
                if is_sensitive_path(entry.path, sensitive_paths=sens_paths):
                    skipped += 1
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in _HEAVY_DIRS:
                        if not _is_dir_ignored(entry.name, rel, all_patterns):
                            kind, reason = _HEAVY_DIRS[entry.name]
                            unignored_dirs.append({"rel_path": rel, "kind": kind, "reason": reason})
                        continue
                    if depth < _WS_MAX_DEPTH:
                        stack.append((entry.path, rel, depth + 1))
                elif entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    if st.st_size >= _WS_LARGE_FILE_BYTES:
                        max_line = _sample_max_line_bytes(entry.path, _WS_SAMPLE_BYTES)
                        if max_line > _SINGLE_LINE_HAZARD_BYTES:
                            large_files.append(
                                {
                                    "rel_path": rel,
                                    "size_bytes": int(st.st_size),
                                    "max_line_bytes": max_line,
                                    "reason": "File contains a line longer than 256 KiB without a newline.",
                                }
                            )
            except OSError:
                skipped += 1

    norm_existing = {p.strip().lstrip("/").removeprefix("**/").rstrip("/") for p in all_patterns}
    missing = [p for p in RECOMMENDED_IGNORE_PATTERNS if p.rstrip("/") not in norm_existing]

    if len(large_files) > 0 or len(unignored_dirs) >= 3:
        risk = "high"
    elif len(unignored_dirs) >= 1 or not any(f["exists"] for f in ignore_files[:2]):
        risk = "medium"
    else:
        risk = "low"

    return {
        "path": resolved,
        "scanned_at_ms": scanned_at_ms,
        "exists": True,
        "ignore_files": ignore_files,
        "has_vscode_watcher_exclude": has_watcher,
        "unignored_dirs": unignored_dirs,
        "large_single_line_files": large_files,
        "missing_patterns": missing,
        "risk_level": risk,
        "recommended_ignore_text": rec_ignore,
        "recommended_vscode_settings": rec_vscode,
        "skipped_entries": skipped,
        "capped": capped,
    }


def sha256_file(path: str) -> str:
    """Compute the lowercase hex SHA-256 digest of a regular file."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def apply_workspace_exclusions(
    path: str,
    target: str,
    workspace_roots: Sequence[str],
    *,
    store: Any | None = None,
    quarantine_dir: str | None = None,
    dry_run: bool = True,
    actor: str = "admin",
    home_dir: str | None = None,
) -> dict[str, Any]:
    """Preview or atomically merge recommended exclusion patterns with quarantine backup."""
    if target not in ALLOWED_WORKSPACE_TARGETS:
        raise ValueError("Unsupported target; choose antigravityignore, geminiignore, or vscode_settings.")
    resolved = _validate_workspace_path(path, workspace_roots, home_dir)
    if not os.path.isdir(resolved):
        raise FileNotFoundError("Workspace directory does not exist.")

    if target == "antigravityignore":
        target_file = os.path.join(resolved, ".antigravityignore")
    elif target == "geminiignore":
        target_file = os.path.join(resolved, ".geminiignore")
    else:
        vscode_dir = os.path.join(resolved, ".vscode")
        if os.path.islink(vscode_dir):
            raise PermissionError("Refusing to write through a symlinked .vscode directory.")
        target_file = os.path.join(vscode_dir, "settings.json")

    if os.path.islink(target_file):
        raise PermissionError("Refusing to overwrite a symlinked target file.")
    if resolve_within_roots(target_file, [resolved], allow_root=False) is None:
        raise PermissionError("Target file escapes the workspace directory.")

    added: list[str] = []
    modified = False
    if target == "vscode_settings":
        existing_doc: dict[str, Any] = {}
        if os.path.isfile(target_file):
            loaded = _read_json_file(target_file)
            if loaded is None:
                raise ValueError("Existing .vscode/settings.json is not valid JSON.")
            existing_doc = loaded
        rec = _recommended_vscode_settings()
        for section in ("files.watcherExclude", "search.exclude"):
            cur_sec = existing_doc.get(section)
            if not isinstance(cur_sec, dict):
                cur_sec = {}
                existing_doc[section] = cur_sec
            for pat, flag in rec[section].items():
                if pat not in cur_sec:
                    cur_sec[pat] = flag
                    modified = True
                    if section == "files.watcherExclude":
                        added.append(pat)
        preview_text = json.dumps(existing_doc, indent=2, sort_keys=True) + "\n"
    else:
        existing_text = ""
        existing_set: set[str] = set()
        if os.path.isfile(target_file):
            existing_text = Path(target_file).read_text(encoding="utf-8", errors="replace")
            existing_set = {
                ln.strip().rstrip("/")
                for ln in existing_text.splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            }
        for pat in RECOMMENDED_IGNORE_PATTERNS:
            if pat.rstrip("/") not in existing_set:
                added.append(pat)
        if added:
            modified = True
            prefix = existing_text
            if prefix and not prefix.endswith("\n"):
                prefix += "\n"
            block = "# Added by Antigravity Guard\n" + "\n".join(added) + "\n"
            preview_text = prefix + block
        else:
            preview_text = existing_text

    backup_item_id: str | None = None
    if not dry_run and modified:
        parent_dir = os.path.dirname(target_file)
        os.makedirs(parent_dir, exist_ok=True)
        orig_mode = (
            stat.S_IMODE(os.stat(target_file).st_mode) if os.path.isfile(target_file) else None
        )
        if orig_mode is not None and quarantine_dir:
            os.makedirs(quarantine_dir, mode=0o700, exist_ok=True)
            item_id = f"q-{uuid.uuid4().hex[:16]}"
            archive_path = os.path.join(os.path.realpath(quarantine_dir), f"{item_id}.bak")
            orig_sha = sha256_file(target_file)
            orig_bytes = os.path.getsize(target_file)
            bak_fd = os.open(archive_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(bak_fd, "wb") as dst_fh, open(target_file, "rb") as src_fh:
                shutil.copyfileobj(src_fh, dst_fh)
            backup_item_id = item_id
            if store is not None:
                store.add_quarantine_item(
                    item_id=item_id,
                    item_kind="workspace_backup",
                    original_path=target_file,
                    archive_path=archive_path,
                    original_bytes=orig_bytes,
                    archive_bytes=os.path.getsize(archive_path),
                    sha256_hex=orig_sha,
                    compressed=False,
                    reason=f"Backup before updating {target}",
                )
        fd, tmp_name = tempfile.mkstemp(prefix=".agy-guard-", dir=parent_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(preview_text)
            if orig_mode is not None:
                os.chmod(tmp_name, orig_mode)
            os.replace(tmp_name, target_file)
        except BaseException:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    outcome = "dry_run" if dry_run else "ok"
    base_name = os.path.basename(target_file)
    if dry_run:
        msg = (
            f"Dry run: would add {len(added)} pattern(s) to {base_name}."
            if (added or not modified)
            else f"Dry run: would update search.exclude in {base_name}."
        )
    elif added:
        msg = f"Added {len(added)} pattern(s) to {base_name}."
    elif modified:
        msg = f"Updated search.exclude in {base_name}."
    else:
        msg = f"{base_name} already contains all recommended patterns."
    audit_seq: int | None = None
    if store is not None:
        entry = store.append_audit(
            actor=actor,
            action="workspace.apply_exclusions",
            target=target_file,
            outcome=outcome,
            detail={"target": target, "added_count": len(added), "backup_item_id": backup_item_id},
        )
        audit_seq = entry["seq"]

    return {
        "ok": True,
        "path": resolved,
        "target": target,
        "target_file": target_file,
        "dry_run": dry_run,
        "added_patterns": added,
        "backup_item_id": backup_item_id,
        "preview_text": preview_text,
        "message": msg,
        "audit_seq": audit_seq,
    }
