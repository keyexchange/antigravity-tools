"""Configuration, defaults, path-boundary guards, redaction, and contract data loaders.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import getpass
import ipaddress
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import DB_SCHEMA_VERSION, EDITION, SCHEMA_VERSION, __version__

VERSION = __version__

KIB = 1024
MIB = 1024 * 1024
GIB = 1024 * 1024 * 1024

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_BODY_BYTES = 65536
MAX_QUARANTINE_FILE_BYTES = 512 * MIB
DEFAULT_RING_CAPACITY = 1800
DEFAULT_SAMPLE_INTERVAL_SEC = 2
DEFAULT_FLUSH_INTERVAL_SEC = 300
DEFAULT_DAILY_WRITE_BUDGET_BYTES = 5 * MIB
DEFAULT_RATED_TBW = 300
DEFAULT_SESSION_TTL_SEC = 28800
DEFAULT_SESSION_IDLE_SEC = 1800
DEFAULT_API_RATE_PER_MIN = 120
DEFAULT_API_BURST = 60
DEFAULT_LOGIN_RATE_PER_MIN = 10
DEFAULT_LOGIN_BURST = 5
DEFAULT_GLOBAL_RATE_PER_MIN = 600
DEFAULT_GLOBAL_BURST = 240
DEFAULT_RETENTION_1M_DAYS = 7
DEFAULT_RETENTION_1H_DAYS = 365
DEFAULT_RETENTION_1D_DAYS = 3650
HOT_LOG_WINDOW_SEC = 60
CYCLE_COOLDOWN_SEC = 60
GENESIS_HASH = "0" * 64

PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "kernel_task",
        "launchd",
        "windowserver",
        "loginwindow",
        "opendirectoryd",
        "securityd",
        "systemd",
        "systemd-journald",
        "sshd",
        "init",
        "kthreadd",
        "dock",
        "finder",
        "systemuiserver",
        "santad",
    }
)

ALLOWED_PROCESS_ACTIONS: frozenset[str] = frozenset({"renice", "pause", "resume", "term", "kill"})
ALLOWED_ACTION_MODES: frozenset[str] = frozenset(
    {"observe", "notify", "renice", "pause", "graceful_stop"}
)
ALLOWED_GUARD_MODES: frozenset[str] = frozenset({"observe", "dry_run", "protect"})
ALLOWED_ALERT_STATES: frozenset[str] = frozenset({"open", "acknowledged", "muted", "resolved"})
ALLOWED_REMEDIATE_KINDS: frozenset[str] = frozenset(
    {"quarantine_task_log", "quarantine_stale_daemon", "quarantine_crash_log"}
)
ALLOWED_WORKSPACE_TARGETS: frozenset[str] = frozenset(
    {"antigravityignore", "geminiignore", "vscode_settings"}
)
ALLOWED_STORAGE_ACTIONS: frozenset[str] = frozenset(
    {"flush", "compact", "integrity_check", "benchmark"}
)
ALLOWED_HISTORY_RANGES: frozenset[str] = frozenset(
    {"1m", "5m", "15m", "1h", "6h", "24h", "7d", "30d", "1y", "all"}
)
ALLOWED_EXPORT_FORMATS: frozenset[str] = frozenset({"json", "csv", "markdown"})
ALLOWED_UPDATE_COMPONENTS: frozenset[str] = frozenset(
    {
        "antigravity_desktop",
        "antigravity_ide",
        "agy_cli",
        "vscode_extension",
        "language_server",
    }
)
ALLOWED_VSCODE_EXTENSION_ID: str = "google.google-antigravity"

# Strict hardcoded binary allow-list for read-only OS telemetry commands.
ALLOWED_BINARIES: frozenset[str] = frozenset(
    {
        "/usr/sbin/ioreg",
        "/usr/sbin/sysctl",
        "/usr/bin/vm_stat",
        "/usr/bin/memory_pressure",
        "/usr/bin/pmset",
        "/usr/sbin/netstat",
        "/bin/df",
        "/sbin/mount",
        "/usr/sbin/diskutil",
        "/usr/sbin/system_profiler",
        "/bin/ps",
        "/usr/bin/sw_vers",
        "/usr/sbin/smartctl",
        "/usr/bin/smartctl",
        "/usr/local/sbin/smartctl",
        "/usr/local/bin/smartctl",
        "/opt/homebrew/sbin/smartctl",
        "/opt/homebrew/bin/smartctl",
        "/usr/sbin/nvme",
        "/usr/bin/nvme",
        "/usr/local/sbin/nvme",
    }
)

SMARTCTL_CANDIDATES: tuple[str, ...] = (
    "/usr/sbin/smartctl",
    "/usr/bin/smartctl",
    "/opt/homebrew/sbin/smartctl",
    "/opt/homebrew/bin/smartctl",
    "/usr/local/sbin/smartctl",
    "/usr/local/bin/smartctl",
)

NVME_CLI_CANDIDATES: tuple[str, ...] = (
    "/usr/sbin/nvme",
    "/usr/bin/nvme",
    "/usr/local/sbin/nvme",
)

SENSITIVE_ABS_DIRS: tuple[str, ...] = (
    "/etc",
    "/private/etc",
)

SENSITIVE_REL_DIRS: tuple[str, ...] = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".config/gcloud",
    "Library/Keychains",
    ".kube",
    ".docker",
    ".azure",
    ".netrc",
)

LOWER_IS_WORSE_RULES: frozenset[str] = frozenset({"disk_free_pct"})
CLI_SAFE_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C"}

MEETING_GUARD_RULES: frozenset[str] = frozenset(
    {
        "cpu_total_pct",
        "mem_swap_ratio_pct",
        "swap_used_gib",
        "proc_footprint_gib",
        "proc_write_rate_mibs",
    }
)

DEFAULT_POLICIES: tuple[dict[str, Any], ...] = (
    {
        "rule_id": "ssd_write_rate_mibs",
        "label": "SSD write rate",
        "category": "ssd",
        "enabled": True,
        "warn_threshold": 50.0,
        "crit_threshold": 200.0,
        "unit": "MiB/s",
        "action_mode": "notify",
        "cooldown_sec": 300,
        "sustain_sec": 10,
    },
    {
        "rule_id": "ssd_daily_write_gib",
        "label": "Daily SSD writes",
        "category": "ssd",
        "enabled": True,
        "warn_threshold": 100.0,
        "crit_threshold": 500.0,
        "unit": "GiB/day",
        "action_mode": "notify",
        "cooldown_sec": 3600,
        "sustain_sec": 0,
    },
    {
        "rule_id": "ssd_wear_pct",
        "label": "NVMe wear used",
        "category": "ssd",
        "enabled": True,
        "warn_threshold": 20.0,
        "crit_threshold": 80.0,
        "unit": "%",
        "action_mode": "notify",
        "cooldown_sec": 86400,
        "sustain_sec": 0,
    },
    {
        "rule_id": "ssd_temp_c",
        "label": "NVMe temperature",
        "category": "thermal",
        "enabled": True,
        "warn_threshold": 55.0,
        "crit_threshold": 70.0,
        "unit": "C",
        "action_mode": "notify",
        "cooldown_sec": 300,
        "sustain_sec": 15,
    },
    {
        "rule_id": "disk_free_pct",
        "label": "Minimum free disk space",
        "category": "ssd",
        "enabled": True,
        "warn_threshold": 20.0,
        "crit_threshold": 10.0,
        "unit": "%",
        "action_mode": "notify",
        "cooldown_sec": 3600,
        "sustain_sec": 0,
    },
    {
        "rule_id": "mem_swap_ratio_pct",
        "label": "Combined RAM + swap of RAM",
        "category": "memory",
        "enabled": True,
        "warn_threshold": 125.0,
        "crit_threshold": 200.0,
        "unit": "%",
        "action_mode": "notify",
        "cooldown_sec": 300,
        "sustain_sec": 15,
    },
    {
        "rule_id": "swap_used_gib",
        "label": "Swap space used",
        "category": "memory",
        "enabled": True,
        "warn_threshold": 4.0,
        "crit_threshold": 16.0,
        "unit": "GiB",
        "action_mode": "notify",
        "cooldown_sec": 600,
        "sustain_sec": 15,
    },
    {
        "rule_id": "swapout_rate_mibs",
        "label": "Swap-out write rate",
        "category": "memory",
        "enabled": True,
        "warn_threshold": 10.0,
        "crit_threshold": 50.0,
        "unit": "MiB/s",
        "action_mode": "notify",
        "cooldown_sec": 300,
        "sustain_sec": 10,
    },
    {
        "rule_id": "proc_footprint_gib",
        "label": "Single process memory footprint",
        "category": "process",
        "enabled": True,
        "warn_threshold": 8.0,
        "crit_threshold": 24.0,
        "unit": "GiB",
        "action_mode": "notify",
        "cooldown_sec": 300,
        "sustain_sec": 30,
    },
    {
        "rule_id": "proc_write_rate_mibs",
        "label": "Single process write rate",
        "category": "process",
        "enabled": True,
        "warn_threshold": 25.0,
        "crit_threshold": 100.0,
        "unit": "MiB/s",
        "action_mode": "notify",
        "cooldown_sec": 300,
        "sustain_sec": 10,
    },
    {
        "rule_id": "cpu_total_pct",
        "label": "Total CPU utilization",
        "category": "cpu",
        "enabled": True,
        "warn_threshold": 75.0,
        "crit_threshold": 90.0,
        "unit": "%",
        "action_mode": "notify",
        "cooldown_sec": 300,
        "sustain_sec": 30,
    },
    {
        "rule_id": "task_log_size_mib",
        "label": "Background task log size",
        "category": "antigravity",
        "enabled": True,
        "warn_threshold": 5.0,
        "crit_threshold": 50.0,
        "unit": "MiB",
        "action_mode": "notify",
        "cooldown_sec": 1800,
        "sustain_sec": 0,
    },
    {
        "rule_id": "wal_ratio",
        "label": "SQLite WAL-to-DB ratio",
        "category": "antigravity",
        "enabled": True,
        "warn_threshold": 10.0,
        "crit_threshold": 100.0,
        "unit": "x",
        "action_mode": "notify",
        "cooldown_sec": 600,
        "sustain_sec": 0,
    },
    {
        "rule_id": "fd_used_pct",
        "label": "System open file descriptors",
        "category": "system",
        "enabled": True,
        "warn_threshold": 75.0,
        "crit_threshold": 90.0,
        "unit": "%",
        "action_mode": "notify",
        "cooldown_sec": 600,
        "sustain_sec": 10,
    },
)

_SECRET_KEY_RE = re.compile(
    r"(?:token|secret|password|passwd|api[_-]?key|auth(?!or\b)|cookie|bearer|credential|private[_-]?key)",
    re.IGNORECASE,
)
_BOOL_FLAG_RE = re.compile(
    r"^--?(?:no-|enable-|disable-|require-|copy-|use-)[a-z0-9_-]+$",
    re.IGNORECASE,
)
_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_DEVICE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_CMDLINE_TOKEN_RE = re.compile(
    r"""(?:[^\s"']+|"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$))+"""
)
_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s@\"'?#]+)@")
_URL_QUERY_PARAM_RE = re.compile(r"([?&])([^=&#\s\"']+)=([^&#\s\"']*)")
_DATA_DIR = Path(__file__).resolve().parent / "data"


class ConfigError(ValueError):
    """Raised when startup or runtime configuration violates safety rules."""


def now_ms() -> int:
    """Return current UTC epoch time in integer milliseconds."""
    return int(time.time() * 1000)


def utc_day_str(ts_ms: int) -> str:
    """Format an epoch-millisecond timestamp as UTC YYYY-MM-DD."""
    return datetime.fromtimestamp(ts_ms / 1000.0, tz=UTC).strftime("%Y-%m-%d")


def canonical_json(obj: Any) -> str:
    """Serialize an object as compact sorted-key canonical JSON without NaN/Infinity."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def safe_getuser() -> str:
    """Return the current username, falling back to numeric EUID when unavailable."""
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return str(os.geteuid())


def smartctl_ok_returncode(rc: int) -> bool:
    """Return True when smartctl CLI/open error bits (0 and 1) are clear."""
    return (rc & 0x03) == 0


def sanitize_single_line(text: str) -> str:
    """Replace CR and LF characters with spaces for single-line ledger fields."""
    return text.replace("\r", " ").replace("\n", " ")


def default_data_dir(
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
) -> Path:
    """Return the default per-user state directory for database and quarantine files."""
    active_env = os.environ if env is None else env
    xdg = active_env.get("XDG_DATA_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "agy-guard"
    base_home = Path.home() if home is None else home
    plat = sys.platform if platform_name is None else platform_name
    if plat == "darwin":
        return base_home / "Library" / "Application Support" / "agy-guard"
    return base_home / ".local" / "share" / "agy-guard"


def default_db_path() -> str:
    """Return the default SQLite database file path."""
    return str(default_data_dir() / "agy-guard.db")


def default_quarantine_dir() -> str:
    """Return the default quarantine archive directory path."""
    return str(default_data_dir() / "quarantine")


def default_gemini_roots(home: Path | None = None) -> list[str]:
    """Return default Antigravity / Gemini profile root directories."""
    base_home = Path.home() if home is None else home
    return [str(base_home / ".gemini")]


def default_workspace_roots(home: Path | None = None) -> list[str]:
    """Return default allowed workspace audit root directories."""
    base_home = Path.home() if home is None else home
    return [str(base_home)]


def default_web_dir() -> Path:
    """Return the bundled static frontend directory."""
    return Path(__file__).resolve().parent / "static"


def load_advisories() -> dict[str, Any]:
    """Load the bundled advisories and nominal TBW presets JSON."""
    raw_text = (_DATA_DIR / "advisories.json").read_text(encoding="utf-8")
    parsed: dict[str, Any] = json.loads(raw_text)
    return parsed


def load_schema_sql() -> str:
    """Load the bundled canonical SQLite schema SQL."""
    return (_DATA_DIR / "schema.sql").read_text(encoding="utf-8")


def default_settings(
    *,
    gemini_roots: Sequence[str] | None = None,
    workspace_roots: Sequence[str] | None = None,
    quarantine_dir: str | None = None,
    sample_interval_sec: int = DEFAULT_SAMPLE_INTERVAL_SEC,
    flush_interval_sec: int = DEFAULT_FLUSH_INTERVAL_SEC,
    rated_tbw: int = DEFAULT_RATED_TBW,
    quota_cache_path: str | None = None,
) -> dict[str, Any]:
    """Build the default runtime settings dictionary matching the wire contract."""
    return {
        "rated_tbw": int(rated_tbw),
        "sample_interval_sec": int(sample_interval_sec),
        "flush_interval_sec": int(flush_interval_sec),
        "daily_write_budget_bytes": DEFAULT_DAILY_WRITE_BUDGET_BYTES,
        "guard_mode": "observe",
        "meeting_guard": False,
        "gemini_roots": list(gemini_roots) if gemini_roots is not None else default_gemini_roots(),
        "workspace_roots": (
            list(workspace_roots) if workspace_roots is not None else default_workspace_roots()
        ),
        "quota_cache_path": quota_cache_path,
        "protected_names": [],
        "retention_1m_days": DEFAULT_RETENTION_1M_DAYS,
        "retention_1h_days": DEFAULT_RETENTION_1H_DAYS,
        "retention_1d_days": DEFAULT_RETENTION_1D_DAYS,
        "quarantine_dir": quarantine_dir or default_quarantine_dir(),
    }


def _require_int(raw: Any, field_name: str, min_val: int, max_val: int) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"{field_name} must be an integer.")
    if raw < min_val or raw > max_val:
        raise ValueError(f"{field_name} must be between {min_val} and {max_val}.")
    return raw


def _require_str_list(raw: Any, field_name: str, *, max_items: int = 32, allow_empty: bool = False) -> list[str]:
    if not isinstance(raw, list):
        raise ValueError(f"{field_name} must be a list of strings.")
    if not allow_empty and not raw:
        raise ValueError(f"{field_name} must not be empty.")
    if len(raw) > max_items:
        raise ValueError(f"{field_name} may contain at most {max_items} entries.")
    cleaned: list[str] = []
    for entry in raw:
        if not isinstance(entry, str) or not entry.strip() or "\x00" in entry or len(entry) > 4096:
            raise ValueError(f"{field_name} contains an invalid entry.")
        cleaned.append(entry.strip())
    return cleaned


def validate_settings_patch(patch: Mapping[str, Any], home_dir: str | None = None) -> dict[str, Any]:
    """Validate and normalize a partial settings update dictionary."""
    allowed_keys = {
        "rated_tbw",
        "sample_interval_sec",
        "flush_interval_sec",
        "daily_write_budget_bytes",
        "guard_mode",
        "meeting_guard",
        "gemini_roots",
        "workspace_roots",
        "quota_cache_path",
        "protected_names",
        "retention_1m_days",
        "retention_1h_days",
        "retention_1d_days",
    }
    unknown = sorted(set(patch.keys()) - allowed_keys)
    if unknown:
        raise ValueError(f"Unsupported settings field: {unknown[0]}.")

    validated: dict[str, Any] = {}
    int_bounds = {
        "rated_tbw": (10, 100_000),
        "sample_interval_sec": (1, 60),
        "flush_interval_sec": (10, 86_400),
        "daily_write_budget_bytes": (65_536, 10 * GIB),
        "retention_1m_days": (1, 90),
        "retention_1h_days": (1, 3650),
        "retention_1d_days": (1, 7300),
    }
    for key, (low, high) in int_bounds.items():
        if key in patch:
            validated[key] = _require_int(patch[key], key, low, high)

    if "guard_mode" in patch:
        mode = patch["guard_mode"]
        if not isinstance(mode, str) or mode not in ALLOWED_GUARD_MODES:
            raise ValueError("guard_mode must be observe, dry_run, or protect.")
        validated["guard_mode"] = mode

    if "meeting_guard" in patch:
        mg = patch["meeting_guard"]
        if not isinstance(mg, bool):
            raise ValueError("meeting_guard must be a boolean.")
        validated["meeting_guard"] = mg

    if "gemini_roots" in patch:
        roots = _require_str_list(patch["gemini_roots"], "gemini_roots")
        resolved_roots: list[str] = []
        for root in roots:
            expanded = os.path.realpath(os.path.expanduser(root))
            if expanded == os.sep:
                raise ValueError("gemini_roots must not include the filesystem root.")
            if is_sensitive_path(expanded, home_dir=home_dir):
                raise ValueError("gemini_roots must not include sensitive credential directories.")
            resolved_roots.append(expanded)
        validated["gemini_roots"] = resolved_roots

    if "workspace_roots" in patch:
        roots = _require_str_list(patch["workspace_roots"], "workspace_roots")
        resolved_ws: list[str] = []
        for root in roots:
            expanded = os.path.realpath(os.path.expanduser(root))
            if expanded == os.sep:
                raise ValueError("workspace_roots must not include the filesystem root.")
            if is_sensitive_path(expanded, home_dir=home_dir):
                raise ValueError("workspace_roots must not include sensitive credential directories.")
            resolved_ws.append(expanded)
        validated["workspace_roots"] = resolved_ws

    if "quota_cache_path" in patch:
        qpath = patch["quota_cache_path"]
        if qpath is None or qpath == "":
            validated["quota_cache_path"] = None
        elif isinstance(qpath, str) and "\x00" not in qpath and len(qpath) <= 4096:
            resolved_q = os.path.realpath(os.path.expanduser(qpath.strip()))
            if is_sensitive_path(resolved_q, home_dir=home_dir):
                raise ValueError("quota_cache_path must not point to a sensitive directory.")
            validated["quota_cache_path"] = resolved_q
        else:
            raise ValueError("quota_cache_path must be a string path or null.")

    if "protected_names" in patch:
        names = _require_str_list(
            patch["protected_names"], "protected_names", max_items=64, allow_empty=True
        )
        validated["protected_names"] = sorted({n.lower() for n in names if len(n) <= 128})

    return validated


def resolved_sensitive_paths(home_dir: str | None = None) -> tuple[str, ...]:
    """Return deduplicated realpaths for sensitive system and per-user directories."""
    base_home = os.path.realpath(home_dir if home_dir is not None else os.path.expanduser("~"))
    seen: dict[str, None] = {}
    for abs_dir in SENSITIVE_ABS_DIRS:
        seen[os.path.realpath(abs_dir)] = None
    for rel in SENSITIVE_REL_DIRS:
        seen[os.path.realpath(os.path.join(base_home, rel))] = None
    return tuple(seen)


def is_sensitive_path(
    candidate: str,
    home_dir: str | None = None,
    *,
    sensitive_paths: Sequence[str] | None = None,
) -> bool:
    """Return True if candidate resolves to or inside a sensitive credential or system path."""
    targets = resolved_sensitive_paths(home_dir) if sensitive_paths is None else sensitive_paths
    resolved = os.path.realpath(candidate)
    for target in targets:
        prefix = target.rstrip(os.sep) + os.sep
        if resolved == target or resolved.startswith(prefix):
            return True
    return False


def resolve_within_roots(
    candidate: str,
    roots: Sequence[str],
    *,
    allow_root: bool = False,
) -> str | None:
    """Resolve candidate with realpath and verify strict trailing-separator containment."""
    if not isinstance(candidate, str) or not candidate.strip() or "\x00" in candidate:
        return None
    resolved = os.path.realpath(os.path.expanduser(candidate.strip()))
    for root in roots:
        if not root or "\x00" in root:
            continue
        root_real = os.path.realpath(os.path.expanduser(root))
        if resolved == root_real:
            if allow_root:
                return resolved
            continue
        prefix = root_real.rstrip(os.sep) + os.sep
        if resolved.startswith(prefix):
            return resolved
    return None


def is_safe_device_name(name: str) -> bool:
    """Validate a block device basename before passing to an allow-listed CLI."""
    return bool(_SAFE_DEVICE_RE.match(name))


def run_allowed_command(
    argv: Sequence[str],
    *,
    timeout_sec: float = 5.0,
    ok_returncode: Callable[[int], bool] | None = None,
) -> str | None:
    """Execute a strictly allow-listed binary without a shell and return stdout."""
    if not argv or argv[0] not in ALLOWED_BINARIES:
        raise ValueError("Command binary is not in the allow-list.")
    for part in argv:
        if not isinstance(part, str) or "\x00" in part:
            raise ValueError("Command arguments must be NUL-free strings.")
    try:
        proc = subprocess.run(
            list(argv),
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_sec,
            check=False,
            env=CLI_SAFE_ENV,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    is_ok = proc.returncode == 0 if ok_returncode is None else bool(ok_returncode(proc.returncode))
    if not is_ok:
        return None
    return proc.stdout


def is_loopback_host(host: str) -> bool:
    """Return True if host refers strictly to a loopback interface."""
    stripped = host.strip().lower()
    if stripped.startswith("[") and stripped.endswith("]"):
        stripped = stripped[1:-1]
    if stripped == "localhost":
        return True
    try:
        return ipaddress.ip_address(stripped).is_loopback
    except ValueError:
        return False


def validate_bind_config(
    host: str,
    *,
    allow_remote: bool = False,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    allow_insecure_remote: bool = False,
) -> None:
    """Enforce loopback-by-default and TLS-for-remote bind rules."""
    has_cert = bool(tls_cert)
    has_key = bool(tls_key)
    if has_cert != has_key:
        raise ConfigError("Both --tls-cert and --tls-key must be provided together.")
    if is_loopback_host(host):
        return
    if not allow_remote:
        raise ConfigError(
            f"Refusing to bind non-loopback host '{host}' without --allow-remote."
        )
    if not (has_cert and has_key) and not allow_insecure_remote:
        raise ConfigError(
            "Non-loopback bind requires --tls-cert and --tls-key (or --allow-insecure-remote)."
        )


def _read_token_file(path_str: str, label: str) -> tuple[str, list[str]]:
    warnings: list[str] = []
    token_path = Path(path_str).expanduser()
    try:
        st = token_path.stat()
    except OSError as exc:
        raise ConfigError(f"Cannot read {label} file: {token_path}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"{label} path must be a regular file: {token_path}")
    if st.st_mode & 0o077:
        warnings.append(
            f"Warning: {label} file {token_path} is readable by group or others; chmod 600 recommended."
        )
    try:
        content = token_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigError(f"Cannot read {label} file: {token_path}") from exc
    if not content:
        raise ConfigError(f"{label} file is empty: {token_path}")
    return content, warnings


def resolve_admin_token(
    *,
    token_file: str | None = None,
    require_token: bool = False,
    env: Mapping[str, str] | None = None,
) -> tuple[str, str, list[str]]:
    """Resolve the admin token from env, file, or an ephemeral CSPRNG secret.

    TODO(security): Add KMS-backed secret loading, OIDC/OAuth 2.0, and MFA for
    shared or remote deployments instead of static bearer tokens.
    """
    active_env = os.environ if env is None else env
    env_token = active_env.get("AGY_GUARD_TOKEN", "").strip()
    if env_token:
        return env_token, "env", []
    if token_file:
        file_token, warnings = _read_token_file(token_file, "admin token")
        return file_token, "file", warnings
    is_prod = active_env.get("AGY_GUARD_ENV", "").strip().lower() == "production"
    if require_token or is_prod:
        raise ConfigError(
            "Admin token is required. Set AGY_GUARD_TOKEN or pass --token-file."
        )
    ephemeral = secrets.token_urlsafe(32)
    return (
        ephemeral,
        "ephemeral",
        [
            "Warning: generated an ephemeral admin token. It is instance-isolated and "
            "will not survive restarts or work across multiple server instances."
        ],
    )


def resolve_viewer_token(
    *,
    viewer_token_file: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[str | None, list[str]]:
    """Resolve the optional read-only viewer token from env or file."""
    active_env = os.environ if env is None else env
    env_token = active_env.get("AGY_GUARD_VIEWER_TOKEN", "").strip()
    if env_token:
        return env_token, []
    if viewer_token_file:
        file_token, warnings = _read_token_file(viewer_token_file, "viewer token")
        return file_token, warnings
    return None, []


def mask_serial(raw_serial: str | None) -> str:
    """Mask an NVMe serial number, keeping only the final four characters."""
    if not raw_serial:
        return "****"
    cleaned = raw_serial.strip()
    if len(cleaned) <= 4:
        return "****"
    return f"****{cleaned[-4:]}"


def _redact_query_match(match: re.Match[str]) -> str:
    sep, param = match.group(1), match.group(2)
    if _SECRET_KEY_RE.search(param):
        return f"{sep}{param}=[REDACTED]"
    return match.group(0)


def _redact_url_secrets(token: str) -> str:
    redacted = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", token)
    if "?" in redacted or "&" in redacted:
        redacted = _URL_QUERY_PARAM_RE.sub(_redact_query_match, redacted)
    return redacted


def redact_cmdline(cmdline: str) -> str:
    """Redact secret-bearing flags, env assignments, URLs, and bearer tokens in a command line."""
    if not cmdline:
        return ""
    tokens = _CMDLINE_TOKEN_RE.findall(cmdline)
    out: list[str] = []
    idx = 0
    total_tokens = len(tokens)
    while idx < total_tokens:
        tok = tokens[idx]
        if "=" in tok:
            key, _, _val = tok.partition("=")
            key_clean = key.lstrip("-")
            is_flag = tok.startswith("-")
            is_env = bool(_ENV_KEY_RE.match(key))
            if (is_flag or is_env) and _SECRET_KEY_RE.search(key_clean):
                out.append(f"{key}=[REDACTED]")
                idx += 1
                continue
        elif tok.startswith("-") and _SECRET_KEY_RE.search(tok.lstrip("-")):
            out.append(tok)
            if (
                idx + 1 < total_tokens
                and not _BOOL_FLAG_RE.match(tok)
                and not tokens[idx + 1].startswith("--")
            ):
                out.append("[REDACTED]")
                idx += 2
                continue
            idx += 1
            continue
        if tok.lower() == "bearer" and idx + 1 < total_tokens:
            out.append(tok)
            out.append("[REDACTED]")
            idx += 2
            continue
        out.append(_redact_url_secrets(tok))
        idx += 1
    return " ".join(out)


def parse_semver(version_str: str | None) -> tuple[int, int, int, int, str] | None:
    """Parse a SemVer string into a comparable tuple (prereleases sort below final)."""
    if not version_str:
        return None
    match = _SEMVER_RE.match(version_str.strip())
    if not match:
        return None
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    prerelease = match.group(4) or ""
    is_final = 0 if prerelease else 1
    return (major, minor, patch, is_final, prerelease)


def compare_semver(left: str | None, right: str | None) -> int | None:
    """Compare two SemVer strings, returning -1, 0, 1, or None if unparseable."""
    parsed_left = parse_semver(left)
    parsed_right = parse_semver(right)
    if parsed_left is None or parsed_right is None:
        return None
    if parsed_left < parsed_right:
        return -1
    if parsed_left > parsed_right:
        return 1
    return 0


__all__ = [
    "ALLOWED_ACTION_MODES",
    "ALLOWED_ALERT_STATES",
    "ALLOWED_BINARIES",
    "ALLOWED_EXPORT_FORMATS",
    "ALLOWED_GUARD_MODES",
    "ALLOWED_HISTORY_RANGES",
    "ALLOWED_PROCESS_ACTIONS",
    "ALLOWED_REMEDIATE_KINDS",
    "ALLOWED_STORAGE_ACTIONS",
    "ALLOWED_WORKSPACE_TARGETS",
    "CLI_SAFE_ENV",
    "CYCLE_COOLDOWN_SEC",
    "DB_SCHEMA_VERSION",
    "DEFAULT_API_BURST",
    "DEFAULT_API_RATE_PER_MIN",
    "DEFAULT_DAILY_WRITE_BUDGET_BYTES",
    "DEFAULT_FLUSH_INTERVAL_SEC",
    "DEFAULT_GLOBAL_BURST",
    "DEFAULT_GLOBAL_RATE_PER_MIN",
    "DEFAULT_HOST",
    "DEFAULT_LOGIN_BURST",
    "DEFAULT_LOGIN_RATE_PER_MIN",
    "DEFAULT_POLICIES",
    "DEFAULT_PORT",
    "DEFAULT_RATED_TBW",
    "DEFAULT_RETENTION_1D_DAYS",
    "DEFAULT_RETENTION_1H_DAYS",
    "DEFAULT_RETENTION_1M_DAYS",
    "DEFAULT_RING_CAPACITY",
    "DEFAULT_SAMPLE_INTERVAL_SEC",
    "DEFAULT_SESSION_IDLE_SEC",
    "DEFAULT_SESSION_TTL_SEC",
    "EDITION",
    "GENESIS_HASH",
    "GIB",
    "HOT_LOG_WINDOW_SEC",
    "KIB",
    "LOWER_IS_WORSE_RULES",
    "MAX_BODY_BYTES",
    "MAX_QUARANTINE_FILE_BYTES",
    "MEETING_GUARD_RULES",
    "MIB",
    "NVME_CLI_CANDIDATES",
    "PROTECTED_PROCESS_NAMES",
    "SCHEMA_VERSION",
    "SENSITIVE_ABS_DIRS",
    "SENSITIVE_REL_DIRS",
    "SMARTCTL_CANDIDATES",
    "VERSION",
    "ConfigError",
    "canonical_json",
    "compare_semver",
    "default_data_dir",
    "default_db_path",
    "default_gemini_roots",
    "default_quarantine_dir",
    "default_settings",
    "default_web_dir",
    "default_workspace_roots",
    "is_loopback_host",
    "is_safe_device_name",
    "is_sensitive_path",
    "load_advisories",
    "load_schema_sql",
    "mask_serial",
    "now_ms",
    "parse_semver",
    "redact_cmdline",
    "resolve_admin_token",
    "resolve_viewer_token",
    "resolve_within_roots",
    "resolved_sensitive_paths",
    "run_allowed_command",
    "safe_getuser",
    "sanitize_single_line",
    "smartctl_ok_returncode",
    "utc_day_str",
    "validate_bind_config",
    "validate_settings_patch",
]
