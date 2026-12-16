"""Redacted diagnostic export builder (JSON, CSV, Markdown) and environment doctor checks.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from .config import ALLOWED_EXPORT_FORMATS, EDITION, GIB, MIB, SCHEMA_VERSION, VERSION, now_ms


def _redact_string(text: str, *, home_dir: str, hostname: str, username: str) -> str:
    out = text
    if home_dir:
        candidates = {
            p.rstrip(os.sep)
            for p in (home_dir, os.path.realpath(home_dir))
            if p and p.rstrip(os.sep)
        }
        boundary = rf"(?=$|{re.escape(os.sep)}|[\s\"'`,;:)\]])"
        for home_clean in sorted(candidates, key=len, reverse=True):
            out = re.sub(rf"{re.escape(home_clean)}{boundary}", "~", out)
    if hostname and len(hostname) >= 2:
        out = re.sub(re.escape(hostname), "host-redacted", out, flags=re.IGNORECASE)
    if username and len(username) >= 2:
        out = re.sub(rf"(?<![A-Za-z0-9]){re.escape(username)}(?![A-Za-z0-9])", "user-redacted", out)
    return out


def redact_bundle(
    obj: Any,
    *,
    home_dir: str,
    hostname: str,
    username: str,
) -> Any:
    """Recursively redact home directory, hostname, and username from an export object."""
    if isinstance(obj, str):
        return _redact_string(obj, home_dir=home_dir, hostname=hostname, username=username)
    if isinstance(obj, list):
        return [redact_bundle(v, home_dir=home_dir, hostname=hostname, username=username) for v in obj]
    if isinstance(obj, dict):
        return {
            k: (
                "host-redacted"
                if k == "hostname" and isinstance(v, str)
                else (
                    "user-redacted"
                    if k in {"username", "user"} and isinstance(v, str) and v == username
                    else redact_bundle(v, home_dir=home_dir, hostname=hostname, username=username)
                )
            )
            for k, v in obj.items()
        }
    return obj


def _csv_safe(cell: Any) -> str:
    """Neutralize spreadsheet formula injection in CSV string cells."""
    text = "" if cell is None else str(cell)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        try:
            float(text)
        except ValueError:
            return "'" + text
    return text


def _build_csv(bundle: Mapping[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["section", "metric", "reading", "unit"])
    snap = bundle["snapshot"]
    smart = snap["ssd"]["smart"]
    io_s = snap["ssd"]["io"]
    mem = snap["memory"]
    agy = snap["agy_summary"]
    items = [
        ("meta", "version", VERSION, ""),
        ("meta", "edition", EDITION, ""),
        ("meta", "exported_utc", bundle["exported_utc"], ""),
        ("host", "hostname", snap["host"]["hostname"], ""),
        ("host", "os_name", snap["host"]["os_name"], ""),
        ("host", "os_version", snap["host"]["os_version"], ""),
        ("health", "score", snap["health"]["score"], "0-100"),
        ("health", "grade", snap["health"]["grade"], ""),
        ("cpu", "total_pct", snap["cpu"]["total_pct"], "%"),
        ("memory", "used_bytes", mem["used_bytes"], "bytes"),
        ("memory", "total_bytes", mem["total_bytes"], "bytes"),
        ("memory", "swap_used_bytes", mem["swap_used_bytes"], "bytes"),
        ("ssd", "model_name", snap["ssd"]["model_name"], ""),
        ("ssd", "serial_masked", snap["ssd"]["serial_masked"], ""),
        ("ssd", "percentage_used", smart.get("percentage_used"), "%"),
        ("ssd", "bytes_written_total", smart.get("bytes_written_total"), "bytes"),
        ("ssd", "temperature_c", smart.get("temperature_c"), "C"),
        ("ssd", "media_errors", smart.get("media_errors"), "errors"),
        ("ssd", "write_bps", io_s["write_bps"], "bytes/s"),
        ("antigravity", "task_log_count", agy["task_log_count"], "files"),
        ("antigravity", "task_log_bytes", agy["task_log_bytes"], "bytes"),
        ("antigravity", "sqlite_db_count", agy["sqlite_db_count"], "files"),
        ("antigravity", "sqlite_32k_count", agy["sqlite_32k_count"], "files"),
        ("antigravity", "vulnerable_live_daemon_count", agy["vulnerable_live_daemon_count"], "daemons"),
        ("audit", "chain_valid", bundle["audit_verify"]["valid"], ""),
        ("audit", "checked_entries", bundle["audit_verify"]["checked_entries"], "entries"),
    ]
    for sec, metric, reading, unit in items:
        writer.writerow([_csv_safe(sec), _csv_safe(metric), _csv_safe(reading), _csv_safe(unit)])
    for proc in snap.get("top_writers", [])[:15]:
        writer.writerow(
            [
                "top_writer",
                _csv_safe(f"{proc['name']} (pid {proc['pid']})"),
                _csv_safe(proc["phys_written_bytes"]),
                "bytes",
            ]
        )
    return buf.getvalue()


def _fmt_opt(val: Any, suffix: str = "") -> str:
    if val is None:
        return "Unavailable"
    return f"{val}{suffix}"


def _md_cell(val: Any) -> str:
    return str(val).replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("|", r"\|")


def _build_markdown(bundle: Mapping[str, Any]) -> str:
    snap = bundle["snapshot"]
    host = snap["host"]
    health = snap["health"]
    ssd = snap["ssd"]
    smart = ssd["smart"]
    mem = snap["memory"]
    agy = snap["agy_summary"]
    av = bundle["audit_verify"]
    lines = [
        "# Antigravity Guard Diagnostic Report",
        "",
        "Author: Professor Ash (ash@keyexchange.org)  ",
        f"Version: {VERSION} ({EDITION})  ",
        f"Exported: {bundle['exported_utc']}  ",
        f"Redacted: {'yes' if bundle['redacted'] else 'no'}",
        "",
        "## Health Summary",
        "",
        f"- Score: {health['score']}/100 ({health['grade']})",
        f"- Host: {host['hostname']} ({host['os_name']} {host['os_version']}, {host['arch']})",
        f"- CPU: {snap['cpu']['total_pct']}% across {snap['cpu']['logical_cores']} logical cores",
        f"- Memory: {mem['used_bytes'] / GIB:.2f} / {mem['total_bytes'] / GIB:.2f} GiB ({mem['pressure_label']} pressure)",
        f"- Swap used: {mem['swap_used_bytes'] / GIB:.2f} GiB",
        "",
    ]
    if health["factors"]:
        lines.extend(["### Active Health Factors", "", "| Factor | Severity | Penalty | Detail |", "| :--- | :--- | ---: | :--- |"])
        for fac in health["factors"]:
            lines.append(
                f"| {_md_cell(fac['label'])} | {_md_cell(fac['severity'])} "
                f"| -{fac['penalty']} | {_md_cell(fac['detail'])} |"
            )
        lines.append("")

    lines.extend(
        [
            "## SSD and NVMe SMART",
            "",
            f"- Device: {ssd['device_id']} ({ssd['model_name'] or 'Unknown'}, serial {ssd['serial_masked']})",
            f"- SMART available: {'yes' if ssd['available'] else 'no'} ({ssd['source_kind']})",
            f"- Wear used: {_fmt_opt(smart.get('percentage_used'), '%')}",
            f"- Temperature: {_fmt_opt(smart.get('temperature_c'), ' C')}",
            f"- Total written: {_fmt_opt(ssd['endurance'].get('tbw_written'), ' TB')}",
            f"- Media errors: {_fmt_opt(smart.get('media_errors'))}",
            "",
            "## Antigravity Scan Summary",
            "",
            f"- Live daemons: {agy['live_daemon_count']} (vulnerable: {agy['vulnerable_live_daemon_count']}, stale: {agy['stale_daemon_count']})",
            f"- Task logs: {agy['task_log_count']} ({agy['task_log_bytes'] / MIB:.2f} MiB, oversized: {agy['oversized_log_count']})",
            f"- SQLite databases: {agy['sqlite_db_count']} ({agy['sqlite_total_bytes'] / MIB:.2f} MiB, 32 KiB pages: {agy['sqlite_32k_count']})",
            f"- Duplicate conversation estimate: {agy['duplicate_bytes_est'] / MIB:.2f} MiB",
            "",
            "## Audit Chain",
            "",
            f"- Valid: {'yes' if av['valid'] else 'no'} ({av['checked_entries']} entries checked)",
            f"- Head SHA-256: `{av['head_hash']}`",
            "",
        ]
    )
    return "\n".join(lines)


def build_export(
    fmt: str,
    *,
    snapshot: Mapping[str, Any],
    agy_report: Mapping[str, Any],
    alerts: Mapping[str, Any],
    audit_verify: Mapping[str, Any],
    storage_stats: Mapping[str, Any],
    redact: bool = True,
    home_dir: str | None = None,
    ts_ms: int | None = None,
) -> tuple[bytes, str, str, str]:
    """Build a downloadable diagnostic bundle and return ``(bytes, mime, filename, sha256)``."""
    fmt_low = fmt.strip().lower()
    if fmt_low not in ALLOWED_EXPORT_FORMATS:
        raise ValueError("format must be json, csv, or markdown.")
    cur_ms = now_ms() if ts_ms is None else ts_ms
    stamp = datetime.fromtimestamp(cur_ms / 1000.0, tz=UTC).strftime("%Y%m%dT%H%M%SZ")
    exported_utc = datetime.fromtimestamp(cur_ms / 1000.0, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    bundle: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "version": VERSION,
        "edition": EDITION,
        "exported_utc": exported_utc,
        "redacted": bool(redact),
        "snapshot": dict(snapshot),
        "antigravity": dict(agy_report),
        "alerts": dict(alerts),
        "audit_verify": dict(audit_verify),
        "storage": dict(storage_stats),
    }
    if redact:
        host = snapshot.get("host", {})
        bundle = redact_bundle(
            bundle,
            home_dir=home_dir if home_dir is not None else os.path.expanduser("~"),
            hostname=str(host.get("hostname") or ""),
            username=str(host.get("username") or ""),
        )

    if fmt_low == "json":
        payload = (json.dumps(bundle, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
        mime = "application/json; charset=utf-8"
        filename = f"agy-guard-report-{stamp}.json"
    elif fmt_low == "csv":
        payload = _build_csv(bundle).encode("utf-8")
        mime = "text/csv; charset=utf-8"
        filename = f"agy-guard-report-{stamp}.csv"
    else:
        payload = _build_markdown(bundle).encode("utf-8")
        mime = "text/markdown; charset=utf-8"
        filename = f"agy-guard-report-{stamp}.md"

    sha_hex = hashlib.sha256(payload).hexdigest()
    return payload, mime, filename, sha_hex


def run_doctor(
    *,
    db_path: str | None,
    gemini_roots: Sequence[str],
    collector: Any,
    scanner: Any,
    store: Any | None = None,
) -> dict[str, Any]:
    """Run read-only environment and readiness checks."""
    checks: list[dict[str, str]] = []

    py_ok = sys.version_info >= (3, 11)
    checks.append(
        {
            "id": "python_version",
            "label": "Python runtime",
            "status": "pass" if py_ok else "fail",
            "detail": f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        }
    )

    sq_ok = sqlite3.sqlite_version_info >= (3, 37, 0)
    checks.append(
        {
            "id": "sqlite_version",
            "label": "SQLite STRICT support",
            "status": "pass" if sq_ok else "fail",
            "detail": f"SQLite {sqlite3.sqlite_version} (requires >= 3.37.0)",
        }
    )

    snap, _procs, _deltas = collector.collect(include_processes=False)
    ssd = snap["ssd"]
    checks.append(
        {
            "id": "nvme_smart",
            "label": "NVMe SMART sensor",
            "status": "pass" if ssd["available"] else "warn",
            "detail": (
                f"Available via {ssd['source_kind']} ({ssd['model_name'] or ssd['device_id']})"
                if ssd["available"]
                else str(ssd["unavailable_reason"] or "Unavailable")
            ),
        }
    )

    primary = next((v for v in snap["volumes"] if v.get("is_primary_data")), None)
    if primary is not None:
        fp = float(primary["free_pct"])
        st = "fail" if fp < 10.0 else ("warn" if fp < 20.0 else "pass")
        checks.append(
            {
                "id": "disk_free",
                "label": "Primary volume free space",
                "status": st,
                "detail": f"{primary['mount_point']} has {fp:.1f}% free.",
            }
        )
    else:
        checks.append(
            {
                "id": "disk_free",
                "label": "Primary volume free space",
                "status": "warn",
                "detail": "No primary data volume detected.",
            }
        )

    existing_roots = [r for r in gemini_roots if os.path.isdir(os.path.expanduser(r))]
    checks.append(
        {
            "id": "gemini_roots",
            "label": "Antigravity data roots",
            "status": "pass" if existing_roots else "warn",
            "detail": f"{len(existing_roots)} of {len(gemini_roots)} configured root(s) exist.",
        }
    )

    report = scanner.scan(gemini_roots)
    vuln_live = sum(1 for d in report["daemons"] if d["status"] == "vulnerable_live")
    checks.append(
        {
            "id": "live_daemons",
            "label": "Live Antigravity daemons",
            "status": "warn" if vuln_live > 0 else "pass",
            "detail": (
                f"{vuln_live} live daemon(s) below 2.40.1."
                if vuln_live > 0
                else "No vulnerable live daemons detected."
            ),
        }
    )

    if store is not None:
        ic = store.integrity_check()
        av = store.verify_audit_chain()
        checks.append(
            {
                "id": "database",
                "label": "SQLite integrity and audit chain",
                "status": "pass" if (ic["ok"] and av["valid"]) else "fail",
                "detail": f"quick_check={'ok' if ic['ok'] else 'failed'}, audit_valid={av['valid']} ({av['checked_entries']} entries).",
            }
        )
    elif db_path:
        parent = os.path.dirname(os.path.realpath(os.path.expanduser(db_path)))
        writable = os.access(parent, os.W_OK) if os.path.isdir(parent) else os.access(os.path.dirname(parent), os.W_OK)
        checks.append(
            {
                "id": "database",
                "label": "Database path",
                "status": "pass" if writable else "warn",
                "detail": f"Not created yet; parent directory {'is' if writable else 'is not'} writable.",
            }
        )

    ok = all(c["status"] != "fail" for c in checks)
    return {"ok": ok, "checked_at_ms": now_ms(), "checks": checks}
