"""Pure deterministic parsers and telemetry math for macOS, Linux, NVMe, and SQLite.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import json
import os
import re
import struct
from collections.abc import Mapping, Sequence
from typing import Any

from .config import GIB, KIB, MIB, PROTECTED_PROCESS_NAMES, mask_serial, redact_cmdline

NVME_WARNING_BITS: tuple[tuple[int, str], ...] = (
    (0, "spare_below_threshold"),
    (1, "temperature_threshold"),
    (2, "reliability_degraded"),
    (3, "read_only"),
    (4, "volatile_backup_failed"),
)

CELL_TYPE_BY_BITS: dict[int, str] = {
    1: "SLC",
    2: "MLC",
    3: "TLC",
    4: "QLC",
}

CATEGORY_LABELS: dict[str, str] = {
    "antigravity": "Antigravity",
    "agent_mcp": "Agents & MCP",
    "vm_container": "VMs & Containers",
    "browser": "Browsers",
    "companion": "Editors & Tools",
    "build_index": "Build & Indexing",
    "system": "System",
    "other": "Other",
}

CATEGORY_ORDER: tuple[str, ...] = tuple(CATEGORY_LABELS.keys())

LINUX_VIRTUAL_FS: frozenset[str] = frozenset(
    {
        "proc",
        "sysfs",
        "devtmpfs",
        "devpts",
        "tmpfs",
        "cgroup",
        "cgroup2",
        "pstore",
        "bpf",
        "tracefs",
        "debugfs",
        "securityfs",
        "hugetlbfs",
        "mqueue",
        "configfs",
        "fusectl",
        "autofs",
        "overlay",
        "squashfs",
        "nsfs",
        "rpc_pipefs",
        "binfmt_misc",
        "efivarfs",
        "ramfs",
    }
)

_WHOLE_DISK_RE = re.compile(r"^(?:nvme\d+n\d+|sd[a-z]+|vd[a-z]+|xvd[a-z]+|mmcblk\d+)$")
_APP_BUNDLE_RE = re.compile(r"/([^/]+)\.app/")
_DF_LINE_RE = re.compile(r"^(.+?)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+(.+)$")
_MOUNT_RE = re.compile(r"^.+?\s+on\s+(.+?)\s+\(([^,)]+)")
_SWAP_VAL_RE = re.compile(r"(total|used|free)\s*=\s*([0-9.]+)([KMGTP]?)", re.IGNORECASE)
_BOOTTIME_RE = re.compile(r"sec\s*=\s*(\d+)\s*,\s*usec\s*=\s*(\d+)")
_PRESSURE_FREE_RE = re.compile(r"System-wide memory free percentage:\s*([0-9.]+)%", re.IGNORECASE)
_VM_PAGE_SIZE_RE = re.compile(r"page size of\s+(\d+)\s+bytes", re.IGNORECASE)
_VM_STAT_LINE_RE = re.compile(r'^"?([^":]+)"?:\s*(\d+)\.?$')
_IOREG_STR_RE = re.compile(r'"([^"]+)"\s*=\s*"([^"]*)"')
_IOREG_INT_RE = re.compile(r'"([^"]+)"\s*=\s*(-?\d+)')
_IOREG_TOP_KV_RE = re.compile(r'^\s*"([^"]+)"\s*=\s*(.+?)\s*$')
_IOREG_STATS_RE = re.compile(r'"Statistics"\s*=\s*\{([^}]*)\}')
_IOREG_CTRL_CHAR_RE = re.compile(r'"Controller Characteristics"\s*=\s*\{([^}]*)\}')
_IOREG_CLUSTER_RE = re.compile(r'"cluster-type"\s*=\s*<"([A-Za-z])">')
_DISK_SIZE_BYTES_RE = re.compile(r"\((\d+)\s+Bytes\)", re.IGNORECASE)
_BLOCK_SIZE_RE = re.compile(r"(\d+)\s+Bytes", re.IGNORECASE)
_TRIM_RE = re.compile(r"TRIM\s+Support:\s*(Yes|No)", re.IGNORECASE)
_PSI_AVG10_RE = re.compile(r"avg10=([0-9.]+)")

_UNIT_MULT: dict[str, int] = {
    "": 1,
    "K": KIB,
    "M": MIB,
    "G": GIB,
    "T": GIB * 1024,
    "P": GIB * 1024 * 1024,
}


def decode_critical_warning(mask: int) -> list[str]:
    """Decode NVMe SMART Log Page 0x02 critical warning bitmask (bits 0..4)."""
    return [label for bit, label in NVME_WARNING_BITS if mask & (1 << bit)]


def empty_smart_dict() -> dict[str, Any]:
    """Return an empty SMART dictionary with nulls for unavailable readings."""
    return {
        "critical_warning": 0,
        "warning_flags": [],
        "temperature_c": None,
        "available_spare_pct": None,
        "spare_threshold_pct": None,
        "percentage_used": None,
        "data_units_read": None,
        "data_units_written": None,
        "bytes_read_total": None,
        "bytes_written_total": None,
        "host_read_cmds": None,
        "host_write_cmds": None,
        "controller_busy_min": None,
        "power_cycles": None,
        "power_on_hours": None,
        "unsafe_shutdowns": None,
        "media_errors": None,
        "error_log_entries": None,
    }


def parse_nvme_smart_log(raw: bytes) -> dict[str, Any]:
    """Parse a 512-byte NVMe SMART / Health Information Log Page (0x02)."""
    if len(raw) < 512:
        raise ValueError("NVMe SMART log page must be at least 512 bytes.")
    crit_warn = raw[0]
    temp_k = struct.unpack_from("<H", raw, 1)[0]
    temp_c = round(temp_k - 273.15, 2) if temp_k > 0 else None

    def _u128(offset: int) -> int:
        return int.from_bytes(raw[offset : offset + 16], "little", signed=False)

    dur = _u128(32)
    duw = _u128(48)
    return {
        "critical_warning": crit_warn,
        "warning_flags": decode_critical_warning(crit_warn),
        "temperature_c": temp_c,
        "available_spare_pct": raw[3],
        "spare_threshold_pct": raw[4],
        "percentage_used": raw[5],
        "data_units_read": dur,
        "data_units_written": duw,
        "bytes_read_total": dur * 512_000,
        "bytes_written_total": duw * 512_000,
        "host_read_cmds": _u128(64),
        "host_write_cmds": _u128(80),
        "controller_busy_min": _u128(96),
        "power_cycles": _u128(112),
        "power_on_hours": _u128(128),
        "unsafe_shutdowns": _u128(144),
        "media_errors": _u128(160),
        "error_log_entries": _u128(176),
    }


def _opt_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val)
    try:
        return int(str(val).strip())
    except ValueError:
        return None


def parse_smartctl_json(text: str) -> dict[str, Any] | None:
    """Parse ``smartctl -j -a`` output into metadata and SMART counters."""
    try:
        doc = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(doc, dict):
        return None
    log = doc.get("nvme_smart_health_information_log")
    if not isinstance(log, dict):
        return None
    crit_warn = _opt_int(log.get("critical_warning")) or 0
    dur = _opt_int(log.get("data_units_read"))
    duw = _opt_int(log.get("data_units_written"))
    temp_raw = log.get("temperature")
    if temp_raw is None and isinstance(doc.get("temperature"), dict):
        temp_raw = doc["temperature"].get("current")
    temp_c = round(float(temp_raw), 2) if isinstance(temp_raw, int | float) and not isinstance(temp_raw, bool) else None
    smart = {
        "critical_warning": crit_warn,
        "warning_flags": decode_critical_warning(crit_warn),
        "temperature_c": temp_c,
        "available_spare_pct": _opt_int(log.get("available_spare")),
        "spare_threshold_pct": _opt_int(log.get("available_spare_threshold")),
        "percentage_used": _opt_int(log.get("percentage_used")),
        "data_units_read": dur,
        "data_units_written": duw,
        "bytes_read_total": dur * 512_000 if dur is not None else None,
        "bytes_written_total": duw * 512_000 if duw is not None else None,
        "host_read_cmds": _opt_int(log.get("host_reads")),
        "host_write_cmds": _opt_int(log.get("host_writes")),
        "controller_busy_min": _opt_int(log.get("controller_busy_time")),
        "power_cycles": _opt_int(log.get("power_cycles")),
        "power_on_hours": _opt_int(log.get("power_on_hours")),
        "unsafe_shutdowns": _opt_int(log.get("unsafe_shutdowns")),
        "media_errors": _opt_int(log.get("media_errors")),
        "error_log_entries": _opt_int(log.get("num_err_log_entries")),
    }
    cap_obj = doc.get("user_capacity")
    cap_bytes = _opt_int(cap_obj.get("bytes")) if isinstance(cap_obj, dict) else None
    status_obj = doc.get("smart_status")
    smart_status = "Unknown"
    if isinstance(status_obj, dict) and isinstance(status_obj.get("passed"), bool):
        smart_status = "Verified" if status_obj["passed"] else "Failing"
    return {
        "model_name": str(doc.get("model_name") or "").strip(),
        "firmware_rev": str(doc.get("firmware_version") or "").strip(),
        "serial_masked": mask_serial(str(doc.get("serial_number") or "")),
        "capacity_bytes": cap_bytes or 0,
        "block_size_bytes": _opt_int(doc.get("logical_block_size")) or 0,
        "smart_status": smart_status,
        "smart": smart,
    }


def parse_nvme_cli_json(text: str) -> dict[str, Any] | None:
    """Parse ``nvme smart-log -o json`` output into a SMART dict."""
    try:
        log = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(log, dict) or "critical_warning" not in log:
        return None
    crit_warn = _opt_int(log.get("critical_warning")) or 0
    temp_k = _opt_int(log.get("temperature"))
    temp_c = round(temp_k - 273.15, 2) if temp_k is not None and temp_k > 0 else None
    dur = _opt_int(log.get("data_units_read"))
    duw = _opt_int(log.get("data_units_written"))
    return {
        "critical_warning": crit_warn,
        "warning_flags": decode_critical_warning(crit_warn),
        "temperature_c": temp_c,
        "available_spare_pct": _opt_int(log.get("avail_spare")),
        "spare_threshold_pct": _opt_int(log.get("spare_thresh")),
        "percentage_used": _opt_int(log.get("percent_used")),
        "data_units_read": dur,
        "data_units_written": duw,
        "bytes_read_total": dur * 512_000 if dur is not None else None,
        "bytes_written_total": duw * 512_000 if duw is not None else None,
        "host_read_cmds": _opt_int(log.get("host_read_commands")),
        "host_write_cmds": _opt_int(log.get("host_write_commands")),
        "controller_busy_min": _opt_int(log.get("controller_busy_time")),
        "power_cycles": _opt_int(log.get("power_cycles")),
        "power_on_hours": _opt_int(log.get("power_on_hours")),
        "unsafe_shutdowns": _opt_int(log.get("unsafe_shutdowns")),
        "media_errors": _opt_int(log.get("media_errors")),
        "error_log_entries": _opt_int(log.get("num_err_log_entries")),
    }


def parse_ioreg_nvme(text: str) -> dict[str, Any]:
    """Parse ``ioreg -c IONVMeController -r -d 2`` output with immediate serial masking."""
    str_map: dict[str, str] = {}
    for line in text.splitlines():
        if '"Controller Characteristics"' in line:
            continue
        for key, val in _IOREG_STR_RE.findall(line):
            str_map.setdefault(key, val.strip())

    ctrl_match = _IOREG_CTRL_CHAR_RE.search(text)
    ctrl_strs: dict[str, str] = {}
    ctrl_ints: dict[str, int] = {}
    if ctrl_match:
        body = ctrl_match.group(1)
        for key, val in _IOREG_STR_RE.findall(body):
            ctrl_strs[key] = val.strip()
        for key, val in _IOREG_INT_RE.findall(body):
            ctrl_ints[key] = int(val)

    bits_per_cell = ctrl_ints.get("default-bits-per-cell")
    cell_type = CELL_TYPE_BY_BITS.get(bits_per_cell) if bits_per_cell is not None else None
    return {
        "model_name": str_map.get("Model Number", ""),
        "firmware_rev": str_map.get("Firmware Revision") or ctrl_strs.get("firmware-version", ""),
        "serial_masked": mask_serial(str_map.get("Serial Number")),
        "capacity_bytes": ctrl_ints.get("capacity", 0),
        "nand_info": {
            "vendor": ctrl_strs.get("vendor-name") or None,
            "cell_type": cell_type,
            "bits_per_cell": bits_per_cell,
            "page_size_bytes": ctrl_ints.get("page-size"),
            "chip_id": ctrl_strs.get("chip-id") or None,
            "encryption": ctrl_strs.get("Encryption Type") or None,
        },
    }


def parse_ioreg_block_stats(text: str) -> dict[str, int]:
    """Parse ``ioreg -c IOBlockStorageDriver -r -d 1`` and pick the primary physical driver."""
    best = {
        "boot_read_bytes": 0,
        "boot_write_bytes": 0,
        "boot_read_ops": 0,
        "boot_write_ops": 0,
        "read_errors": 0,
        "write_errors": 0,
    }
    best_volume = -1
    for match in _IOREG_STATS_RE.finditer(text):
        nums = {k: int(v) for k, v in _IOREG_INT_RE.findall(match.group(1))}
        r_bytes = max(0, nums.get("Bytes (Read)", 0))
        w_bytes = max(0, nums.get("Bytes (Write)", 0))
        combined = r_bytes + w_bytes
        if combined > best_volume:
            best_volume = combined
            best = {
                "boot_read_bytes": r_bytes,
                "boot_write_bytes": w_bytes,
                "boot_read_ops": max(0, nums.get("Operations (Read)", 0)),
                "boot_write_ops": max(0, nums.get("Operations (Write)", 0)),
                "read_errors": max(0, nums.get("Errors (Read)", 0)),
                "write_errors": max(0, nums.get("Errors (Write)", 0)),
            }
    return best


def parse_diskutil_info(text: str) -> dict[str, Any]:
    """Parse ``diskutil info disk0`` key-value lines."""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            key, _, val = line.partition(":")
            fields[key.strip()] = val.strip()
    cap_bytes = 0
    size_match = _DISK_SIZE_BYTES_RE.search(fields.get("Disk Size", ""))
    if size_match:
        cap_bytes = int(size_match.group(1))
    blk_bytes = 0
    blk_match = _BLOCK_SIZE_RE.search(fields.get("Device Block Size", ""))
    if blk_match:
        blk_bytes = int(blk_match.group(1))
    return {
        "device_id": fields.get("Device Identifier", "disk0"),
        "model_name": fields.get("Device / Media Name", ""),
        "smart_status": fields.get("SMART Status", "Unknown"),
        "capacity_bytes": cap_bytes,
        "block_size_bytes": blk_bytes,
    }


def parse_spnvme_trim(text: str) -> bool | None:
    """Extract TRIM support boolean from ``system_profiler SPNVMeDataType``."""
    match = _TRIM_RE.search(text)
    if not match:
        return None
    return match.group(1).lower() == "yes"


def empty_battery_dict() -> dict[str, Any]:
    """Return a default battery payload when no battery is present."""
    return {
        "present": False,
        "charge_pct": None,
        "is_charging": False,
        "external_connected": False,
        "cycle_count": None,
        "health_pct": None,
        "voltage_mv": None,
        "amperage_ma": None,
        "power_watts": None,
        "temperature_c": None,
        "time_remaining_min": None,
    }


def parse_ioreg_battery(text: str) -> dict[str, Any]:
    """Parse ``ioreg -rc AppleSmartBattery -d 1`` including signed 64-bit Amperage."""
    if "AppleSmartBattery" not in text:
        return empty_battery_dict()
    top: dict[str, str] = {}
    batt_data: dict[str, int] = {}
    for line in text.splitlines():
        match = _IOREG_TOP_KV_RE.match(line)
        if not match:
            continue
        key, raw_val = match.group(1), match.group(2)
        if key == "BatteryData":
            batt_data = {k: int(v) for k, v in _IOREG_INT_RE.findall(raw_val)}
        elif not raw_val.startswith("{"):
            top[key] = raw_val.strip('"')

    installed = top.get("BatteryInstalled", "Yes").lower() == "yes"
    if not installed:
        return empty_battery_dict()

    cur_cap = _opt_int(top.get("CurrentCapacity"))
    max_cap = _opt_int(top.get("MaxCapacity"))
    charge_pct: float | None = None
    if cur_cap is not None and max_cap is not None and max_cap > 0:
        charge_pct = round(min(100.0, max(0.0, cur_cap / max_cap * 100.0)), 1)

    design_cap = _opt_int(top.get("DesignCapacity")) or batt_data.get("DesignCapacity")
    nominal_cap = (
        _opt_int(top.get("NominalChargeCapacity"))
        or batt_data.get("NominalChargeCapacity")
        or _opt_int(top.get("AppleRawMaxCapacity"))
        or batt_data.get("AppleRawMaxCapacity")
    )
    health_pct: float | None = None
    if design_cap and nominal_cap and design_cap > 0:
        health_pct = round(min(100.0, nominal_cap / design_cap * 100.0), 1)

    voltage_mv = _opt_int(top.get("Voltage"))
    amperage_ma = _opt_int(top.get("Amperage"))
    if amperage_ma is not None and amperage_ma >= (1 << 63):
        amperage_ma -= 1 << 64
    power_watts: float | None = None
    if voltage_mv is not None and amperage_ma is not None:
        power_watts = round(voltage_mv * amperage_ma / 1_000_000.0, 2)

    raw_temp = _opt_int(top.get("Temperature"))
    if raw_temp is None:
        raw_temp = _opt_int(top.get("VirtualTemperature"))
    temp_c = round(raw_temp / 100.0, 2) if raw_temp is not None and raw_temp > 0 else None

    time_rem = _opt_int(top.get("TimeRemaining"))
    if time_rem is not None and (time_rem < 0 or time_rem >= 65535):
        time_rem = None

    return {
        "present": True,
        "charge_pct": charge_pct,
        "is_charging": top.get("IsCharging", "").lower() == "yes",
        "external_connected": top.get("ExternalConnected", "").lower() == "yes",
        "cycle_count": _opt_int(top.get("CycleCount")),
        "health_pct": health_pct,
        "voltage_mv": voltage_mv,
        "amperage_ma": amperage_ma,
        "power_watts": power_watts,
        "temperature_c": temp_c,
        "time_remaining_min": time_rem,
    }


def parse_ioreg_cpu_clusters(text: str) -> list[str]:
    """Extract ordered CPU cluster types (E/P) from ``ioreg -p IODeviceTree -n cpus``."""
    return [m.group(1).upper() for m in _IOREG_CLUSTER_RE.finditer(text)]


def parse_sysctl_output(text: str) -> dict[str, str]:
    """Parse ``sysctl`` output into a key-to-string dictionary."""
    result: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            key, _, val = line.partition(":")
            result[key.strip()] = val.strip()
    return result


def parse_boottime(raw: str) -> int | None:
    """Parse macOS ``kern.boottime`` string into epoch milliseconds."""
    match = _BOOTTIME_RE.search(raw)
    if not match:
        return None
    sec = int(match.group(1))
    usec = int(match.group(2))
    return sec * 1000 + usec // 1000


def parse_swapusage(raw: str) -> dict[str, Any]:
    """Parse macOS ``vm.swapusage`` output into byte counts and encryption flag."""
    parsed: dict[str, int] = {"total_bytes": 0, "used_bytes": 0, "free_bytes": 0}
    for match in _SWAP_VAL_RE.finditer(raw):
        label = f"{match.group(1).lower()}_bytes"
        num = float(match.group(2))
        unit = match.group(3).upper()
        parsed[label] = int(round(num * _UNIT_MULT[unit]))
    encrypted: bool | None = None
    if raw.strip():
        encrypted = "encrypted" in raw.lower()
    return {
        "total_bytes": parsed["total_bytes"],
        "used_bytes": parsed["used_bytes"],
        "free_bytes": parsed["free_bytes"],
        "encrypted": encrypted,
    }


def parse_vm_stat(text: str) -> dict[str, int]:
    """Parse macOS ``vm_stat`` output into page size and raw page counters."""
    page_size = 16384
    size_match = _VM_PAGE_SIZE_RE.search(text)
    if size_match:
        page_size = int(size_match.group(1))
    counters: dict[str, int] = {"page_size_bytes": page_size}
    for line in text.splitlines():
        match = _VM_STAT_LINE_RE.match(line.strip())
        if match:
            counters[match.group(1).strip().lower()] = int(match.group(2))
    return counters


def parse_memory_pressure(text: str) -> float | None:
    """Parse ``memory_pressure -Q`` system-wide free percentage."""
    match = _PRESSURE_FREE_RE.search(text)
    if not match:
        return None
    return round(float(match.group(1)), 1)


def pressure_label_for_level(level: int) -> str:
    """Map numeric memory pressure level (1/2/4) to a contract label."""
    if level >= 4:
        return "critical"
    if level == 2:
        return "warning"
    if level == 1:
        return "normal"
    return "unknown"


def build_macos_memory(
    vm: Mapping[str, int],
    memsize_bytes: int,
    swap: Mapping[str, Any],
    pressure_level: int,
    pressure_free_pct: float | None,
    swapfiles: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assemble the contract ``memory`` dict from parsed macOS VM counters."""
    psize = max(1, int(vm.get("page_size_bytes", 16384)))
    free_pages = vm.get("pages free", 0) + vm.get("pages speculative", 0)
    active_bytes = vm.get("pages active", 0) * psize
    inactive_bytes = vm.get("pages inactive", 0) * psize
    wired_bytes = vm.get("pages wired down", 0) * psize
    compressed_bytes = vm.get("pages occupied by compressor", 0) * psize
    stored_bytes = vm.get("pages stored in compressor", 0) * psize
    purgeable_bytes = vm.get("pages purgeable", 0) * psize
    file_backed_bytes = vm.get("file-backed pages", 0) * psize
    anonymous_bytes = vm.get("anonymous pages", 0) * psize
    free_bytes = free_pages * psize

    app_bytes = max(0, anonymous_bytes - purgeable_bytes) if anonymous_bytes > 0 else active_bytes
    total_bytes = max(0, int(memsize_bytes))
    used_bytes = app_bytes + wired_bytes + compressed_bytes
    if total_bytes > 0:
        used_bytes = min(total_bytes, used_bytes)
    available_bytes = max(0, total_bytes - used_bytes)
    used_pct = round(used_bytes / total_bytes * 100.0, 2) if total_bytes > 0 else 0.0
    comp_ratio = round(stored_bytes / compressed_bytes, 2) if compressed_bytes > 0 else None

    swap_total = int(swap.get("total_bytes", 0))
    swap_used = int(swap.get("used_bytes", 0))
    swap_free = int(swap.get("free_bytes", 0))
    combined_used = used_bytes + swap_used
    combined_pct = round(combined_used / total_bytes * 100.0, 2) if total_bytes > 0 else 0.0

    return {
        "total_bytes": total_bytes,
        "used_bytes": used_bytes,
        "available_bytes": available_bytes,
        "free_bytes": free_bytes,
        "active_bytes": active_bytes,
        "inactive_bytes": inactive_bytes,
        "wired_bytes": wired_bytes,
        "compressed_bytes": compressed_bytes,
        "compressor_stored_bytes": stored_bytes,
        "compressor_ratio": comp_ratio,
        "purgeable_bytes": purgeable_bytes,
        "file_backed_bytes": file_backed_bytes,
        "anonymous_bytes": anonymous_bytes,
        "used_pct": used_pct,
        "pressure_level": pressure_level,
        "pressure_label": pressure_label_for_level(pressure_level),
        "pressure_free_pct": pressure_free_pct,
        "swap_total_bytes": swap_total,
        "swap_used_bytes": swap_used,
        "swap_free_bytes": swap_free,
        "swap_encrypted": swap.get("encrypted"),
        "swapfile_count": len(swapfiles),
        "swapfiles": swapfiles,
        "combined_used_bytes": combined_used,
        "combined_ratio_pct": combined_pct,
        "swapins_total_bytes": vm.get("swapins", 0) * psize,
        "swapouts_total_bytes": vm.get("swapouts", 0) * psize,
        "swapout_bps": 0.0,
        "swapin_bps": 0.0,
        "pageins_total": vm.get("pageins", 0),
        "pageouts_total": vm.get("pageouts", 0),
        "compressions_total": vm.get("compressions", 0),
        "decompressions_total": vm.get("decompressions", 0),
        "page_size_bytes": psize,
    }


def parse_pmset_therm(text: str) -> tuple[str, str | None]:
    """Parse ``pmset -g therm`` into ``(state, warning_note)``."""
    low = text.lower()
    speed_match = re.search(r"cpu_speed_limit\s*=\s*(\d+)", low)
    if speed_match:
        limit = int(speed_match.group(1))
        if limit < 50:
            return "critical", f"CPU speed limit reduced to {limit}%."
        if limit < 80:
            return "serious", f"CPU speed limit reduced to {limit}%."
        if limit < 100:
            return "fair", f"CPU speed limit reduced to {limit}%."
    if "thermal warning" in low and "no thermal warning" not in low:
        return "serious", "macOS reported a thermal warning level."
    return "nominal", None


def parse_netstat_ibn(text: str) -> dict[str, int]:
    """Parse ``netstat -ibn`` link-layer rows, excluding loopback interfaces."""
    rx_bytes = 0
    tx_bytes = 0
    rx_errs = 0
    tx_errs = 0
    seen: set[str] = set()
    for line in text.splitlines():
        if "<Link#" not in line:
            continue
        parts = line.split()
        if len(parts) < 10:
            continue
        iface = parts[0].rstrip("*")
        if iface.startswith("lo") or iface in seen:
            continue
        seen.add(iface)
        rx_errs += _opt_int(parts[-6]) or 0
        rx_bytes += _opt_int(parts[-5]) or 0
        tx_errs += _opt_int(parts[-3]) or 0
        tx_bytes += _opt_int(parts[-2]) or 0
    return {
        "rx_total_bytes": rx_bytes,
        "tx_total_bytes": tx_bytes,
        "rx_errors": rx_errs,
        "tx_errors": tx_errs,
    }


def parse_mount_fstypes(text: str) -> dict[str, str]:
    """Parse ``mount`` output into a ``mount_point -> fs_type`` map."""
    mapping: dict[str, str] = {}
    for line in text.splitlines():
        match = _MOUNT_RE.match(line.strip())
        if match:
            mapping[match.group(1)] = match.group(2).strip()
    return mapping


def waf_risk_for_free_pct(free_pct: float | None) -> str:
    """Classify SSD write-amplification risk from free-space percentage."""
    if free_pct is None:
        return "low"
    if free_pct < 10.0:
        return "critical"
    if free_pct < 20.0:
        return "high"
    if free_pct < 30.0:
        return "moderate"
    return "low"


def parse_df_kp(
    text: str,
    fs_types: Mapping[str, str] | None = None,
    os_name: str = "macOS",
) -> list[dict[str, Any]]:
    """Parse POSIX ``df -kP`` output, retaining real ``/dev/`` volumes."""
    fs_map = fs_types or {}
    volumes: list[dict[str, Any]] = []
    for line in text.splitlines()[1:]:
        match = _DF_LINE_RE.match(line.strip())
        if not match:
            continue
        device = match.group(1).strip()
        total_kb = int(match.group(2))
        used_kb = int(match.group(3))
        avail_kb = int(match.group(4))
        mount_point = match.group(6).strip()
        if not device.startswith("/dev/") or total_kb <= 0:
            continue
        if mount_point.startswith("/private/var/run/com.apple.security.cryptexd/"):
            continue
        total_bytes = total_kb * KIB
        used_bytes = used_kb * KIB
        free_bytes = avail_kb * KIB
        free_pct = round(free_bytes / total_bytes * 100.0, 2)
        denom = used_bytes + free_bytes
        used_pct = round(used_bytes / denom * 100.0, 2) if denom > 0 else 0.0
        volumes.append(
            {
                "mount_point": mount_point,
                "device": device,
                "fs_type": fs_map.get(mount_point, "apfs" if os_name == "macOS" else "unknown"),
                "total_bytes": total_bytes,
                "used_bytes": used_bytes,
                "free_bytes": free_bytes,
                "used_pct": used_pct,
                "free_pct": free_pct,
                "is_primary_data": False,
                "waf_risk": waf_risk_for_free_pct(free_pct),
            }
        )
    primary_target = "/System/Volumes/Data" if os_name == "macOS" else "/"
    matched = False
    for vol in volumes:
        if vol["mount_point"] == primary_target:
            vol["is_primary_data"] = True
            matched = True
            break
    if not matched:
        for vol in volumes:
            if vol["mount_point"] == "/":
                vol["is_primary_data"] = True
                break
    return volumes


def parse_etime(raw: str) -> int:
    """Parse ``ps`` elapsed time ``[[DD-]HH:]MM:SS`` into seconds."""
    text = raw.strip()
    if not text:
        return 0
    days = 0
    if "-" in text:
        day_part, _, text = text.partition("-")
        days = _opt_int(day_part) or 0
    parts = text.split(":")
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return 0
    if len(nums) == 3:
        return days * 86400 + nums[0] * 3600 + nums[1] * 60 + nums[2]
    if len(nums) == 2:
        return days * 86400 + nums[0] * 60 + nums[1]
    return days * 86400 + nums[0]


def parse_ps_output(comm_text: str, args_text: str = "") -> list[dict[str, Any]]:
    """Parse ``ps -axo pid=,ppid=,uid=,user=,pcpu=,pmem=,rss=,vsz=,etime=,state=,comm=``."""
    args_by_pid: dict[int, str] = {}
    for line in args_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        pid_val = _opt_int(parts[0])
        if pid_val is not None and len(parts) == 2:
            args_by_pid[pid_val] = parts[1]

    procs: list[dict[str, Any]] = []
    for line in comm_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 10)
        if len(parts) < 11:
            continue
        try:
            pid_val = int(parts[0])
            ppid_val = int(parts[1])
            uid_val = int(parts[2])
            cpu_pct = float(parts[4])
            mem_pct = float(parts[5])
            rss_kb = int(parts[6])
            vsz_kb = int(parts[7])
        except ValueError:
            continue
        exe_path = parts[10].strip()
        name = os.path.basename(exe_path) or exe_path
        raw_cmd = args_by_pid.get(pid_val, exe_path)
        procs.append(
            {
                "pid": pid_val,
                "ppid": ppid_val,
                "uid": uid_val,
                "user": parts[3],
                "name": name,
                "exe_path": exe_path,
                "cmdline_redacted": redact_cmdline(raw_cmd),
                "state": parts[9],
                "elapsed_sec": parse_etime(parts[8]),
                "cpu_pct": round(max(0.0, cpu_pct), 2),
                "mem_pct": round(max(0.0, mem_pct), 2),
                "rss_bytes": max(0, rss_kb) * KIB,
                "vsz_bytes": max(0, vsz_kb) * KIB,
            }
        )
    return procs


# --- Linux /proc parsers ------------------------------------------------------


def parse_proc_stat(text: str) -> list[tuple[int, int, int, int]]:
    """Parse per-core ``/proc/stat`` rows into ``(user, system, idle, nice)`` ticks."""
    cores: list[tuple[int, int, int, int]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or not parts[0].startswith("cpu") or parts[0] == "cpu":
            continue
        if not parts[0][3:].isdigit():
            continue
        try:
            nums = [int(x) for x in parts[1:9]]
        except ValueError:
            continue
        user_t = nums[0]
        nice_t = nums[1]
        sys_t = nums[2] + (nums[5] if len(nums) > 5 else 0) + (nums[6] if len(nums) > 6 else 0) + (nums[7] if len(nums) > 7 else 0)
        idle_t = nums[3] + (nums[4] if len(nums) > 4 else 0)
        cores.append((user_t, sys_t, idle_t, nice_t))
    return cores


def parse_proc_meminfo(text: str) -> dict[str, int]:
    """Parse ``/proc/meminfo`` into byte values."""
    info: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        parts = rest.strip().split()
        if not parts:
            continue
        num = _opt_int(parts[0])
        if num is None:
            continue
        mult = KIB if len(parts) > 1 and parts[1].lower() == "kb" else 1
        info[key.strip()] = num * mult
    return info


def parse_proc_vmstat(text: str) -> dict[str, int]:
    """Parse ``/proc/vmstat`` key-value counters."""
    out: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            num = _opt_int(parts[1])
            if num is not None:
                out[parts[0]] = num
    return out


def parse_proc_swaps(text: str) -> list[dict[str, Any]]:
    """Parse ``/proc/swaps`` into ``[{name, size_bytes}]``."""
    items: list[dict[str, Any]] = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        size_kb = _opt_int(parts[2])
        if size_kb is not None:
            items.append({"name": os.path.basename(parts[0]) or parts[0], "size_bytes": size_kb * KIB})
    return items


def parse_proc_pressure_some(text: str) -> float | None:
    """Parse ``avg10`` from the ``some`` line of ``/proc/pressure/memory``."""
    for line in text.splitlines():
        if line.startswith("some "):
            match = _PSI_AVG10_RE.search(line)
            if match:
                return float(match.group(1))
    return None


def build_linux_memory(
    meminfo: Mapping[str, int],
    vmstat: Mapping[str, int],
    swapfiles: list[dict[str, Any]],
    *,
    page_size: int = 4096,
    psi_avg10: float | None = None,
) -> dict[str, Any]:
    """Assemble the contract ``memory`` dict from Linux ``/proc`` counters."""
    total_bytes = meminfo.get("MemTotal", 0)
    free_bytes = meminfo.get("MemFree", 0)
    avail_bytes = meminfo.get(
        "MemAvailable",
        free_bytes + meminfo.get("Buffers", 0) + meminfo.get("Cached", 0),
    )
    used_bytes = max(0, total_bytes - avail_bytes)
    used_pct = round(used_bytes / total_bytes * 100.0, 2) if total_bytes > 0 else 0.0
    swap_total = meminfo.get("SwapTotal", 0)
    swap_free = meminfo.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)
    combined_used = used_bytes + swap_used
    combined_pct = round(combined_used / total_bytes * 100.0, 2) if total_bytes > 0 else 0.0

    if psi_avg10 is not None:
        p_level = 4 if psi_avg10 >= 25.0 else (2 if psi_avg10 >= 10.0 else 1)
    else:
        p_level = 4 if used_pct >= 95.0 else (2 if used_pct >= 85.0 else 1)
    free_pct = round(avail_bytes / total_bytes * 100.0, 1) if total_bytes > 0 else None

    return {
        "total_bytes": total_bytes,
        "used_bytes": used_bytes,
        "available_bytes": avail_bytes,
        "free_bytes": free_bytes,
        "active_bytes": meminfo.get("Active", 0),
        "inactive_bytes": meminfo.get("Inactive", 0),
        "wired_bytes": meminfo.get("Unevictable", 0) + meminfo.get("SUnreclaim", 0),
        "compressed_bytes": meminfo.get("Zswap", 0),
        "compressor_stored_bytes": meminfo.get("Zswapped", 0),
        "compressor_ratio": (
            round(meminfo["Zswapped"] / meminfo["Zswap"], 2)
            if meminfo.get("Zswap", 0) > 0
            else None
        ),
        "purgeable_bytes": meminfo.get("SReclaimable", 0),
        "file_backed_bytes": meminfo.get("Cached", 0) + meminfo.get("Buffers", 0),
        "anonymous_bytes": meminfo.get("AnonPages", 0),
        "used_pct": used_pct,
        "pressure_level": p_level,
        "pressure_label": pressure_label_for_level(p_level),
        "pressure_free_pct": free_pct,
        "swap_total_bytes": swap_total,
        "swap_used_bytes": swap_used,
        "swap_free_bytes": swap_free,
        "swap_encrypted": None,
        "swapfile_count": len(swapfiles),
        "swapfiles": swapfiles,
        "combined_used_bytes": combined_used,
        "combined_ratio_pct": combined_pct,
        "swapins_total_bytes": vmstat.get("pswpin", 0) * page_size,
        "swapouts_total_bytes": vmstat.get("pswpout", 0) * page_size,
        "swapout_bps": 0.0,
        "swapin_bps": 0.0,
        "pageins_total": vmstat.get("pgpgin", 0),
        "pageouts_total": vmstat.get("pgpgout", 0),
        "compressions_total": 0,
        "decompressions_total": 0,
        "page_size_bytes": page_size,
    }


def parse_proc_diskstats(text: str) -> tuple[str, dict[str, int]]:
    """Parse ``/proc/diskstats`` (512-byte sectors) and return primary whole disk stats."""
    best_dev = ""
    best = {
        "boot_read_bytes": 0,
        "boot_write_bytes": 0,
        "boot_read_ops": 0,
        "boot_write_ops": 0,
        "read_errors": 0,
        "write_errors": 0,
    }
    best_vol = -1
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 14:
            continue
        dev = parts[2]
        if not _WHOLE_DISK_RE.match(dev):
            continue
        try:
            r_ops = int(parts[3])
            r_sectors = int(parts[5])
            w_ops = int(parts[7])
            w_sectors = int(parts[9])
        except ValueError:
            continue
        r_bytes = r_sectors * 512
        w_bytes = w_sectors * 512
        vol = r_bytes + w_bytes
        if vol > best_vol:
            best_vol = vol
            best_dev = dev
            best = {
                "boot_read_bytes": r_bytes,
                "boot_write_bytes": w_bytes,
                "boot_read_ops": r_ops,
                "boot_write_ops": w_ops,
                "read_errors": 0,
                "write_errors": 0,
            }
    return best_dev, best


def parse_proc_net_dev(text: str) -> dict[str, int]:
    """Parse ``/proc/net/dev`` excluding loopback ``lo``."""
    rx_bytes = 0
    tx_bytes = 0
    rx_errs = 0
    tx_errs = 0
    for line in text.splitlines():
        if ":" not in line:
            continue
        iface_raw, _, rest = line.partition(":")
        iface = iface_raw.strip()
        if iface == "lo":
            continue
        parts = rest.split()
        if len(parts) < 11:
            continue
        rx_bytes += _opt_int(parts[0]) or 0
        rx_errs += _opt_int(parts[2]) or 0
        tx_bytes += _opt_int(parts[8]) or 0
        tx_errs += _opt_int(parts[10]) or 0
    return {
        "rx_total_bytes": rx_bytes,
        "tx_total_bytes": tx_bytes,
        "rx_errors": rx_errs,
        "tx_errors": tx_errs,
    }


def parse_proc_loadavg(text: str) -> tuple[float, float, float]:
    """Parse ``/proc/loadavg`` into ``(1m, 5m, 15m)``."""
    parts = text.split()
    if len(parts) < 3:
        return (0.0, 0.0, 0.0)
    try:
        return (round(float(parts[0]), 2), round(float(parts[1]), 2), round(float(parts[2]), 2))
    except ValueError:
        return (0.0, 0.0, 0.0)


def parse_proc_uptime(text: str) -> float:
    """Parse ``/proc/uptime`` into uptime seconds."""
    parts = text.split()
    if not parts:
        return 0.0
    try:
        return max(0.0, float(parts[0]))
    except ValueError:
        return 0.0


def parse_proc_file_nr(text: str) -> tuple[int, int]:
    """Parse ``/proc/sys/fs/file-nr`` into ``(open_fds, max_fds)``."""
    parts = text.split()
    if len(parts) < 3:
        return (0, 0)
    return (_opt_int(parts[0]) or 0, _opt_int(parts[2]) or 0)


def parse_proc_mounts(text: str) -> list[tuple[str, str, str]]:
    """Parse ``/proc/mounts`` returning non-virtual ``(device, mount_point, fs_type)``."""
    mounts: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        dev, mnt, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
        if fstype in LINUX_VIRTUAL_FS or not dev.startswith("/dev/") or mnt in seen:
            continue
        seen.add(mnt)
        mounts.append((dev, mnt, fstype))
    return mounts


def parse_proc_pid_stat(text: str) -> dict[str, Any] | None:
    """Parse ``/proc/<pid>/stat`` safely even when comm contains spaces or parentheses."""
    lpar = text.find("(")
    rpar = text.rfind(")")
    if lpar < 0 or rpar <= lpar:
        return None
    pid_val = _opt_int(text[:lpar].strip())
    if pid_val is None:
        return None
    comm = text[lpar + 1 : rpar]
    rest = text[rpar + 1 :].split()
    if len(rest) < 22:
        return None
    try:
        return {
            "pid": pid_val,
            "name": comm,
            "state": rest[0],
            "ppid": int(rest[1]),
            "majflt": int(rest[9]),
            "utime": int(rest[11]),
            "stime": int(rest[12]),
            "starttime_ticks": int(rest[19]),
            "vsize_bytes": int(rest[20]),
            "rss_pages": int(rest[21]),
        }
    except ValueError:
        return None


def parse_proc_pid_status(text: str) -> dict[str, int]:
    """Parse key numeric fields from ``/proc/<pid>/status``."""
    out: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        parts = rest.strip().split()
        if not parts:
            continue
        num = _opt_int(parts[0])
        if num is None:
            continue
        key_s = key.strip()
        if key_s in {"VmRSS", "VmSize", "VmHWM", "VmSwap"}:
            out[key_s] = num * KIB
        elif key_s in {"Uid", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches"}:
            out[key_s] = num
    return out


def parse_proc_pid_io(text: str) -> dict[str, int]:
    """Parse ``/proc/<pid>/io`` byte counters."""
    out: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        num = _opt_int(rest.strip())
        if num is not None:
            out[key.strip()] = max(0, num)
    return out


# --- SQLite header parsers ----------------------------------------------------


def parse_sqlite_header(header: bytes) -> dict[str, int] | None:
    """Parse the first 100 bytes of a SQLite database file without taking any lock."""
    if len(header) < 100 or header[:16] != b"SQLite format 3\x00":
        return None
    raw_page_size = struct.unpack_from(">H", header, 16)[0]
    page_size = 65536 if raw_page_size == 1 else raw_page_size
    change_counter = struct.unpack_from(">I", header, 24)[0]
    page_count = struct.unpack_from(">I", header, 28)[0]
    freelist_count = struct.unpack_from(">I", header, 36)[0]
    return {
        "page_size": page_size,
        "change_counter": change_counter,
        "page_count": page_count,
        "freelist_count": freelist_count,
    }


def parse_wal_header(header: bytes) -> dict[str, Any] | None:
    """Parse the 32-byte SQLite WAL header without taking any lock."""
    if len(header) < 32:
        return None
    magic = struct.unpack_from(">I", header, 0)[0]
    if magic not in (0x377F0682, 0x377F0683):
        return None
    page_size, ckpt_seq, salt1, salt2 = struct.unpack_from(">IIII", header, 8)
    return {
        "page_size": page_size,
        "checkpoint_seq": ckpt_seq,
        "salt": f"{salt1:08x}{salt2:08x}",
    }


# --- Process categorization ---------------------------------------------------


def extract_app_group(name: str, exe_path: str) -> str:
    """Derive a clean normalized application group label from executable path or name."""
    match = _APP_BUNDLE_RE.search(exe_path)
    if match:
        return match.group(1)
    base = os.path.basename(exe_path) if exe_path else name
    return base or name or "unknown"


def categorize_process(name: str, exe_path: str, cmdline: str, uid: int = -1) -> tuple[str, str]:
    """Classify a process into one of the 8 contract categories and an app group."""
    app_group = extract_app_group(name, exe_path)
    n_low = name.lower()
    e_low = exe_path.lower()
    c_low = cmdline.lower()
    joined = f"{n_low} {e_low}"

    if "agy-guard" in joined or "agy_guard" in c_low or "agy-guard" in c_low:
        return "companion", "agy-guard"
    if (
        "antigravity" in joined
        or "language_server" in n_low
        or n_low == "agy"
        or e_low.endswith("/bin/agy")
    ):
        return "antigravity", app_group
    if any(
        tok in joined or f" {tok}" in c_low
        for tok in ("mcp-server", "mcp_server", "agentapi", "claude", "codex", "cursor", "copilot", "ollama", "aider", "windsurf")
    ) or n_low.endswith("-mcp") or "mcp" in n_low:
        return "agent_mcp", app_group
    if any(
        tok in joined
        for tok in ("podman", "docker", "containerd", "colima", "limactl", "qemu", "virtualization", "vfkit", "gvproxy", "orbstack", "rosetta")
    ):
        return "vm_container", app_group
    if any(
        tok in joined
        for tok in ("google chrome", "chromium", "safari", "firefox", "brave", "msedge", "webkit", "arc.app")
    ) or n_low in {"chrome", "chromium", "firefox", "safari"}:
        return "browser", app_group
    if any(
        tok in joined
        for tok in ("visual studio code", "vscode", "slack", "zoom", "discord", "iterm", "terminal.app", "warp", "ghostty", "alacritty", "tmux")
    ) or n_low in {"code", "zsh", "bash", "fish", "sh", "vim", "nvim"}:
        return "companion", app_group
    if any(
        tok in n_low
        for tok in (
            "mds",
            "mdworker",
            "spotlight",
            "rustc",
            "cargo",
            "clang",
            "gcc",
            "node",
            "npm",
            "pnpm",
            "yarn",
            "esbuild",
            "tsc",
            "python",
            "pytest",
            "java",
            "gradle",
            "bazel",
            "xcodebuild",
            "sourcekit",
            "rust-analyzer",
            "pyright",
            "tsserver",
            "fseventsd",
            "ripgrep",
        )
    ) or n_low in {"go", "ld", "git", "jj", "rg", "pet", "make", "ninja"}:
        return "build_index", app_group
    if (
        n_low in PROTECTED_PROCESS_NAMES
        or uid == 0
        or e_low.startswith(("/sbin/", "/usr/sbin/", "/usr/libexec/", "/system/library/"))
    ):
        return "system", app_group
    return "other", app_group


# --- Telemetry math & scoring -------------------------------------------------


def compute_cpu_delta(
    prev_cores: Sequence[tuple[int, int, int, int]] | None,
    curr_cores: Sequence[tuple[int, int, int, int]],
    clusters: Sequence[str],
    load_avg: tuple[float, float, float],
    *,
    perf_hint: int = 0,
    eff_hint: int = 0,
) -> dict[str, Any]:
    """Compute aggregate and per-core CPU percentages from ``(user, sys, idle, nice)`` ticks."""
    core_items: list[dict[str, Any]] = []
    sum_user = 0
    sum_sys = 0
    sum_idle = 0
    sum_nice = 0
    for idx, (u_cur, s_cur, i_cur, n_cur) in enumerate(curr_cores):
        if prev_cores is not None and idx < len(prev_cores):
            u_prev, s_prev, i_prev, n_prev = prev_cores[idx]
            du = max(0, u_cur - u_prev)
            ds = max(0, s_cur - s_prev)
            di = max(0, i_cur - i_prev)
            dn = max(0, n_cur - n_prev)
        else:
            du, ds, di, dn = max(0, u_cur), max(0, s_cur), max(0, i_cur), max(0, n_cur)
        dt = du + ds + di + dn
        sum_user += du
        sum_sys += ds
        sum_idle += di
        sum_nice += dn
        if dt > 0:
            u_pct = round(du / dt * 100.0, 2)
            s_pct = round(ds / dt * 100.0, 2)
            i_pct = round(di / dt * 100.0, 2)
            t_pct = round((du + ds + dn) / dt * 100.0, 2)
        else:
            u_pct, s_pct, i_pct, t_pct = 0.0, 0.0, 100.0, 0.0
        cluster = clusters[idx] if idx < len(clusters) else "U"
        core_items.append(
            {
                "core_index": idx,
                "cluster": cluster,
                "total_pct": t_pct,
                "user_pct": u_pct,
                "system_pct": s_pct,
                "idle_pct": i_pct,
            }
        )

    all_ticks = sum_user + sum_sys + sum_idle + sum_nice
    if all_ticks > 0:
        user_pct = round(sum_user / all_ticks * 100.0, 2)
        sys_pct = round(sum_sys / all_ticks * 100.0, 2)
        idle_pct = round(sum_idle / all_ticks * 100.0, 2)
        nice_pct = round(sum_nice / all_ticks * 100.0, 2)
        total_pct = round((sum_user + sum_sys + sum_nice) / all_ticks * 100.0, 2)
    else:
        user_pct, sys_pct, idle_pct, nice_pct, total_pct = 0.0, 0.0, 100.0, 0.0, 0.0

    perf_cores = sum(1 for c in core_items if c["cluster"] == "P") or perf_hint
    eff_cores = sum(1 for c in core_items if c["cluster"] == "E") or eff_hint
    return {
        "total_pct": total_pct,
        "user_pct": user_pct,
        "system_pct": sys_pct,
        "idle_pct": idle_pct,
        "nice_pct": nice_pct,
        "logical_cores": len(core_items),
        "perf_cores": perf_cores,
        "eff_cores": eff_cores,
        "load_1m": round(load_avg[0], 2),
        "load_5m": round(load_avg[1], 2),
        "load_15m": round(load_avg[2], 2),
        "cores": core_items,
    }


def compute_endurance(
    smart: Mapping[str, Any],
    io_stats: Mapping[str, Any],
    *,
    capacity_bytes: int,
    rated_tbw: int,
    rated_tbw_source: str,
    uptime_sec: float,
    primary_free_pct: float | None,
    rolling_write_bps: float | None = None,
) -> dict[str, Any]:
    """Compute TBW, DWPD, and remaining-life estimates from real SMART and I/O counters."""
    written_total = smart.get("bytes_written_total")
    pct_used = smart.get("percentage_used")
    poh = smart.get("power_on_hours")
    rated_bytes = max(1, rated_tbw) * 1_000_000_000_000

    tbw_written: float | None = None
    tbw_used_pct: float | None = None
    lifetime_gb_per_poh: float | None = None
    lifetime_gb_per_day: float | None = None
    lifetime_bpd: float | None = None
    dwpd_lifetime: float | None = None

    if isinstance(written_total, int):
        tbw_written = round(written_total / 1e12, 3)
        tbw_used_pct = round(written_total / rated_bytes * 100.0, 2)
        if isinstance(poh, int) and poh > 0:
            gb_per_hr = (written_total / 1e9) / poh
            lifetime_gb_per_poh = round(gb_per_hr, 2)
            lifetime_gb_per_day = round(gb_per_hr * 24.0, 2)
            lifetime_bpd = (written_total / poh) * 24.0
            if capacity_bytes > 0:
                dwpd_lifetime = round(lifetime_bpd / capacity_bytes, 4)

    boot_write = int(io_stats.get("boot_write_bytes", 0))
    boot_gb_per_day: float | None = None
    boot_bpd: float | None = None
    dwpd_boot: float | None = None
    if uptime_sec > 0:
        boot_bpd = boot_write / (uptime_sec / 86400.0)
        boot_gb_per_day = round(boot_bpd / 1e9, 2)
        if capacity_bytes > 0:
            dwpd_boot = round(boot_bpd / capacity_bytes, 4)

    rolling_gb_per_day = (
        round(rolling_write_bps * 86400.0 / 1e9, 2) if rolling_write_bps is not None else None
    )

    est_days_nominal: float | None = None
    daily_bpd = boot_bpd if (uptime_sec >= 60 and boot_bpd and boot_bpd > 0) else lifetime_bpd
    if isinstance(written_total, int) and daily_bpd and daily_bpd > 0:
        rem_bytes = max(0.0, rated_bytes - written_total)
        est_days_nominal = round(rem_bytes / daily_bpd, 1)

    est_days_ctrl: float | None = None
    if isinstance(pct_used, int) and pct_used > 0 and isinstance(poh, int) and poh > 0:
        wear_per_day = pct_used / (poh / 24.0)
        est_days_ctrl = round(max(0, 100 - pct_used) / wear_per_day, 1)

    return {
        "rated_tbw": rated_tbw,
        "rated_tbw_source": rated_tbw_source,
        "tbw_written": tbw_written,
        "tbw_used_pct": tbw_used_pct,
        "controller_used_pct": pct_used,
        "lifetime_gb_per_poh": lifetime_gb_per_poh,
        "lifetime_gb_per_day": lifetime_gb_per_day,
        "boot_gb_per_day": boot_gb_per_day,
        "rolling_gb_per_day": rolling_gb_per_day,
        "dwpd_lifetime": dwpd_lifetime,
        "dwpd_boot": dwpd_boot,
        "est_days_remaining_nominal": est_days_nominal,
        "est_days_remaining_controller": est_days_ctrl,
        "free_space_waf_risk": waf_risk_for_free_pct(primary_free_pct),
    }


def compute_ramdisk_advice(
    os_name: str,
    available_ram_bytes: int,
    swap_used_bytes: int,
    pressure_level: int,
) -> dict[str, Any]:
    """Recommend a scratch RAM disk only when ample RAM prevents extra swapping."""
    plat = "macos" if os_name.lower().startswith("mac") else "linux"
    recommended = (
        available_ram_bytes >= 8 * GIB
        and swap_used_bytes < 2 * GIB
        and pressure_level == 1
    )
    if recommended:
        suggested_mib = min(4096, max(1024, int(available_ram_bytes // (4 * MIB))))
        reason = "Enough free RAM with low swap usage and normal memory pressure for a scratch RAM disk."
        if plat == "macos":
            sectors = suggested_mib * 2048
            create_cmd = f"diskutil erasevolume APFS AGYScratch $(hdiutil attach -nomount ram://{sectors})"
            unmount_cmd = "diskutil eject /Volumes/AGYScratch"
        else:
            create_cmd = f"mkdir -p /tmp/agy-scratch && sudo mount -t tmpfs -o size={suggested_mib}M tmpfs /tmp/agy-scratch"
            unmount_cmd = "sudo umount /tmp/agy-scratch"
    else:
        suggested_mib = 0
        reasons: list[str] = []
        if available_ram_bytes < 8 * GIB:
            reasons.append("available RAM is below 8 GiB")
        if swap_used_bytes >= 2 * GIB:
            reasons.append("swap usage is at or above 2 GiB")
        if pressure_level != 1:
            reasons.append("memory pressure is elevated")
        reason = "Not recommended because " + " and ".join(reasons) + "; a RAM disk could increase swapping."
        create_cmd = ""
        unmount_cmd = ""
    return {
        "platform": plat,
        "recommended": recommended,
        "available_ram_bytes": available_ram_bytes,
        "suggested_size_mib": suggested_mib,
        "reason": reason,
        "create_command": create_cmd,
        "unmount_command": unmount_cmd,
    }


def compute_linear_slope_mib_per_min(points: Sequence[tuple[int, int]]) -> float | None:
    """Compute OLS linear-regression memory growth slope in MiB/min."""
    if len(points) < 5:
        return None
    t0 = points[0][0]
    span_ms = points[-1][0] - t0
    if span_ms < 10_000:
        return None
    xs = [(ts - t0) / 60_000.0 for ts, _ in points]
    ys = [mem / float(MIB) for _, mem in points]
    n_pts = len(points)
    mean_x = sum(xs) / n_pts
    mean_y = sum(ys) / n_pts
    denom = sum((x - mean_x) ** 2 for x in xs)
    numer = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys, strict=True))
    return round(numer / denom, 3)


def compute_health_score(
    *,
    cpu: Mapping[str, Any],
    memory: Mapping[str, Any],
    ssd: Mapping[str, Any],
    volumes: Sequence[Mapping[str, Any]],
    fds: Mapping[str, Any],
    agy_summary: Mapping[str, Any],
    self_budget: Mapping[str, Any],
    rated_tbw: int = 300,
    write_warn_mibs: float = 50.0,
    write_crit_mibs: float = 200.0,
    severe_wal_churn: bool = False,
) -> dict[str, Any]:
    """Compute the deterministic 0-100 health score and penalty factor breakdown."""
    factors: list[dict[str, Any]] = []

    def _add(fid: str, label: str, category: str, penalty: int, severity: str, detail: str) -> None:
        factors.append(
            {
                "id": fid,
                "label": label,
                "category": category,
                "penalty": penalty,
                "severity": severity,
                "detail": detail,
            }
        )

    smart = ssd.get("smart") or {}
    crit_warn = smart.get("critical_warning") or 0
    if crit_warn != 0:
        _add("nvme_critical_warning", "NVMe critical warning", "ssd", 35, "critical", f"Warning bitmask {crit_warn} is active.")

    media_err = smart.get("media_errors")
    if isinstance(media_err, int) and media_err > 0:
        _add("nvme_media_errors", "NVMe media errors", "ssd", 25, "critical", f"{media_err} media integrity errors recorded.")

    spare = smart.get("available_spare_pct")
    spare_thresh = smart.get("spare_threshold_pct")
    if isinstance(spare, int) and isinstance(spare_thresh, int) and spare <= spare_thresh:
        _add("nvme_spare", "NVMe spare blocks low", "ssd", 25, "critical", f"Available spare {spare}% is at or below threshold {spare_thresh}%.")

    wear = smart.get("percentage_used")
    if isinstance(wear, int):
        if wear >= 80:
            _add("nvme_wear", "NVMe wear level", "ssd", 25, "critical", f"Controller reports {wear}% wear used.")
        elif wear >= 50:
            _add("nvme_wear", "NVMe wear level", "ssd", 15, "warning", f"Controller reports {wear}% wear used.")
        elif wear >= 20:
            _add("nvme_wear", "NVMe wear level", "ssd", 8, "warning", f"Controller reports {wear}% wear used.")
        elif wear >= 10:
            _add("nvme_wear", "NVMe wear level", "ssd", 4, "info", f"Controller reports {wear}% wear used.")

    written_total = smart.get("bytes_written_total")
    if isinstance(written_total, int) and rated_tbw > 0:
        tbw_ratio = written_total / (rated_tbw * 1e12)
        if tbw_ratio >= 0.8:
            _add("tbw_nominal", "Nominal TBW consumed", "ssd", 15, "critical", f"{tbw_ratio * 100:.1f}% of {rated_tbw} TB nominal TBW written.")
        elif tbw_ratio >= 0.5:
            _add("tbw_nominal", "Nominal TBW consumed", "ssd", 8, "warning", f"{tbw_ratio * 100:.1f}% of {rated_tbw} TB nominal TBW written.")
        elif tbw_ratio >= 0.3:
            _add("tbw_nominal", "Nominal TBW consumed", "ssd", 4, "info", f"{tbw_ratio * 100:.1f}% of {rated_tbw} TB nominal TBW written.")

    nvme_temp = smart.get("temperature_c")
    if isinstance(nvme_temp, int | float):
        if nvme_temp >= 70.0:
            _add("nvme_temp", "NVMe temperature", "thermal", 15, "critical", f"Drive temperature is {nvme_temp:.1f} C.")
        elif nvme_temp >= 55.0:
            _add("nvme_temp", "NVMe temperature", "thermal", 6, "warning", f"Drive temperature is {nvme_temp:.1f} C.")

    primary_vol = next((v for v in volumes if v.get("is_primary_data")), None)
    if primary_vol is not None:
        free_pct = float(primary_vol.get("free_pct", 100.0))
        if free_pct < 10.0:
            _add("disk_free", "Low free disk space", "ssd", 18, "critical", f"Primary data volume has {free_pct:.1f}% free.")
        elif free_pct < 20.0:
            _add("disk_free", "Low free disk space", "ssd", 10, "warning", f"Primary data volume has {free_pct:.1f}% free.")

    io_stats = ssd.get("io") or {}
    write_mibs = float(io_stats.get("write_bps", 0.0)) / MIB
    if write_mibs >= write_crit_mibs:
        _add("write_rate", "High SSD write rate", "ssd", 20, "critical", f"Disk writes at {write_mibs:.1f} MiB/s.")
    elif write_mibs >= write_warn_mibs:
        _add("write_rate", "Elevated SSD write rate", "ssd", 8, "warning", f"Disk writes at {write_mibs:.1f} MiB/s.")

    p_level = int(memory.get("pressure_level", 1))
    if p_level >= 4:
        _add("memory_pressure", "Memory pressure", "memory", 20, "critical", "System memory pressure is critical.")
    elif p_level == 2:
        _add("memory_pressure", "Memory pressure", "memory", 10, "warning", "System memory pressure is elevated.")

    mem_total = int(memory.get("total_bytes", 0))
    mem_used = int(memory.get("used_bytes", 0))
    swap_used = int(memory.get("swap_used_bytes", 0))
    if mem_total > 0:
        comb_ratio = (mem_used + swap_used) / mem_total
        if comb_ratio >= 2.0:
            _add("combined_mem_swap", "Combined RAM and swap", "memory", 20, "critical", f"RAM plus swap is {comb_ratio * 100:.0f}% of physical RAM.")
        elif comb_ratio >= 1.25:
            _add("combined_mem_swap", "Combined RAM and swap", "memory", 10, "warning", f"RAM plus swap is {comb_ratio * 100:.0f}% of physical RAM.")

    if swap_used >= 16 * GIB:
        _add("swap_used", "Swap space used", "memory", 12, "critical", f"{swap_used / GIB:.1f} GiB of swap in use.")
    elif swap_used >= 4 * GIB:
        _add("swap_used", "Swap space used", "memory", 6, "warning", f"{swap_used / GIB:.1f} GiB of swap in use.")

    cpu_pct = float(cpu.get("total_pct", 0.0))
    if cpu_pct >= 90.0:
        _add("cpu_load", "CPU utilization", "cpu", 12, "critical", f"Total CPU usage is {cpu_pct:.1f}%.")
    elif cpu_pct >= 75.0:
        _add("cpu_load", "CPU utilization", "cpu", 5, "warning", f"Total CPU usage is {cpu_pct:.1f}%.")

    vuln_live = int(agy_summary.get("vulnerable_live_daemon_count", 0))
    vuln_inst = int(agy_summary.get("vulnerable_install_count", 0))
    if vuln_live > 0:
        _add("stale_vulnerable_daemons", "Vulnerable live daemon", "antigravity", 15, "critical", f"{vuln_live} running daemon(s) older than 2.40.1.")
    elif vuln_inst > 0:
        _add("stale_vulnerable_daemons", "Outdated Antigravity install", "antigravity", 6, "warning", f"{vuln_inst} installed component(s) affected by known advisories.")

    trunc_events = int(agy_summary.get("truncation_events", 0))
    crit_logs = int(agy_summary.get("critical_log_count", 0))
    over_logs = int(agy_summary.get("oversized_log_count", 0))
    if trunc_events > 0:
        _add("oversized_task_logs", "Active task log truncation", "antigravity", 20, "critical", f"{trunc_events} full-file truncation event(s) observed.")
    elif crit_logs > 0:
        _add("oversized_task_logs", "Oversized task logs", "antigravity", 10, "critical", f"{crit_logs} task log(s) at or above 50 MiB.")
    elif over_logs > 0:
        _add("oversized_task_logs", "Oversized task logs", "antigravity", 5, "warning", f"{over_logs} task log(s) at or above 5 MiB.")

    p32k = int(agy_summary.get("sqlite_32k_count", 0))
    if severe_wal_churn:
        _add("sqlite_wal_churn", "SQLite WAL churn", "antigravity", 10, "warning", "At least one database has a WAL ratio of 50x or higher and 10 MiB+ WAL.")
    elif p32k > 0:
        _add("sqlite_wal_churn", "SQLite 32 KiB page size", "antigravity", 3, "info", f"{p32k} database(s) use 32 KiB pages.")

    open_fds = int(fds.get("open_fds", 0))
    max_fds = int(fds.get("max_fds", 0))
    if max_fds > 0:
        fd_ratio = open_fds / max_fds
        if fd_ratio >= 0.9:
            _add("fd_pressure", "Open file descriptors", "system", 12, "critical", f"{fd_ratio * 100:.1f}% of system file descriptors in use.")
        elif fd_ratio >= 0.75:
            _add("fd_pressure", "Open file descriptors", "system", 5, "warning", f"{fd_ratio * 100:.1f}% of system file descriptors in use.")

    if bool(self_budget.get("throttled", False)):
        _add("self_write_budget", "Monitor write budget throttled", "system", 5, "warning", "Monitor flush cadence is stretched to protect the SSD.")

    total_penalty = sum(int(f["penalty"]) for f in factors)
    score = max(0, min(100, 100 - total_penalty))
    if score >= 85:
        grade = "healthy"
    elif score >= 65:
        grade = "watch"
    elif score >= 40:
        grade = "degraded"
    else:
        grade = "critical"
    return {"score": score, "grade": grade, "factors": factors}
