"""Shared test helpers for agy-guard-py.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import copy
import os
import sqlite3
import struct
from pathlib import Path
from typing import Any

from agy_guard.config import GIB, MIB


def make_nvme_log(
    *,
    critical_warning: int = 0,
    temp_k: int = 310,
    spare: int = 100,
    spare_thresh: int = 10,
    pct_used: int = 5,
    dur: int = 1000,
    duw: int = 2000,
    hrc: int = 300,
    hwc: int = 400,
    busy: int = 12,
    cycles: int = 50,
    poh: int = 1000,
    unsafe: int = 2,
    media_err: int = 0,
    err_log: int = 1,
) -> bytes:
    buf = bytearray(512)
    buf[0] = critical_warning & 0xFF
    struct.pack_into("<H", buf, 1, temp_k)
    buf[3] = spare
    buf[4] = spare_thresh
    buf[5] = pct_used
    for offset, val in (
        (32, dur),
        (48, duw),
        (64, hrc),
        (80, hwc),
        (96, busy),
        (112, cycles),
        (128, poh),
        (144, unsafe),
        (160, media_err),
        (176, err_log),
    ):
        buf[offset : offset + 16] = int(val).to_bytes(16, "little", signed=False)
    return bytes(buf)


def make_sqlite_header(
    *,
    page_size: int = 4096,
    change_counter: int = 7,
    page_count: int = 10,
    freelist_count: int = 2,
) -> bytes:
    buf = bytearray(100)
    buf[:16] = b"SQLite format 3\x00"
    raw_ps = 1 if page_size == 65536 else page_size
    struct.pack_into(">H", buf, 16, raw_ps)
    struct.pack_into(">I", buf, 24, change_counter)
    struct.pack_into(">I", buf, 28, page_count)
    struct.pack_into(">I", buf, 36, freelist_count)
    return bytes(buf)


def make_wal_header(
    *,
    magic: int = 0x377F0682,
    page_size: int = 4096,
    ckpt_seq: int = 3,
    salt1: int = 0x11223344,
    salt2: int = 0x55667788,
) -> bytes:
    buf = bytearray(32)
    struct.pack_into(">IIIIII", buf, 0, magic, 3007000, page_size, ckpt_seq, salt1, salt2)
    return bytes(buf)


def make_real_sqlite_db(path: Path, *, page_size: int = 4096) -> Path:
    conn = sqlite3.connect(str(path))
    conn.execute(f"PRAGMA page_size = {int(page_size)}")
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("INSERT INTO items VALUES (1, 'hello')")
    conn.commit()
    conn.close()
    return path


def make_raw_process(
    pid: int = 5001,
    *,
    ppid: int = 100,
    uid: int | None = None,
    user: str = "tester",
    name: str = "worker",
    exe_path: str = "/opt/tools/worker",
    cmdline: str = "/opt/tools/worker --run",
    elapsed_sec: int = 120,
    start_time_ms: int = 1_700_000_000_000,
    cpu_pct: float = 1.5,
    footprint_bytes: int = 64 * MIB,
    phys_read_bytes: int = 1024,
    phys_written_bytes: int = 2048,
    logical_written_bytes: int = 4096,
    open_fds: int | None = 12,
    is_stale_binary: bool = False,
    io_available: bool = True,
) -> dict[str, Any]:
    return {
        "pid": pid,
        "ppid": ppid,
        "uid": os.geteuid() if uid is None else uid,
        "user": user,
        "name": name,
        "exe_path": exe_path,
        "cmdline_redacted": cmdline,
        "state": "S",
        "elapsed_sec": elapsed_sec,
        "start_time_ms": start_time_ms,
        "cpu_pct": cpu_pct,
        "mem_pct": 1.0,
        "rss_bytes": footprint_bytes,
        "vsz_bytes": footprint_bytes * 2,
        "footprint_bytes": footprint_bytes,
        "peak_footprint_bytes": footprint_bytes,
        "phys_read_bytes": phys_read_bytes,
        "phys_written_bytes": phys_written_bytes,
        "logical_written_bytes": logical_written_bytes,
        "pageins": 3,
        "interrupt_wakeups": 10,
        "idle_wakeups": 20,
        "open_fds": open_fds,
        "io_available": io_available,
        "is_stale_binary": is_stale_binary,
    }


def make_raw_sample(
    *,
    os_name: str = "macOS",
    cpu_ticks: list[tuple[int, int, int, int]] | None = None,
    boot_read: int = 10 * GIB,
    boot_write: int = 2 * GIB,
    swap_used: int = 0,
    swapouts: int = 0,
    swapins: int = 0,
    rx_bytes: int = 1000,
    tx_bytes: int = 2000,
    free_pct: float = 50.0,
    smart_available: bool = True,
    smart_overrides: dict[str, Any] | None = None,
    processes: list[dict[str, Any]] | None = None,
    pressure_level: int = 1,
    uptime_sec: int = 86400,
    power_watts: float | None = 12.5,
    volumes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    smart = {
        "critical_warning": 0,
        "warning_flags": [],
        "temperature_c": 35.0,
        "available_spare_pct": 100,
        "spare_threshold_pct": 10,
        "percentage_used": 4,
        "data_units_read": 20_000_000,
        "data_units_written": 10_000_000,
        "bytes_read_total": 10_240_000_000_000,
        "bytes_written_total": 5_120_000_000_000,
        "host_read_cmds": 1000,
        "host_write_cmds": 2000,
        "controller_busy_min": 5,
        "power_cycles": 40,
        "power_on_hours": 500,
        "unsafe_shutdowns": 1,
        "media_errors": 0,
        "error_log_entries": 0,
    }
    if smart_overrides:
        smart.update(smart_overrides)
    total_mem = 32 * GIB
    used_mem = 12 * GIB
    procs = [make_raw_process()] if processes is None else processes
    vols = (
        [
            {
                "mount_point": "/System/Volumes/Data" if os_name == "macOS" else "/",
                "device": "/dev/disk3s5",
                "fs_type": "apfs",
                "total_bytes": 500 * GIB,
                "used_bytes": int(500 * GIB * (100.0 - free_pct) / 100.0),
                "free_bytes": int(500 * GIB * free_pct / 100.0),
                "used_pct": round(100.0 - free_pct, 2),
                "free_pct": free_pct,
                "is_primary_data": True,
                "waf_risk": "low",
            }
        ]
        if volumes is None
        else volumes
    )
    return {
        "host": {
            "hostname": "devbox-local",
            "os_name": os_name,
            "os_version": "15.0",
            "kernel_version": "24.0.0",
            "arch": "arm64",
            "cpu_brand": "Test Silicon",
            "uptime_sec": uptime_sec,
            "boot_time_ms": 1_700_000_000_000 - uptime_sec * 1000,
            "username": "tester",
        },
        "cpu_ticks": cpu_ticks if cpu_ticks is not None else [(100, 50, 850, 0), (200, 50, 750, 0)],
        "cpu_clusters": ["E", "P"],
        "perf_hint": 1,
        "eff_hint": 1,
        "load_avg": (1.0, 0.8, 0.5),
        "memory": {
            "total_bytes": total_mem,
            "used_bytes": used_mem,
            "available_bytes": total_mem - used_mem,
            "free_bytes": 4 * GIB,
            "active_bytes": 8 * GIB,
            "inactive_bytes": 4 * GIB,
            "wired_bytes": 2 * GIB,
            "compressed_bytes": 2 * GIB,
            "compressor_stored_bytes": 4 * GIB,
            "compressor_ratio": 2.0,
            "purgeable_bytes": 0,
            "file_backed_bytes": 4 * GIB,
            "anonymous_bytes": 8 * GIB,
            "used_pct": 37.5,
            "pressure_level": pressure_level,
            "pressure_label": "normal",
            "pressure_free_pct": 62.5,
            "swap_total_bytes": max(swap_used, 2 * GIB),
            "swap_used_bytes": swap_used,
            "swap_free_bytes": max(0, 2 * GIB - swap_used),
            "swap_encrypted": True,
            "swapfile_count": 0,
            "swapfiles": [],
            "combined_used_bytes": used_mem + swap_used,
            "combined_ratio_pct": round((used_mem + swap_used) / total_mem * 100.0, 2),
            "swapins_total_bytes": swapins,
            "swapouts_total_bytes": swapouts,
            "swapout_bps": 0.0,
            "swapin_bps": 0.0,
            "pageins_total": 100,
            "pageouts_total": 10,
            "compressions_total": 50,
            "decompressions_total": 40,
            "page_size_bytes": 16384,
        },
        "ssd_meta": {
            "device_id": "disk0",
            "model_name": "TEST NVME 512G",
            "firmware_rev": "1.0.0",
            "serial_masked": "****1234",
            "capacity_bytes": 500_000_000_000,
            "block_size_bytes": 4096,
            "trim_supported": True,
            "smart_status": "Verified",
            "nand_info": {
                "vendor": "TestVendor",
                "cell_type": "TLC",
                "bits_per_cell": 3,
                "page_size_bytes": 16384,
                "chip_id": "T1",
                "encryption": "AES-XTS",
            },
        },
        "smart_available": smart_available,
        "smart_source": "iokit_nvme_smart" if smart_available else "unavailable",
        "smart_unavailable_reason": None if smart_available else "No NVMe sensor.",
        "smart": smart,
        "block_io": {
            "boot_read_bytes": boot_read,
            "boot_write_bytes": boot_write,
            "boot_read_ops": 1000,
            "boot_write_ops": 500,
            "read_errors": 0,
            "write_errors": 0,
        },
        "volumes": vols,
        "thermal": {
            "state": "nominal",
            "nvme_temp_c": smart["temperature_c"],
            "battery_temp_c": 30.0,
            "zones": [{"name": "NVMe SSD", "temp_c": 35.0}],
            "warning_note": None,
        },
        "battery": {
            "present": True,
            "charge_pct": 80.0,
            "is_charging": True,
            "external_connected": True,
            "cycle_count": 20,
            "health_pct": 98.0,
            "voltage_mv": 12000,
            "amperage_ma": 1000,
            "power_watts": power_watts,
            "temperature_c": 30.0,
            "time_remaining_min": 45,
        },
        "network": {
            "rx_total_bytes": rx_bytes,
            "tx_total_bytes": tx_bytes,
            "rx_errors": 0,
            "tx_errors": 0,
        },
        "fds": {
            "open_fds": 1000,
            "max_fds": 10000,
            "max_fds_per_proc": 4096,
            "used_pct": 10.0,
            "proc_count": len(procs),
            "max_procs": 2000,
        },
        "processes": procs,
    }


class StubPlatform:
    """Deterministic in-memory platform collector for unit and HTTP tests."""

    os_name = "macOS"

    def __init__(self, samples: list[dict[str, Any]] | None = None, self_io: tuple[int, int] = (0, 0)) -> None:
        self.samples = list(samples) if samples else [make_raw_sample()]
        self.self_io = self_io
        self.calls = 0

    def read_self_io(self) -> tuple[int, int]:
        return self.self_io

    def collect_raw(self, now_ts_ms: int, *, include_processes: bool = True) -> dict[str, Any]:
        idx = min(self.calls, len(self.samples) - 1)
        self.calls += 1
        data = copy.deepcopy(self.samples[idx])
        if not include_processes:
            data["processes"] = []
        return data
