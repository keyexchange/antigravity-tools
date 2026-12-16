"""Native Linux telemetry collector reading procfs, sysfs, and optional smartctl/nvme-cli.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import os
import platform
import pwd
import re
import resource
import socket
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .config import (
    NVME_CLI_CANDIDATES,
    SMARTCTL_CANDIDATES,
    is_safe_device_name,
    mask_serial,
    redact_cmdline,
    run_allowed_command,
    safe_getuser,
    smartctl_ok_returncode,
)
from .parsers import (
    build_linux_memory,
    empty_battery_dict,
    empty_smart_dict,
    parse_nvme_cli_json,
    parse_proc_diskstats,
    parse_proc_file_nr,
    parse_proc_loadavg,
    parse_proc_meminfo,
    parse_proc_mounts,
    parse_proc_net_dev,
    parse_proc_pid_io,
    parse_proc_pid_stat,
    parse_proc_pid_status,
    parse_proc_pressure_some,
    parse_proc_stat,
    parse_proc_swaps,
    parse_proc_uptime,
    parse_proc_vmstat,
    parse_smartctl_json,
    waf_risk_for_free_pct,
)

_NVME_NS_RE = re.compile(r"^(nvme\d+)n\d+$")


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _read_int(path: Path) -> int | None:
    raw = _read_text(path).strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _default_clk_tck() -> int:
    try:
        return max(1, int(os.sysconf("SC_CLK_TCK")))
    except (ValueError, OSError, AttributeError):
        return 100


def _default_page_size() -> int:
    try:
        return max(1, int(os.sysconf("SC_PAGE_SIZE")))
    except (ValueError, OSError, AttributeError):
        return 4096


def _uid_to_name(uid: int, cache: dict[int, str]) -> str:
    if uid in cache:
        return cache[uid]
    try:
        name = pwd.getpwuid(uid).pw_name
    except KeyError:
        name = str(uid)
    cache[uid] = name
    return name


class LinuxCollector:
    """Read-only Linux telemetry collector with injectable procfs/sysfs roots."""

    os_name = "Linux"

    def __init__(
        self,
        *,
        proc_root: str | Path = "/proc",
        sys_root: str | Path = "/sys",
        os_release_path: str | Path = "/etc/os-release",
        cmd_runner: Callable[..., str | None] = run_allowed_command,
        statvfs_fn: Callable[[str], Any] = os.statvfs,
        path_exists_fn: Callable[[str], bool] = os.path.isfile,
        clock_fn: Callable[[], float] = time.monotonic,
        clk_tck: int | None = None,
        page_size: int | None = None,
        smart_cache_sec: float = 30.0,
    ) -> None:
        self._proc = Path(proc_root)
        self._sys = Path(sys_root)
        self._os_release = Path(os_release_path)
        self._run = cmd_runner
        self._statvfs = statvfs_fn
        self._path_exists = path_exists_fn
        self._clock = clock_fn
        self._clk_tck = clk_tck if clk_tck is not None else _default_clk_tck()
        self._page_size = page_size if page_size is not None else _default_page_size()
        self._smart_cache_sec = smart_cache_sec
        self._smart_cache: tuple[float, str, dict[str, Any]] | None = None
        self._prev_proc_cpu: dict[int, tuple[int, int, int]] = {}
        self._uid_cache: dict[int, str] = {}
        self._os_version: str | None = None
        self._cpu_brand: str | None = None

    def read_self_io(self) -> tuple[int, int]:
        """Return ``(phys_written_bytes, logical_written_bytes)`` from ``/proc/self/io``."""
        io_map = parse_proc_pid_io(_read_text(self._proc / "self" / "io"))
        return (io_map.get("write_bytes", 0), io_map.get("wchar", 0))

    def _get_os_version(self) -> str:
        if self._os_version is None:
            text = _read_text(self._os_release)
            pretty = ""
            for line in text.splitlines():
                if line.startswith("PRETTY_NAME="):
                    pretty = line.partition("=")[2].strip().strip('"')
                    break
            self._os_version = pretty or platform.release()
        return self._os_version

    def _get_cpu_brand(self) -> str:
        if self._cpu_brand is None:
            text = _read_text(self._proc / "cpuinfo")
            brand = ""
            for line in text.splitlines():
                if line.lower().startswith("model name") and ":" in line:
                    brand = line.partition(":")[2].strip()
                    break
            self._cpu_brand = brand or platform.machine()
        return self._cpu_brand

    def _read_ssd_meta(self, device_id: str) -> dict[str, Any]:
        model_name = ""
        firmware_rev = ""
        serial_masked = "****"
        nvme_dir = self._sys / "class" / "nvme"
        ns_match = _NVME_NS_RE.match(device_id)
        if ns_match and nvme_dir.is_dir():
            ctrl = nvme_dir / ns_match.group(1)
            if ctrl.is_dir():
                model_name = _read_text(ctrl / "model").strip()
                firmware_rev = _read_text(ctrl / "firmware_rev").strip()
                serial_masked = mask_serial(_read_text(ctrl / "serial"))
        blk_name = device_id or "nvme0n1"
        blk_dir = self._sys / "block" / blk_name
        block_size = _read_int(blk_dir / "queue" / "logical_block_size") or 0
        sectors = _read_int(blk_dir / "size") or 0
        discard_max = _read_int(blk_dir / "queue" / "discard_max_bytes")
        trim_supported = (discard_max > 0) if discard_max is not None else None
        return {
            "device_id": device_id or "unknown",
            "model_name": model_name,
            "firmware_rev": firmware_rev,
            "serial_masked": serial_masked,
            "capacity_bytes": sectors * 512,
            "block_size_bytes": block_size,
            "trim_supported": trim_supported,
            "smart_status": "Unknown",
            "nand_info": {
                "vendor": None,
                "cell_type": None,
                "bits_per_cell": None,
                "page_size_bytes": None,
                "chip_id": None,
                "encryption": None,
            },
        }

    def _get_smart(self, mono: float, device_id: str) -> dict[str, Any]:
        if (
            self._smart_cache is not None
            and self._smart_cache[1] == device_id
            and (mono - self._smart_cache[0]) < self._smart_cache_sec
        ):
            return self._smart_cache[2]

        if device_id and is_safe_device_name(device_id):
            dev_path = f"/dev/{device_id}"
            for candidate in SMARTCTL_CANDIDATES:
                if not self._path_exists(candidate):
                    continue
                out = self._run(
                    [candidate, "-j", "-a", dev_path], ok_returncode=smartctl_ok_returncode
                )
                parsed = parse_smartctl_json(out) if out else None
                if parsed is not None:
                    res: dict[str, Any] = {
                        "available": True,
                        "source_kind": "smartctl",
                        "unavailable_reason": None,
                        "smart": parsed["smart"],
                        "extra_meta": parsed,
                    }
                    self._smart_cache = (mono, device_id, res)
                    return res
            for candidate in NVME_CLI_CANDIDATES:
                if not self._path_exists(candidate):
                    continue
                out = self._run([candidate, "smart-log", "-o", "json", dev_path])
                smart_dict = parse_nvme_cli_json(out) if out else None
                if smart_dict is not None:
                    res = {
                        "available": True,
                        "source_kind": "nvme_cli",
                        "unavailable_reason": None,
                        "smart": smart_dict,
                        "extra_meta": None,
                    }
                    self._smart_cache = (mono, device_id, res)
                    return res

        res = {
            "available": False,
            "source_kind": "unavailable",
            "unavailable_reason": (
                "NVMe SMART requires smartctl or nvme-cli with read permission on the block device."
            ),
            "smart": empty_smart_dict(),
            "extra_meta": None,
        }
        self._smart_cache = (mono, device_id, res)
        return res

    def _read_thermal_zones(self) -> tuple[list[dict[str, Any]], float | None]:
        zones: list[dict[str, Any]] = []
        nvme_hwmon_temp: float | None = None
        tz_root = self._sys / "class" / "thermal"
        if tz_root.is_dir():
            for tz in sorted(tz_root.iterdir()):
                if not tz.name.startswith("thermal_zone"):
                    continue
                milli = _read_int(tz / "temp")
                if milli is None:
                    continue
                label = _read_text(tz / "type").strip() or tz.name
                zones.append({"name": label, "temp_c": round(milli / 1000.0, 2)})
        hw_root = self._sys / "class" / "hwmon"
        if hw_root.is_dir():
            for hw in sorted(hw_root.iterdir()):
                hw_name = _read_text(hw / "name").strip()
                milli = _read_int(hw / "temp1_input")
                if milli is None:
                    continue
                temp_c = round(milli / 1000.0, 2)
                if hw_name.lower() == "nvme" and nvme_hwmon_temp is None:
                    nvme_hwmon_temp = temp_c
                zones.append({"name": hw_name or hw.name, "temp_c": temp_c})
        return zones, nvme_hwmon_temp

    def _read_battery(self) -> dict[str, Any]:
        ps_root = self._sys / "class" / "power_supply"
        if not ps_root.is_dir():
            return empty_battery_dict()
        external = False
        batt_dir: Path | None = None
        for entry in sorted(ps_root.iterdir()):
            kind = _read_text(entry / "type").strip().lower()
            if kind == "mains" and _read_int(entry / "online") == 1:
                external = True
            elif kind == "battery" and batt_dir is None:
                batt_dir = entry
        if batt_dir is None:
            return empty_battery_dict()
        status = _read_text(batt_dir / "status").strip().lower()
        is_charging = status == "charging"
        cap_pct = _read_int(batt_dir / "capacity")
        volt_uv = _read_int(batt_dir / "voltage_now")
        curr_ua = _read_int(batt_dir / "current_now")
        power_uw = _read_int(batt_dir / "power_now")
        volt_mv = volt_uv // 1000 if volt_uv is not None else None
        amp_ma = curr_ua // 1000 if curr_ua is not None else None
        if amp_ma is not None and status == "discharging" and amp_ma > 0:
            amp_ma = -amp_ma
        power_w: float | None = None
        if power_uw is not None:
            power_w = round(power_uw / 1_000_000.0, 2)
            if status == "discharging" and power_w > 0:
                power_w = -power_w
        elif volt_mv is not None and amp_ma is not None:
            power_w = round(volt_mv * amp_ma / 1_000_000.0, 2)
        full = _read_int(batt_dir / "energy_full") or _read_int(batt_dir / "charge_full")
        design = _read_int(batt_dir / "energy_full_design") or _read_int(batt_dir / "charge_full_design")
        health_pct = round(min(100.0, full / design * 100.0), 1) if (full and design and design > 0) else None
        temp_deci = _read_int(batt_dir / "temp")
        temp_c = round(temp_deci / 10.0, 2) if temp_deci is not None else None
        return {
            "present": True,
            "charge_pct": float(cap_pct) if cap_pct is not None else None,
            "is_charging": is_charging,
            "external_connected": external or is_charging or status == "full",
            "cycle_count": _read_int(batt_dir / "cycle_count"),
            "health_pct": health_pct,
            "voltage_mv": volt_mv,
            "amperage_ma": amp_ma,
            "power_watts": power_w,
            "temperature_c": temp_c,
            "time_remaining_min": None,
        }

    def _collect_volumes(self) -> list[dict[str, Any]]:
        mounts = parse_proc_mounts(_read_text(self._proc / "mounts"))
        volumes: list[dict[str, Any]] = []
        for dev, mnt, fstype in mounts:
            try:
                st = self._statvfs(mnt)
            except OSError:
                continue
            frsize = int(st.f_frsize)
            blocks = int(st.f_blocks)
            if frsize <= 0 or blocks <= 0:
                continue
            total_b = blocks * frsize
            free_b = int(st.f_bavail) * frsize
            used_b = max(0, total_b - int(st.f_bfree) * frsize)
            free_pct = round(free_b / total_b * 100.0, 2)
            denom = used_b + free_b
            used_pct = round(used_b / denom * 100.0, 2) if denom > 0 else 0.0
            volumes.append(
                {
                    "mount_point": mnt,
                    "device": dev,
                    "fs_type": fstype,
                    "total_bytes": total_b,
                    "used_bytes": used_b,
                    "free_bytes": free_b,
                    "used_pct": used_pct,
                    "free_pct": free_pct,
                    "is_primary_data": mnt == "/",
                    "waf_risk": waf_risk_for_free_pct(free_pct),
                }
            )
        return volumes

    def _collect_processes(
        self, now_ts_ms: int, boot_ms: int, mem_total_bytes: int
    ) -> list[dict[str, Any]]:
        procs: list[dict[str, Any]] = []
        next_cpu: dict[int, tuple[int, int, int]] = {}
        try:
            with os.scandir(self._proc) as proc_it:
                entries = list(proc_it)
        except OSError:
            return []
        for entry in entries:
            if not entry.name.isdigit():
                continue
            pdir = Path(entry.path)
            st_info = parse_proc_pid_stat(_read_text(pdir / "stat"))
            if st_info is None:
                continue
            pid = st_info["pid"]
            status = parse_proc_pid_status(_read_text(pdir / "status"))
            io_text = _read_text(pdir / "io")
            io_map = parse_proc_pid_io(io_text) if io_text else {}
            io_avail = bool(io_map)

            exe_path = ""
            is_stale = False
            try:
                raw_exe = os.readlink(pdir / "exe")
                if raw_exe.endswith(" (deleted)"):
                    is_stale = True
                    exe_path = raw_exe[: -len(" (deleted)")]
                else:
                    exe_path = raw_exe
            except OSError:
                exe_path = st_info["name"]

            try:
                raw_cmd_bytes = (pdir / "cmdline").read_bytes()
                raw_cmd = raw_cmd_bytes.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            except OSError:
                raw_cmd = ""
            if not raw_cmd:
                raw_cmd = exe_path or st_info["name"]

            open_fds: int | None = None
            try:
                with os.scandir(pdir / "fd") as fd_it:
                    open_fds = sum(1 for _ in fd_it)
            except OSError:
                open_fds = None

            start_ms = boot_ms + int((st_info["starttime_ticks"] / self._clk_tck) * 1000)
            elapsed_sec = max(0, (now_ts_ms - start_ms) // 1000)
            total_ticks = st_info["utime"] + st_info["stime"]
            prev = self._prev_proc_cpu.get(pid)
            cpu_pct = 0.0
            if prev is not None and prev[0] == st_info["starttime_ticks"]:
                dt_sec = (now_ts_ms - prev[2]) / 1000.0
                if dt_sec > 0:
                    d_ticks = max(0, total_ticks - prev[1])
                    cpu_pct = round((d_ticks / self._clk_tck) / dt_sec * 100.0, 2)
            elif elapsed_sec > 0:
                cpu_pct = round((total_ticks / self._clk_tck) / elapsed_sec * 100.0, 2)
            next_cpu[pid] = (st_info["starttime_ticks"], total_ticks, now_ts_ms)

            rss_bytes = status.get("VmRSS", st_info["rss_pages"] * self._page_size)
            vsz_bytes = status.get("VmSize", st_info["vsize_bytes"])
            footprint = rss_bytes + status.get("VmSwap", 0)
            peak_fp = max(footprint, status.get("VmHWM", rss_bytes))
            uid_val = status.get("Uid", 0)
            mem_pct = round(rss_bytes / mem_total_bytes * 100.0, 2) if mem_total_bytes > 0 else 0.0

            procs.append(
                {
                    "pid": pid,
                    "ppid": st_info["ppid"],
                    "uid": uid_val,
                    "user": _uid_to_name(uid_val, self._uid_cache),
                    "name": st_info["name"],
                    "exe_path": exe_path,
                    "cmdline_redacted": redact_cmdline(raw_cmd),
                    "state": st_info["state"],
                    "elapsed_sec": int(elapsed_sec),
                    "start_time_ms": int(start_ms),
                    "cpu_pct": cpu_pct,
                    "mem_pct": mem_pct,
                    "rss_bytes": rss_bytes,
                    "vsz_bytes": vsz_bytes,
                    "footprint_bytes": footprint,
                    "peak_footprint_bytes": peak_fp,
                    "phys_read_bytes": io_map.get("read_bytes", 0),
                    "phys_written_bytes": io_map.get("write_bytes", 0),
                    "logical_written_bytes": io_map.get("wchar", 0),
                    "pageins": st_info["majflt"],
                    "interrupt_wakeups": status.get("nonvoluntary_ctxt_switches", 0),
                    "idle_wakeups": status.get("voluntary_ctxt_switches", 0),
                    "open_fds": open_fds,
                    "io_available": io_avail,
                    "is_stale_binary": is_stale,
                }
            )
        self._prev_proc_cpu = next_cpu
        return procs

    def collect_raw(self, now_ts_ms: int, *, include_processes: bool = True) -> dict[str, Any]:
        """Collect one live Linux telemetry sample."""
        mono = self._clock()
        uptime_f = parse_proc_uptime(_read_text(self._proc / "uptime"))
        boot_ms = max(0, now_ts_ms - int(uptime_f * 1000))
        cpu_ticks = parse_proc_stat(_read_text(self._proc / "stat"))
        load_avg = parse_proc_loadavg(_read_text(self._proc / "loadavg"))

        meminfo = parse_proc_meminfo(_read_text(self._proc / "meminfo"))
        vmstat = parse_proc_vmstat(_read_text(self._proc / "vmstat"))
        swaps = parse_proc_swaps(_read_text(self._proc / "swaps"))
        psi = parse_proc_pressure_some(_read_text(self._proc / "pressure" / "memory"))
        memory = build_linux_memory(meminfo, vmstat, swaps, page_size=self._page_size, psi_avg10=psi)

        dev_id, block_io = parse_proc_diskstats(_read_text(self._proc / "diskstats"))
        ssd_meta = self._read_ssd_meta(dev_id)
        smart_bundle = self._get_smart(mono, dev_id)
        extra = smart_bundle["extra_meta"]
        if extra is not None:
            for key in ("model_name", "firmware_rev", "capacity_bytes", "block_size_bytes"):
                if not ssd_meta.get(key) and extra.get(key):
                    ssd_meta[key] = extra[key]
            if ssd_meta["serial_masked"] == "****" and extra["serial_masked"] != "****":
                ssd_meta["serial_masked"] = extra["serial_masked"]
            ssd_meta["smart_status"] = extra["smart_status"]

        zones, nvme_hwmon_temp = self._read_thermal_zones()
        smart_dict = dict(smart_bundle["smart"])
        if smart_dict.get("temperature_c") is None and nvme_hwmon_temp is not None:
            smart_dict["temperature_c"] = nvme_hwmon_temp
        battery = self._read_battery()
        max_temp = max((z["temp_c"] for z in zones), default=0.0)
        therm_state = "critical" if max_temp >= 90.0 else ("serious" if max_temp >= 80.0 else ("fair" if max_temp >= 70.0 else "nominal"))
        therm_note = f"Peak thermal sensor at {max_temp:.1f} C." if therm_state != "nominal" else None

        network = parse_proc_net_dev(_read_text(self._proc / "net" / "dev"))
        volumes = self._collect_volumes()
        processes = (
            self._collect_processes(now_ts_ms, boot_ms, memory["total_bytes"])
            if include_processes
            else []
        )

        open_fds, max_fds = parse_proc_file_nr(_read_text(self._proc / "sys" / "fs" / "file-nr"))
        max_procs = _read_int(self._proc / "sys" / "kernel" / "pid_max") or 0
        soft_nofile, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        fds = {
            "open_fds": open_fds,
            "max_fds": max_fds,
            "max_fds_per_proc": int(soft_nofile) if soft_nofile > 0 else 0,
            "used_pct": round(open_fds / max_fds * 100.0, 2) if max_fds > 0 else 0.0,
            "proc_count": len(processes),
            "max_procs": max_procs,
        }

        host = {
            "hostname": socket.gethostname(),
            "os_name": self.os_name,
            "os_version": self._get_os_version(),
            "kernel_version": platform.release(),
            "arch": platform.machine(),
            "cpu_brand": self._get_cpu_brand(),
            "uptime_sec": int(uptime_f),
            "boot_time_ms": int(boot_ms),
            "username": safe_getuser(),
        }

        return {
            "host": host,
            "cpu_ticks": cpu_ticks,
            "cpu_clusters": ["U"] * len(cpu_ticks),
            "perf_hint": 0,
            "eff_hint": 0,
            "load_avg": load_avg,
            "memory": memory,
            "ssd_meta": ssd_meta,
            "smart_available": smart_bundle["available"],
            "smart_source": smart_bundle["source_kind"],
            "smart_unavailable_reason": smart_bundle["unavailable_reason"],
            "smart": smart_dict,
            "block_io": block_io,
            "volumes": volumes,
            "thermal": {
                "state": therm_state,
                "nvme_temp_c": smart_dict.get("temperature_c"),
                "battery_temp_c": battery.get("temperature_c"),
                "zones": zones,
                "warning_note": therm_note,
            },
            "battery": battery,
            "network": network,
            "fds": fds,
            "processes": processes,
        }
