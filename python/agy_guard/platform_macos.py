"""Native macOS telemetry collector using IOKit, CoreFoundation, libproc, Mach, and CLI tools.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0
"""

from __future__ import annotations

import ctypes
import os
import platform
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

from .config import SMARTCTL_CANDIDATES, run_allowed_command, safe_getuser, smartctl_ok_returncode
from .parsers import (
    build_macos_memory,
    empty_smart_dict,
    parse_boottime,
    parse_df_kp,
    parse_diskutil_info,
    parse_ioreg_battery,
    parse_ioreg_block_stats,
    parse_ioreg_cpu_clusters,
    parse_ioreg_nvme,
    parse_memory_pressure,
    parse_mount_fstypes,
    parse_netstat_ibn,
    parse_nvme_smart_log,
    parse_pmset_therm,
    parse_ps_output,
    parse_smartctl_json,
    parse_spnvme_trim,
    parse_swapusage,
    parse_sysctl_output,
    parse_vm_stat,
    waf_risk_for_free_pct,
)

NVME_SMART_USER_CLIENT_TYPE_ID = "AA0FA6F9-C2D6-457F-B10B-59A13253292F"
IOCF_PLUGIN_INTERFACE_ID = "C244E858-109C-11D4-91D4-0050E4C6426F"
NVME_SMART_INTERFACE_ID = "CCD1DB19-FD9A-4DAF-BF95-12454B230AB6"
NVME_SERVICE_CLASSES: tuple[bytes, ...] = (
    b"IONVMeBlockStorageDevice",
    b"IOBlockStorageDevice",
    b"IONVMeController",
)
CF_STRING_ENCODING_UTF8 = 0x08000100
PROCESSOR_CPU_LOAD_INFO = 2
PROC_PIDLISTFDS = 1
RUSAGE_INFO_V4 = 4
PROC_FDINFO_SIZE = 8

_SYSCTL_KEYS: tuple[str, ...] = (
    "hw.memsize",
    "vm.swapusage",
    "kern.memorystatus_vm_pressure_level",
    "kern.maxfiles",
    "kern.num_files",
    "kern.maxfilesperproc",
    "kern.maxproc",
    "kern.boottime",
    "machdep.cpu.brand_string",
    "hw.ncpu",
    "hw.perflevel0.logicalcpu",
    "hw.perflevel1.logicalcpu",
    "hw.perflevel0.name",
    "hw.perflevel1.name",
)


class CFUUIDBytes(ctypes.Structure):
    """16-byte CoreFoundation UUID struct passed by value to QueryInterface."""

    _fields_ = [(f"b{i}", ctypes.c_uint8) for i in range(16)]


_QUERY_FN = ctypes.CFUNCTYPE(
    ctypes.c_int32, ctypes.c_void_p, CFUUIDBytes, ctypes.POINTER(ctypes.c_void_p)
)
_RELEASE_FN = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)
_SMART_READ_FN = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_void_p)


class IOCFPlugInVTable(ctypes.Structure):
    """COM-style vtable prefix for IOCFPlugInInterface."""

    _fields_ = [
        ("_reserved", ctypes.c_void_p),
        ("QueryInterface", _QUERY_FN),
        ("AddRef", _RELEASE_FN),
        ("Release", _RELEASE_FN),
    ]


class IONVMeSMARTVTable(ctypes.Structure):
    """COM-style vtable for IONVMeSMARTInterface (NVMeSMARTLib.plugin)."""

    _fields_ = [
        ("_reserved", ctypes.c_void_p),
        ("QueryInterface", _QUERY_FN),
        ("AddRef", _RELEASE_FN),
        ("Release", _RELEASE_FN),
        ("version", ctypes.c_uint16),
        ("revision", ctypes.c_uint16),
        ("SMARTReadData", _SMART_READ_FN),
    ]


class RUsageInfoV4(ctypes.Structure):
    """macOS ``struct rusage_info_v4`` from ``<sys/resource.h>`` (296 bytes)."""

    _fields_ = [
        ("ri_uuid", ctypes.c_uint8 * 16),
        ("ri_user_time", ctypes.c_uint64),
        ("ri_system_time", ctypes.c_uint64),
        ("ri_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_interrupt_wkups", ctypes.c_uint64),
        ("ri_pageins", ctypes.c_uint64),
        ("ri_wired_size", ctypes.c_uint64),
        ("ri_resident_size", ctypes.c_uint64),
        ("ri_phys_footprint", ctypes.c_uint64),
        ("ri_proc_start_abstime", ctypes.c_uint64),
        ("ri_proc_exit_abstime", ctypes.c_uint64),
        ("ri_child_user_time", ctypes.c_uint64),
        ("ri_child_system_time", ctypes.c_uint64),
        ("ri_child_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_child_interrupt_wkups", ctypes.c_uint64),
        ("ri_child_pageins", ctypes.c_uint64),
        ("ri_child_elapsed_abstime", ctypes.c_uint64),
        ("ri_diskio_bytesread", ctypes.c_uint64),
        ("ri_diskio_byteswritten", ctypes.c_uint64),
        ("ri_cpu_time_qos_default", ctypes.c_uint64),
        ("ri_cpu_time_qos_maintenance", ctypes.c_uint64),
        ("ri_cpu_time_qos_background", ctypes.c_uint64),
        ("ri_cpu_time_qos_utility", ctypes.c_uint64),
        ("ri_cpu_time_qos_legacy", ctypes.c_uint64),
        ("ri_cpu_time_qos_user_initiated", ctypes.c_uint64),
        ("ri_cpu_time_qos_user_interactive", ctypes.c_uint64),
        ("ri_billed_system_time", ctypes.c_uint64),
        ("ri_serviced_system_time", ctypes.c_uint64),
        ("ri_logical_writes", ctypes.c_uint64),
        ("ri_lifetime_max_phys_footprint", ctypes.c_uint64),
        ("ri_instructions", ctypes.c_uint64),
        ("ri_cycles", ctypes.c_uint64),
        ("ri_billed_energy", ctypes.c_uint64),
        ("ri_serviced_energy", ctypes.c_uint64),
        ("ri_interval_max_phys_footprint", ctypes.c_uint64),
        ("ri_runnable_time", ctypes.c_uint64),
    ]


_LIB_LOCK = threading.Lock()
_LIBSYSTEM_CACHE: Any = None
_IOKIT_CF_CACHE: tuple[Any, Any] | None = None


def load_libsystem(loader: Callable[[str], Any] = ctypes.CDLL) -> Any:
    """Load and configure ``libSystem.B.dylib`` bindings, returning None on failure."""
    global _LIBSYSTEM_CACHE
    with _LIB_LOCK:
        if loader is ctypes.CDLL and _LIBSYSTEM_CACHE is not None:
            return _LIBSYSTEM_CACHE
        try:
            lib = loader("/usr/lib/libSystem.B.dylib")
        except OSError:
            return None
        lib.proc_pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
        lib.proc_pid_rusage.restype = ctypes.c_int
        lib.proc_pidinfo.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint64,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        lib.proc_pidinfo.restype = ctypes.c_int
        lib.mach_host_self.argtypes = []
        lib.mach_host_self.restype = ctypes.c_uint32
        lib.mach_task_self.argtypes = []
        lib.mach_task_self.restype = ctypes.c_uint32
        lib.mach_port_deallocate.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
        lib.mach_port_deallocate.restype = ctypes.c_int32
        lib.host_processor_info.argtypes = [
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.POINTER(ctypes.c_int32)),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        lib.host_processor_info.restype = ctypes.c_int32
        lib.vm_deallocate.argtypes = [ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64]
        lib.vm_deallocate.restype = ctypes.c_int32
        if loader is ctypes.CDLL:
            _LIBSYSTEM_CACHE = lib
        return lib


def _load_iokit_cf(loader: Callable[[str], Any] = ctypes.CDLL) -> tuple[Any, Any] | None:
    """Load and cache IOKit and CoreFoundation framework handles with configured bindings."""
    global _IOKIT_CF_CACHE
    with _LIB_LOCK:
        if loader is ctypes.CDLL and _IOKIT_CF_CACHE is not None:
            return _IOKIT_CF_CACHE
        try:
            iokit = loader("/System/Library/Frameworks/IOKit.framework/IOKit")
            cf = loader("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        except OSError:
            return None

        cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFUUIDCreateFromString.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        cf.CFUUIDCreateFromString.restype = ctypes.c_void_p
        cf.CFUUIDGetUUIDBytes.argtypes = [ctypes.c_void_p]
        cf.CFUUIDGetUUIDBytes.restype = CFUUIDBytes
        cf.CFRelease.argtypes = [ctypes.c_void_p]

        iokit.IOServiceMatching.argtypes = [ctypes.c_char_p]
        iokit.IOServiceMatching.restype = ctypes.c_void_p
        iokit.IOServiceGetMatchingServices.argtypes = [
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        iokit.IOServiceGetMatchingServices.restype = ctypes.c_int32
        iokit.IOIteratorNext.argtypes = [ctypes.c_uint32]
        iokit.IOIteratorNext.restype = ctypes.c_uint32
        iokit.IOObjectRelease.argtypes = [ctypes.c_uint32]
        iokit.IOCreatePlugInInterfaceForService.argtypes = [
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_int32),
        ]
        iokit.IOCreatePlugInInterfaceForService.restype = ctypes.c_int32
        iokit.IODestroyPlugInInterface.argtypes = [ctypes.c_void_p]
        iokit.IODestroyPlugInInterface.restype = ctypes.c_int32

        pair = (iokit, cf)
        if loader is ctypes.CDLL:
            _IOKIT_CF_CACHE = pair
        return pair


def _make_cf_uuid(cf: Any, uuid_str: str) -> Any:
    c_str = cf.CFStringCreateWithCString(None, uuid_str.encode("ascii"), CF_STRING_ENCODING_UTF8)
    if not c_str:
        return None
    try:
        return cf.CFUUIDCreateFromString(None, c_str)
    finally:
        cf.CFRelease(c_str)


def _read_smart_from_service(iokit: Any, svc: int, u_type: Any, u_plug: Any, smart_bytes: CFUUIDBytes) -> bytes | None:
    plug = ctypes.c_void_p()
    score = ctypes.c_int32(0)
    kr = iokit.IOCreatePlugInInterfaceForService(
        svc, u_type, u_plug, ctypes.byref(plug), ctypes.byref(score)
    )
    if kr != 0 or not plug.value:
        return None
    try:
        plug_vt_ptr = ctypes.cast(plug, ctypes.POINTER(ctypes.c_void_p))[0]
        if not plug_vt_ptr:
            return None
        plug_vt = ctypes.cast(plug_vt_ptr, ctypes.POINTER(IOCFPlugInVTable)).contents
        smart = ctypes.c_void_p()
        hr = plug_vt.QueryInterface(plug, smart_bytes, ctypes.byref(smart))
        if hr != 0 or not smart.value:
            return None
        smart_vt_ptr = ctypes.cast(smart, ctypes.POINTER(ctypes.c_void_p))[0]
        if not smart_vt_ptr:
            return None
        smart_vt = ctypes.cast(smart_vt_ptr, ctypes.POINTER(IONVMeSMARTVTable)).contents
        try:
            buf = ctypes.create_string_buffer(512)
            rc = smart_vt.SMARTReadData(smart, buf)
            if rc != 0:
                return None
            return bytes(buf.raw)
        finally:
            smart_vt.Release(smart)
    finally:
        iokit.IODestroyPlugInInterface(plug)


def read_iokit_nvme_smart_raw(loader: Callable[[str], Any] = ctypes.CDLL) -> bytes | None:
    """Read raw 512-byte NVMe SMART Log Page 0x02 via IOKit NVMeSMARTLib (no root)."""
    libs = _load_iokit_cf(loader)
    if libs is None:
        return None
    iokit, cf = libs

    u_type = u_plug = u_smart = None
    try:
        u_type = _make_cf_uuid(cf, NVME_SMART_USER_CLIENT_TYPE_ID)
        u_plug = _make_cf_uuid(cf, IOCF_PLUGIN_INTERFACE_ID)
        u_smart = _make_cf_uuid(cf, NVME_SMART_INTERFACE_ID)
        if not (u_type and u_plug and u_smart):
            return None
        smart_bytes = cf.CFUUIDGetUUIDBytes(u_smart)
        for cls_name in NVME_SERVICE_CLASSES:
            matching = iokit.IOServiceMatching(cls_name)
            if not matching:
                continue
            iterator = ctypes.c_uint32(0)
            kr = iokit.IOServiceGetMatchingServices(0, matching, ctypes.byref(iterator))
            if kr != 0 or not iterator.value:
                continue
            try:
                while True:
                    svc = iokit.IOIteratorNext(iterator.value)
                    if not svc:
                        break
                    try:
                        payload = _read_smart_from_service(iokit, svc, u_type, u_plug, smart_bytes)
                        if payload is not None:
                            return payload
                    finally:
                        iokit.IOObjectRelease(svc)
            finally:
                iokit.IOObjectRelease(iterator.value)
    finally:
        for ref in (u_smart, u_plug, u_type):
            if ref:
                cf.CFRelease(ref)
    return None


def read_mach_cpu_ticks(lib: Any = None) -> list[tuple[int, int, int, int]]:
    """Read per-core ``(user, system, idle, nice)`` ticks via Mach ``host_processor_info``."""
    active_lib = load_libsystem() if lib is None else lib
    if active_lib is None:
        return []
    task_port = active_lib.mach_task_self()
    host_port = active_lib.mach_host_self()
    ncpu = ctypes.c_uint32(0)
    info_ptr = ctypes.POINTER(ctypes.c_int32)()
    info_cnt = ctypes.c_uint32(0)
    try:
        kr = active_lib.host_processor_info(
            host_port,
            PROCESSOR_CPU_LOAD_INFO,
            ctypes.byref(ncpu),
            ctypes.byref(info_ptr),
            ctypes.byref(info_cnt),
        )
        if kr != 0 or not info_ptr:
            return []
        try:
            core_count = int(ncpu.value)
            if core_count == 0 or int(info_cnt.value) < core_count * 4:
                return []
            ticks: list[tuple[int, int, int, int]] = []
            for idx in range(core_count):
                base = idx * 4
                ticks.append(
                    (
                        int(info_ptr[base]) & 0xFFFFFFFF,
                        int(info_ptr[base + 1]) & 0xFFFFFFFF,
                        int(info_ptr[base + 2]) & 0xFFFFFFFF,
                        int(info_ptr[base + 3]) & 0xFFFFFFFF,
                    )
                )
            return ticks
        finally:
            addr = ctypes.cast(info_ptr, ctypes.c_void_p).value
            active_lib.vm_deallocate(task_port, addr, int(info_cnt.value) * 4)
    finally:
        active_lib.mach_port_deallocate(task_port, host_port)


def read_proc_rusage(pid: int, lib: Any = None) -> dict[str, int] | None:
    """Read per-process I/O, footprint, and wakeup counters via ``proc_pid_rusage``."""
    active_lib = load_libsystem() if lib is None else lib
    if active_lib is None or pid <= 0:
        return None
    info = RUsageInfoV4()
    if active_lib.proc_pid_rusage(pid, RUSAGE_INFO_V4, ctypes.byref(info)) != 0:
        return None
    return {
        "phys_read_bytes": int(info.ri_diskio_bytesread),
        "phys_written_bytes": int(info.ri_diskio_byteswritten),
        "logical_written_bytes": int(info.ri_logical_writes),
        "footprint_bytes": int(info.ri_phys_footprint),
        "peak_footprint_bytes": int(info.ri_lifetime_max_phys_footprint),
        "resident_bytes": int(info.ri_resident_size),
        "wired_bytes": int(info.ri_wired_size),
        "pageins": int(info.ri_pageins),
        "interrupt_wakeups": int(info.ri_interrupt_wkups),
        "idle_wakeups": int(info.ri_pkg_idle_wkups),
    }


def read_proc_fd_count(pid: int, lib: Any = None) -> int | None:
    """Return actual open FD count via two-call ``proc_pidinfo(PROC_PIDLISTFDS)``.

    On macOS XNU, passing a NULL buffer returns the allocated FD table slot
    capacity rather than the number of currently open descriptors, so a second
    call with a sized buffer is required to count open descriptors accurately.
    """
    active_lib = load_libsystem() if lib is None else lib
    if active_lib is None or pid <= 0 or pid > 0x7FFFFFFF:
        return None
    needed = int(active_lib.proc_pidinfo(pid, PROC_PIDLISTFDS, 0, None, 0))
    if needed <= 0:
        return None
    cap = min(needed + PROC_FDINFO_SIZE * 16, 8 * 1024 * 1024)
    buf = ctypes.create_string_buffer(cap)
    actual = int(active_lib.proc_pidinfo(pid, PROC_PIDLISTFDS, 0, buf, cap))
    if actual <= 0:
        return None
    return actual // PROC_FDINFO_SIZE


def _safe_int(raw: str | None, default: int = 0) -> int:
    if not raw:
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _list_swapfiles(vm_dir: str = "/System/Volumes/VM") -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    try:
        with os.scandir(vm_dir) as it:
            for entry in it:
                if entry.name.startswith("swapfile"):
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    items.append({"name": entry.name, "size_bytes": int(st.st_size)})
    except OSError:
        return []
    items.sort(key=lambda item: item["name"])
    return items


class MacOSCollector:
    """Read-only macOS telemetry collector with tiered caching for slow sensors."""

    os_name = "macOS"

    def __init__(
        self,
        *,
        cmd_runner: Callable[..., str | None] = run_allowed_command,
        smart_reader: Callable[[], bytes | None] = read_iokit_nvme_smart_raw,
        cpu_ticks_reader: Callable[[], list[tuple[int, int, int, int]]] = read_mach_cpu_ticks,
        rusage_reader: Callable[[int], dict[str, int] | None] = read_proc_rusage,
        fd_count_reader: Callable[[int], int | None] = read_proc_fd_count,
        statvfs_fn: Callable[[str], Any] = os.statvfs,
        swap_dir: str = "/System/Volumes/VM",
        clock_fn: Callable[[], float] = time.monotonic,
        path_exists_fn: Callable[[str], bool] = os.path.isfile,
        smart_cache_sec: float = 30.0,
        meta_cache_sec: float = 300.0,
        pressure_cache_sec: float = 10.0,
    ) -> None:
        self._run = cmd_runner
        self._smart_reader = smart_reader
        self._cpu_ticks_reader = cpu_ticks_reader
        self._rusage_reader = rusage_reader
        self._fd_count_reader = fd_count_reader
        self._statvfs = statvfs_fn
        self._swap_dir = swap_dir
        self._clock = clock_fn
        self._path_exists = path_exists_fn
        self._smart_cache_sec = smart_cache_sec
        self._meta_cache_sec = meta_cache_sec
        self._pressure_cache_sec = pressure_cache_sec

        self._clusters: list[str] | None = None
        self._os_version: str | None = None
        self._smart_cache: tuple[float, dict[str, Any]] | None = None
        self._meta_cache: tuple[float, dict[str, Any]] | None = None
        self._pressure_cache: tuple[float, float | None, tuple[str, str | None], dict[str, str]] | None = None

    def read_self_io(self) -> tuple[int, int]:
        """Return ``(phys_written_bytes, logical_written_bytes)`` for this process."""
        ru = self._rusage_reader(os.getpid())
        if ru is None:
            return (0, 0)
        return (ru["phys_written_bytes"], ru["logical_written_bytes"])

    def _get_os_version(self) -> str:
        if self._os_version is None:
            out = self._run(["/usr/bin/sw_vers", "-productVersion"])
            self._os_version = (out or "").strip() or platform.mac_ver()[0] or platform.release()
        return self._os_version

    def _get_clusters(self, sysctl_map: dict[str, str], ncpu: int) -> tuple[list[str], int, int]:
        p0_cnt = _safe_int(sysctl_map.get("hw.perflevel0.logicalcpu"))
        p1_cnt = _safe_int(sysctl_map.get("hw.perflevel1.logicalcpu"))
        p0_name = sysctl_map.get("hw.perflevel0.name", "").lower()
        if "eff" in p0_name:
            eff_hint, perf_hint = p0_cnt, p1_cnt
        else:
            perf_hint, eff_hint = p0_cnt, p1_cnt
        if self._clusters is None:
            raw = self._run(["/usr/sbin/ioreg", "-p", "IODeviceTree", "-n", "cpus", "-r", "-l"]) or ""
            parsed = parse_ioreg_cpu_clusters(raw)
            if parsed:
                self._clusters = parsed
            elif perf_hint or eff_hint:
                self._clusters = ["E"] * eff_hint + ["P"] * perf_hint
            else:
                self._clusters = ["U"] * max(0, ncpu)
        return self._clusters, perf_hint, eff_hint

    def _get_ssd_meta(self, mono: float) -> dict[str, Any]:
        if self._meta_cache is not None and (mono - self._meta_cache[0]) < self._meta_cache_sec:
            return self._meta_cache[1]
        nvme_raw = self._run(["/usr/sbin/ioreg", "-c", "IONVMeController", "-r", "-d", "2"]) or ""
        nvme_meta = parse_ioreg_nvme(nvme_raw)
        du_raw = self._run(["/usr/sbin/diskutil", "info", "disk0"]) or ""
        du_meta = parse_diskutil_info(du_raw)
        sp_raw = self._run(["/usr/sbin/system_profiler", "SPNVMeDataType"]) or ""
        trim = parse_spnvme_trim(sp_raw)
        meta = {
            "device_id": du_meta["device_id"] or "disk0",
            "model_name": nvme_meta["model_name"] or du_meta["model_name"],
            "firmware_rev": nvme_meta["firmware_rev"],
            "serial_masked": nvme_meta["serial_masked"],
            "capacity_bytes": du_meta["capacity_bytes"] or nvme_meta["capacity_bytes"],
            "block_size_bytes": du_meta["block_size_bytes"],
            "trim_supported": trim,
            "smart_status": du_meta["smart_status"],
            "nand_info": nvme_meta["nand_info"],
        }
        self._meta_cache = (mono, meta)
        return meta

    def _get_smart(self, mono: float) -> dict[str, Any]:
        if self._smart_cache is not None and (mono - self._smart_cache[0]) < self._smart_cache_sec:
            return self._smart_cache[1]
        raw_log = self._smart_reader()
        if raw_log is not None and len(raw_log) >= 512:
            result: dict[str, Any] = {
                "available": True,
                "source_kind": "iokit_nvme_smart",
                "unavailable_reason": None,
                "smart": parse_nvme_smart_log(raw_log),
                "extra_meta": None,
            }
            self._smart_cache = (mono, result)
            return result

        for candidate in SMARTCTL_CANDIDATES:
            if not self._path_exists(candidate):
                continue
            out = self._run(
                [candidate, "-j", "-a", "/dev/disk0"], ok_returncode=smartctl_ok_returncode
            )
            parsed = parse_smartctl_json(out) if out else None
            if parsed is not None:
                result = {
                    "available": True,
                    "source_kind": "smartctl",
                    "unavailable_reason": None,
                    "smart": parsed["smart"],
                    "extra_meta": parsed,
                }
                self._smart_cache = (mono, result)
                return result

        result = {
            "available": False,
            "source_kind": "unavailable",
            "unavailable_reason": "NVMe SMART interface is unavailable on this device.",
            "smart": empty_smart_dict(),
            "extra_meta": None,
        }
        self._smart_cache = (mono, result)
        return result

    def _get_slow_system(self, mono: float) -> tuple[float | None, tuple[str, str | None], dict[str, str]]:
        if self._pressure_cache is not None and (mono - self._pressure_cache[0]) < self._pressure_cache_sec:
            return self._pressure_cache[1], self._pressure_cache[2], self._pressure_cache[3]
        mp_out = self._run(["/usr/bin/memory_pressure", "-Q"]) or ""
        therm_out = self._run(["/usr/bin/pmset", "-g", "therm"]) or ""
        mount_out = self._run(["/sbin/mount"]) or ""
        p_free = parse_memory_pressure(mp_out)
        therm = parse_pmset_therm(therm_out)
        fs_types = parse_mount_fstypes(mount_out)
        self._pressure_cache = (mono, p_free, therm, fs_types)
        return p_free, therm, fs_types

    def _collect_volumes(self, fs_types: dict[str, str]) -> list[dict[str, Any]]:
        df_out = self._run(["/bin/df", "-kP"]) or ""
        volumes = parse_df_kp(df_out, fs_types=fs_types, os_name=self.os_name)
        for vol in volumes:
            try:
                st = self._statvfs(vol["mount_point"])
            except OSError:
                continue
            frsize = int(st.f_frsize)
            blocks = int(st.f_blocks)
            if frsize > 0 and blocks > 0:
                total_b = blocks * frsize
                free_b = int(st.f_bavail) * frsize
                used_b = int(vol["used_bytes"])
                denom = used_b + free_b
                vol["total_bytes"] = total_b
                vol["free_bytes"] = free_b
                vol["free_pct"] = round(free_b / total_b * 100.0, 2)
                vol["used_pct"] = round(used_b / denom * 100.0, 2) if denom > 0 else 0.0
                vol["waf_risk"] = waf_risk_for_free_pct(vol["free_pct"])
        return volumes

    def _collect_processes(self, now_ts_ms: int) -> list[dict[str, Any]]:
        comm_out = self._run(
            ["/bin/ps", "-axo", "pid=,ppid=,uid=,user=,pcpu=,pmem=,rss=,vsz=,etime=,state=,comm="]
        ) or ""
        args_out = self._run(["/bin/ps", "-axo", "pid=,args="]) or ""
        procs = parse_ps_output(comm_out, args_out)
        for proc in procs:
            pid = proc["pid"]
            proc["start_time_ms"] = max(0, now_ts_ms - proc["elapsed_sec"] * 1000)
            proc["is_stale_binary"] = False
            ru = self._rusage_reader(pid)
            if ru is not None:
                proc["io_available"] = True
                proc["footprint_bytes"] = ru["footprint_bytes"] or proc["rss_bytes"]
                proc["peak_footprint_bytes"] = ru["peak_footprint_bytes"] or proc["footprint_bytes"]
                proc["phys_read_bytes"] = ru["phys_read_bytes"]
                proc["phys_written_bytes"] = ru["phys_written_bytes"]
                proc["logical_written_bytes"] = ru["logical_written_bytes"]
                proc["pageins"] = ru["pageins"]
                proc["interrupt_wakeups"] = ru["interrupt_wakeups"]
                proc["idle_wakeups"] = ru["idle_wakeups"]
                proc["open_fds"] = self._fd_count_reader(pid)
            else:
                proc["io_available"] = False
                proc["footprint_bytes"] = proc["rss_bytes"]
                proc["peak_footprint_bytes"] = proc["rss_bytes"]
                proc["phys_read_bytes"] = 0
                proc["phys_written_bytes"] = 0
                proc["logical_written_bytes"] = 0
                proc["pageins"] = 0
                proc["interrupt_wakeups"] = 0
                proc["idle_wakeups"] = 0
                proc["open_fds"] = None
        return procs

    def collect_raw(self, now_ts_ms: int, *, include_processes: bool = True) -> dict[str, Any]:
        """Collect one live macOS telemetry sample."""
        mono = self._clock()
        sysctl_out = self._run(["/usr/sbin/sysctl", "-i", *_SYSCTL_KEYS]) or ""
        smap = parse_sysctl_output(sysctl_out)
        boot_ms = parse_boottime(smap.get("kern.boottime", "")) or now_ts_ms
        uptime_sec = max(0, (now_ts_ms - boot_ms) // 1000)
        ncpu = _safe_int(smap.get("hw.ncpu"), os.cpu_count() or 1)
        clusters, perf_hint, eff_hint = self._get_clusters(smap, ncpu)
        cpu_ticks = self._cpu_ticks_reader()
        try:
            load_avg = os.getloadavg()
        except OSError:
            load_avg = (0.0, 0.0, 0.0)

        p_free, (therm_state, therm_note), fs_types = self._get_slow_system(mono)
        vm_out = self._run(["/usr/bin/vm_stat"]) or ""
        vm_map = parse_vm_stat(vm_out)
        swap_map = parse_swapusage(smap.get("vm.swapusage", ""))
        p_level = _safe_int(smap.get("kern.memorystatus_vm_pressure_level"), 1)
        memsize = _safe_int(smap.get("hw.memsize"))
        memory = build_macos_memory(
            vm_map, memsize, swap_map, p_level, p_free, _list_swapfiles(self._swap_dir)
        )

        ssd_meta = dict(self._get_ssd_meta(mono))
        smart_bundle = self._get_smart(mono)
        extra = smart_bundle["extra_meta"]
        if extra is not None:
            for key in ("model_name", "firmware_rev", "capacity_bytes", "block_size_bytes"):
                if not ssd_meta.get(key) and extra.get(key):
                    ssd_meta[key] = extra[key]
            if ssd_meta["serial_masked"] == "****" and extra["serial_masked"] != "****":
                ssd_meta["serial_masked"] = extra["serial_masked"]
            if ssd_meta["smart_status"] == "Unknown":
                ssd_meta["smart_status"] = extra["smart_status"]

        blk_out = self._run(["/usr/sbin/ioreg", "-c", "IOBlockStorageDriver", "-r", "-d", "1"]) or ""
        block_io = parse_ioreg_block_stats(blk_out)

        batt_out = self._run(["/usr/sbin/ioreg", "-rc", "AppleSmartBattery", "-d", "1"]) or ""
        battery = parse_ioreg_battery(batt_out)

        net_out = self._run(["/usr/sbin/netstat", "-ibn"]) or ""
        network = parse_netstat_ibn(net_out)

        volumes = self._collect_volumes(fs_types)
        processes = self._collect_processes(now_ts_ms) if include_processes else []

        nvme_temp = smart_bundle["smart"].get("temperature_c")
        batt_temp = battery.get("temperature_c")
        zones: list[dict[str, Any]] = []
        if isinstance(nvme_temp, int | float):
            zones.append({"name": "NVMe SSD", "temp_c": float(nvme_temp)})
        if isinstance(batt_temp, int | float):
            zones.append({"name": "Battery", "temp_c": float(batt_temp)})

        open_fds = _safe_int(smap.get("kern.num_files"))
        max_fds = _safe_int(smap.get("kern.maxfiles"))
        fds = {
            "open_fds": open_fds,
            "max_fds": max_fds,
            "max_fds_per_proc": _safe_int(smap.get("kern.maxfilesperproc")),
            "used_pct": round(open_fds / max_fds * 100.0, 2) if max_fds > 0 else 0.0,
            "proc_count": len(processes),
            "max_procs": _safe_int(smap.get("kern.maxproc")),
        }

        host = {
            "hostname": socket.gethostname(),
            "os_name": self.os_name,
            "os_version": self._get_os_version(),
            "kernel_version": platform.release(),
            "arch": platform.machine(),
            "cpu_brand": smap.get("machdep.cpu.brand_string", "") or platform.processor(),
            "uptime_sec": int(uptime_sec),
            "boot_time_ms": int(boot_ms),
            "username": safe_getuser(),
        }

        return {
            "host": host,
            "cpu_ticks": cpu_ticks,
            "cpu_clusters": clusters,
            "perf_hint": perf_hint,
            "eff_hint": eff_hint,
            "load_avg": (float(load_avg[0]), float(load_avg[1]), float(load_avg[2])),
            "memory": memory,
            "ssd_meta": ssd_meta,
            "smart_available": smart_bundle["available"],
            "smart_source": smart_bundle["source_kind"],
            "smart_unavailable_reason": smart_bundle["unavailable_reason"],
            "smart": smart_bundle["smart"],
            "block_io": block_io,
            "volumes": volumes,
            "thermal": {
                "state": therm_state,
                "nvme_temp_c": nvme_temp,
                "battery_temp_c": batt_temp,
                "zones": zones,
                "warning_note": therm_note,
            },
            "battery": battery,
            "network": network,
            "fds": fds,
            "processes": processes,
        }
