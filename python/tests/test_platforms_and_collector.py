"""Tests for platform_macos, platform_linux, and collector."""

from __future__ import annotations

import ctypes
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from agy_guard import collector, platform_linux, platform_macos
from agy_guard.config import GIB, MIB
from tests.conftest import StubPlatform, make_nvme_log, make_raw_process, make_raw_sample


def test_macos_ctypes_error_and_stub_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail_loader(_path: str):
        raise OSError("no dylib")

    assert platform_macos.load_libsystem(_fail_loader) is None
    assert platform_macos.read_iokit_nvme_smart_raw(_fail_loader) is None

    # Fake libsystem for load_libsystem + read_mach_cpu_ticks + rusage + fd_count
    class _Fn:
        def __init__(self, fn):
            self._fn = fn
            self.argtypes = None
            self.restype = None

        def __call__(self, *a):
            return self._fn(*a)

    fake_lib = SimpleNamespace(
        proc_pid_rusage=_Fn(lambda *a: -1),
        proc_pidinfo=_Fn(lambda *a: 0),
        mach_host_self=_Fn(lambda: 1),
        mach_task_self=_Fn(lambda: 2),
        mach_port_deallocate=_Fn(lambda *a: 0),
        host_processor_info=_Fn(lambda *a: -1),
        vm_deallocate=_Fn(lambda *a: 0),
    )
    assert platform_macos.load_libsystem(lambda _p: fake_lib) is fake_lib
    assert platform_macos.read_mach_cpu_ticks(fake_lib) == []
    assert platform_macos.read_proc_rusage(123, fake_lib) is None
    assert platform_macos.read_proc_rusage(0, fake_lib) is None
    assert platform_macos.read_proc_fd_count(123, fake_lib) is None
    assert platform_macos.read_proc_fd_count(-1, fake_lib) is None

    # Two-call proc_pidinfo: NULL returns slot capacity (e.g. 65556*8), buffer call returns actual open FDs (3*8)
    fd_calls = []
    def _two_call(_pid, _flavor, _arg, buf, bufsize):
        fd_calls.append((buf is None, bufsize))
        if buf is None:
            return 65556 * 8
        return 3 * 8
    two_lib = SimpleNamespace(proc_pidinfo=_Fn(_two_call))
    assert platform_macos.read_proc_fd_count(42, two_lib) == 3
    assert fd_calls[0] == (True, 0) and fd_calls[1] == (False, 65556 * 8 + 128)

    # Cap at 8 MiB and negative or zero second-call return -> None; reject pid > INT32_MAX
    cap_calls = []
    def _neg_second(_pid, _flavor, _arg, buf, bufsize):
        cap_calls.append(bufsize)
        return 64 * 1024 * 1024 if buf is None else -1
    assert platform_macos.read_proc_fd_count(42, SimpleNamespace(proc_pidinfo=_Fn(_neg_second))) is None
    assert cap_calls[1] == 8 * 1024 * 1024
    zero_lib = SimpleNamespace(proc_pidinfo=_Fn(lambda _p, _f, _a, buf, _sz: 64 if buf is None else 0))
    assert platform_macos.read_proc_fd_count(42, zero_lib) is None
    assert platform_macos.read_proc_fd_count(0x80000000, two_lib) is None

    # read_mach_cpu_ticks still calls vm_deallocate when ncpu == 0 or info_cnt < ncpu * 4
    for ncpu_val, cnt_val in ((0, 4), (2, 4)):
        deallocs: list[tuple[int, int, int]] = []
        backing = (ctypes.c_int32 * 4)(1, 2, 3, 4)

        def _hpi(_host, _flavor, ncpu_ref, ptr_ref, cnt_ref, _n=ncpu_val, _c=cnt_val, _b=backing):
            ctypes.cast(ncpu_ref, ctypes.POINTER(ctypes.c_uint32))[0] = _n
            ctypes.cast(ptr_ref, ctypes.POINTER(ctypes.POINTER(ctypes.c_int32)))[0] = ctypes.cast(
                _b, ctypes.POINTER(ctypes.c_int32)
            )
            ctypes.cast(cnt_ref, ctypes.POINTER(ctypes.c_uint32))[0] = _c
            return 0

        mach_lib = SimpleNamespace(
            mach_host_self=_Fn(lambda: 1),
            mach_task_self=_Fn(lambda: 2),
            mach_port_deallocate=_Fn(lambda *a: 0),
            host_processor_info=_Fn(_hpi),
            vm_deallocate=_Fn(lambda t, a, sz, _d=deallocs: (_d.append((t, a, sz)) or 0)),
        )
        assert platform_macos.read_mach_cpu_ticks(mach_lib) == []
        assert len(deallocs) == 1 and deallocs[0][2] == cnt_val * 4

    monkeypatch.setattr(platform_macos, "load_libsystem", lambda: None)
    assert platform_macos.read_mach_cpu_ticks() == []
    monkeypatch.undo()

    # Fake IOKit & CF covering NULL guards, IODestroyPlugInInterface, and all failure branches
    class _FakeCF:
        def __init__(self, *, fail_str: bool = False, fail_uuid_on: int = 0):
            self.released: list[int] = []
            self._uuid_calls = 0

            def _mk_str(*_a):
                return None if fail_str else 11

            def _mk_uuid(*_a):
                self._uuid_calls += 1
                if fail_uuid_on and self._uuid_calls == fail_uuid_on:
                    return None
                return 20 + self._uuid_calls

            self.CFStringCreateWithCString = _Fn(_mk_str)
            self.CFUUIDCreateFromString = _Fn(_mk_uuid)
            self.CFUUIDGetUUIDBytes = _Fn(lambda *a: platform_macos.CFUUIDBytes())
            self.CFRelease = _Fn(lambda ref: self.released.append(ref))

    def _run_fake_iokit(mode: str):
        released = []
        destroyed = []
        rel_cb = platform_macos._RELEASE_FN(lambda _self: (released.append(1) or 0))
        read_cb = platform_macos._SMART_READ_FN(lambda _self, _buf: -1)
        smart_vt = platform_macos.IONVMeSMARTVTable(None, platform_macos._QUERY_FN(lambda *a: 0), rel_cb, rel_cb, 1, 0, read_cb)
        smart_vt_ptr = ctypes.c_void_p(0 if mode == "null_smart_vt" else ctypes.addressof(smart_vt))

        def _qi(_self, _uuid, out_ptr):
            if mode == "qi_fail":
                return -1
            out_ptr[0] = ctypes.addressof(smart_vt_ptr)
            return 0

        qi_cb = platform_macos._QUERY_FN(_qi)
        plug_vt = platform_macos.IOCFPlugInVTable(None, qi_cb, rel_cb, rel_cb)
        plug_vt_ptr = ctypes.c_void_p(0 if mode == "null_plug_vt" else ctypes.addressof(plug_vt))

        calls = {"n": 0, "get_matching": 0}

        def _get_matching(_port, _m, it_ref):
            calls["get_matching"] += 1
            if mode == "no_match":
                return -1
            ctypes.cast(it_ref, ctypes.POINTER(ctypes.c_uint32))[0] = 7
            return 0

        def _next(_it):
            calls["n"] += 1
            return 9 if calls["n"] == 1 else 0

        def _create_plug(_svc, _t, _p, plug_ref, _score_ref):
            if mode == "plug_fail":
                return -1
            ctypes.cast(plug_ref, ctypes.POINTER(ctypes.c_void_p))[0] = ctypes.addressof(plug_vt_ptr)
            return 0

        fake_io = SimpleNamespace(
            IOServiceMatching=_Fn(lambda _c: None if mode == "null_matching" else 1),
            IOServiceGetMatchingServices=_Fn(_get_matching),
            IOIteratorNext=_Fn(_next),
            IOObjectRelease=_Fn(lambda _o: 0),
            IOCreatePlugInInterfaceForService=_Fn(_create_plug),
            IODestroyPlugInInterface=_Fn(lambda _p: (destroyed.append(1) or 0)),
        )
        fake_cf = _FakeCF(fail_str=(mode == "null_cfstr"), fail_uuid_on=(2 if mode == "null_uuid" else 0))
        res = platform_macos.read_iokit_nvme_smart_raw(lambda p: fake_io if "IOKit" in p else fake_cf)
        return res, len(released), len(destroyed), fake_cf.released, calls["get_matching"]

    assert _run_fake_iokit("null_cfstr")[:4] == (None, 0, 0, [])
    r_uuid = _run_fake_iokit("null_uuid")
    assert r_uuid[0] is None and None not in r_uuid[3] and 21 in r_uuid[3] and 23 in r_uuid[3]
    assert _run_fake_iokit("null_matching")[4] == 0
    assert _run_fake_iokit("no_match")[0] is None
    assert _run_fake_iokit("plug_fail")[:3] == (None, 0, 0)
    assert _run_fake_iokit("null_plug_vt")[:3] == (None, 0, 1)
    assert _run_fake_iokit("qi_fail")[:3] == (None, 0, 1)
    assert _run_fake_iokit("null_smart_vt")[:3] == (None, 0, 1)
    assert _run_fake_iokit("read_fail")[:3] == (None, 1, 1)


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS live ctypes test")
def test_macos_live_ctypes_smoke() -> None:
    lib = platform_macos.load_libsystem()
    assert lib is not None
    assert platform_macos.load_libsystem() is lib
    ticks = platform_macos.read_mach_cpu_ticks()
    assert len(ticks) >= 1 and len(ticks[0]) == 4
    ru = platform_macos.read_proc_rusage(os.getpid())
    assert ru is not None and ru["footprint_bytes"] > 0
    fds = platform_macos.read_proc_fd_count(os.getpid())
    assert fds is not None and fds > 0
    raw_smart = platform_macos.read_iokit_nvme_smart_raw()
    assert raw_smart is None or len(raw_smart) == 512
    # Second load hits cached IOKit/CoreFoundation handle pair
    pair1 = platform_macos._load_iokit_cf()
    assert pair1 is not None and platform_macos._load_iokit_cf() is pair1


def test_macos_collector_caching_and_fallbacks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert platform_macos._safe_int("nope", 7) == 7
    assert platform_macos._list_swapfiles(str(tmp_path / "missing")) == []

    swap_dir = tmp_path / "vm"
    swap_dir.mkdir()
    (swap_dir / "swapfile0").write_bytes(b"0" * 16)
    (swap_dir / "other").write_bytes(b"x")
    assert platform_macos._list_swapfiles(str(swap_dir)) == [{"name": "swapfile0", "size_bytes": 16}]

    # Simulate stat error on a swapfile entry
    class _BadEntry:
        name = "swapfile1"
        def stat(self, follow_symlinks=False):
            raise OSError("gone")

    class _Ctx:
        def __enter__(self):
            return iter([_BadEntry()])
        def __exit__(self, *a):
            return False

    monkeypatch.setattr(os, "scandir", lambda _p: _Ctx())
    assert platform_macos._list_swapfiles(str(swap_dir)) == []
    monkeypatch.undo()

    now_box = [100.0]
    smartctl_json = json.dumps(
        {
            "model_name": "Fallback SSD",
            "firmware_version": "9.9",
            "serial_number": "SER123456",
            "user_capacity": {"bytes": 512_000_000_000},
            "logical_block_size": 4096,
            "smart_status": {"passed": True},
            "nvme_smart_health_information_log": {"critical_warning": 0, "temperature": 33, "percentage_used": 2},
        }
    )

    seen_sysctl: list[list[str]] = []
    seen_smartctl_ok: list[object] = []

    def _runner(argv, **kwargs):
        cmd = argv[0]
        if cmd == "/usr/bin/sw_vers":
            return "15.2\n"
        if cmd == "/usr/sbin/sysctl":
            seen_sysctl.append(list(argv))
            return (
                "hw.memsize: 17179869184\n"
                "vm.swapusage: total = 1024.00M used = 0.00M free = 1024.00M (encrypted)\n"
                "kern.memorystatus_vm_pressure_level: 1\n"
                "kern.maxfiles: 10000\nkern.num_files: 500\nkern.maxfilesperproc: 1024\nkern.maxproc: 1000\n"
                "kern.boottime: { sec = 1000, usec = 0 }\n"
                "hw.ncpu: 4\nhw.perflevel0.logicalcpu: 2\nhw.perflevel1.logicalcpu: 2\n"
                "hw.perflevel0.name: Efficiency\nhw.perflevel1.name: Performance\n"
            )
        if cmd == "/usr/sbin/ioreg" and "AppleSmartBattery" in argv:
            return 'AppleSmartBattery\n  "CurrentCapacity" = 80\n  "MaxCapacity" = 100\n  "Temperature" = 2950\n'
        if cmd == "/usr/sbin/ioreg" and "IOBlockStorageDriver" in argv:
            return '"Statistics" = {"Bytes (Read)"=100,"Bytes (Write)"=200}\n'
        if cmd == "/bin/df":
            return (
                "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
                "/dev/disk1 1000 500 500 50% /\n"
                "/dev/disk2 1000 500 500 50% /bad\n"
            )
        if cmd == "/bin/ps" and "comm=" in argv[-1]:
            return "10 1 501 u 1.0 0.5 100 200 00:10 S /bin/a\n20 1 0 root 0.0 0.1 50 100 00:20 S /sbin/b\n"
        if cmd == "/bin/ps":
            return "10 /bin/a --flag\n"
        if cmd == "/usr/sbin/smartctl":
            seen_smartctl_ok.append(kwargs.get("ok_returncode"))
            return smartctl_json
        return ""

    def _statvfs(path: str):
        if path == "/bad":
            raise OSError("boom")
        return SimpleNamespace(f_frsize=4096, f_blocks=1000, f_bavail=400)

    def _rusage(pid: int):
        if pid == 10:
            return {
                "footprint_bytes": 1000,
                "peak_footprint_bytes": 2000,
                "phys_read_bytes": 10,
                "phys_written_bytes": 20,
                "logical_written_bytes": 30,
                "pageins": 1,
                "interrupt_wakeups": 2,
                "idle_wakeups": 3,
            }
        return None

    mc = platform_macos.MacOSCollector(
        cmd_runner=_runner,
        smart_reader=lambda: None,
        cpu_ticks_reader=lambda: [(10, 5, 85, 0)] * 4,
        rusage_reader=_rusage,
        fd_count_reader=lambda _p: 9,
        statvfs_fn=_statvfs,
        swap_dir=str(swap_dir),
        clock_fn=lambda: now_box[0],
        path_exists_fn=lambda p: p == "/usr/sbin/smartctl",
    )
    assert mc.read_self_io() == (0, 0)
    monkeypatch.setattr(os, "getloadavg", lambda: (_ for _ in ()).throw(OSError("no")))
    raw = mc.collect_raw(2_000_000)
    monkeypatch.undo()
    assert raw["smart_source"] == "smartctl"
    assert raw["ssd_meta"]["model_name"] == "Fallback SSD"
    assert raw["ssd_meta"]["serial_masked"] == "****3456"
    assert raw["ssd_meta"]["smart_status"] == "Verified"
    assert raw["cpu_clusters"] == ["E", "E", "P", "P"]
    assert len(raw["thermal"]["zones"]) == 2
    assert raw["load_avg"] == (0.0, 0.0, 0.0)
    assert raw["processes"][0]["io_available"] is True
    assert raw["processes"][1]["io_available"] is False
    assert seen_sysctl and seen_sysctl[0][1] == "-i"
    assert len(seen_smartctl_ok) == 1 and callable(seen_smartctl_ok[0])
    assert seen_smartctl_ok[0](8) is True and seen_smartctl_ok[0](64) is True
    assert seen_smartctl_ok[0](1) is False and seen_smartctl_ok[0](2) is False
    # used_pct recomputed after statvfs updated free_bytes (used=500*1024, free=400*4096)
    root_vol = next(v for v in raw["volumes"] if v["mount_point"] == "/")
    expected_used_pct = round((500 * 1024) / (500 * 1024 + 400 * 4096) * 100.0, 2)
    assert root_vol["used_pct"] == expected_used_pct

    # Cached hit on second call
    raw2 = mc.collect_raw(2_002_000, include_processes=False)
    assert raw2["processes"] == [] and raw2["smart_source"] == "smartctl"

    # Unavailable SMART + unknown clusters + iokit raw path + read_self_io hit
    mc_unavail = platform_macos.MacOSCollector(
        cmd_runner=lambda _a: "",
        smart_reader=lambda: None,
        cpu_ticks_reader=lambda: [],
        rusage_reader=lambda _p: {"phys_written_bytes": 55, "logical_written_bytes": 66},
        fd_count_reader=lambda _p: None,
        path_exists_fn=lambda _p: False,
    )
    assert mc_unavail.read_self_io() == (55, 66)
    ru_raw = mc_unavail.collect_raw(10_000, include_processes=False)
    assert ru_raw["smart_available"] is False
    assert all(c == "U" for c in ru_raw["cpu_clusters"])

    mc_iokit = platform_macos.MacOSCollector(
        cmd_runner=lambda a: '"cluster-type" = <"E">' if "cpus" in a else "",
        smart_reader=lambda: make_nvme_log(),
        cpu_ticks_reader=lambda: [(1, 1, 8, 0)],
        rusage_reader=lambda _p: None,
        fd_count_reader=lambda _p: None,
        path_exists_fn=lambda _p: False,
    )
    rk = mc_iokit.collect_raw(10_000, include_processes=False)
    assert rk["smart_available"] is True and rk["smart_source"] == "iokit_nvme_smart"
    assert rk["cpu_clusters"] == ["E"]


def test_linux_collector_full(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proc = tmp_path / "proc"
    sysfs = tmp_path / "sys"
    (proc / "self").mkdir(parents=True)
    (proc / "net").mkdir()
    (proc / "pressure").mkdir()
    (proc / "sys" / "fs").mkdir(parents=True)
    (proc / "sys" / "kernel").mkdir(parents=True)
    (proc / "self" / "io").write_text("write_bytes: 123\nwchar: 456\n", encoding="utf-8")
    (proc / "uptime").write_text("1000.0 500.0\n", encoding="utf-8")
    (proc / "stat").write_text("cpu 10 0 10 80\ncpu0 10 0 10 80\n", encoding="utf-8")
    (proc / "loadavg").write_text("0.5 0.4 0.3 1/10\n", encoding="utf-8")
    (proc / "meminfo").write_text("MemTotal: 1048576 kB\nMemFree: 524288 kB\nMemAvailable: 524288 kB\n", encoding="utf-8")
    (proc / "vmstat").write_text("pswpin 1\npswpout 2\n", encoding="utf-8")
    (proc / "swaps").write_text("Filename Type Size Used Prio\n", encoding="utf-8")
    (proc / "pressure" / "memory").write_text("some avg10=1.0\n", encoding="utf-8")
    (proc / "diskstats").write_text("259 0 nvme0n1 10 0 20 0 30 0 40 0 0 0 0\n", encoding="utf-8")
    (proc / "net" / "dev").write_text("eth0: 100 0 0 0 0 0 0 0 200 0 0 0\n", encoding="utf-8")
    (proc / "sys" / "fs" / "file-nr").write_text("120 0 10000\n", encoding="utf-8")
    (proc / "sys" / "kernel" / "pid_max").write_text("32768\n", encoding="utf-8")
    (proc / "cpuinfo").write_text("model name : Test CPU\n", encoding="utf-8")
    (proc / "mounts").write_text("/dev/nvme0n1p1 / ext4 rw\n/dev/sda1 /err ext4 rw\n/dev/sdb1 /zero ext4 rw\n", encoding="utf-8")

    os_rel = tmp_path / "os-release"
    os_rel.write_text('PRETTY_NAME="TestLinux 1.0"\n', encoding="utf-8")

    # Processes: valid deleted exe, valid normal exe (no cmdline/fd/io), invalid stat
    p1 = proc / "101"
    (p1 / "fd").mkdir(parents=True)
    (p1 / "fd" / "0").write_text("", encoding="utf-8")
    f1 = ["S", "1"] + ["0"] * 20
    f1[11] = "50"
    f1[19] = "100"
    (p1 / "stat").write_text("101 (agy) " + " ".join(f1), encoding="utf-8")
    (p1 / "status").write_text(f"Uid: {os.geteuid()} 0\nVmRSS: 1024 kB\n", encoding="utf-8")
    (p1 / "io").write_text("read_bytes: 10\nwrite_bytes: 20\nwchar: 30\n", encoding="utf-8")
    (p1 / "cmdline").write_bytes(b"/usr/bin/agy\x00--token=secret\x00")
    (p1 / "exe").symlink_to("/usr/bin/agy (deleted)")

    p2 = proc / "102"
    p2.mkdir()
    (p2 / "stat").write_text("102 (worker) " + " ".join(f1), encoding="utf-8")
    (p2 / "status").write_text("Uid: 99999999\n", encoding="utf-8")
    (p2 / "exe").symlink_to("/usr/bin/worker")

    p3 = proc / "103"
    p3.mkdir()
    (p3 / "stat").write_text("103 (noexe) " + " ".join(f1), encoding="utf-8")

    p4 = proc / "104"
    p4.mkdir()
    (p4 / "stat").write_text("broken", encoding="utf-8")

    # sysfs
    nv = sysfs / "class" / "nvme" / "nvme0"
    nv.mkdir(parents=True)
    (nv / "model").write_text("TestNVMe\n", encoding="utf-8")
    (nv / "firmware_rev").write_text("FW0\n", encoding="utf-8")
    (nv / "serial").write_text("12345678\n", encoding="utf-8")
    bq = sysfs / "block" / "nvme0n1" / "queue"
    bq.mkdir(parents=True)
    (bq / "logical_block_size").write_text("4096\n", encoding="utf-8")
    (bq / "discard_max_bytes").write_text("2199023255040\n", encoding="utf-8")
    (sysfs / "block" / "nvme0n1" / "size").write_text("2000\n", encoding="utf-8")

    tz = sysfs / "class" / "thermal"
    (tz / "cooling_device0").mkdir(parents=True)
    (tz / "thermal_zone0").mkdir()
    (tz / "thermal_zone0" / "type").write_text("cpu\n", encoding="utf-8")
    (tz / "thermal_zone0" / "temp").write_text("82000\n", encoding="utf-8")
    (tz / "thermal_zone1").mkdir()
    (tz / "thermal_zone1" / "temp").write_text("bad\n", encoding="utf-8")

    hw = sysfs / "class" / "hwmon"
    (hw / "hwmon0").mkdir(parents=True)
    (hw / "hwmon0" / "name").write_text("nvme\n", encoding="utf-8")
    (hw / "hwmon0" / "temp1_input").write_text("41500\n", encoding="utf-8")
    (hw / "hwmon1").mkdir()

    ps = sysfs / "class" / "power_supply"
    (ps / "AC").mkdir(parents=True)
    (ps / "AC" / "type").write_text("Mains\n", encoding="utf-8")
    (ps / "AC" / "online").write_text("1\n", encoding="utf-8")
    (ps / "BAT0").mkdir()
    (ps / "BAT0" / "type").write_text("Battery\n", encoding="utf-8")
    (ps / "BAT0" / "status").write_text("Discharging\n", encoding="utf-8")
    (ps / "BAT0" / "capacity").write_text("75\n", encoding="utf-8")
    (ps / "BAT0" / "voltage_now").write_text("12000000\n", encoding="utf-8")
    (ps / "BAT0" / "current_now").write_text("1000000\n", encoding="utf-8")
    (ps / "BAT0" / "power_now").write_text("12000000\n", encoding="utf-8")
    (ps / "BAT0" / "energy_full").write_text("45000\n", encoding="utf-8")
    (ps / "BAT0" / "energy_full_design").write_text("50000\n", encoding="utf-8")
    (ps / "BAT0" / "temp").write_text("310\n", encoding="utf-8")

    def _svfs(mnt: str):
        if mnt == "/err":
            raise OSError("no")
        if mnt == "/zero":
            return SimpleNamespace(f_frsize=0, f_blocks=0, f_bavail=0, f_bfree=0)
        return SimpleNamespace(f_frsize=4096, f_blocks=1000, f_bavail=500, f_bfree=500)

    # 1. Unavailable SMART (falls back to hwmon temp)
    lc = platform_linux.LinuxCollector(
        proc_root=proc, sys_root=sysfs, os_release_path=os_rel,
        cmd_runner=lambda _a: None, statvfs_fn=_svfs, path_exists_fn=lambda _p: False,
    )
    assert lc.read_self_io() == (123, 456)
    r1 = lc.collect_raw(2_000_000)
    assert r1["host"]["os_version"] == "TestLinux 1.0"
    assert r1["host"]["cpu_brand"] == "Test CPU"
    assert r1["smart_available"] is False and r1["smart"]["temperature_c"] == 41.5
    assert r1["thermal"]["state"] == "serious"
    assert r1["battery"]["power_watts"] == -12.0 and r1["battery"]["amperage_ma"] == -1000
    assert r1["battery"]["health_pct"] == 90.0 and r1["battery"]["temperature_c"] == 31.0
    assert len(r1["volumes"]) == 1 and r1["volumes"][0]["is_primary_data"] is True
    by_pid = {p["pid"]: p for p in r1["processes"]}
    assert by_pid[101]["is_stale_binary"] is True and "secret" not in by_pid[101]["cmdline_redacted"]
    assert by_pid[102]["user"] == "99999999" and by_pid[102]["open_fds"] is None
    assert by_pid[103]["exe_path"] == "noexe"

    # Second sample hits CPU delta + SMART cache + uid cache + power_now absent branch
    (ps / "BAT0" / "power_now").unlink()
    r2 = lc.collect_raw(2_002_000)
    assert r2["battery"]["power_watts"] == -12.0

    # Verify _read_ssd_meta matches controller from nvme1n1 (not entries[0]=nvme0) and ignores non-NVMe
    nv1 = sysfs / "class" / "nvme" / "nvme1"
    nv1.mkdir(parents=True)
    (nv1 / "model").write_text("SecondNVMe\n", encoding="utf-8")
    (nv1 / "firmware_rev").write_text("FW1\n", encoding="utf-8")
    (nv1 / "serial").write_text("99990001\n", encoding="utf-8")
    assert lc._read_ssd_meta("nvme1n1")["model_name"] == "SecondNVMe"
    assert lc._read_ssd_meta("nvme1n1")["serial_masked"] == "****0001"
    assert lc._read_ssd_meta("sda")["model_name"] == ""
    assert lc._read_ssd_meta("nvme9n1")["model_name"] == ""

    # 2. smartctl branch (with empty sysfs nvme metadata so extra_meta fills in)
    (nv / "model").write_text("", encoding="utf-8")
    (nv / "serial").write_text("", encoding="utf-8")
    sc_out = json.dumps({
        "model_name": "SC-NVMe", "firmware_version": "1", "serial_number": "ABCD9999",
        "smart_status": {"passed": True},
        "nvme_smart_health_information_log": {"critical_warning": 0, "temperature": 38},
    })
    lin_ok_fns = []
    lc_sc = platform_linux.LinuxCollector(
        proc_root=proc, sys_root=sysfs, os_release_path=os_rel,
        cmd_runner=lambda _a, **kw: (lin_ok_fns.append(kw.get("ok_returncode")) or sc_out),
        statvfs_fn=_svfs,
        path_exists_fn=lambda p: p == "/usr/sbin/smartctl",
    )
    rsc = lc_sc.collect_raw(3_000_000, include_processes=False)
    assert rsc["smart_source"] == "smartctl" and rsc["ssd_meta"]["model_name"] == "SC-NVMe"
    assert rsc["ssd_meta"]["serial_masked"] == "****9999"
    assert lin_ok_fns[0](8) is True and lin_ok_fns[0](64) is True and lin_ok_fns[0](1) is False

    # 3. nvme-cli branch
    nc_out = json.dumps({"critical_warning": 0, "temperature": 305})
    lc_nc = platform_linux.LinuxCollector(
        proc_root=proc, sys_root=sysfs, os_release_path=os_rel,
        cmd_runner=lambda _a: nc_out, statvfs_fn=_svfs,
        path_exists_fn=lambda p: p == "/usr/sbin/nvme",
    )
    assert lc_nc.collect_raw(3_000_000, include_processes=False)["smart_source"] == "nvme_cli"

    # 4. Missing proc/sys + no battery inside power_supply + sysconf error fallback
    empty_sys = tmp_path / "esys"
    (empty_sys / "class" / "power_supply").mkdir(parents=True)
    lc_empty = platform_linux.LinuxCollector(
        proc_root=tmp_path / "nope", sys_root=empty_sys, os_release_path=tmp_path / "no",
        path_exists_fn=lambda _p: False,
    )
    re_ = lc_empty.collect_raw(1000)
    assert re_["battery"]["present"] is False and re_["processes"] == []
    lc_nops = platform_linux.LinuxCollector(proc_root=tmp_path / "nope", sys_root=tmp_path / "nosys", path_exists_fn=lambda _p: False)
    assert lc_nops.collect_raw(1000, include_processes=False)["battery"]["present"] is False

    monkeypatch.setattr(os, "sysconf", lambda _k: (_ for _ in ()).throw(OSError("no")))
    assert platform_linux._default_clk_tck() == 100
    assert platform_linux._default_page_size() == 4096


def test_collector_deltas_heuristics_queries_and_metrics(tmp_path: Path) -> None:
    assert isinstance(collector.create_platform_collector("darwin"), platform_macos.MacOSCollector)
    assert isinstance(collector.create_platform_collector("linux"), platform_linux.LinuxCollector)
    with pytest.raises(RuntimeError):
        collector.create_platform_collector("win32")

    # Protection checks
    assert collector.check_process_protection(1, 0, "launchd", self_pid=10, parent_pid=9, current_uid=501)[0]
    assert collector.check_process_protection(10, 501, "x", self_pid=10, parent_pid=9, current_uid=501)[0]
    assert collector.check_process_protection(9, 501, "x", self_pid=10, parent_pid=9, current_uid=501)[0]
    assert collector.check_process_protection(50, 501, "WindowServer", self_pid=10, parent_pid=9, current_uid=501)[0]
    assert collector.check_process_protection(51, 501, "keepme", self_pid=10, parent_pid=9, current_uid=501, extra_protected=["keepme"])[0]
    assert collector.check_process_protection(52, 0, "other", self_pid=10, parent_pid=9, current_uid=501)[0]
    assert not collector.check_process_protection(52, 0, "other", self_pid=10, parent_pid=9, current_uid=0)[0]

    # Stale binary check
    bin_file = tmp_path / "agy"
    bin_file.write_text("bin", encoding="utf-8")
    assert collector._is_binary_newer_than_start("", 0) is False
    assert collector._is_binary_newer_than_start(str(tmp_path / "missing"), 0) is False
    assert collector._is_binary_newer_than_start(str(bin_file), 1000) is True

    samples = []
    for i in range(5):
        procs = [
            make_raw_process(100, ppid=1, uid=501, name="agy", exe_path=str(bin_file), start_time_ms=1000,
                             cpu_pct=60.0, footprint_bytes=(300 + i * 20) * MIB,
                             phys_read_bytes=1000 + i * 1000, phys_written_bytes=10_000 + i * 10 * MIB,
                             logical_written_bytes=10_000 + i * 5 * MIB, open_fds=None),
            make_raw_process(101, ppid=100, uid=501, name="language_server", exe_path="/opt/language_server",
                             start_time_ms=1000, cpu_pct=5.0, footprint_bytes=50 * MIB, open_fds=20),
            make_raw_process(102, ppid=9999, uid=501, name="orphan_tool", exe_path="/opt/orphan_tool",
                             start_time_ms=1000, cpu_pct=0.0, footprint_bytes=10 * MIB),
        ]
        samples.append(
            make_raw_sample(
                cpu_ticks=[(100 + i * 20, 50 + i * 10, 850 + i * 70, 0), (200 + i * 10, 50, 750 + i * 90, 0)],
                boot_read=10 * GIB + i * 4 * MIB,
                boot_write=2 * GIB + i * 10 * MIB,
                swapins=i * 4096,
                swapouts=i * 8192,
                rx_bytes=1000 + i * 500,
                tx_bytes=2000 + i * 1000,
                processes=procs,
                smart_overrides={"temperature_c": None} if i == 4 else None,
            )
        )

    plat = StubPlatform(samples, self_io=(7, 8))
    col = collector.TelemetryCollector(plat, self_pid=999, parent_pid=998, current_uid=501)
    assert col.get_latest_snapshot() is None
    assert col.read_self_io() == (7, 8)
    for i in range(5):
        snap, procs, deltas = col.collect(ts_ms=1_700_000_000_000 + i * 5000)

    assert snap["sample_seq"] == 5
    assert snap["ssd"]["io"]["write_bps"] == 2 * MIB
    assert snap["ssd"]["endurance"]["rolling_gb_per_day"] is not None
    assert snap["processes_summary"]["orphan_agy_count"] == 1
    assert snap["processes_summary"]["duplicate_ls_count"] == 1
    assert snap["processes_summary"]["leak_suspect_count"] == 1
    assert snap["processes_summary"]["indexing_loop_suspect_count"] == 1
    assert deltas["agy_write_delta_bytes"] == 10 * MIB
    assert col.get_agy_write_totals()[0] > 0
    assert col.get_latest_snapshot() is snap
    assert 100 in col.get_processes_by_pid()

    q1 = col.query_processes(category="antigravity", sort="open_fds", order="asc", limit=10)
    assert q1["returned_processes"] == 2
    q2 = col.query_processes(orphans_only=True, q="orphan")
    assert [p["pid"] for p in q2["processes"]] == [102]
    q3 = col.query_processes(sort="name", order="asc")
    assert q3["processes"][0]["name"] == "agy"

    det = col.get_process_detail(101)
    assert det is not None and det["parent_chain"][0]["pid"] == 100
    det_parent = col.get_process_detail(100)
    assert det_parent is not None and det_parent["children"][0]["pid"] == 101
    assert col.get_process_detail(99999) is None

    # OpenMetrics omits None temperature_c and escapes mount labels
    snap["volumes"][0]["mount_point"] = '/mnt/"a"\\b\nc'
    om = collector.format_openmetrics(snap)
    assert "agy_guard_health_score" in om
    assert "agy_guard_nvme_temperature_celsius" not in om
    assert 'mount="/mnt/\\"a\\"\\\\b\\nc"' in om
    assert 'agy_guard_alerts_open{severity="critical"}' in om

    # _prev_proc_ts_ms stays independent when include_processes=False runs between process samples
    p_t0 = [make_raw_process(200, uid=501, name="writer", start_time_ms=1000, phys_written_bytes=0)]
    p_t2 = [make_raw_process(200, uid=501, name="writer", start_time_ms=1000, phys_written_bytes=4 * MIB)]
    col_dt = collector.TelemetryCollector(
        StubPlatform([
            make_raw_sample(processes=p_t0),
            make_raw_sample(processes=p_t0),
            make_raw_sample(processes=p_t2),
        ]),
        self_pid=999,
        parent_pid=998,
        current_uid=501,
    )
    col_dt.collect(ts_ms=10_000, include_processes=True)
    col_dt.collect(ts_ms=13_000, include_processes=False)
    _, procs_t2, _ = col_dt.collect(ts_ms=14_000, include_processes=True)
    # 4 MiB over 4.0s (10_000 -> 14_000), NOT 1.0s (13_000 -> 14_000)
    assert procs_t2[0]["write_bps"] == float(MIB)
    replacement = {"sample_seq": 777}
    col_dt.set_latest_snapshot(replacement)
    assert col_dt.get_latest_snapshot() is replacement
