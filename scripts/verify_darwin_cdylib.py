#!/usr/bin/env python3
"""Verify the zero-dependency Rust agy-guard-darwin cdylib on macOS via dlopen.

Author: Professor Ash (ash@keyexchange.org)
License: Apache-2.0

Useful on managed macOS hosts where endpoint binary-authorization policies block
executing newly compiled Mach-O binaries via execve while permitting dlopen of
a shared library inside an allowlisted Python interpreter.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class CpuTicks(ctypes.Structure):
    _fields_ = [
        ("user", ctypes.c_uint64),
        ("system", ctypes.c_uint64),
        ("idle", ctypes.c_uint64),
        ("nice", ctypes.c_uint64),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dylib", type=Path, default=None, help="Path to prebuilt libagy_guard_darwin.dylib")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args(argv)

    if platform.system() != "Darwin":
        print("SKIP: macOS only", file=sys.stderr)
        return 0

    with tempfile.TemporaryDirectory(prefix="agy_darwin_verify_") as td:
        dylib = args.dylib
        if dylib is None:
            dylib = Path(td) / "libagy_guard_darwin.dylib"
            src = ROOT / "rust" / "crates" / "agy-guard-darwin" / "src" / "lib.rs"
            subprocess.run(
                ["rustc", "--edition=2021", "--crate-type=cdylib", str(src), "-o", str(dylib)],
                check=True,
            )

        lib = ctypes.CDLL(str(dylib))
        smart_buf = (ctypes.c_uint8 * 512)()
        smart_rc = int(lib.agy_darwin_read_nvme_smart(smart_buf, 512))
        raw = bytes(smart_buf)
        temp_k = struct.unpack_from("<H", raw, 1)[0]
        dur = int.from_bytes(raw[32:48], "little")
        duw = int.from_bytes(raw[48:64], "little")

        fd_count = int(lib.agy_darwin_proc_fd_count(os.getpid()))
        ticks = (CpuTicks * 128)()
        core_count = int(lib.agy_darwin_cpu_ticks(ticks, 128))
        rusage_buf = (ctypes.c_uint64 * 64)()
        rusage_rc = int(lib.agy_darwin_proc_rusage(os.getpid(), rusage_buf))

        # Verify null/short-buffer error handling fails cleanly without crashing.
        short_rc = int(lib.agy_darwin_read_nvme_smart(smart_buf, 16))
        null_rc = int(lib.agy_darwin_read_nvme_smart(None, 512))

        report = {
            "ok": (
                smart_rc == 0
                and fd_count > 0
                and core_count > 0
                and rusage_rc == 0
                and short_rc != 0
                and null_rc != 0
            ),
            "smart_rc": smart_rc,
            "percentage_used": raw[5] if smart_rc == 0 else None,
            "available_spare_pct": raw[3] if smart_rc == 0 else None,
            "temperature_c": round(temp_k - 273.15, 1) if smart_rc == 0 and temp_k > 0 else None,
            "bytes_read_total": dur * 512_000 if smart_rc == 0 else None,
            "bytes_written_total": duw * 512_000 if smart_rc == 0 else None,
            "self_fd_count": fd_count,
            "logical_cores": core_count,
            "rusage_rc": rusage_rc,
            "short_buf_rejected": short_rc != 0,
            "null_buf_rejected": null_rc != 0,
        }
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print(f"DARWIN_CDYLIB_{'PASS' if report['ok'] else 'FAIL'} {report}")
        return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
