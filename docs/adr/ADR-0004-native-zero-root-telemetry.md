# ADR-0004: Zero-Root Native Telemetry and Zero-Lock SQLite Inspection

- **Status:** Accepted
- **Date:** 2026-12-15
- **Author:** Professor Ash (ash@keyexchange.org)

## Context

Most workstation SSD-health guides tell users to install `smartmontools` via Homebrew and run `sudo fs_usage` or `sudo iotop`. On managed enterprise laptops, users often lack `sudo`, cannot install extra binaries, and cannot risk locking or mutating Antigravity's active SQLite databases.

## Decision

1. **macOS NVMe SMART without root or `smartctl`:** Call Apple's `IOKit` `IOCreatePlugInInterfaceForService` against `IONVMeBlockStorageDevice` using `NVMeSMARTLib.plugin` (`IONVMeSMARTInterface::SMARTReadData`) to read the standard 512-byte NVMe SMART / Health Information Log (Log Page `0x02`). Cache SMART reads for 30 seconds while sampling `IOBlockStorageDriver` counters every tick for live throughput and IOPS.
2. **macOS per-process disk writes and memory footprint without root:** Call `libproc`'s `proc_pid_rusage(pid, RUSAGE_INFO_V4, ...)` for physical bytes written/read, logical bytes written, physical footprint, peak footprint, pageins, and wakeups, plus `proc_pidinfo(pid, PROC_PIDLISTFDS, ...)` for open file descriptors. This distinguishes true `ri_phys_footprint` from uncommitted 64-bit virtual address space (`VSZ`), avoiding false alarms on 1.8 TB Chromium/V8 pointer-compression reservations.
3. **macOS per-core CPU and cluster topology:** Call Mach `host_processor_info` (`PROCESSOR_CPU_LOAD_INFO`) and always free the returned buffer with `vm_deallocate`. Read `IODeviceTree` `cpus` `cluster-type` once at startup to label Efficiency (`E`) and Performance (`P`) cores accurately.
4. **Linux telemetry:** Read `/proc/{stat,meminfo,vmstat,swaps,loadavg,uptime,diskstats,net/dev,mounts}`, `/proc/sys/fs/file-nr`, `/proc/sys/kernel/pid_max`, `/proc/<pid>/{stat,status,io,cmdline,fd,exe}` (including `(deleted)` detection for stale binaries), and `/sys/class/{nvme,thermal,power_supply}`. Use `smartctl -j -a` or `nvme smart-log -o json` when installed and permitted; otherwise return `available: false` with a plain explanation instead of fabricating values.
5. **Zero-lock SQLite and WAL inspection:** Read only the first 100 bytes of each `.db` file (SQLite file header: magic, `page_size` at offset 16, `file_change_counter` at 24, `page_count` at 28, `freelist_count` at 36) and the first 32 bytes of each `.db-wal` file (checkpoint sequence and salt-1/salt-2), plus `stat()`. This never acquires a SQLite lock, never creates `-wal`/`-shm` sidecar files, and leaves every inspected database's SHA-256 unchanged.
6. **Bounded fast scanning:** Default Antigravity scans inspect only `brain/*/.system_generated/tasks/`, `conversations/*.db`, `annotations/`, `daemon/`, `crashes/`, and `log/` instead of recursively walking tens of gigabytes of artifacts. Full recursive directory sizing is opt-in (`--deep` / `include_deep_sizes: true`).

## Consequences

- On macOS, `proc_pid_rusage` succeeds for processes owned by the current user and returns an error for root-owned system daemons; those processes report `io_available: false` cleanly rather than `0` presented as exact.
- Inside unprivileged Linux containers without NVMe device passthrough, NVMe SMART reports `available: false` with an explicit reason while `/proc/diskstats` and container CPU/memory/process telemetry continue to work.
- Windows native collectors are not yet built in v1.0.0 and are tracked as `PLANNED` in [docs/PARITY.md](../PARITY.md).
