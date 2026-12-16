//! Zero-dependency macOS IOKit, libproc, and Mach telemetry bindings.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0
//!
//! On macOS, this crate links directly against `IOKit`, `CoreFoundation`, and
//! `libSystem` with zero external crates and zero `build.rs`, so it can be
//! built both as an `rlib` and as a standalone `cdylib`. On non-macOS targets,
//! every function returns a clean `Err("macOS only")` without allocating or
//! invoking platform syscalls.

/// Size of an NVMe SMART / Health Information Log Page (`0x02`) in bytes.
pub const NVME_SMART_LOG_LEN: usize = 512;

/// Subset of `rusage_info_v4` returned by `proc_pid_rusage(pid, 4, ...)`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcRusage {
    pub resident_size: u64,
    pub wired_size: u64,
    pub phys_footprint: u64,
    pub peak_phys_footprint: u64,
    pub diskio_bytes_read: u64,
    pub diskio_bytes_written: u64,
    pub logical_writes: u64,
    pub pageins: u64,
    pub interrupt_wakeups: u64,
    pub pkg_idle_wakeups: u64,
    pub user_time: u64,
    pub system_time: u64,
}

/// Per-logical-core CPU tick counters from Mach `host_processor_info`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuTicks {
    pub user: u64,
    pub system: u64,
    pub idle: u64,
    pub nice: u64,
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{CpuTicks, ProcRusage, NVME_SMART_LOG_LEN};
    use std::ffi::{c_char, c_int, c_void};
    use std::ptr;

    type KernReturn = c_int;
    type IoReturn = c_int;
    type IoObject = u32;
    type IoIterator = u32;
    type IoService = u32;
    type MachPort = u32;
    type Natural = u32;
    type Integer = c_int;
    type VmAddress = usize;
    type VmSize = usize;
    type CfAllocatorRef = *const c_void;
    type CfMutableDictionaryRef = *mut c_void;
    type CfUuidRef = *const c_void;
    type CfStringRef = *const c_void;
    type CfTypeRef = *const c_void;
    type HResult = i32;
    type ULong = u32;

    const KERN_SUCCESS: KernReturn = 0;
    const IO_OBJECT_NULL: IoObject = 0;
    const RUSAGE_INFO_V4: c_int = 4;
    const PROC_PIDLISTFDS: c_int = 1;
    const PROC_FDINFO_SIZE: usize = 8;
    const PROCESSOR_CPU_LOAD_INFO: c_int = 2;
    const CPU_STATE_MAX: usize = 4;
    const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CfUuidBytes {
        bytes: [u8; 16],
    }

    #[repr(C)]
    struct IoCfPlugInInterface {
        _reserved: *mut c_void,
        query_interface: unsafe extern "C" fn(
            this_ptr: *mut c_void,
            iid: CfUuidBytes,
            ppv: *mut *mut c_void,
        ) -> HResult,
        add_ref: unsafe extern "C" fn(this_ptr: *mut c_void) -> ULong,
        release: unsafe extern "C" fn(this_ptr: *mut c_void) -> ULong,
        version: u16,
        revision: u16,
        probe: *const c_void,
        start: *const c_void,
        stop: *const c_void,
    }

    #[repr(C)]
    struct IoNvmeSmartInterface {
        _reserved: *mut c_void,
        query_interface: unsafe extern "C" fn(
            this_ptr: *mut c_void,
            iid: CfUuidBytes,
            ppv: *mut *mut c_void,
        ) -> HResult,
        add_ref: unsafe extern "C" fn(this_ptr: *mut c_void) -> ULong,
        release: unsafe extern "C" fn(this_ptr: *mut c_void) -> ULong,
        version: u16,
        revision: u16,
        smart_read_data:
            unsafe extern "C" fn(interface: *mut c_void, data: *mut [u8; 512]) -> IoReturn,
    }

    /// Exact layout of macOS `struct rusage_info_v4` (`<sys/resource.h>`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RusageInfoV4 {
        ri_uuid: [u8; 16],
        ri_user_time: u64,
        ri_system_time: u64,
        ri_pkg_idle_wkups: u64,
        ri_interrupt_wkups: u64,
        ri_pageins: u64,
        ri_wired_size: u64,
        ri_resident_size: u64,
        ri_phys_footprint: u64,
        ri_proc_start_abstime: u64,
        ri_proc_exit_abstime: u64,
        ri_child_user_time: u64,
        ri_child_system_time: u64,
        ri_child_pkg_idle_wkups: u64,
        ri_child_interrupt_wkups: u64,
        ri_child_pageins: u64,
        ri_child_elapsed_abstime: u64,
        ri_diskio_bytesread: u64,
        ri_diskio_byteswritten: u64,
        ri_cpu_time_qos_default: u64,
        ri_cpu_time_qos_maintenance: u64,
        ri_cpu_time_qos_background: u64,
        ri_cpu_time_qos_utility: u64,
        ri_cpu_time_qos_legacy: u64,
        ri_cpu_time_qos_user_initiated: u64,
        ri_cpu_time_qos_user_interactive: u64,
        ri_billed_system_time: u64,
        ri_serviced_system_time: u64,
        ri_logical_writes: u64,
        ri_lifetime_max_phys_footprint: u64,
        ri_instructions: u64,
        ri_cycles: u64,
        ri_billed_energy: u64,
        ri_serviced_energy: u64,
        ri_interval_max_phys_footprint: u64,
        ri_runnable_time: u64,
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFUUIDGetConstantUUIDWithBytes(
            alloc: CfAllocatorRef,
            b0: u8,
            b1: u8,
            b2: u8,
            b3: u8,
            b4: u8,
            b5: u8,
            b6: u8,
            b7: u8,
            b8: u8,
            b9: u8,
            b10: u8,
            b11: u8,
            b12: u8,
            b13: u8,
            b14: u8,
            b15: u8,
        ) -> CfUuidRef;
        fn CFUUIDGetUUIDBytes(uuid: CfUuidRef) -> CfUuidBytes;
        fn CFStringCreateWithCString(
            alloc: CfAllocatorRef,
            c_str: *const c_char,
            encoding: u32,
        ) -> CfStringRef;
        fn CFRelease(cf: CfTypeRef);
        fn CFBooleanGetValue(boolean: CfTypeRef) -> u8;
        fn CFGetTypeID(cf: CfTypeRef) -> usize;
        fn CFBooleanGetTypeID() -> usize;
    }

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        fn IOServiceMatching(name: *const c_char) -> CfMutableDictionaryRef;
        fn IOServiceGetMatchingServices(
            main_port: MachPort,
            matching: CfMutableDictionaryRef,
            existing: *mut IoIterator,
        ) -> KernReturn;
        fn IOIteratorNext(iterator: IoIterator) -> IoObject;
        fn IOObjectRelease(object: IoObject) -> KernReturn;
        fn IORegistryEntryCreateCFProperty(
            entry: IoObject,
            key: CfStringRef,
            allocator: CfAllocatorRef,
            options: u32,
        ) -> CfTypeRef;
        fn IOCreatePlugInInterfaceForService(
            service: IoService,
            plugin_type: CfUuidRef,
            interface_type: CfUuidRef,
            the_interface: *mut *mut *mut IoCfPlugInInterface,
            the_score: *mut i32,
        ) -> KernReturn;
        fn IODestroyPlugInInterface(interface: *mut *mut IoCfPlugInInterface) -> KernReturn;
    }

    #[link(name = "System")]
    extern "C" {
        static mach_task_self_: MachPort;
        fn mach_host_self() -> MachPort;
        fn mach_port_deallocate(task: MachPort, name: MachPort) -> KernReturn;
        fn host_processor_info(
            host: MachPort,
            flavor: c_int,
            out_processor_count: *mut Natural,
            out_processor_info: *mut *mut Integer,
            out_processor_info_cnt: *mut Natural,
        ) -> KernReturn;
        fn vm_deallocate(target_task: MachPort, address: VmAddress, size: VmSize) -> KernReturn;
        fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
        fn proc_pidinfo(
            pid: c_int,
            flavor: c_int,
            arg: u64,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
    }

    unsafe fn is_nvme_smart_capable(service: IoService) -> bool {
        let key = CFStringCreateWithCString(
            ptr::null(),
            b"NVMe SMART Capable\0".as_ptr().cast::<c_char>(),
            CF_STRING_ENCODING_UTF8,
        );
        if key.is_null() {
            return false;
        }
        let val = IORegistryEntryCreateCFProperty(service, key, ptr::null(), 0);
        CFRelease(key);
        if val.is_null() {
            return false;
        }
        let capable = CFGetTypeID(val) == CFBooleanGetTypeID() && CFBooleanGetValue(val) != 0;
        CFRelease(val);
        capable
    }

    unsafe fn query_smart_for_service(
        service: IoService,
        plugin_type: CfUuidRef,
        plugin_iface_id: CfUuidRef,
        smart_iface_bytes: CfUuidBytes,
    ) -> Result<[u8; NVME_SMART_LOG_LEN], String> {
        let mut plugin: *mut *mut IoCfPlugInInterface = ptr::null_mut();
        let mut score: i32 = 0;
        let kr = IOCreatePlugInInterfaceForService(
            service,
            plugin_type,
            plugin_iface_id,
            &mut plugin,
            &mut score,
        );
        if kr != KERN_SUCCESS || plugin.is_null() || (*plugin).is_null() {
            return Err(format!(
                "IOCreatePlugInInterfaceForService failed ({kr:#x})"
            ));
        }

        let mut smart_raw: *mut c_void = ptr::null_mut();
        let hr = ((*(*plugin)).query_interface)(
            plugin.cast::<c_void>(),
            smart_iface_bytes,
            &mut smart_raw,
        );

        let smart = smart_raw.cast::<*mut IoNvmeSmartInterface>();
        if hr != 0 || smart.is_null() || (*smart).is_null() {
            let _ = IODestroyPlugInInterface(plugin);
            return Err(format!(
                "QueryInterface for IONVMeSMARTInterface failed ({hr:#x})"
            ));
        }

        let mut buf = [0u8; NVME_SMART_LOG_LEN];
        // Keep the IOCFPlugInInterface alive until SMARTReadData finishes;
        // IODestroyPlugInInterface stops the plugin and closes the user client.
        let rc = ((*(*smart)).smart_read_data)(smart.cast::<c_void>(), &mut buf);
        let _ = ((*(*smart)).release)(smart.cast::<c_void>());
        let _ = IODestroyPlugInInterface(plugin);

        if rc != KERN_SUCCESS {
            return Err(format!("SMARTReadData failed ({rc:#x})"));
        }
        Ok(buf)
    }

    pub fn read_nvme_smart() -> Result<[u8; NVME_SMART_LOG_LEN], String> {
        // SAFETY: All CoreFoundation/IOKit calls follow Apple ownership rules:
        // constant UUIDs are never released, matching dicts are consumed by
        // IOServiceGetMatchingServices, and iterators/services/plugins/COM
        // interfaces are released on every exit path.
        unsafe {
            // kIONVMeSMARTUserClientTypeID: AA0FA6F9-C2D6-457F-B10B-59A13253292F
            let plugin_type = CFUUIDGetConstantUUIDWithBytes(
                ptr::null(),
                0xAA,
                0x0F,
                0xA6,
                0xF9,
                0xC2,
                0xD6,
                0x45,
                0x7F,
                0xB1,
                0x0B,
                0x59,
                0xA1,
                0x32,
                0x53,
                0x29,
                0x2F,
            );
            // kIOCFPlugInInterfaceID: C244E858-109C-11D4-91D4-0050E4C6426F
            let plugin_iface_id = CFUUIDGetConstantUUIDWithBytes(
                ptr::null(),
                0xC2,
                0x44,
                0xE8,
                0x58,
                0x10,
                0x9C,
                0x11,
                0xD4,
                0x91,
                0xD4,
                0x00,
                0x50,
                0xE4,
                0xC6,
                0x42,
                0x6F,
            );
            // kIONVMeSMARTInterfaceID: CCD1DB19-FD9A-4DAF-BF95-12454B230AB6
            let smart_iface_id = CFUUIDGetConstantUUIDWithBytes(
                ptr::null(),
                0xCC,
                0xD1,
                0xDB,
                0x19,
                0xFD,
                0x9A,
                0x4D,
                0xAF,
                0xBF,
                0x95,
                0x12,
                0x45,
                0x4B,
                0x23,
                0x0A,
                0xB6,
            );
            if plugin_type.is_null() || plugin_iface_id.is_null() || smart_iface_id.is_null() {
                return Err("Failed to initialize IOKit NVMe SMART UUIDs".to_string());
            }
            let smart_iface_bytes = CFUUIDGetUUIDBytes(smart_iface_id);

            let classes: [&[u8]; 2] = [b"IOBlockStorageDevice\0", b"IONVMeController\0"];
            let mut last_err = "No NVMe SMART-capable IOKit device found".to_string();

            for (idx, class_name) in classes.iter().enumerate() {
                let matching = IOServiceMatching(class_name.as_ptr().cast::<c_char>());
                if matching.is_null() {
                    continue;
                }
                let mut iter: IoIterator = IO_OBJECT_NULL;
                let kr = IOServiceGetMatchingServices(0, matching, &mut iter);
                if kr != KERN_SUCCESS || iter == IO_OBJECT_NULL {
                    if iter != IO_OBJECT_NULL {
                        let _ = IOObjectRelease(iter);
                    }
                    continue;
                }
                loop {
                    let service = IOIteratorNext(iter);
                    if service == IO_OBJECT_NULL {
                        break;
                    }
                    let should_try = idx > 0 || is_nvme_smart_capable(service);
                    let res = if should_try {
                        Some(query_smart_for_service(
                            service,
                            plugin_type,
                            plugin_iface_id,
                            smart_iface_bytes,
                        ))
                    } else {
                        None
                    };
                    let _ = IOObjectRelease(service);
                    if let Some(Ok(buf)) = res {
                        let _ = IOObjectRelease(iter);
                        return Ok(buf);
                    }
                    if let Some(Err(e)) = res {
                        last_err = e;
                    }
                }
                let _ = IOObjectRelease(iter);
            }
            Err(last_err)
        }
    }

    pub fn proc_rusage(pid: i32) -> Result<ProcRusage, String> {
        if pid < 0 {
            return Err("Invalid negative PID".to_string());
        }
        // SAFETY: `RusageInfoV4` matches `<sys/resource.h>` byte-for-byte and is
        // zero-initialized before being passed to `proc_pid_rusage` with flavor 4.
        unsafe {
            let mut raw: RusageInfoV4 = std::mem::zeroed();
            let rc = proc_pid_rusage(pid, RUSAGE_INFO_V4, (&mut raw as *mut RusageInfoV4).cast());
            if rc != 0 {
                return Err(format!("proc_pid_rusage failed for pid {pid}"));
            }
            Ok(ProcRusage {
                resident_size: raw.ri_resident_size,
                wired_size: raw.ri_wired_size,
                phys_footprint: raw.ri_phys_footprint,
                peak_phys_footprint: raw.ri_lifetime_max_phys_footprint,
                diskio_bytes_read: raw.ri_diskio_bytesread,
                diskio_bytes_written: raw.ri_diskio_byteswritten,
                logical_writes: raw.ri_logical_writes,
                pageins: raw.ri_pageins,
                interrupt_wakeups: raw.ri_interrupt_wkups,
                pkg_idle_wakeups: raw.ri_pkg_idle_wkups,
                user_time: raw.ri_user_time,
                system_time: raw.ri_system_time,
            })
        }
    }

    pub fn proc_fd_count(pid: i32) -> Result<u32, String> {
        if pid <= 0 {
            return Err("Invalid PID".to_string());
        }
        // SAFETY: First call queries required buffer size with null buffer;
        // second call writes into a properly sized, 8-byte-aligned `Vec<u64>` owned by us.
        unsafe {
            let needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, ptr::null_mut(), 0);
            if needed <= 0 {
                return Err(format!(
                    "proc_pidinfo(PROC_PIDLISTFDS) failed for pid {pid}"
                ));
            }
            const WORD_SIZE: usize = std::mem::size_of::<u64>();
            let max_aligned = (i32::MAX as usize / WORD_SIZE) * WORD_SIZE;
            let cap = (needed as usize)
                .saturating_add(PROC_FDINFO_SIZE * 16)
                .min(max_aligned);
            let elems = cap.div_ceil(WORD_SIZE);
            let cap_i32 = (elems * WORD_SIZE) as i32;
            let mut buf = vec![0u64; elems];
            let actual = proc_pidinfo(
                pid,
                PROC_PIDLISTFDS,
                0,
                buf.as_mut_ptr().cast::<c_void>(),
                cap_i32,
            );
            if actual < 0 {
                return Err(format!(
                    "proc_pidinfo(PROC_PIDLISTFDS) read failed for pid {pid}"
                ));
            }
            Ok((actual as usize / PROC_FDINFO_SIZE) as u32)
        }
    }

    pub fn cpu_ticks() -> Result<Vec<CpuTicks>, String> {
        // SAFETY: `host_processor_info` allocates `info_ptr` in our task's VM
        // map on success; we copy the `num_cpus * CPU_STATE_MAX` integers and
        // immediately free the region with `vm_deallocate`, then release the
        // host port send right.
        unsafe {
            let host = mach_host_self();
            if host == 0 {
                return Err("mach_host_self returned MACH_PORT_NULL".to_string());
            }
            let mut num_cpus: Natural = 0;
            let mut info_ptr: *mut Integer = ptr::null_mut();
            let mut info_cnt: Natural = 0;
            let kr = host_processor_info(
                host,
                PROCESSOR_CPU_LOAD_INFO,
                &mut num_cpus,
                &mut info_ptr,
                &mut info_cnt,
            );
            let _ = mach_port_deallocate(mach_task_self_, host);
            if kr != KERN_SUCCESS || info_ptr.is_null() {
                return Err(format!("host_processor_info failed ({kr:#x})"));
            }
            let count = info_cnt as usize;
            let slice = std::slice::from_raw_parts(info_ptr, count);
            let n_cpus = (num_cpus as usize).min(count / CPU_STATE_MAX);
            let mut out = Vec::with_capacity(n_cpus);
            for idx in 0..n_cpus {
                let base = idx * CPU_STATE_MAX;
                out.push(CpuTicks {
                    user: slice[base] as u32 as u64,
                    system: slice[base + 1] as u32 as u64,
                    idle: slice[base + 2] as u32 as u64,
                    nice: slice[base + 3] as u32 as u64,
                });
            }
            let byte_len = count.saturating_mul(std::mem::size_of::<Integer>());
            let _ = vm_deallocate(mach_task_self_, info_ptr as VmAddress, byte_len);
            Ok(out)
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::{CpuTicks, ProcRusage, NVME_SMART_LOG_LEN};

    pub fn read_nvme_smart() -> Result<[u8; NVME_SMART_LOG_LEN], String> {
        Err("macOS only".to_string())
    }

    pub fn proc_rusage(_pid: i32) -> Result<ProcRusage, String> {
        Err("macOS only".to_string())
    }

    pub fn proc_fd_count(_pid: i32) -> Result<u32, String> {
        Err("macOS only".to_string())
    }

    pub fn cpu_ticks() -> Result<Vec<CpuTicks>, String> {
        Err("macOS only".to_string())
    }
}

/// Read the raw 512-byte NVMe SMART / Health Information Log Page (`0x02`).
pub fn read_nvme_smart() -> Result<[u8; NVME_SMART_LOG_LEN], String> {
    imp::read_nvme_smart()
}

/// Read per-process memory and disk I/O counters via `proc_pid_rusage(RUSAGE_INFO_V4)`.
pub fn proc_rusage(pid: i32) -> Result<ProcRusage, String> {
    imp::proc_rusage(pid)
}

/// Read the open file descriptor count for `pid` via `proc_pidinfo(PROC_PIDLISTFDS)`.
pub fn proc_fd_count(pid: i32) -> Result<u32, String> {
    imp::proc_fd_count(pid)
}

/// Read per-core CPU tick counters via Mach `host_processor_info`.
pub fn cpu_ticks() -> Result<Vec<CpuTicks>, String> {
    imp::cpu_ticks()
}

unsafe fn copy_smart_result(
    res: Result<[u8; NVME_SMART_LOG_LEN], String>,
    out_buf: *mut u8,
) -> i32 {
    match res {
        Ok(data) => {
            // SAFETY: Caller verified `out_buf` is non-null and writable for 512 bytes.
            std::ptr::copy_nonoverlapping(data.as_ptr(), out_buf, NVME_SMART_LOG_LEN);
            0
        }
        Err(_) => -2,
    }
}

unsafe fn copy_rusage_result(res: Result<ProcRusage, String>, out: *mut ProcRusage) -> i32 {
    match res {
        Ok(info) => {
            // SAFETY: Caller verified `out` is non-null, aligned, and writable.
            std::ptr::write(out, info);
            0
        }
        Err(_) => -2,
    }
}

fn map_fd_result(res: Result<u32, String>) -> i32 {
    match res {
        Ok(n) => i32::try_from(n).unwrap_or(i32::MAX),
        Err(_) => -1,
    }
}

unsafe fn copy_ticks_result(
    res: Result<Vec<CpuTicks>, String>,
    out: *mut CpuTicks,
    max_cores: usize,
) -> i32 {
    match res {
        Ok(ticks) => {
            if !out.is_null() && max_cores > 0 {
                let n = ticks.len().min(max_cores);
                // SAFETY: Caller guarantees `out` holds at least `max_cores >= n` entries.
                std::ptr::copy_nonoverlapping(ticks.as_ptr(), out, n);
            }
            i32::try_from(ticks.len()).unwrap_or(i32::MAX)
        }
        Err(_) => -1,
    }
}

/// C-ABI entrypoint: writes 512 bytes of NVMe SMART Log Page `0x02` into `out_buf`.
///
/// Returns `0` on success, `-1` if `out_buf` is null or `out_len < 512`, and
/// `-2` if the platform call fails or is unavailable.
///
/// # Safety
/// `out_buf` must be either null or valid for writes of at least `out_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn agy_darwin_read_nvme_smart(out_buf: *mut u8, out_len: usize) -> i32 {
    if out_buf.is_null() || out_len < NVME_SMART_LOG_LEN {
        return -1;
    }
    copy_smart_result(read_nvme_smart(), out_buf)
}

/// C-ABI entrypoint: writes `ProcRusage` for `pid` into `out`.
///
/// Returns `0` on success, `-1` if `out` is null, and `-2` on failure.
///
/// # Safety
/// `out` must be either null or properly aligned and writable for one `ProcRusage`.
#[no_mangle]
pub unsafe extern "C" fn agy_darwin_proc_rusage(pid: i32, out: *mut ProcRusage) -> i32 {
    if out.is_null() {
        return -1;
    }
    copy_rusage_result(proc_rusage(pid), out)
}

/// C-ABI entrypoint: returns open FD count for `pid`, or `-1` on failure.
#[no_mangle]
pub extern "C" fn agy_darwin_proc_fd_count(pid: i32) -> i32 {
    map_fd_result(proc_fd_count(pid))
}

/// C-ABI entrypoint: writes up to `max_cores` `CpuTicks` entries into `out` and
/// returns the total logical core count, or `-1` on failure.
///
/// # Safety
/// If `out` is non-null and `max_cores > 0`, `out` must be properly aligned and
/// writable for `max_cores` `CpuTicks` elements.
#[no_mangle]
pub unsafe extern "C" fn agy_darwin_cpu_ticks(out: *mut CpuTicks, max_cores: usize) -> i32 {
    copy_ticks_result(cpu_ticks(), out, max_cores)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structs_default_and_abi_guards() {
        let r = ProcRusage::default();
        assert_eq!(r.phys_footprint, 0);
        let c = CpuTicks::default();
        assert_eq!(c.user + c.system + c.idle + c.nice, 0);
        assert_eq!(NVME_SMART_LOG_LEN, 512);

        // SAFETY: Passing null pointers and undersized buffers tests the guard branches.
        unsafe {
            assert_eq!(agy_darwin_read_nvme_smart(std::ptr::null_mut(), 512), -1);
            let mut small = [0u8; 16];
            assert_eq!(agy_darwin_read_nvme_smart(small.as_mut_ptr(), 16), -1);
            assert_eq!(agy_darwin_proc_rusage(1, std::ptr::null_mut()), -1);

            let mut src = [0u8; NVME_SMART_LOG_LEN];
            src[0] = 0x04;
            src[5] = 7;
            let mut dst = [0u8; NVME_SMART_LOG_LEN];
            assert_eq!(copy_smart_result(Ok(src), dst.as_mut_ptr()), 0);
            assert_eq!(dst[0], 0x04);
            assert_eq!(dst[5], 7);

            let mut ru_out = ProcRusage::default();
            let ru_in = ProcRusage {
                phys_footprint: 4096,
                ..ProcRusage::default()
            };
            assert_eq!(copy_rusage_result(Ok(ru_in), &mut ru_out), 0);
            assert_eq!(ru_out.phys_footprint, 4096);

            let sample_ticks = vec![
                CpuTicks {
                    user: 10,
                    system: 20,
                    idle: 30,
                    nice: 1,
                },
                CpuTicks {
                    user: 5,
                    system: 6,
                    idle: 7,
                    nice: 0,
                },
            ];
            let mut t_out = [CpuTicks::default(); 1];
            assert_eq!(
                copy_ticks_result(Ok(sample_ticks.clone()), t_out.as_mut_ptr(), 1),
                2
            );
            assert_eq!(t_out[0].user, 10);
            assert_eq!(
                copy_ticks_result(Ok(sample_ticks), std::ptr::null_mut(), 0),
                2
            );
        }
        assert_eq!(map_fd_result(Ok(42)), 42);
        assert_eq!(map_fd_result(Ok(u32::MAX)), i32::MAX);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_macos_returns_unavailable() {
        assert_eq!(read_nvme_smart().unwrap_err(), "macOS only");
        assert_eq!(proc_rusage(1).unwrap_err(), "macOS only");
        assert_eq!(proc_fd_count(1).unwrap_err(), "macOS only");
        assert_eq!(cpu_ticks().unwrap_err(), "macOS only");

        let mut buf = [0u8; NVME_SMART_LOG_LEN];
        let mut ru = ProcRusage::default();
        let mut ticks = [CpuTicks::default(); 4];
        // SAFETY: Buffers are properly sized and aligned.
        unsafe {
            assert_eq!(agy_darwin_read_nvme_smart(buf.as_mut_ptr(), buf.len()), -2);
            assert_eq!(agy_darwin_proc_rusage(1, &mut ru), -2);
            assert_eq!(agy_darwin_cpu_ticks(ticks.as_mut_ptr(), ticks.len()), -1);
            assert_eq!(agy_darwin_cpu_ticks(std::ptr::null_mut(), 0), -1);
        }
        assert_eq!(agy_darwin_proc_fd_count(1), -1);
    }
}
