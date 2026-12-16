//! Minimal POSIX process-control and `statvfs` wrappers.
//!
//! Author: Professor Ash (ash@keyexchange.org)
//! License: Apache-2.0
//!
//! Isolates the handful of `unsafe` `libc` calls so `agy-guard-core`,
//! `agy-guard-store`, `agy-guard-server`, and `agy-guard-cli` can all enforce
//! `#![forbid(unsafe_code)]`.

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("agy-guard-sys supports Linux and macOS only");

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// POSIX `O_NOFOLLOW` flag for `std::os::unix::fs::OpenOptionsExt::custom_flags`.
pub const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;

/// Signals permitted by Antigravity Guard process actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PosixSignal {
    Stop,
    Cont,
    Term,
    Kill,
}

impl PosixSignal {
    fn as_raw(self) -> libc::c_int {
        match self {
            Self::Stop => libc::SIGSTOP,
            Self::Cont => libc::SIGCONT,
            Self::Term => libc::SIGTERM,
            Self::Kill => libc::SIGKILL,
        }
    }
}

/// Filesystem capacity metrics returned by `statvfs`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsUsage {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
}

/// Return the effective user ID of the current process.
pub fn current_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Return the PID of the current process.
pub fn current_pid() -> u32 {
    std::process::id()
}

/// Return the parent PID of the current process.
pub fn parent_pid() -> u32 {
    // SAFETY: `getppid` has no preconditions and returns a non-negative PID.
    let ppid = unsafe { libc::getppid() };
    u32::try_from(ppid).unwrap_or(0)
}

/// Check whether `pid` currently refers to a live process (`kill(pid, 0)`).
pub fn pid_alive(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: Signal 0 performs existence and permission checks without delivering a signal.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Send an allow-listed POSIX signal to `pid`.
pub fn send_signal(pid: u32, sig: PosixSignal) -> Result<(), String> {
    let raw_pid = libc::pid_t::try_from(pid).map_err(|_| "Invalid PID".to_string())?;
    if raw_pid <= 1 {
        return Err("Refusing to signal PID 0 or 1".to_string());
    }
    // SAFETY: `raw_pid > 1` targets a single process (never a process group) with an allow-listed signal.
    let rc = unsafe { libc::kill(raw_pid, sig.as_raw()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("Signal failed: {}", io::Error::last_os_error()))
    }
}

fn clear_errno() {
    #[cfg(target_os = "linux")]
    // SAFETY: `__errno_location` returns a valid thread-local pointer to `errno`.
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(target_os = "macos")]
    // SAFETY: `__error` returns a valid thread-local pointer to `errno`.
    unsafe {
        *libc::__error() = 0;
    }
}

/// Read the current scheduling nice value for `pid`.
pub fn get_nice(pid: u32) -> Result<i32, String> {
    let raw_pid = libc::pid_t::try_from(pid).map_err(|_| "Invalid PID".to_string())?;
    if raw_pid <= 0 {
        return Err("Invalid PID".to_string());
    }
    clear_errno();
    // SAFETY: `getpriority` reads scheduling priority for `raw_pid > 0`; errno distinguishes -1 from error.
    let val = unsafe { libc::getpriority(libc::PRIO_PROCESS, raw_pid as libc::id_t) };
    let err = io::Error::last_os_error();
    if val == -1 && err.raw_os_error().unwrap_or(0) != 0 {
        return Err(format!("getpriority failed: {err}"));
    }
    Ok(val)
}

/// Lower the scheduling priority of `pid` by `delta` (`1..=20`).
/// Never raises priority (numeric nice value only increases).
pub fn set_nice(pid: u32, delta: i32) -> Result<i32, String> {
    if !(1..=20).contains(&delta) {
        return Err("nice_delta must be between 1 and 20".to_string());
    }
    let raw_pid = libc::pid_t::try_from(pid).map_err(|_| "Invalid PID".to_string())?;
    if raw_pid <= 1 {
        return Err("Refusing to renice PID 0 or 1".to_string());
    }
    let current = get_nice(pid)?;
    #[cfg(target_os = "linux")]
    let max_nice = 19;
    #[cfg(not(target_os = "linux"))]
    let max_nice = 20;
    let target = current.saturating_add(delta).min(max_nice).max(current);
    // SAFETY: `setpriority` modifies only the target process's nice value to a strictly >= value.
    let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, raw_pid as libc::id_t, target) };
    if rc != 0 {
        return Err(format!(
            "setpriority failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(target)
}

/// Query filesystem capacity via `statvfs`.
#[allow(clippy::unnecessary_cast)]
pub fn statvfs_usage(path: &Path) -> Result<FsUsage, String> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| "Path contains NUL byte".to_string())?;
    // SAFETY: `statvfs` is zero-initialized and populated by the kernel on success.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(format!("statvfs failed: {}", io::Error::last_os_error()));
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as u64
    } else {
        st.f_bsize as u64
    };
    let total_bytes = (st.f_blocks as u64).saturating_mul(frsize);
    let free_bytes = (st.f_bavail as u64).saturating_mul(frsize);
    let avail_total_free = (st.f_bfree as u64).saturating_mul(frsize);
    let used_bytes = total_bytes.saturating_sub(avail_total_free);
    Ok(FsUsage {
        total_bytes,
        free_bytes,
        used_bytes,
    })
}

/// Return the system memory page size in bytes.
pub fn page_size_bytes() -> u64 {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
    let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if v > 0 {
        v as u64
    } else {
        4096
    }
}

/// Return the system clock ticks per second (`CLK_TCK`).
pub fn clock_ticks_per_sec() -> u64 {
    // SAFETY: `sysconf(_SC_CLK_TCK)` has no preconditions.
    let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if v > 0 {
        v as u64
    } else {
        100
    }
}

/// Return the current process soft/hard open-file limit (`RLIMIT_NOFILE` soft).
#[allow(clippy::unnecessary_cast)]
pub fn max_fds_per_proc() -> u64 {
    // SAFETY: `rlimit` is zero-initialized and written by `getrlimit`.
    let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) };
    if rc == 0 && rl.rlim_cur != libc::RLIM_INFINITY {
        rl.rlim_cur as u64
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn basic_ids_and_limits() {
        let pid = current_pid();
        assert!(pid > 0);
        let _uid = current_uid();
        let _ppid = parent_pid();
        assert!(pid_alive(pid));
        assert!(!pid_alive(0));
        assert!(!pid_alive(u32::MAX));
        assert!(!pid_alive(4_000_000));
        assert!(page_size_bytes() >= 4096);
        assert!(clock_ticks_per_sec() > 0);
        assert!(max_fds_per_proc() > 0);
    }

    #[test]
    fn signal_and_nice_guards_and_child() {
        assert!(send_signal(0, PosixSignal::Term).is_err());
        assert!(send_signal(1, PosixSignal::Kill).is_err());
        assert!(send_signal(u32::MAX, PosixSignal::Stop).is_err());
        assert!(send_signal(4_000_000, PosixSignal::Cont).is_err());
        assert!(get_nice(0).is_err());
        assert!(get_nice(u32::MAX).is_err());
        assert!(get_nice(4_000_000).is_err());
        assert!(set_nice(0, 5).is_err());
        assert!(set_nice(1, 5).is_err());
        assert!(set_nice(u32::MAX, 5).is_err());
        assert!(set_nice(current_pid(), 0).is_err());
        assert!(set_nice(current_pid(), 21).is_err());
        assert!(set_nice(4_000_000, 5).is_err());
        assert_ne!(O_NOFOLLOW, 0);

        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let cpid = child.id();
        assert!(pid_alive(cpid));
        let before = get_nice(cpid).expect("get_nice");
        let after = set_nice(cpid, 2).expect("set_nice");
        assert!(after >= before);
        send_signal(cpid, PosixSignal::Stop).expect("stop");
        send_signal(cpid, PosixSignal::Cont).expect("cont");
        send_signal(cpid, PosixSignal::Term).expect("term");
        let _ = child.wait();

        let mut child2 = Command::new("/bin/sleep")
            .arg("30")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep 2");
        send_signal(child2.id(), PosixSignal::Kill).expect("kill");
        let _ = child2.wait();
    }

    #[test]
    fn statvfs_works_and_rejects_bad_paths() {
        let usage = statvfs_usage(Path::new("/")).expect("statvfs /");
        assert!(usage.total_bytes > 0);
        assert!(usage.free_bytes <= usage.total_bytes);
        assert!(statvfs_usage(Path::new("/nonexistent/agy-guard-path")).is_err());
        let nul_path = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/bad\0path"));
        assert!(statvfs_usage(nul_path).is_err());
    }
}
