//! Shared helpers for integration tests: short Unix socket temp directories,
//! process fd/thread/RSS inspection across Linux and macOS, `RLIMIT_NOFILE`
//! adjustment, and a race-free filter for intentionally triggered, caught test
//! panics.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Once;

/// Prefix marking intentional panics inside tests that verify `catch_unwind`
/// isolation; all other panics pass through to Rust's default panic hook.
#[allow(dead_code)]
pub const EXPECTED_PANIC_PREFIX: &str = "[expected-panic] ";

/// Installs a process-wide panic hook once per test binary that suppresses
/// stderr backtraces only for intentional panics prefixed with
/// [`EXPECTED_PANIC_PREFIX`], keeping any unexpected crash loud and visible.
#[allow(dead_code)]
pub fn silence_expected_panics() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let msg = info
                .payload()
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str));
            if msg.is_some_and(|m| m.starts_with(EXPECTED_PANIC_PREFIX)) {
                return;
            }
            prev(info);
        }));
    });
}

/// Counts open file descriptors in the current process.
#[allow(dead_code)]
pub fn open_fds() -> usize {
    #[cfg(target_os = "linux")]
    let dir = "/proc/self/fd";
    #[cfg(target_os = "macos")]
    let dir = "/dev/fd";
    fs::read_dir(dir).unwrap().count()
}

/// Returns resident set size in KiB for `pid` (current process when `None`).
#[allow(dead_code)]
pub fn rss_kib(pid: Option<u32>) -> u64 {
    #[cfg(target_os = "linux")]
    {
        let who = pid.map_or_else(|| "self".to_owned(), |p| p.to_string());
        let status = fs::read_to_string(format!("/proc/{who}/status")).unwrap();
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                return rest
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0);
            }
        }
        0
    }
    #[cfg(target_os = "macos")]
    {
        macos_taskinfo(pid).map_or(0, |info| info.pti_resident_size / 1024)
    }
}

/// Returns active OS thread count for `pid` (current process when `None`).
#[allow(dead_code)]
pub fn thread_count(pid: Option<u32>) -> usize {
    #[cfg(target_os = "linux")]
    {
        let who = pid.map_or_else(|| "self".to_owned(), |p| p.to_string());
        let status = fs::read_to_string(format!("/proc/{who}/status")).unwrap();
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Threads:") {
                return rest.trim().parse().unwrap();
            }
        }
        panic!("Threads line missing from /proc/{who}/status");
    }
    #[cfg(target_os = "macos")]
    {
        macos_taskinfo(pid).map_or(0, |info| info.pti_threadnum.max(0) as usize)
    }
}

#[cfg(target_os = "macos")]
fn macos_taskinfo(pid: Option<u32>) -> Option<libc::proc_taskinfo> {
    let target = pid.unwrap_or_else(std::process::id) as libc::c_int;
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: `info` has size `size` matching `PROC_PIDTASKINFO`.
    let rc = unsafe {
        libc::proc_pidinfo(
            target,
            libc::PROC_PIDTASKINFO,
            0,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    };
    (rc == size).then_some(info)
}

/// Raises the soft `RLIMIT_NOFILE` ceiling up to `desired` (clamped by the
/// hard limit) and returns the effective soft limit.
#[allow(dead_code)]
pub fn raise_nofile_limit(desired: u64) -> u64 {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` writes into `lim`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return 1024;
    }
    let target = desired.min(lim.rlim_max);
    if target > lim.rlim_cur {
        lim.rlim_cur = target;
        // SAFETY: `setrlimit` reads `lim` with `rlim_cur <= rlim_max`.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) };
        let _ = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) };
    }
    lim.rlim_cur
}

/// Short temporary directory under `/tmp` so Unix socket paths stay well below
/// Unix `sun_path` limits (108 bytes on Linux, 104 bytes on macOS) even when
/// `CARGO_TARGET_TMPDIR` or `TMPDIR` is long.
#[allow(dead_code)]
pub struct SocketDir(PathBuf);

#[allow(dead_code)]
impl SocketDir {
    pub fn new(prefix: &str, name: &str) -> SocketDir {
        let dir = Path::new("/tmp").join(format!("gate-{prefix}-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        SocketDir(dir)
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
