//! Safe process umask querying and RAII guarding via `rustix`, matching
//! `archive_umask.c` and `archive_umask_private.h`.

use std::sync::Mutex;

use rustix::fs::{Mode, RawMode};

/// Process-wide lock serializing non-atomic `umask(0); umask(old)` queries and
/// umask updates across threads.
static UMASK_LOCK: Mutex<()> = Mutex::new(());

/// Mask keeping only the 9 permission bits (`0o777`).
pub const UMASK_BITS: u32 = 0o777;

/// Parse the octal `Umask:` line from `/proc/self/status` on Linux.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_status_umask(contents: &str) -> Option<u32> {
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("Umask:") {
            let trimmed = rest.trim();
            if let Ok(val) = u32::from_str_radix(trimmed, 8) {
                return Some(val & UMASK_BITS);
            }
        }
    }
    None
}

/// Return the current process file creation mask (`__archive_get_umask`).
///
/// On Linux, attempts to read `/proc/self/status` without modifying the process
/// umask. On other platforms (or if `/proc/self/status` is unavailable),
/// performs a mutex-serialized `umask(0)` + restore via `rustix::process::umask`.
pub fn get_umask() -> u32 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(contents) = std::fs::read_to_string("/proc/self/status") {
            if let Some(mask) = parse_proc_status_umask(&contents) {
                return mask;
            }
        }
    }

    let _guard = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let old = rustix::process::umask(Mode::empty());
    let _ = rustix::process::umask(old);
    #[allow(clippy::useless_conversion)]
    let bits = u32::from(old.bits());
    bits & UMASK_BITS
}

/// Set the process umask to `mask` (masked to `0o777`) and return the previous
/// process umask.
pub fn set_umask(mask: u32) -> u32 {
    let _guard = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let new_mode = Mode::from_bits_truncate((mask & UMASK_BITS) as RawMode);
    let old = rustix::process::umask(new_mode);
    #[allow(clippy::useless_conversion)]
    let bits = u32::from(old.bits());
    bits & UMASK_BITS
}

/// RAII guard that temporarily changes the process umask and restores the
/// previous mask when dropped.
#[derive(Debug)]
pub struct UmaskGuard {
    previous: u32,
    current: u32,
    restored: bool,
}

impl UmaskGuard {
    /// Set the process umask to `new_mask` and return a guard that restores the
    /// previous umask on drop.
    pub fn new(new_mask: u32) -> Self {
        let masked = new_mask & UMASK_BITS;
        let previous = set_umask(masked);
        Self {
            previous,
            current: masked,
            restored: false,
        }
    }

    /// Return the umask that was active before this guard was created.
    #[inline]
    pub const fn previous(&self) -> u32 {
        self.previous
    }

    /// Return the umask set by this guard.
    #[inline]
    pub const fn current(&self) -> u32 {
        self.current
    }

    /// Explicitly restore the previous umask immediately.
    pub fn restore(mut self) -> u32 {
        if !self.restored {
            let _ = set_umask(self.previous);
            self.restored = true;
        }
        self.previous
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        if !self.restored {
            let _ = set_umask(self.previous);
            self.restored = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_status_extracts_octal_umask() {
        let sample = "Name:\tlibarchive\nUmask:\t0022\nState:\tR (running)\n";
        assert_eq!(parse_proc_status_umask(sample), Some(0o022));

        let sample2 = "Name:\ttest\nUmask:   0077\n";
        assert_eq!(parse_proc_status_umask(sample2), Some(0o077));

        assert_eq!(parse_proc_status_umask("Name:\tno_umask_line\n"), None);
        assert_eq!(parse_proc_status_umask("Umask:\tinvalid\n"), None);
    }

    #[test]
    fn umask_query_and_guard_restore_previous_mask() {
        let initial = get_umask();
        assert_eq!(initial & !UMASK_BITS, 0);

        let target = if initial == 0o077 { 0o027 } else { 0o077 };
        {
            let guard = UmaskGuard::new(target);
            assert_eq!(guard.previous(), initial);
            assert_eq!(guard.current(), target);
            assert_eq!(get_umask(), target);
        }
        assert_eq!(get_umask(), initial);

        // Explicit restore
        let guard2 = UmaskGuard::new(0o022);
        assert_eq!(get_umask(), 0o022);
        let restored = guard2.restore();
        assert_eq!(restored, initial);
        assert_eq!(get_umask(), initial);
    }
}
