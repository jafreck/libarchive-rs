//! Portable `struct stat` representation and conversion helpers matching
//! `archive_entry_stat.c` and `archive_entry_copy_stat.c`.

use std::fs::Metadata;
use std::time::{SystemTime, UNIX_EPOCH};

/// Portable representation of POSIX `struct stat` with nanosecond timestamps and
/// optional birthtime.
///
/// Mirrors the platform `struct stat` produced by `archive_entry_stat` and consumed
/// by `archive_entry_copy_stat`, using fixed-width platform-independent integers so
/// metadata is never silently truncated across architectures.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryStat {
    /// Device ID containing the file (`st_dev`).
    pub dev: u64,
    /// Inode number (`st_ino`).
    pub ino: i64,
    /// File type and permission mode bits (`st_mode`).
    pub mode: u32,
    /// Number of hard links (`st_nlink`).
    pub nlink: u32,
    /// Owner user ID (`st_uid`).
    pub uid: i64,
    /// Owner group ID (`st_gid`).
    pub gid: i64,
    /// Device ID for special files (`st_rdev`).
    pub rdev: u64,
    /// Logical file size in bytes (`st_size`).
    pub size: i64,
    /// Last access time seconds since Unix epoch (`st_atime`).
    pub atime: i64,
    /// Last access time nanoseconds (`0..1_000_000_000`).
    pub atime_nsec: u32,
    /// Last modification time seconds since Unix epoch (`st_mtime`).
    pub mtime: i64,
    /// Last modification time nanoseconds (`0..1_000_000_000`).
    pub mtime_nsec: u32,
    /// Last status-change time seconds since Unix epoch (`st_ctime`).
    pub ctime: i64,
    /// Last status-change time nanoseconds (`0..1_000_000_000`).
    pub ctime_nsec: u32,
    /// Optional file creation / birth time `(secs, nsecs)`.
    pub birthtime: Option<(i64, u32)>,
}

impl EntryStat {
    /// Build an [`EntryStat`] from [`std::fs::Metadata`].
    pub fn from_metadata(meta: &Metadata) -> Self {
        let birthtime = meta.created().ok().map(system_time_to_unix);

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let (atime, atime_nsec) = normalize_stat_time(meta.atime(), meta.atime_nsec());
            let (mtime, mtime_nsec) = normalize_stat_time(meta.mtime(), meta.mtime_nsec());
            let (ctime, ctime_nsec) = normalize_stat_time(meta.ctime(), meta.ctime_nsec());
            let size = i64::try_from(meta.size()).unwrap_or(0);
            let ino = i64::try_from(meta.ino()).unwrap_or(i64::MAX);
            let nlink = u32::try_from(meta.nlink()).unwrap_or(u32::MAX);

            Self {
                dev: meta.dev(),
                ino,
                mode: meta.mode(),
                nlink,
                uid: i64::from(meta.uid()),
                gid: i64::from(meta.gid()),
                rdev: meta.rdev(),
                size,
                atime,
                atime_nsec,
                mtime,
                mtime_nsec,
                ctime,
                ctime_nsec,
                birthtime,
            }
        }

        #[cfg(not(unix))]
        {
            use crate::entry::entry::{AE_IFDIR, AE_IFLNK, AE_IFREG};
            let ft = meta.file_type();
            let filetype = if ft.is_dir() {
                AE_IFDIR
            } else if ft.is_symlink() {
                AE_IFLNK
            } else {
                AE_IFREG
            };
            let perm = if meta.permissions().readonly() {
                0o444
            } else {
                0o666
            };
            let (atime, atime_nsec) = meta
                .accessed()
                .ok()
                .map(system_time_to_unix)
                .unwrap_or((0, 0));
            let (mtime, mtime_nsec) = meta
                .modified()
                .ok()
                .map(system_time_to_unix)
                .unwrap_or((0, 0));
            let size = i64::try_from(meta.len()).unwrap_or(0);
            Self {
                dev: 0,
                ino: 0,
                mode: filetype | perm,
                nlink: 1,
                uid: 0,
                gid: 0,
                rdev: 0,
                size,
                atime,
                atime_nsec,
                mtime,
                mtime_nsec,
                ctime: mtime,
                ctime_nsec: mtime_nsec,
                birthtime,
            }
        }
    }
}

impl From<&Metadata> for EntryStat {
    #[inline]
    fn from(meta: &Metadata) -> Self {
        Self::from_metadata(meta)
    }
}

/// Convert a [`SystemTime`] to Unix `(secs, nsecs)` with `nsecs` in `0..1_000_000_000`.
pub fn system_time_to_unix(st: SystemTime) -> (i64, u32) {
    match st.duration_since(UNIX_EPOCH) {
        Ok(dur) => {
            let secs = i64::try_from(dur.as_secs()).unwrap_or(i64::MAX);
            (secs, dur.subsec_nanos())
        }
        Err(err) => {
            let dur = err.duration();
            let neg_secs = i64::try_from(dur.as_secs()).unwrap_or(i64::MAX);
            let sub = dur.subsec_nanos();
            if sub == 0 {
                (neg_secs.saturating_neg(), 0)
            } else {
                (
                    neg_secs.saturating_neg().saturating_sub(1),
                    1_000_000_000 - sub,
                )
            }
        }
    }
}

/// Normalize `(secs, nsecs)` so `nsecs` lies in `0..1_000_000_000`, mirroring `FIX_NS`
/// in `archive_entry.c` with overflow-safe arithmetic.
#[inline]
pub(crate) fn normalize_stat_time(secs: i64, nsecs: i64) -> (i64, u32) {
    const NANOS_PER_SEC: i64 = 1_000_000_000;
    let delta = nsecs.div_euclid(NANOS_PER_SEC);
    let rem = nsecs.rem_euclid(NANOS_PER_SEC) as u32;
    (secs.saturating_add(delta), rem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn system_time_conversion_handles_epoch_post_and_pre_epoch() {
        assert_eq!(system_time_to_unix(UNIX_EPOCH), (0, 0));

        let post = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789);
        assert_eq!(system_time_to_unix(post), (1_700_000_000, 123_456_789));

        // Exact whole second before epoch.
        let pre_exact = UNIX_EPOCH - Duration::new(10, 0);
        assert_eq!(system_time_to_unix(pre_exact), (-10, 0));

        // Fractional second before epoch: -10.25s == (-11, 750_000_000).
        let pre_frac = UNIX_EPOCH - Duration::new(10, 250_000_000);
        assert_eq!(system_time_to_unix(pre_frac), (-11, 750_000_000));
    }

    #[test]
    fn normalize_stat_time_overflow_safe() {
        assert_eq!(normalize_stat_time(0, 1_500_000_000), (1, 500_000_000));
        assert_eq!(normalize_stat_time(0, -1), (-1, 999_999_999));
        assert_eq!(normalize_stat_time(i64::MAX, 2_000_000_000), (i64::MAX, 0));
        assert_eq!(normalize_stat_time(i64::MIN, -2_000_000_000), (i64::MIN, 0));
        let (_, ns) = normalize_stat_time(0, i64::MIN);
        assert!(ns < 1_000_000_000);
    }
}
