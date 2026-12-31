//! Populating [`ArchiveEntry`] metadata from on-disk files, mirroring
//! `libarchive/archive_read_disk_entry_from_file.c` in 100% safe Rust.
//!
//! Uses `rustix` (`stat`, `lstat`, `statat`, `fstat`, `readlink`, `readlinkat`,
//! `open`, `openat`, `seek` with `SEEK_DATA`/`SEEK_HOLE`, and Linux
//! `ioctl_getflags`) together with the `xattr` crate and [`ReadLookupTable`]
//! to populate stat metadata, user/group names, symlink targets, file flags,
//! extended attributes, and bounded sparse segment maps without any `unsafe`
//! code.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::core::codes::ReadDiskFlags;
use crate::core::error::{
    err_combine, ArchiveError, ArchiveResult, ArchiveStatus, ErrorState, ARCHIVE_ERRNO_MISC,
};
use crate::entry::entry::{ArchiveEntry, FileType};
use crate::entry::sparse::DEFAULT_MAX_SPARSE_ENTRIES as ENTRY_MAX_SPARSE_ENTRIES;
use crate::entry::stat::EntryStat;
use crate::entry::xattr::{
    DEFAULT_MAX_XATTR_ENTRIES as ENTRY_MAX_XATTR_ENTRIES,
    DEFAULT_MAX_XATTR_VALUE_BYTES as ENTRY_MAX_XATTR_VALUE_BYTES,
};
use rustix::fs::{AtFlags, Mode, OFlags, SeekFrom, Stat};
use rustix::io::Errno;

use crate::disk::lookup::ReadLookupTable;

/// Default upper bound on symlink target byte length (64 KiB) to guard against
/// pathological symlink sizes.
pub const DEFAULT_MAX_SYMLINK_LEN: usize = 64 * 1024;

/// Default upper bound on a single extended attribute value read from disk
/// (16 MiB, matching `libarchive-entry::xattr::DEFAULT_MAX_XATTR_VALUE_BYTES`).
pub const DEFAULT_MAX_XATTR_VALUE_BYTES: usize = ENTRY_MAX_XATTR_VALUE_BYTES;

/// Default upper bound on the number of extended attributes read from disk.
pub const DEFAULT_MAX_XATTR_ENTRIES: usize = ENTRY_MAX_XATTR_ENTRIES;

/// Default upper bound on discovered sparse segments per entry
/// (CVE-2026-15028 mitigation).
pub const DEFAULT_MAX_SPARSE_ENTRIES: usize = ENTRY_MAX_SPARSE_ENTRIES;

// ---------------------------------------------------------------------------
// Options and outcome types
// ---------------------------------------------------------------------------

/// Configuration controlling how [`entry_from_file`] inspects an on-disk file.
#[derive(Debug, Clone)]
pub struct EntryFromFileOptions<'a> {
    /// Behavior flags (`ARCHIVE_READDISK_*`).
    pub flags: ReadDiskFlags,
    /// Whether to follow symbolic links (`-L` logical mode vs `-P` physical mode).
    pub follow_symlinks: bool,
    /// Optional directory file descriptor for TOCTOU-safe `*at` operations during
    /// directory tree traversal (`a->tree != NULL` in C libarchive).
    pub dirfd: Option<BorrowedFd<'a>>,
    /// Optional full or CWD-relative path to the entry when `dirfd` is set and a
    /// syscall only accepts paths (such as `lgetxattr`/`llistxattr` on symlinks).
    pub full_path: Option<&'a Path>,
    /// Set to `true` when the caller (e.g. `ArchiveReadDisk` tree traversal) has
    /// already copied `stat` metadata into the [`ArchiveEntry`], matching C's
    /// `if (a->tree == NULL) { archive_entry_copy_stat(entry, st); }` check.
    pub stat_already_copied: bool,
    /// Maximum allowed symlink target length in bytes.
    pub max_symlink_len: usize,
    /// Maximum allowed single extended attribute value length in bytes.
    pub max_xattr_value_bytes: usize,
    /// Maximum allowed number of extended attributes per entry.
    pub max_xattr_entries: usize,
    /// Maximum allowed number of sparse segments per entry.
    pub max_sparse_entries: usize,
}

impl Default for EntryFromFileOptions<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> EntryFromFileOptions<'a> {
    /// Create default options: physical (no-follow) mode, all metadata enabled,
    /// CWD-relative resolution, and conservative security bounds.
    #[inline]
    pub const fn new() -> Self {
        Self {
            flags: ReadDiskFlags::empty(),
            follow_symlinks: false,
            dirfd: None,
            full_path: None,
            stat_already_copied: false,
            max_symlink_len: DEFAULT_MAX_SYMLINK_LEN,
            max_xattr_value_bytes: DEFAULT_MAX_XATTR_VALUE_BYTES,
            max_xattr_entries: DEFAULT_MAX_XATTR_ENTRIES,
            max_sparse_entries: DEFAULT_MAX_SPARSE_ENTRIES,
        }
    }

    /// Set the [`ReadDiskFlags`] bitmask.
    #[inline]
    pub const fn with_flags(mut self, flags: ReadDiskFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Configure whether symlinks should be followed.
    #[inline]
    pub const fn with_follow_symlinks(mut self, follow: bool) -> Self {
        self.follow_symlinks = follow;
        self
    }

    /// Attach a directory file descriptor for `*at` operations.
    #[inline]
    pub const fn with_dirfd(mut self, dirfd: BorrowedFd<'a>) -> Self {
        self.dirfd = Some(dirfd);
        self
    }

    /// Provide an optional full/CWD-relative path for path-only syscalls.
    #[inline]
    pub const fn with_full_path(mut self, path: &'a Path) -> Self {
        self.full_path = Some(path);
        self
    }

    /// Indicate whether `stat` fields were already copied into the entry.
    #[inline]
    pub const fn with_stat_already_copied(mut self, already_copied: bool) -> Self {
        self.stat_already_copied = already_copied;
        self
    }

    /// Override the maximum allowed symlink target byte length.
    #[inline]
    pub const fn with_max_symlink_len(mut self, max_len: usize) -> Self {
        self.max_symlink_len = max_len;
        self
    }

    /// Override the maximum allowed extended attribute value length.
    #[inline]
    pub const fn with_max_xattr_value_bytes(mut self, max_bytes: usize) -> Self {
        self.max_xattr_value_bytes = max_bytes;
        self
    }

    /// Override the maximum allowed sparse segment count.
    #[inline]
    pub const fn with_max_sparse_entries(mut self, max_entries: usize) -> Self {
        self.max_sparse_entries = max_entries;
        self
    }
}

/// Non-fatal outcome returned by [`entry_from_file`] and xattr helpers.
///
/// Mirrors C libarchive's ability to return `ARCHIVE_WARN` with a diagnostic
/// while still delivering the populated [`ArchiveEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryFromFileOutcome {
    /// Aggregate status (`ArchiveStatus::Ok` or `ArchiveStatus::Warn`).
    pub status: ArchiveStatus,
    /// Ordered list of non-fatal warning diagnostics encountered.
    pub warnings: Vec<ArchiveError>,
}

impl Default for EntryFromFileOutcome {
    #[inline]
    fn default() -> Self {
        Self::ok()
    }
}

impl EntryFromFileOutcome {
    /// Construct a clean `ARCHIVE_OK` outcome with no warnings.
    #[inline]
    pub const fn ok() -> Self {
        Self {
            status: ArchiveStatus::Ok,
            warnings: Vec::new(),
        }
    }

    /// Record a non-fatal warning diagnostic and downgrade status to `ARCHIVE_WARN`.
    pub fn push_warning(&mut self, warn: ArchiveError) {
        self.status = err_combine(self.status, ArchiveStatus::Warn);
        self.warnings.push(warn.with_status(ArchiveStatus::Warn));
    }

    /// Merge another outcome into `self`, combining statuses and warnings.
    pub fn merge(&mut self, other: Self) {
        self.status = err_combine(self.status, other.status);
        self.warnings.extend(other.warnings);
    }

    /// Return `true` if no warnings were recorded (`status == ArchiveStatus::Ok`).
    #[inline]
    pub const fn is_ok(&self) -> bool {
        self.status.is_ok()
    }

    /// Return `true` if at least one warning diagnostic was recorded.
    #[inline]
    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty()
    }

    /// Return the most recent warning diagnostic, if any.
    #[inline]
    pub fn last_warning(&self) -> Option<&ArchiveError> {
        self.warnings.last()
    }

    /// Copy the latest warning (if any) into an archive handle's [`ErrorState`],
    /// or clear it if clean.
    pub fn apply_to_error_state(&self, state: &mut ErrorState) {
        if let Some(last) = self.last_warning() {
            state.set_from_error(last);
        } else {
            state.clear();
        }
    }
}

// ---------------------------------------------------------------------------
// Stat & file-flag conversion helpers
// ---------------------------------------------------------------------------

/// Normalize `(secs, nsecs)` so nanoseconds always fall in `0..1_000_000_000`.
#[inline]
fn normalize_stat_time(secs: i64, nsecs: i64) -> (i64, u32) {
    const NANOS_PER_SEC: i64 = 1_000_000_000;
    let delta = nsecs.div_euclid(NANOS_PER_SEC);
    let rem = nsecs.rem_euclid(NANOS_PER_SEC) as u32;
    (secs.saturating_add(delta), rem)
}

/// Convert a [`rustix::fs::Stat`] into a portable [`EntryStat`], preserving
/// nanosecond timestamps and platform birthtime where available.
#[allow(clippy::unnecessary_cast, clippy::unnecessary_fallible_conversions)]
pub fn stat_to_entry_stat(st: &Stat) -> EntryStat {
    let (atime, atime_nsec) = normalize_stat_time(st.st_atime as i64, st.st_atime_nsec as i64);
    let (mtime, mtime_nsec) = normalize_stat_time(st.st_mtime as i64, st.st_mtime_nsec as i64);
    let (ctime, ctime_nsec) = normalize_stat_time(st.st_ctime as i64, st.st_ctime_nsec as i64);

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    let birthtime = Some(normalize_stat_time(
        st.st_birthtime as i64,
        st.st_birthtime_nsec as i64,
    ));

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd"
    )))]
    let birthtime = None;

    let ino = i64::try_from(st.st_ino).unwrap_or(i64::MAX);
    let nlink = u32::try_from(st.st_nlink).unwrap_or(u32::MAX);
    let size = (st.st_size as i64).max(0);

    EntryStat {
        dev: st.st_dev as u64,
        ino,
        mode: st.st_mode as u32,
        nlink,
        uid: i64::from(st.st_uid),
        gid: i64::from(st.st_gid),
        rdev: st.st_rdev as u64,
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

/// Extract BSD/macOS `st_flags` from a [`rustix::fs::Stat`].
///
/// Returns `0` on platforms whose `struct stat` does not contain `st_flags`
/// (such as Linux, where inode flags are queried via `FS_IOC_GETFLAGS`).
#[allow(clippy::unnecessary_cast)]
#[inline]
pub fn stat_file_flags(st: &Stat) -> u64 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        st.st_flags as u64
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        let _ = st;
        0
    }
}

/// Query platform file flags from `stat` (macOS/BSD) or an open file descriptor
/// (`FS_IOC_GETFLAGS` on Linux).
pub fn read_file_flags(fd: Option<BorrowedFd<'_>>, st: &Stat) -> u64 {
    let bsd_flags = stat_file_flags(st);
    if bsd_flags != 0 {
        return bsd_flags;
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(open_fd) = fd {
            if let Ok(iflags) = rustix::fs::ioctl_getflags(open_fd) {
                return u64::from(iflags.bits());
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    let _ = fd;

    0
}

/// Query `stat` metadata for `path`, relative to `dirfd` when supplied.
pub fn stat_entry(
    dirfd: Option<BorrowedFd<'_>>,
    path: &OsStr,
    follow_symlinks: bool,
) -> io::Result<Stat> {
    let res = match dirfd {
        Some(dfd) => {
            let at_flags = if follow_symlinks {
                AtFlags::empty()
            } else {
                AtFlags::SYMLINK_NOFOLLOW
            };
            rustix::fs::statat(dfd, path, at_flags)
        }
        None => {
            if follow_symlinks {
                rustix::fs::stat(path)
            } else {
                rustix::fs::lstat(path)
            }
        }
    };
    res.map_err(io::Error::from)
}

/// Query `fstat` metadata for an open file descriptor.
#[inline]
pub fn fstat_entry(fd: BorrowedFd<'_>) -> io::Result<Stat> {
    rustix::fs::fstat(fd).map_err(io::Error::from)
}

// ---------------------------------------------------------------------------
// Path & fd helpers
// ---------------------------------------------------------------------------

/// Resolve the on-disk path associated with `entry`: prefers `sourcepath`,
/// falling back to `pathname`, matching `archive_read_disk_entry_from_file.c`.
pub fn resolve_entry_path(entry: &ArchiveEntry) -> Option<OsString> {
    entry.sourcepath_os().or_else(|| entry.pathname_os())
}

/// Open `path` read-only (`O_RDONLY | O_NONBLOCK | O_CLOEXEC`, plus `O_NOFOLLOW`
/// when `!follow_symlinks`) relative to `dirfd` if provided.
fn open_readonly(
    dirfd: Option<BorrowedFd<'_>>,
    path: &OsStr,
    follow_symlinks: bool,
) -> Result<OwnedFd, Errno> {
    let mut oflags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    if !follow_symlinks {
        oflags |= OFlags::NOFOLLOW;
    }
    match dirfd {
        Some(dfd) => rustix::fs::openat(dfd, path, oflags, Mode::empty()),
        None => rustix::fs::open(path, oflags, Mode::empty()),
    }
}

/// Return the currently active `BorrowedFd` (either caller-supplied or lazily
/// opened by this call).
#[inline]
fn active_fd<'a>(
    caller_fd: Option<BorrowedFd<'a>>,
    owned_fd: &'a Option<OwnedFd>,
) -> Option<BorrowedFd<'a>> {
    caller_fd.or_else(|| owned_fd.as_ref().map(AsFd::as_fd))
}

/// Lazily open a read-only fd for regular files or directories when neither
/// `caller_fd` nor `owned_fd` is open yet.
fn ensure_open_fd<'a>(
    caller_fd: Option<BorrowedFd<'a>>,
    owned_fd: &'a mut Option<OwnedFd>,
    path: Option<&OsStr>,
    options: &EntryFromFileOptions<'_>,
) -> Result<Option<BorrowedFd<'a>>, Errno> {
    if let Some(fd) = caller_fd {
        return Ok(Some(fd));
    }
    if owned_fd.is_none() {
        let Some(p) = path else {
            return Ok(None);
        };
        let opened = open_readonly(options.dirfd, p, options.follow_symlinks)?;
        *owned_fd = Some(opened);
    }
    Ok(owned_fd.as_ref().map(AsFd::as_fd))
}

// ---------------------------------------------------------------------------
// Symlink target reading
// ---------------------------------------------------------------------------

/// Read the raw target bytes of a symbolic link using `rustix::fs::readlinkat`
/// (when `dirfd` is provided) or `rustix::fs::readlink`, enforcing `max_len`.
pub fn read_symlink_target(
    dirfd: Option<BorrowedFd<'_>>,
    path: &OsStr,
    max_len: usize,
) -> ArchiveResult<Vec<u8>> {
    let target = match dirfd {
        Some(dfd) => rustix::fs::readlinkat(dfd, path, Vec::new()),
        None => rustix::fs::readlink(path, Vec::new()),
    }
    .map_err(|err| {
        ArchiveError::failed(
            err.raw_os_error(),
            format!("Couldn't read link data: {}", io::Error::from(err)),
        )
    })?;

    let bytes = target.into_bytes();
    if bytes.len() > max_len {
        return Err(ArchiveError::failed(
            Errno::NOMEM.raw_os_error(),
            format!(
                "Symlink target length ({} bytes) exceeds maximum ({max_len} bytes)",
                bytes.len()
            ),
        ));
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// Extended attribute enumeration (`xattr`)
// ---------------------------------------------------------------------------

/// Safe wrapper implementing `AsRawFd` and `xattr::FileExt` for a [`BorrowedFd`]
/// without taking ownership or closing the descriptor on drop.
struct BorrowedFdXattr<'a>(BorrowedFd<'a>);

impl AsRawFd for BorrowedFdXattr<'_> {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl xattr::FileExt for BorrowedFdXattr<'_> {}

/// Return `true` if `name` is an OS-internal ACL or obsolete extended attribute
/// that libarchive intentionally excludes from generic xattr enumeration on Linux
/// (mirrors `setup_xattrs` in `archive_read_disk_entry_from_file.c`).
pub fn is_linux_excluded_xattr(name: &[u8]) -> bool {
    if let Some(rest) = name.strip_prefix(b"system.") {
        if rest == b"posix_acl_access" || rest == b"posix_acl_default" {
            return true;
        }
    }
    if let Some(rest) = name.strip_prefix(b"trusted.SGI_") {
        if rest == b"ACL_DEFAULT" || rest == b"ACL_FILE" {
            return true;
        }
    }
    name.starts_with(b"xfsroot.")
}

/// Return `true` if `name` is a FreeBSD ACL system extended attribute excluded
/// from generic xattr enumeration.
pub fn is_freebsd_excluded_xattr(name: &[u8]) -> bool {
    matches!(
        name,
        b"system.nfs4.acl" | b"system.posix1e.acl_access" | b"system.posix1e.acl_default"
    )
}

/// Platform-aware filter matching `archive_read_disk_entry_from_file.c`.
#[inline]
pub fn should_skip_platform_xattr(name: &[u8]) -> bool {
    #[cfg(target_os = "linux")]
    {
        is_linux_excluded_xattr(name)
    }

    #[cfg(target_os = "freebsd")]
    {
        is_freebsd_excluded_xattr(name)
    }

    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        let _ = name;
        false
    }
}

/// Return `true` when an `io::Error` from `listxattr`/`flistxattr` indicates
/// that extended attributes are simply unsupported for this filesystem or node
/// type rather than a genuine warning condition.
fn is_ignorable_xattr_list_error(err: &io::Error, file_type: FileType) -> bool {
    let Some(raw) = err.raw_os_error() else {
        return false;
    };
    let errno = Errno::from_raw_os_error(raw);
    if errno == Errno::NOTSUP || errno == Errno::OPNOTSUPP || errno == Errno::NOSYS {
        return true;
    }
    // On Linux/BSD, querying xattrs on symlinks, FIFOs, sockets, or device
    // nodes can fail with EPERM/EINVAL/EBADF; match libarchive's graceful handling.
    if !matches!(file_type, FileType::Regular | FileType::Directory)
        && (errno == Errno::PERM || errno == Errno::INVAL || errno == Errno::BADF)
    {
        return true;
    }
    false
}

/// Enumerate and attach extended attributes from an open file descriptor into
/// `entry`, returning any non-fatal warnings in [`EntryFromFileOutcome`].
pub fn read_xattrs_from_fd(
    fd: BorrowedFd<'_>,
    entry: &mut ArchiveEntry,
    max_value_bytes: usize,
) -> EntryFromFileOutcome {
    read_xattrs_from_fd_bounded(fd, entry, max_value_bytes, DEFAULT_MAX_XATTR_ENTRIES)
}

fn read_xattrs_from_fd_bounded(
    fd: BorrowedFd<'_>,
    entry: &mut ArchiveEntry,
    max_value_bytes: usize,
    max_entries: usize,
) -> EntryFromFileOutcome {
    use xattr::FileExt as _;

    let mut outcome = EntryFromFileOutcome::ok();
    let wrapper = BorrowedFdXattr(fd);
    let names = match wrapper.list_xattr() {
        Ok(list) => list,
        Err(err) => {
            if !is_ignorable_xattr_list_error(&err, entry.file_type()) {
                outcome.push_warning(ArchiveError::from_io_with_context(
                    ArchiveStatus::Warn,
                    "Couldn't list extended attributes",
                    &err,
                ));
            }
            return outcome;
        }
    };

    for name in names {
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || should_skip_platform_xattr(name_bytes) {
            continue;
        }
        if entry.xattr_count() >= max_entries {
            outcome.push_warning(ArchiveError::warn(
                ARCHIVE_ERRNO_MISC,
                format!("Extended attribute count exceeds maximum ({max_entries})"),
            ));
            break;
        }
        match wrapper.get_xattr(&name) {
            Ok(Some(value)) => {
                if value.len() > max_value_bytes {
                    outcome.push_warning(ArchiveError::warn(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "Extended attribute value ({} bytes) exceeds maximum ({max_value_bytes} bytes)",
                            value.len()
                        ),
                    ));
                    continue;
                }
                entry.xattr_add_entry(name_bytes, &value);
            }
            Ok(None) => {
                // Attribute was removed concurrently between list and get.
            }
            Err(err) => {
                outcome.push_warning(ArchiveError::from_io_with_context(
                    ArchiveStatus::Warn,
                    "Couldn't read extended attribute",
                    &err,
                ));
            }
        }
    }

    outcome
}

/// Enumerate and attach extended attributes from a filesystem path into `entry`.
///
/// Follows symlinks if and only if `follow_symlinks` is `true`.
pub fn read_xattrs_from_path(
    path: &Path,
    follow_symlinks: bool,
    entry: &mut ArchiveEntry,
    max_value_bytes: usize,
) -> EntryFromFileOutcome {
    read_xattrs_from_path_bounded(
        path,
        follow_symlinks,
        entry,
        max_value_bytes,
        DEFAULT_MAX_XATTR_ENTRIES,
    )
}

fn read_xattrs_from_path_bounded(
    path: &Path,
    follow_symlinks: bool,
    entry: &mut ArchiveEntry,
    max_value_bytes: usize,
    max_entries: usize,
) -> EntryFromFileOutcome {
    let mut outcome = EntryFromFileOutcome::ok();
    let list_res = if follow_symlinks {
        xattr::list_deref(path)
    } else {
        xattr::list(path)
    };
    let names = match list_res {
        Ok(list) => list,
        Err(err) => {
            if !is_ignorable_xattr_list_error(&err, entry.file_type()) {
                outcome.push_warning(ArchiveError::from_io_with_context(
                    ArchiveStatus::Warn,
                    "Couldn't list extended attributes",
                    &err,
                ));
            }
            return outcome;
        }
    };

    for name in names {
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || should_skip_platform_xattr(name_bytes) {
            continue;
        }
        if entry.xattr_count() >= max_entries {
            outcome.push_warning(ArchiveError::warn(
                ARCHIVE_ERRNO_MISC,
                format!("Extended attribute count exceeds maximum ({max_entries})"),
            ));
            break;
        }
        let get_res = if follow_symlinks {
            xattr::get_deref(path, &name)
        } else {
            xattr::get(path, &name)
        };
        match get_res {
            Ok(Some(value)) => {
                if value.len() > max_value_bytes {
                    outcome.push_warning(ArchiveError::warn(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "Extended attribute value ({} bytes) exceeds maximum ({max_value_bytes} bytes)",
                            value.len()
                        ),
                    ));
                    continue;
                }
                entry.xattr_add_entry(name_bytes, &value);
            }
            Ok(None) => {
                // Attribute was removed concurrently between list and get.
            }
            Err(err) => {
                outcome.push_warning(ArchiveError::from_io_with_context(
                    ArchiveStatus::Warn,
                    "Couldn't read extended attribute",
                    &err,
                ));
            }
        }
    }

    outcome
}

fn setup_xattrs(
    entry: &mut ArchiveEntry,
    caller_fd: Option<BorrowedFd<'_>>,
    owned_fd: &mut Option<OwnedFd>,
    entry_path: Option<&OsStr>,
    options: &EntryFromFileOptions<'_>,
) -> EntryFromFileOutcome {
    // If we do not have an open fd yet and we are operating relative to a dirfd,
    // try opening regular files / directories so flistxattr/fgetxattr stay
    // dirfd-relative and thread-safe without mutating process CWD.
    if caller_fd.is_none()
        && owned_fd.is_none()
        && options.dirfd.is_some()
        && matches!(entry.file_type(), FileType::Regular | FileType::Directory)
    {
        let _ = ensure_open_fd(caller_fd, owned_fd, entry_path, options);
    }

    if let Some(fd) = active_fd(caller_fd, owned_fd) {
        return read_xattrs_from_fd_bounded(
            fd,
            entry,
            options.max_xattr_value_bytes,
            options.max_xattr_entries,
        );
    }

    // Path-based fallback (e.g. symlinks in physical mode, special files, or
    // unreadable files where open() failed).
    let path_for_xattr: Option<&Path> = options.full_path.or_else(|| entry_path.map(Path::new));

    let Some(path) = path_for_xattr else {
        let mut outcome = EntryFromFileOutcome::ok();
        outcome.push_warning(ArchiveError::warn(
            ARCHIVE_ERRNO_MISC,
            "Couldn't determine path for extended attributes",
        ));
        return outcome;
    };

    read_xattrs_from_path_bounded(
        path,
        options.follow_symlinks,
        entry,
        options.max_xattr_value_bytes,
        options.max_xattr_entries,
    )
}

// ---------------------------------------------------------------------------
// Sparse map discovery (`SEEK_DATA` / `SEEK_HOLE`)
// ---------------------------------------------------------------------------

/// RAII guard restoring an open file descriptor's cursor offset on scope exit.
struct SeekRestoreGuard<'a> {
    fd: BorrowedFd<'a>,
    initial_off: u64,
}

impl Drop for SeekRestoreGuard<'_> {
    fn drop(&mut self) {
        let _ = rustix::fs::seek(self.fd, SeekFrom::Start(self.initial_off));
    }
}

/// Discover sparse data extents for a regular file using POSIX `SEEK_DATA` and
/// `SEEK_HOLE`, recording segments into `entry` while preserving `fd`'s current
/// seek position.
///
/// Mirrors `setup_sparse()` in `archive_read_disk_entry_from_file.c`:
/// - Non-regular files, zero-length files, and hardlink entries are left
///   untouched with an empty sparse list.
/// - Filesystems that do not support `SEEK_HOLE`/`SEEK_DATA` (or dense files
///   containing no holes) produce an empty sparse list and return `Ok(())`.
/// - Fully sparse (all-hole) non-empty files record a single `(0, 0)` marker
///   segment.
/// - Enforces `max_sparse_entries` (CVE-2026-15028).
pub fn discover_sparse_map(
    fd: BorrowedFd<'_>,
    entry: &mut ArchiveEntry,
    max_sparse_entries: usize,
) -> ArchiveResult<()> {
    if entry.file_type() != FileType::Regular || entry.size() <= 0 || entry.hardlink_is_set() {
        return Ok(());
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos"
    )))]
    {
        let _ = (fd, max_sparse_entries);
        return Ok(());
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos"
    ))]
    {
        let size = entry.size();
        let Ok(size_u64) = u64::try_from(size) else {
            return Ok(());
        };

        let Ok(initial_off) = rustix::fs::tell(fd) else {
            // Non-seekable descriptor (e.g. pipe/FIFO); treat as non-sparse.
            return Ok(());
        };
        let _restore = SeekRestoreGuard { fd, initial_off };

        if initial_off != 0 {
            let _ = rustix::fs::seek(fd, SeekFrom::Start(0));
        }

        // Probe whether the underlying filesystem reports holes and whether
        // this file contains any hole before EOF.
        let first_hole = match rustix::fs::seek(fd, SeekFrom::Hole(0)) {
            Ok(off) => off,
            Err(_) => return Ok(()),
        };
        if first_hole >= size_u64 {
            // No holes anywhere in [0, size): file is completely dense.
            return Ok(());
        }
        if first_hole > 0 {
            let _ = rustix::fs::seek(fd, SeekFrom::Start(0));
        }

        entry.sparse_clear();

        let mut off_s: u64 = 0;
        let mut check_fully_sparse = false;
        let mut recorded_segments: usize = 0;

        while off_s < size_u64 {
            match rustix::fs::seek(fd, SeekFrom::Data(off_s)) {
                Ok(data_start) => {
                    off_s = data_start;
                }
                Err(Errno::NXIO) => {
                    // No more data bytes at or after off_s.
                    if recorded_segments == 0 {
                        check_fully_sparse = true;
                    }
                    break;
                }
                Err(err) => {
                    return Err(ArchiveError::failed(
                        err.raw_os_error(),
                        format!("lseek(SEEK_DATA) failed: {}", io::Error::from(err)),
                    ));
                }
            }

            if off_s >= size_u64 {
                break;
            }

            let off_e = match rustix::fs::seek(fd, SeekFrom::Hole(off_s)) {
                Ok(hole_start) => hole_start,
                Err(Errno::NXIO) => match rustix::fs::seek(fd, SeekFrom::End(0)) {
                    Ok(_) => break,
                    Err(err) => {
                        return Err(ArchiveError::failed(
                            err.raw_os_error(),
                            format!("lseek(SEEK_HOLE) failed: {}", io::Error::from(err)),
                        ));
                    }
                },
                Err(err) => {
                    return Err(ArchiveError::failed(
                        err.raw_os_error(),
                        format!("lseek(SEEK_HOLE) failed: {}", io::Error::from(err)),
                    ));
                }
            };

            let off_e_clamped = off_e.min(size_u64);
            if off_s == 0 && off_e_clamped == size_u64 {
                // Single extent spans the entire file: not sparse.
                entry.sparse_clear();
                break;
            }
            if off_e_clamped <= off_s {
                // Defensive guard against non-advancing filesystem responses.
                break;
            }

            if recorded_segments >= max_sparse_entries {
                entry.sparse_clear();
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    format!("Sparse segment count exceeds maximum ({max_sparse_entries})"),
                ));
            }

            let seg_off = i64::try_from(off_s).map_err(|_| {
                ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Sparse segment offset overflows i64")
            })?;
            let seg_len = i64::try_from(off_e_clamped - off_s).map_err(|_| {
                ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Sparse segment length overflows i64")
            })?;

            if !entry.sparse_add_entry(seg_off, seg_len) {
                entry.sparse_clear();
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Failed to record sparse segment (bounds or limit exceeded)",
                ));
            }
            recorded_segments += 1;
            off_s = off_e_clamped;
        }

        if check_fully_sparse {
            if let (Ok(0), Ok(end)) = (
                rustix::fs::seek(fd, SeekFrom::Hole(0)),
                rustix::fs::seek(fd, SeekFrom::End(0)),
            ) {
                if end == size_u64 {
                    if max_sparse_entries == 0 {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            "Sparse segment count exceeds maximum (0)",
                        ));
                    }
                    // Fully sparse file: insert a zero-length data marker (0, 0).
                    let _ = entry.sparse_add_entry(0, 0);
                }
            }
        }

        Ok(())
    }
}

fn setup_sparse(
    entry: &mut ArchiveEntry,
    caller_fd: Option<BorrowedFd<'_>>,
    owned_fd: &mut Option<OwnedFd>,
    entry_path: Option<&OsStr>,
    options: &EntryFromFileOptions<'_>,
) -> ArchiveResult<()> {
    if entry.file_type() != FileType::Regular || entry.size() <= 0 || entry.hardlink_is_set() {
        return Ok(());
    }

    let fd = match ensure_open_fd(caller_fd, owned_fd, entry_path, options) {
        Ok(Some(fd)) => fd,
        Ok(None) => {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Couldn't determine path",
            ));
        }
        Err(err) => {
            let display = entry_path
                .map(|p| Path::new(p).display().to_string())
                .unwrap_or_else(|| "<unknown>".to_owned());
            return Err(ArchiveError::failed(
                err.raw_os_error(),
                format!("Can't open `{display}': {}", io::Error::from(err)),
            ));
        }
    };

    discover_sparse_map(fd, entry, options.max_sparse_entries)
}

// ---------------------------------------------------------------------------
// Core entry_from_file implementation
// ---------------------------------------------------------------------------

/// Populate `entry` with metadata from an on-disk file, mirroring
/// `archive_read_disk_entry_from_file()` in `archive_read_disk_entry_from_file.c`.
///
/// Steps performed:
/// 1. Stat resolution (`stat` if supplied, else `fstat(fd)`, else `statat`/`stat`/`lstat`).
/// 2. Copy stat fields into `entry` (unless `options.stat_already_copied` is `true`).
/// 3. Look up `uname` and `gname` via `lookup`.
/// 4. Read platform file flags (`st_flags` on macOS/BSD; `FS_IOC_GETFLAGS` on Linux)
///    unless [`ReadDiskFlags::NO_FFLAGS`] is set.
/// 5. Read symlink target via `readlinkat`/`readlink` for symbolic links.
/// 6. Enumerate extended attributes via `xattr` unless [`ReadDiskFlags::NO_XATTR`] is set.
/// 7. Discover sparse data segments via `SEEK_DATA`/`SEEK_HOLE` unless
///    [`ReadDiskFlags::NO_SPARSE`] is set.
///
/// Any file descriptor opened internally by this function is automatically closed
/// before returning; a caller-provided `fd` is never closed and has its seek
/// offset preserved.
pub fn entry_from_file(
    entry: &mut ArchiveEntry,
    fd: Option<BorrowedFd<'_>>,
    stat: Option<&Stat>,
    lookup: &mut ReadLookupTable,
    options: &EntryFromFileOptions<'_>,
) -> ArchiveResult<EntryFromFileOutcome> {
    let entry_path = resolve_entry_path(entry);

    // 1. Obtain `Stat` if caller did not supply one.
    let fetched_stat: Stat;
    let st: &Stat = match stat {
        Some(s) => s,
        None => {
            fetched_stat = if let Some(open_fd) = fd {
                fstat_entry(open_fd).map_err(|err| {
                    ArchiveError::from_io_with_context(ArchiveStatus::Failed, "Can't fstat", &err)
                })?
            } else {
                let Some(path) = entry_path.as_deref() else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Couldn't determine path",
                    ));
                };
                stat_entry(options.dirfd, path, options.follow_symlinks).map_err(|err| {
                    let op = if options.follow_symlinks {
                        "Can't stat"
                    } else {
                        "Can't lstat"
                    };
                    ArchiveError::from_io_with_context(
                        ArchiveStatus::Failed,
                        format!("{op} {}", Path::new(path).display()),
                        &err,
                    )
                })?
            };
            &fetched_stat
        }
    };

    // 2. Copy stat fields into entry (skipped when tree walker already copied them).
    if !options.stat_already_copied {
        entry.copy_stat(&stat_to_entry_stat(st));
    }

    // 3. Resolve uname / gname via configured lookup table.
    if let Some(uname) = lookup.uname(entry.uid()) {
        entry.set_uname(&uname);
    }
    if let Some(gname) = lookup.gname(entry.gid()) {
        entry.set_gname(&gname);
    }

    // Internally opened descriptor (dropped on function exit; caller's `fd` is untouched).
    let mut owned_fd: Option<OwnedFd> = None;

    // 4. Platform file flags.
    if !options.flags.contains(ReadDiskFlags::NO_FFLAGS) {
        #[cfg(target_os = "linux")]
        if matches!(entry.file_type(), FileType::Regular | FileType::Directory) {
            let _ = ensure_open_fd(fd, &mut owned_fd, entry_path.as_deref(), options);
        }

        let flags_bits = read_file_flags(active_fd(fd, &owned_fd), st);
        if flags_bits != 0 {
            entry.set_fflags(flags_bits, 0);
        }
    }

    // 5. Symlink target via readlinkat / readlink.
    if entry.file_type() == FileType::Symlink {
        let Some(path) = entry_path.as_deref() else {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Couldn't read link data",
            ));
        };
        let target = read_symlink_target(options.dirfd, path, options.max_symlink_len)?;
        entry.set_symlink_bytes(&target);
    }

    let mut outcome = EntryFromFileOutcome::ok();

    // 6. ACLs: in-memory ACL representation is supported on ArchiveEntry; OS-level
    //    ACL syscalls are omitted in 100% safe Rust (matching !ARCHIVE_ACL_SUPPORT).

    // 7. Extended attributes (`xattr`).
    if !options.flags.contains(ReadDiskFlags::NO_XATTR) {
        let xattr_outcome = setup_xattrs(entry, fd, &mut owned_fd, entry_path.as_deref(), options);
        outcome.merge(xattr_outcome);
    }

    // 8. Mac copyfile AppleDouble metadata is a no-op in safe Rust unless supplied.

    // 9. Sparse segment discovery (`SEEK_DATA` / `SEEK_HOLE`).
    if !options.flags.contains(ReadDiskFlags::NO_SPARSE) {
        setup_sparse(entry, fd, &mut owned_fd, entry_path.as_deref(), options)?;
    }

    Ok(outcome)
}

/// Convenience helper constructing a fresh [`ArchiveEntry`] for `path` and
/// populating it via [`entry_from_file`].
pub fn entry_from_path(
    path: impl AsRef<Path>,
    lookup: &mut ReadLookupTable,
    options: &EntryFromFileOptions<'_>,
) -> ArchiveResult<(ArchiveEntry, EntryFromFileOutcome)> {
    let path = path.as_ref();
    let mut entry = ArchiveEntry::new();
    entry.set_pathname_os(path.as_os_str());
    let outcome = entry_from_file(&mut entry, None, None, lookup, options)?;
    Ok((entry, outcome))
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::io::{Read, Seek, Write};
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("libarchive_disk_{prefix}_{pid}_{id}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
            self.path.join(rel)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn regular_file_populates_stat_and_lookup_names() {
        let dir = TempDir::new("reg_file");
        let file_path = dir.join("hello.txt");
        fs::write(&file_path, b"hello libarchive-rs").unwrap();

        let mut lookup = ReadLookupTable::standard();
        let options = EntryFromFileOptions::new();
        let (entry, outcome) = entry_from_path(&file_path, &mut lookup, &options).unwrap();

        assert!(outcome.is_ok());
        assert_eq!(entry.file_type(), FileType::Regular);
        assert_eq!(entry.size(), 19);
        assert!(entry.ino_is_set());
        assert!(entry.dev_is_set());
        assert!(entry.mtime_is_set());
        assert!(entry.atime_is_set());
        assert!(entry.ctime_is_set());
        assert!(entry.nlink() >= 1);
        assert_eq!(entry.uid(), crate::disk::lookup::effective_uid());
        assert_eq!(entry.gid(), crate::disk::lookup::effective_gid());
        assert!(entry.symlink().is_none());
        assert!(entry.sparse_entries().is_empty());

        // Directory entry populates FileType::Directory with no symlink/sparse entries.
        let (dir_entry, dir_outcome) = entry_from_path(dir.path(), &mut lookup, &options).unwrap();
        assert!(dir_outcome.is_ok());
        assert_eq!(dir_entry.file_type(), FileType::Directory);
        assert!(dir_entry.symlink().is_none());
        assert!(dir_entry.sparse_entries().is_empty());

        // Custom lookup overrides uname/gname deterministically.
        let mut custom_lookup = ReadLookupTable::new();
        custom_lookup.set_uname_lookup(|_| Some("alice".to_owned()));
        custom_lookup.set_gname_lookup(|_| Some("staffers".to_owned()));
        let (custom_entry, custom_outcome) =
            entry_from_path(&file_path, &mut custom_lookup, &options).unwrap();
        assert!(custom_outcome.is_ok());
        assert_eq!(custom_entry.uname(), Some("alice"));
        assert_eq!(custom_entry.gname(), Some("staffers"));

        // Trivial lookup leaves uname/gname unset.
        let mut trivial = ReadLookupTable::new();
        let (trivial_entry, _) = entry_from_path(&file_path, &mut trivial, &options).unwrap();
        assert_eq!(trivial_entry.uname(), None);
        assert_eq!(trivial_entry.gname(), None);
    }

    #[test]
    fn open_fd_fstat_preserves_cursor_and_does_not_close_caller_fd() {
        let dir = TempDir::new("open_fd");
        let file_path = dir.join("cursor.bin");
        fs::write(&file_path, b"0123456789abcdef").unwrap();

        let mut file = File::open(&file_path).unwrap();
        file.seek(std::io::SeekFrom::Start(6)).unwrap();

        let mut entry = ArchiveEntry::new();
        entry.set_pathname("logical/name.bin");
        let mut lookup = ReadLookupTable::new();
        let options = EntryFromFileOptions::new();

        let outcome =
            entry_from_file(&mut entry, Some(file.as_fd()), None, &mut lookup, &options).unwrap();
        assert!(outcome.is_ok());
        assert_eq!(entry.file_type(), FileType::Regular);
        assert_eq!(entry.size(), 16);

        // Caller's fd must remain open and positioned at byte 6.
        assert_eq!(rustix::fs::tell(file.as_fd()).unwrap(), 6);
        let mut rest = String::new();
        file.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "6789abcdef");
    }

    #[test]
    fn dirfd_relative_statat_and_readlinkat() {
        let dir = TempDir::new("dirfd");
        let sub = dir.join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("target.txt"), b"payload").unwrap();
        symlink("target.txt", sub.join("link.txt")).unwrap();
        symlink("nonexistent/dangling", sub.join("dangling.lnk")).unwrap();

        let dfd = rustix::fs::open(
            &sub,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();

        let mut lookup = ReadLookupTable::new();

        // Physical mode on symlink via dirfd: statat(SYMLINK_NOFOLLOW) + readlinkat.
        let mut sym_entry = ArchiveEntry::new();
        sym_entry.set_pathname("sub/link.txt");
        sym_entry.set_sourcepath("link.txt");
        let full_link = sub.join("link.txt");
        let phys_opts = EntryFromFileOptions::new()
            .with_dirfd(dfd.as_fd())
            .with_full_path(&full_link)
            .with_follow_symlinks(false);
        let outcome = entry_from_file(&mut sym_entry, None, None, &mut lookup, &phys_opts).unwrap();
        assert!(outcome.is_ok());
        assert_eq!(sym_entry.file_type(), FileType::Symlink);
        assert_eq!(sym_entry.symlink(), Some("target.txt"));

        // Dangling symlink in physical mode succeeds and captures raw target.
        let mut dangling_entry = ArchiveEntry::new();
        dangling_entry.set_pathname("dangling.lnk");
        let full_dangling = sub.join("dangling.lnk");
        let dangling_opts = EntryFromFileOptions::new()
            .with_dirfd(dfd.as_fd())
            .with_full_path(&full_dangling)
            .with_follow_symlinks(false);
        let outcome =
            entry_from_file(&mut dangling_entry, None, None, &mut lookup, &dangling_opts).unwrap();
        assert!(outcome.is_ok());
        assert_eq!(dangling_entry.file_type(), FileType::Symlink);
        assert_eq!(dangling_entry.symlink(), Some("nonexistent/dangling"));

        // Logical mode on symlink via dirfd follows to regular file target.
        let mut log_entry = ArchiveEntry::new();
        log_entry.set_pathname("link.txt");
        let log_opts = EntryFromFileOptions::new()
            .with_dirfd(dfd.as_fd())
            .with_follow_symlinks(true);
        let outcome = entry_from_file(&mut log_entry, None, None, &mut lookup, &log_opts).unwrap();
        assert!(outcome.is_ok());
        assert_eq!(log_entry.file_type(), FileType::Regular);
        assert_eq!(log_entry.size(), 7);
        assert_eq!(log_entry.symlink(), None);

        // Symlink max_symlink_len security bound rejects oversized link targets.
        let mut bounded_entry = ArchiveEntry::new();
        bounded_entry.set_pathname("dangling.lnk");
        let bounded_opts = EntryFromFileOptions::new()
            .with_dirfd(dfd.as_fd())
            .with_max_symlink_len(4);
        let err = entry_from_file(&mut bounded_entry, None, None, &mut lookup, &bounded_opts)
            .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert!(err.message().contains("exceeds maximum"));
    }

    #[test]
    fn xattr_enumeration_binary_empty_and_no_xattr_flag() {
        let dir = TempDir::new("xattr");
        let file_path = dir.join("attr.txt");
        fs::write(&file_path, b"xattr test").unwrap();

        let attr_bin = "user.libarchive_test_bin";
        let attr_empty = "user.libarchive_test_empty";
        let bin_val = b"\x00\x01binary\xff\xfe";

        // Attempt to attach xattrs; skip test assertions only if the host FS
        // explicitly reports xattrs unsupported.
        match xattr::set(&file_path, attr_bin, bin_val) {
            Ok(()) => {}
            Err(err)
                if err
                    .raw_os_error()
                    .map(Errno::from_raw_os_error)
                    .is_some_and(|e| {
                        e == Errno::NOTSUP || e == Errno::OPNOTSUPP || e == Errno::NOSYS
                    }) =>
            {
                return;
            }
            Err(err) => panic!("unexpected xattr::set error: {err}"),
        }
        xattr::set(&file_path, attr_empty, b"").unwrap();

        let mut lookup = ReadLookupTable::new();

        // Path-based read populates both binary and empty xattrs.
        let (entry, outcome) =
            entry_from_path(&file_path, &mut lookup, &EntryFromFileOptions::new()).unwrap();
        assert!(outcome.is_ok());
        assert!(entry
            .xattrs()
            .iter()
            .any(|x| x.name_bytes() == attr_bin.as_bytes() && x.value() == bin_val));
        assert!(entry
            .xattrs()
            .iter()
            .any(|x| x.name_bytes() == attr_empty.as_bytes() && x.value().is_empty()));

        // FD-based read populates the same xattrs.
        let file = File::open(&file_path).unwrap();
        let mut fd_entry = ArchiveEntry::new();
        let fd_outcome = entry_from_file(
            &mut fd_entry,
            Some(file.as_fd()),
            None,
            &mut lookup,
            &EntryFromFileOptions::new(),
        )
        .unwrap();
        assert!(fd_outcome.is_ok());
        assert!(fd_entry
            .xattrs()
            .iter()
            .any(|x| x.name_bytes() == attr_bin.as_bytes() && x.value() == bin_val));
        assert!(fd_entry
            .xattrs()
            .iter()
            .any(|x| x.name_bytes() == attr_empty.as_bytes() && x.value().is_empty()));

        // NO_XATTR flag skips xattr reading entirely.
        let no_xattr_opts = EntryFromFileOptions::new().with_flags(ReadDiskFlags::NO_XATTR);
        let (no_xattr_entry, _) = entry_from_path(&file_path, &mut lookup, &no_xattr_opts).unwrap();
        assert_eq!(no_xattr_entry.xattr_count(), 0);

        // Oversized xattr value triggers ARCHIVE_WARN without failing the entry.
        let small_limit_opts = EntryFromFileOptions::new().with_max_xattr_value_bytes(4);
        let (warn_entry, warn_outcome) =
            entry_from_path(&file_path, &mut lookup, &small_limit_opts).unwrap();
        assert_eq!(warn_outcome.status, ArchiveStatus::Warn);
        assert!(warn_outcome.has_warnings());
        assert!(warn_entry
            .xattrs()
            .iter()
            .any(|x| x.name_bytes() == attr_empty.as_bytes()));
        assert!(!warn_entry
            .xattrs()
            .iter()
            .any(|x| x.name_bytes() == attr_bin.as_bytes()));
    }

    #[test]
    fn platform_xattr_exclusion_filters_match_libarchive() {
        assert!(is_linux_excluded_xattr(b"system.posix_acl_access"));
        assert!(is_linux_excluded_xattr(b"system.posix_acl_default"));
        assert!(is_linux_excluded_xattr(b"trusted.SGI_ACL_FILE"));
        assert!(is_linux_excluded_xattr(b"trusted.SGI_ACL_DEFAULT"));
        assert!(is_linux_excluded_xattr(b"xfsroot.anything"));
        assert!(!is_linux_excluded_xattr(b"user.comment"));
        assert!(!is_linux_excluded_xattr(b"security.capability"));
        assert!(!is_linux_excluded_xattr(b"system.other"));

        assert!(is_freebsd_excluded_xattr(b"system.nfs4.acl"));
        assert!(is_freebsd_excluded_xattr(b"system.posix1e.acl_access"));
        assert!(is_freebsd_excluded_xattr(b"system.posix1e.acl_default"));
        assert!(!is_freebsd_excluded_xattr(b"user.foo"));
    }

    #[test]
    fn sparse_discovery_handles_holes_fully_sparse_dense_and_flags() {
        let dir = TempDir::new("sparse");

        // 1. Multi-segment sparse file: hole [0..1MiB), data at 1MiB, hole, data at 3MiB, trailing hole to 4MiB.
        let sparse_path = dir.join("sparse.bin");
        {
            let mut f = File::create(&sparse_path).unwrap();
            f.seek(std::io::SeekFrom::Start(1024 * 1024)).unwrap();
            f.write_all(&[0xAA; 4096]).unwrap();
            f.seek(std::io::SeekFrom::Start(3 * 1024 * 1024)).unwrap();
            f.write_all(&[0xBB; 4096]).unwrap();
            f.set_len(4 * 1024 * 1024).unwrap();
            f.sync_all().unwrap();
        }

        // Check whether the host filesystem actually allocates holes via SEEK_HOLE.
        let probe_file = File::open(&sparse_path).unwrap();
        let fs_supports_holes = matches!(
            rustix::fs::seek(probe_file.as_fd(), SeekFrom::Hole(0)),
            Ok(off) if off < 4 * 1024 * 1024
        );
        drop(probe_file);

        let mut lookup = ReadLookupTable::new();
        let (entry, outcome) =
            entry_from_path(&sparse_path, &mut lookup, &EntryFromFileOptions::new()).unwrap();
        assert!(outcome.is_ok());
        assert_eq!(entry.size(), 4 * 1024 * 1024);

        if fs_supports_holes {
            let segs = entry.sparse_entries();
            assert!(
                !segs.is_empty(),
                "expected sparse segments on hole-capable filesystem"
            );
            // Data around 1 MiB and 3 MiB must be covered, and total data < logical size.
            let total_data: i64 = segs.iter().map(|s| s.length).sum();
            assert!(total_data > 0 && total_data < 4 * 1024 * 1024);
            assert!(segs
                .iter()
                .any(|s| s.offset <= 1024 * 1024 && s.offset + s.length >= 1024 * 1024 + 4096));
            assert!(segs.iter().any(|s| {
                s.offset <= 3 * 1024 * 1024 && s.offset + s.length >= 3 * 1024 * 1024 + 4096
            }));

            // NO_SPARSE disables discovery.
            let no_sparse_opts = EntryFromFileOptions::new().with_flags(ReadDiskFlags::NO_SPARSE);
            let (no_sparse_entry, _) =
                entry_from_path(&sparse_path, &mut lookup, &no_sparse_opts).unwrap();
            assert!(no_sparse_entry.sparse_entries().is_empty());

            // Hardlink entry skips sparse discovery.
            let mut hardlink_entry = ArchiveEntry::new();
            hardlink_entry.set_pathname_os(sparse_path.as_os_str());
            hardlink_entry.set_hardlink("other");
            entry_from_file(
                &mut hardlink_entry,
                None,
                None,
                &mut lookup,
                &EntryFromFileOptions::new(),
            )
            .unwrap();
            assert!(hardlink_entry.sparse_entries().is_empty());

            // Enforcing max_sparse_entries < actual count returns ArchiveStatus::Failed.
            let tight_opts = EntryFromFileOptions::new().with_max_sparse_entries(1);
            if segs.len() > 1 {
                let err = entry_from_path(&sparse_path, &mut lookup, &tight_opts).unwrap_err();
                assert_eq!(err.status(), ArchiveStatus::Failed);
                assert!(err.message().contains("exceeds maximum"));
            }

            // 2. Fully sparse (all-hole) file produces single (0, 0) marker segment.
            let all_hole_path = dir.join("all_hole.bin");
            {
                let f = File::create(&all_hole_path).unwrap();
                f.set_len(1024 * 1024).unwrap();
                f.sync_all().unwrap();
            }
            let (mut hole_entry, hole_outcome) =
                entry_from_path(&all_hole_path, &mut lookup, &EntryFromFileOptions::new()).unwrap();
            assert!(hole_outcome.is_ok());
            assert_eq!(hole_entry.size(), 1024 * 1024);
            assert_eq!(hole_entry.sparse_count(), 1);
            assert_eq!(hole_entry.sparse_reset(), 1);
            assert_eq!(hole_entry.sparse_next(), Some((0, 0)));
        }

        // 3. Dense file produces empty sparse list.
        let dense_path = dir.join("dense.bin");
        fs::write(&dense_path, vec![0x55u8; 8192]).unwrap();
        let (dense_entry, dense_outcome) =
            entry_from_path(&dense_path, &mut lookup, &EntryFromFileOptions::new()).unwrap();
        assert!(dense_outcome.is_ok());
        assert!(dense_entry.sparse_entries().is_empty());
    }

    #[test]
    fn fflags_read_and_no_fflags_suppression() {
        let dir = TempDir::new("fflags");
        let file_path = dir.join("flagged.txt");
        fs::write(&file_path, b"flags").unwrap();

        #[allow(unused_mut)]
        let mut st = stat_entry(None, file_path.as_os_str(), false).unwrap();

        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        {
            use crate::entry::fflags::UF_NODUMP;

            st.st_flags = UF_NODUMP as u32;
            let mut lookup = ReadLookupTable::new();

            let mut entry = ArchiveEntry::new();
            entry.set_pathname_os(file_path.as_os_str());
            let outcome = entry_from_file(
                &mut entry,
                None,
                Some(&st),
                &mut lookup,
                &EntryFromFileOptions::new(),
            )
            .unwrap();
            assert!(outcome.is_ok());
            assert_eq!(entry.fflags(), (UF_NODUMP, 0));
            assert_eq!(entry.fflags_text(), Some("nodump"));

            // NO_FFLAGS suppresses reading st_flags.
            let mut suppressed = ArchiveEntry::new();
            suppressed.set_pathname_os(file_path.as_os_str());
            let opts = EntryFromFileOptions::new().with_flags(ReadDiskFlags::NO_FFLAGS);
            entry_from_file(&mut suppressed, None, Some(&st), &mut lookup, &opts).unwrap();
            assert_eq!(suppressed.fflags(), (0, 0));
            assert_eq!(suppressed.fflags_text(), None);
        }

        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )))]
        {
            assert_eq!(stat_file_flags(&st), 0);
        }
    }

    #[test]
    fn stat_already_copied_and_error_handling() {
        let dir = TempDir::new("errors");
        let file_path = dir.join("existing.txt");
        fs::write(&file_path, b"12345").unwrap();

        let mut lookup = ReadLookupTable::new();
        lookup.set_uname_lookup(|uid| Some(format!("user{uid}")));

        // Missing file fails with ENOENT.
        let missing = dir.join("does_not_exist");
        let err = entry_from_path(&missing, &mut lookup, &EntryFromFileOptions::new()).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert_eq!(err.errno(), Errno::NOENT.raw_os_error());

        // Entry with no path, no fd, and no stat fails cleanly.
        let mut empty_entry = ArchiveEntry::new();
        let err = entry_from_file(
            &mut empty_entry,
            None,
            None,
            &mut lookup,
            &EntryFromFileOptions::new(),
        )
        .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);

        // stat_already_copied preserves caller-set metadata while still doing lookups.
        let st = stat_entry(None, file_path.as_os_str(), false).unwrap();
        let mut pre_entry = ArchiveEntry::new();
        pre_entry.set_pathname_os(file_path.as_os_str());
        pre_entry.set_filetype(crate::entry::AE_IFREG);
        pre_entry.set_uid(42);
        pre_entry.set_size(999);
        let opts = EntryFromFileOptions::new()
            .with_stat_already_copied(true)
            .with_flags(ReadDiskFlags::NO_SPARSE);
        let outcome = entry_from_file(&mut pre_entry, None, Some(&st), &mut lookup, &opts).unwrap();
        assert!(outcome.is_ok());
        assert_eq!(pre_entry.uid(), 42);
        assert_eq!(pre_entry.size(), 999);
        assert_eq!(pre_entry.uname(), Some("user42"));

        // ErrorState integration for outcomes.
        let mut err_state = ErrorState::new();
        let mut warn_outcome = EntryFromFileOutcome::ok();
        warn_outcome.push_warning(ArchiveError::warn(ARCHIVE_ERRNO_MISC, "sample warning"));
        warn_outcome.apply_to_error_state(&mut err_state);
        assert_eq!(err_state.error_string(), Some("sample warning"));
        outcome.apply_to_error_state(&mut err_state);
        assert_eq!(err_state.error_string(), None);
    }
}
