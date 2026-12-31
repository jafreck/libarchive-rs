//! TOCTOU-free dirfd-relative disk writer (`ArchiveWriteDisk`) using `rustix`
//! `*at` syscalls (`openat`, `mkdirat`, `unlinkat`, `symlinkat`, `linkat`,
//! `mknodat`, `mkfifoat`, `chmodat`, `chownat`, `utimensat`, `renameat`,
//! `statat`), deferred directory permission & nanosecond mtime fixups, sparse
//! extraction, overwrite policies, default SUID/SGID stripping, secure path
//! traversal guards, and extended attributes.
//!
//! Mirrors `libarchive/archive_write_disk_posix.c` and
//! `libarchive/archive_write_disk_private.h` in 100% safe Rust
//! (`#![forbid(unsafe_code)]`).

use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::codes::ExtractFlags;
use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use crate::core::state::{ArchiveBase, ArchiveMagic, ArchiveMetadata, ArchiveState};
use crate::core::umask::get_umask;
use crate::entry::acl::ArchiveAcl;
use crate::entry::entry::{
    ArchiveEntry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG, AE_IFSOCK,
    AE_ISGID, AE_ISUID,
};
use crate::entry::fflags::{
    FS_APPEND_FL, FS_IMMUTABLE_FL, FS_JOURNAL_DATA_FL, SF_APPEND, SF_IMMUTABLE, UF_APPEND,
    UF_IMMUTABLE,
};
use rustix::fs::{
    chmodat, chownat, fchmod, fchown, fstat, ftruncate, futimens, linkat, mkdirat, mkfifoat,
    mknodat, openat, renameat, seek, statat, symlinkat, unlinkat, utimensat, AtFlags, Dev,
    FileType as RustixFileType, Gid, Mode, Nsecs, OFlags, RawMode, Secs, SeekFrom, Stat, Timespec,
    Timestamps, Uid, CWD,
};
use rustix::io::Errno;

use crate::disk::lookup::{effective_uid, WriteLookupTable};

// ---------------------------------------------------------------------------
// Constants matching `archive_write_disk_posix.c`
// ---------------------------------------------------------------------------

/// Default mode for implicitly-created parent directories (modified by umask).
pub const DEFAULT_DIR_MODE: u32 = 0o777;

/// Minimum temporary mode applied to newly-created directories during
/// extraction so child files can always be extracted inside read-only dirs.
pub const MINIMUM_DIR_MODE: u32 = 0o700;

/// Maximum temporary mode applied to newly-created directories during
/// extraction before post-extract fixups run.
pub const MAXIMUM_DIR_MODE: u32 = 0o775;

/// Maximum number of path components permitted in a single entry pathname
/// (bounds directory traversal depth and file descriptor recursion).
pub const MAX_PATH_COMPONENTS: usize = 4_096;

/// Maximum number of deferred fixup entries retained in memory.
pub const MAX_FIXUP_ENTRIES: usize = 1_000_000;

/// Fallback block size used for `ARCHIVE_EXTRACT_SPARSE` if `st_blksize` is
/// unavailable or non-positive.
const FALLBACK_SPARSE_BLOCK_SIZE: i64 = 16 * 1024;

/// Maximum number of attempts to pick a unique temporary filename for
/// `ARCHIVE_EXTRACT_SAFE_WRITES`.
const MAX_MKTEMP_ATTEMPTS: usize = 128;

/// Monotonic counter for unique `tar.XXXXXXXX` temporary filenames.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Internal TODO bitmask (matching `TODO_*` in `archive_write_disk_posix.c`)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct TodoFlags(u32);

impl TodoFlags {
    const EMPTY: Self = Self(0);
    const MODE_FORCE: u32 = 0x4000_0000;
    const MODE_BASE: u32 = 0x2000_0000;
    const SUID: u32 = 0x1000_0000;
    const SUID_CHECK: u32 = 0x0800_0000;
    const SGID: u32 = 0x0400_0000;
    const SGID_CHECK: u32 = 0x0200_0000;
    const MODE: u32 =
        Self::MODE_BASE | Self::SUID | Self::SUID_CHECK | Self::SGID | Self::SGID_CHECK;
    const TIMES: u32 = 0x0000_0004;
    const OWNER: u32 = 0x0000_0001;
    const FFLAGS: u32 = 0x0000_0040;
    const ACLS: u32 = 0x0000_0020;
    const XATTR: u32 = 0x0000_0080;
    const MAC_METADATA: u32 = 0x0000_2000;

    #[inline]
    const fn has(self, bits: u32) -> bool {
        (self.0 & bits) != 0
    }

    #[inline]
    fn insert(&mut self, bits: u32) {
        self.0 |= bits;
    }

    #[inline]
    fn remove(&mut self, bits: u32) {
        self.0 &= !bits;
    }

    #[inline]
    const fn masked(self, bits: u32) -> u32 {
        self.0 & bits
    }

    #[inline]
    const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

// ---------------------------------------------------------------------------
// Cleaned path representation & pathname canonicalization
// ---------------------------------------------------------------------------

/// Canonicalized POSIX pathname split into path components for dirfd-relative
/// traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CleanedPath {
    is_absolute: bool,
    components: Vec<Vec<u8>>,
    canonical: Vec<u8>,
}

impl CleanedPath {
    /// Parse, validate, and canonicalize a raw pathname according to `flags`.
    ///
    /// Mirrors `cleanup_pathname_fsobj()` in `archive_write_disk_posix.c`:
    /// - Rejects empty paths and paths containing embedded NUL bytes.
    /// - Rejects leading `'/'` when `SECURE_NOABSOLUTEPATHS` is set.
    /// - Strips duplicate `'/'`, `'.'` elements, and trailing `'/'`.
    /// - Rejects `'..'` components when `SECURE_NODOTDOT` is set; otherwise
    ///   preserves `'..'` without collapsing it so intermediate directories
    ///   are created/traversed identically to C libarchive.
    fn parse(raw: &[u8], flags: ExtractFlags) -> ArchiveResult<Self> {
        if raw.is_empty() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Invalid empty pathname",
            ));
        }
        if raw.contains(&0) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Pathname contains NUL byte",
            ));
        }

        let mut idx = 0usize;
        let is_absolute = if raw[0] == b'/' {
            if flags.contains(ExtractFlags::SECURE_NOABSOLUTEPATHS) {
                return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Path is absolute"));
            }
            idx = 1;
            true
        } else {
            false
        };

        let mut components: Vec<Vec<u8>> = Vec::new();
        while idx < raw.len() {
            while idx < raw.len() && raw[idx] == b'/' {
                idx += 1;
            }
            if idx >= raw.len() {
                break;
            }
            let start = idx;
            while idx < raw.len() && raw[idx] != b'/' {
                idx += 1;
            }
            let comp = &raw[start..idx];

            if comp == b"." {
                continue;
            }
            if comp == b".." && flags.contains(ExtractFlags::SECURE_NODOTDOT) {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Path contains '..'",
                ));
            }
            if components.len() >= MAX_PATH_COMPONENTS {
                return Err(ArchiveError::failed(
                    Errno::NAMETOOLONG.raw_os_error(),
                    "Pathname exceeds maximum component depth",
                ));
            }
            components.push(comp.to_vec());
        }

        let mut canonical = Vec::with_capacity(raw.len().max(1));
        if components.is_empty() {
            if is_absolute {
                canonical.push(b'/');
            } else {
                canonical.push(b'.');
            }
        } else {
            if is_absolute {
                canonical.push(b'/');
            }
            for (i, comp) in components.iter().enumerate() {
                if i > 0 {
                    canonical.push(b'/');
                }
                canonical.extend_from_slice(comp);
            }
        }

        Ok(Self {
            is_absolute,
            components,
            canonical,
        })
    }

    /// Build a `CleanedPath` representing a prefix of `self` containing the
    /// first `len` components.
    fn prefix(&self, len: usize) -> Self {
        let len = len.min(self.components.len());
        let comps: Vec<Vec<u8>> = self.components[..len].to_vec();
        let mut canonical = Vec::new();
        if comps.is_empty() {
            if self.is_absolute {
                canonical.push(b'/');
            } else {
                canonical.push(b'.');
            }
        } else {
            if self.is_absolute {
                canonical.push(b'/');
            }
            for (i, comp) in comps.iter().enumerate() {
                if i > 0 {
                    canonical.push(b'/');
                }
                canonical.extend_from_slice(comp);
            }
        }
        Self {
            is_absolute: self.is_absolute,
            components: comps,
            canonical,
        }
    }

    #[inline]
    fn is_root_only(&self) -> bool {
        self.components.is_empty()
    }

    fn display_lossy(&self) -> String {
        String::from_utf8_lossy(&self.canonical).into_owned()
    }
}

/// Validate and canonicalize a raw byte pathname according to `flags`.
///
/// Mirrors `cleanup_pathname_fsobj()` in `archive_write_disk_posix.c`.
pub fn cleanup_pathname_bytes(path: &[u8], flags: ExtractFlags) -> ArchiveResult<Vec<u8>> {
    Ok(CleanedPath::parse(path, flags)?.canonical)
}

/// Validate and canonicalize a UTF-8 pathname according to `flags`.
pub fn cleanup_pathname(path: &str, flags: ExtractFlags) -> ArchiveResult<String> {
    let cleaned = cleanup_pathname_bytes(path.as_bytes(), flags)?;
    // Input was valid UTF-8 and we only kept/removed ASCII '/' and '.'.
    String::from_utf8(cleaned)
        .map_err(|_| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Invalid UTF-8 in pathname"))
}

// ---------------------------------------------------------------------------
// Deferred fixup entry (directories, read-only modes, nanosecond times, flags)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct FixupEntry {
    path: CleanedPath,
    fixup: TodoFlags,
    filetype: u32,
    mode: u32,
    atime: i64,
    atime_nsec: u32,
    birthtime: i64,
    birthtime_nsec: u32,
    mtime: i64,
    mtime_nsec: u32,
    ctime: i64,
    ctime_nsec: u32,
    fflags_set: u64,
    acl: ArchiveAcl,
    mac_metadata: Option<Vec<u8>>,
    uid: i64,
    gid: i64,
}

impl FixupEntry {
    fn new(path: CleanedPath) -> Self {
        Self {
            path,
            fixup: TodoFlags::EMPTY,
            filetype: 0,
            mode: 0,
            atime: 0,
            atime_nsec: 0,
            birthtime: 0,
            birthtime_nsec: 0,
            mtime: 0,
            mtime_nsec: 0,
            ctime: 0,
            ctime_nsec: 0,
            fflags_set: 0,
            acl: ArchiveAcl::new(),
            mac_metadata: None,
            uid: 0,
            gid: 0,
        }
    }
}

/// Resolved destination handle for an entry.
enum TargetLocation {
    /// Entry refers to `leaf` inside an open `parent_fd` directory descriptor.
    Child { parent_fd: OwnedFd, leaf: Vec<u8> },
    /// Entry refers directly to `"."` or `"/"` itself.
    RootDir(OwnedFd),
}

/// Path identity of a cached parent directory descriptor.
#[derive(Debug, Clone)]
struct ParentDirMeta {
    is_absolute: bool,
    secure_symlinks: bool,
    components: Vec<Vec<u8>>,
}

/// Cached open parent directory descriptor reused across consecutive sibling
/// (or descendant) entries without re-walking intermediate components.
struct CachedParentDir {
    meta: ParentDirMeta,
    fd: OwnedFd,
}

// ---------------------------------------------------------------------------
// ArchiveWriteDisk
// ---------------------------------------------------------------------------

/// TOCTOU-free dirfd-relative POSIX disk extractor matching
/// `archive_write_disk` in `libarchive/archive_write_disk_posix.c`.
///
/// All filesystem mutations use `rustix::fs` `*at` syscalls (`openat`,
/// `mkdirat`, `unlinkat`, `symlinkat`, `linkat`, `mknodat`, `mkfifoat`,
/// `chmodat`, `chownat`, `utimensat`, `renameat`, `statat`) with
/// `OFlags::NOFOLLOW`, `OFlags::DIRECTORY`, `OFlags::CLOEXEC`, and
/// `AtFlags::SYMLINK_NOFOLLOW`, plus fd-based `fchmod`, `fchown`, `futimens`,
/// `ftruncate`, `fstat`, and `fsetxattr` when a descriptor is open.
pub struct ArchiveWriteDisk {
    base: ArchiveBase,
    root_dir: Option<OwnedFd>,
    root_dir_path: Option<PathBuf>,
    flags: ExtractFlags,
    lookup: WriteLookupTable,
    user_umask: u32,
    user_uid: i64,
    start_time: i64,
    skip_file: Option<(u64, i64)>,

    // Deferred fixups keyed by canonical path for O(1) coalescing.
    fixups: Vec<FixupEntry>,
    fixup_index: HashMap<Vec<u8>, usize>,

    // Reusable parent directory descriptor cache (invalidated on any symlink,
    // unlink, rmdir, root change, error, or close).
    cached_parent: Option<CachedParentDir>,
    active_parent_meta: Option<ParentDirMeta>,

    // Per-entry active extraction state.
    entry: Option<ArchiveEntry>,
    cleaned_path: Option<CleanedPath>,
    target: Option<TargetLocation>,
    tmp_name: Option<Vec<u8>>,
    fd: Option<OwnedFd>,
    cached_stat: Option<Stat>,
    todo: TodoFlags,
    deferred: TodoFlags,
    mode: u32,
    uid: i64,
    gid: i64,
    offset: i64,
    fd_offset: i64,
    filesize: i64,
    total_bytes_written: i64,
    entry_skipped: bool,
}

impl Default for ArchiveWriteDisk {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ArchiveWriteDisk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveWriteDisk")
            .field("state", &self.base.state())
            .field("flags", &self.flags)
            .field("has_root_dir", &self.root_dir.is_some())
            .field("user_umask", &format_args!("0o{:03o}", self.user_umask))
            .field("user_uid", &self.user_uid)
            .field("pending_fixups", &self.fixups.len())
            .field("total_bytes_written", &self.total_bytes_written)
            .finish()
    }
}

impl ArchiveWriteDisk {
    /// Create a new [`ArchiveWriteDisk`] extracting relative to the process
    /// current working directory (`archive_write_disk_new`).
    pub fn new() -> Self {
        let mut base = ArchiveBase::new(ArchiveMagic::WriteDisk);
        base.set_state(ArchiveState::HEADER);
        let start_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        Self {
            base,
            root_dir: None,
            root_dir_path: None,
            flags: ExtractFlags::empty(),
            lookup: WriteLookupTable::new(),
            user_umask: get_umask(),
            user_uid: effective_uid(),
            start_time,
            skip_file: None,
            fixups: Vec::new(),
            fixup_index: HashMap::new(),
            cached_parent: None,
            active_parent_meta: None,
            entry: None,
            cleaned_path: None,
            target: None,
            tmp_name: None,
            fd: None,
            cached_stat: None,
            todo: TodoFlags::EMPTY,
            deferred: TodoFlags::EMPTY,
            mode: 0,
            uid: 0,
            gid: 0,
            offset: 0,
            fd_offset: 0,
            filesize: -1,
            total_bytes_written: 0,
            entry_skipped: false,
        }
    }

    /// Create a new [`ArchiveWriteDisk`] anchored to `dir` via an opened
    /// `O_DIRECTORY | O_CLOEXEC` file descriptor.
    ///
    /// All relative entry paths are extracted directly beneath `dir` using
    /// `*at` syscalls without calling `chdir`.
    pub fn in_dir(dir: impl AsRef<Path>) -> ArchiveResult<Self> {
        let mut disk = Self::new();
        disk.set_root_dir(dir)?;
        Ok(disk)
    }

    /// Create a new [`ArchiveWriteDisk`] anchored to an existing directory
    /// file descriptor.
    pub fn with_root_fd(fd: OwnedFd) -> Self {
        let mut disk = Self::new();
        disk.root_dir = Some(fd);
        disk
    }

    /// Anchor relative extraction to `dir` via an opened directory descriptor.
    pub fn set_root_dir(&mut self, dir: impl AsRef<Path>) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::WriteDisk,
            ArchiveState::ANY,
            "archive_write_disk_set_root_dir",
        )?;
        let path = dir.as_ref();
        let fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            let err = ArchiveError::failed(
                e.raw_os_error(),
                format!(
                    "Could not open extraction directory '{}': {e}",
                    path.display()
                ),
            );
            self.base.record_error(&err);
            err
        })?;
        self.root_dir = Some(fd);
        self.root_dir_path = Some(path.to_path_buf());
        self.cached_parent = None;
        self.active_parent_meta = None;
        Ok(())
    }

    /// Configure extraction flags (`archive_write_disk_set_options`).
    pub fn set_options(&mut self, flags: ExtractFlags) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::WriteDisk,
            ArchiveState::ANY,
            "archive_write_disk_set_options",
        )?;
        self.flags = flags;
        Ok(())
    }

    /// Return the currently configured [`ExtractFlags`].
    #[inline]
    pub const fn options(&self) -> ExtractFlags {
        self.flags
    }

    /// Record the `(dev, ino)` identity of the archive file itself so
    /// extraction refuses to overwrite it (`archive_write_disk_set_skip_file`).
    pub fn set_skip_file(&mut self, dev: u64, ino: i64) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::WriteDisk,
            ArchiveState::ANY,
            "archive_write_disk_set_skip_file",
        )?;
        self.skip_file = Some((dev, ino));
        Ok(())
    }

    /// Clear any previously configured skip-file identity.
    #[inline]
    pub fn clear_skip_file(&mut self) {
        self.skip_file = None;
    }

    /// Install standard cached POSIX username/groupname -> UID/GID lookups
    /// (`archive_write_disk_set_standard_lookup`).
    pub fn set_standard_lookup(&mut self) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::WriteDisk,
            ArchiveState::ANY,
            "archive_write_disk_set_standard_lookup",
        )?;
        self.lookup.set_standard_lookup();
        Ok(())
    }

    /// Install a custom user-lookup callback
    /// (`archive_write_disk_set_user_lookup`).
    pub fn set_user_lookup<F>(&mut self, func: F) -> ArchiveResult<()>
    where
        F: FnMut(Option<&str>, i64) -> i64 + Send + 'static,
    {
        self.base.check_magic(
            ArchiveMagic::WriteDisk,
            ArchiveState::ANY,
            "archive_write_disk_set_user_lookup",
        )?;
        self.lookup.set_user_lookup(func);
        Ok(())
    }

    /// Install a custom group-lookup callback
    /// (`archive_write_disk_set_group_lookup`).
    pub fn set_group_lookup<F>(&mut self, func: F) -> ArchiveResult<()>
    where
        F: FnMut(Option<&str>, i64) -> i64 + Send + 'static,
    {
        self.base.check_magic(
            ArchiveMagic::WriteDisk,
            ArchiveState::ANY,
            "archive_write_disk_set_group_lookup",
        )?;
        self.lookup.set_group_lookup(func);
        Ok(())
    }

    /// Resolve username -> UID using the configured lookup table
    /// (`archive_write_disk_uid`).
    pub fn uid(&mut self, uname: Option<&str>, default_uid: i64) -> i64 {
        self.lookup.uid(uname, default_uid)
    }

    /// Resolve group name -> GID using the configured lookup table
    /// (`archive_write_disk_gid`).
    pub fn gid(&mut self, gname: Option<&str>, default_gid: i64) -> i64 {
        self.lookup.gid(gname, default_gid)
    }

    /// Borrow the underlying [`WriteLookupTable`].
    #[inline]
    pub const fn lookup(&self) -> &WriteLookupTable {
        &self.lookup
    }

    /// Mutably borrow the underlying [`WriteLookupTable`].
    #[inline]
    pub fn lookup_mut(&mut self) -> &mut WriteLookupTable {
        &mut self.lookup
    }

    /// Return `true` if the active entry has an open file descriptor expecting
    /// payload bytes.
    #[inline]
    pub const fn needs_data(&self) -> bool {
        self.fd.is_some()
    }

    /// Total payload bytes actually written to extracted files.
    #[inline]
    pub const fn total_bytes_written(&self) -> i64 {
        self.total_bytes_written
    }

    /// Number of deferred directory/metadata fixups waiting for [`Self::close`].
    #[inline]
    pub fn pending_fixups(&self) -> usize {
        self.fixups.len()
    }

    /// Return stored errno (`archive_errno`).
    #[inline]
    pub const fn errno(&self) -> i32 {
        self.base.errno()
    }

    /// Return stored error message (`archive_error_string`).
    #[inline]
    pub fn error_string(&self) -> Option<&str> {
        self.base.error_string()
    }

    /// Clear stored error state (`archive_clear_error`).
    #[inline]
    pub fn clear_error(&mut self) {
        self.base.clear_error();
    }

    /// Return current archive lifecycle state.
    #[inline]
    pub const fn state(&self) -> ArchiveState {
        self.base.state()
    }

    // -----------------------------------------------------------------------
    // Core streaming extraction lifecycle
    // -----------------------------------------------------------------------

    /// Begin extracting `entry` to disk (`archive_write_header`), mutating
    /// `entry`'s size to `0` when no file data should be written (mirrors C
    /// `archive_write_disk_header`).
    pub fn write_header_entry(&mut self, entry: &mut ArchiveEntry) -> ArchiveResult<()> {
        let res = self.write_header(entry);
        if self.fd.is_none() && (res.is_ok() || res.as_ref().is_err_and(ArchiveError::is_warn)) {
            entry.set_size(0);
        }
        res
    }

    /// Begin extracting `entry` to disk (`archive_write_header`).
    pub fn write_header(&mut self, entry: &ArchiveEntry) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::WriteDisk,
            ArchiveState::HEADER | ArchiveState::DATA,
            "archive_write_disk_header",
        )?;
        self.base.clear_error();

        if self.base.state().contains(ArchiveState::DATA) {
            if let Err(err) = self.finish_entry() {
                if err.is_fatal() {
                    return Err(err);
                }
            }
        }

        // Reset per-entry state cleanly.
        self.reset_active_entry();

        let cloned = entry.clone_entry();
        let raw_pathname = cloned.pathname_bytes().unwrap_or(b"").to_vec();
        let cleaned = match CleanedPath::parse(&raw_pathname, self.flags) {
            Ok(c) => c,
            Err(err) => {
                self.base.record_error(&err);
                return Err(err);
            }
        };

        // Check for hardlink pointing directly to itself.
        if let Some(link_raw) = cloned.hardlink_bytes() {
            if link_raw == cleaned.canonical.as_slice() {
                let err = ArchiveError::warn(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "Skipping hardlink pointing to itself: {}",
                        cleaned.display_lossy()
                    ),
                );
                self.base.record_error(&err);
                return Err(err);
            }
        }

        // Query process umask on every header in case the caller adjusted it.
        self.user_umask = get_umask();

        self.mode = cloned.mode();
        self.filesize = if cloned.size_is_set() {
            cloned.size()
        } else {
            -1
        };
        self.uid = self.user_uid;
        self.gid = 0;
        self.entry = Some(cloned);
        self.cleaned_path = Some(cleaned);

        // Determine per-entry TODO and deferred tasks.
        self.todo = TodoFlags(TodoFlags::MODE_BASE);
        if self.flags.contains(ExtractFlags::PERM) {
            self.todo.insert(TodoFlags::MODE_FORCE);
            if (self.mode & AE_ISGID) != 0 {
                self.todo.insert(TodoFlags::SGID | TodoFlags::SGID_CHECK);
            }
            if (self.mode & AE_ISUID) != 0 {
                self.todo.insert(TodoFlags::SUID | TodoFlags::SUID_CHECK);
            }
        } else {
            // Default: strip SUID, SGID, sticky, and apply umask.
            let ft = self.mode & AE_IFMT;
            let perm = (self.mode & 0o777) & !self.user_umask;
            self.mode = ft | perm;
        }

        if self.flags.contains(ExtractFlags::OWNER) {
            self.todo.insert(TodoFlags::OWNER);
        }
        if self.flags.contains(ExtractFlags::TIME) {
            self.todo.insert(TodoFlags::TIMES);
        }
        if self.flags.contains(ExtractFlags::ACL) {
            if self.is_entry_dir() {
                self.deferred.insert(TodoFlags::ACLS);
            } else {
                self.todo.insert(TodoFlags::ACLS);
            }
        }
        if self.flags.contains(ExtractFlags::MAC_METADATA) {
            if self.is_entry_dir() {
                self.deferred.insert(TodoFlags::MAC_METADATA);
            } else {
                self.todo.insert(TodoFlags::MAC_METADATA);
            }
        }
        if self.flags.contains(ExtractFlags::XATTR) {
            self.todo.insert(TodoFlags::XATTR);
        }
        if self.flags.contains(ExtractFlags::FFLAGS) {
            self.todo.insert(TodoFlags::FFLAGS);
        }

        // Perform the TOCTOU-free dirfd-relative symlink check and object creation.
        if let Err(err) = self.restore_entry() {
            self.cleanup_failed_entry();
            self.base.record_error(&err);
            return Err(err);
        }

        // Record any deferred fixups (read-only dir perms, dir timestamps, ACLs, etc.).
        if let Err(err) = self.record_deferred_fixups() {
            self.cleanup_failed_entry();
            self.base.record_error(&err);
            return Err(err);
        }

        if self.fd.is_none() {
            self.filesize = 0;
        }

        self.base.increment_file_count();
        self.base.set_state(ArchiveState::DATA);
        Ok(())
    }

    /// Write sequential payload bytes to the currently open extracted file
    /// (`archive_write_data`).
    pub fn write_data(&mut self, buf: &[u8]) -> ArchiveResult<usize> {
        self.base.check_magic(
            ArchiveMagic::WriteDisk,
            ArchiveState::DATA,
            "archive_write_data",
        )?;
        self.write_data_inner(buf)
    }

    /// Write payload bytes at an explicit `offset` (leaving a sparse hole over
    /// any skipped region), matching `archive_write_data_block`.
    pub fn write_data_block(&mut self, buf: &[u8], offset: i64) -> ArchiveResult<usize> {
        self.base.check_magic(
            ArchiveMagic::WriteDisk,
            ArchiveState::DATA,
            "archive_write_data_block",
        )?;
        if offset < 0 {
            let err = ArchiveError::fatal(
                Errno::INVAL.raw_os_error(),
                format!("Negative write offset: {offset}"),
            );
            self.base.record_error(&err);
            return Err(err);
        }
        self.offset = offset;
        let written = self.write_data_inner(buf)?;
        if written < buf.len() {
            let err = ArchiveError::warn(
                Errno::OVERFLOW.raw_os_error(),
                format!("Too much data: Truncating file at {} bytes", self.filesize),
            );
            self.base.record_error(&err);
            return Err(err);
        }
        Ok(written)
    }

    /// Finalize the active entry: extend/truncate trailing sparse holes,
    /// restore ownership, xattrs, permissions, fflags, timestamps, and commit
    /// any `SAFE_WRITES` temporary file (`archive_write_finish_entry`).
    pub fn finish_entry(&mut self) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::WriteDisk,
            ArchiveState::HEADER | ArchiveState::DATA,
            "archive_write_finish_entry",
        )?;
        if self.base.state().contains(ArchiveState::HEADER) {
            return Ok(());
        }
        self.base.clear_error();

        let mut worst_err: Option<ArchiveError> = None;

        // 1. Pad or truncate file to declared filesize (handles trailing sparse holes).
        if let Err(err) = self.finalize_file_size() {
            self.close_and_cleanup_on_failure();
            self.base.record_error(&err);
            if !err.is_fatal() {
                self.base.set_state(ArchiveState::HEADER);
            }
            return Err(err);
        }

        // 2. Resolve real UID/GID via lookup table if needed.
        if self
            .todo
            .has(TodoFlags::OWNER | TodoFlags::SUID | TodoFlags::SGID)
        {
            if let Some(entry) = self.entry.as_ref() {
                let uname = entry.uname().map(str::to_owned);
                let gname = entry.gname().map(str::to_owned);
                let default_uid = entry.uid();
                let default_gid = entry.gid();
                self.uid = self.lookup.uid(uname.as_deref(), default_uid);
                self.gid = self.lookup.gid(gname.as_deref(), default_gid);
            }
        }

        // 3. Restore ownership BEFORE set_mode so SUID/SGID verification knows real IDs.
        if self.todo.has(TodoFlags::OWNER) {
            if let Err(err) = self.set_ownership() {
                combine_error(&mut worst_err, err);
            }
        }

        // 4. Non-root restores xattrs BEFORE set_mode (which may make the file read-only).
        if self.user_uid != 0 && self.todo.has(TodoFlags::XATTR) {
            if let Err(err) = self.set_xattrs() {
                combine_error(&mut worst_err, err);
            }
        }

        // 5. Restore mode (SUID/SGID verified against actual ownership; dirs deferred).
        if self.todo.has(TodoFlags::MODE) {
            if let Err(err) = self.set_mode(self.mode) {
                combine_error(&mut worst_err, err);
            }
        }

        // 6. Root restores xattrs AFTER set_mode (security.capability can be cleared by chmod).
        if self.user_uid == 0 && self.todo.has(TodoFlags::XATTR) {
            if let Err(err) = self.set_xattrs() {
                combine_error(&mut worst_err, err);
            }
        }

        // 7. File flags (defer immutable/append flags to close()).
        if self.todo.has(TodoFlags::FFLAGS) {
            if let Err(err) = self.set_fflags() {
                combine_error(&mut worst_err, err);
            }
        }

        // 8. Timestamps last so earlier metadata operations do not clobber atime/mtime.
        if self.todo.has(TodoFlags::TIMES) {
            if let Err(err) = self.set_times_from_entry() {
                combine_error(&mut worst_err, err);
            }
        }

        // 9. Close open file descriptor and atomically rename SAFE_WRITES temporary file.
        self.fd = None;
        if let Some(tmp_name) = self.tmp_name.take() {
            if let Some(TargetLocation::Child {
                ref parent_fd,
                ref leaf,
            }) = self.target
            {
                if let Err(e) = renameat(
                    parent_fd,
                    OsStr::from_bytes(&tmp_name),
                    parent_fd,
                    OsStr::from_bytes(leaf),
                ) {
                    let _ = unlinkat(parent_fd, OsStr::from_bytes(&tmp_name), AtFlags::empty());
                    combine_error(
                        &mut worst_err,
                        ArchiveError::failed(
                            e.raw_os_error(),
                            format!("Failed to rename temporary file: {e}"),
                        ),
                    );
                }
            }
        }

        if worst_err.is_none() {
            self.recycle_active_parent();
        } else {
            self.invalidate_parent_cache();
        }
        self.reset_active_entry();
        self.base.set_state(ArchiveState::HEADER);

        if let Some(err) = worst_err {
            self.base.record_error(&err);
            return Err(err);
        }
        Ok(())
    }

    /// Finish any active entry and apply all deferred directory permission,
    /// nanosecond timestamp, and file-flag fixups in depth-first bottom-up
    /// order (`archive_write_close`).
    ///
    /// Calling `close()` on an already-closed writer is a no-op returning `Ok(())`.
    pub fn close(&mut self) -> ArchiveResult<()> {
        if self.base.state().contains(ArchiveState::CLOSED) {
            return Ok(());
        }
        self.base.check_magic(
            ArchiveMagic::WriteDisk,
            ArchiveState::HEADER | ArchiveState::DATA,
            "archive_write_disk_close",
        )?;

        let mut worst_err: Option<ArchiveError> = None;

        if self.base.state().contains(ArchiveState::DATA) {
            if let Err(err) = self.finish_entry() {
                combine_error(&mut worst_err, err);
            }
        }

        // Take fixups and sort depth-first bottom-up (children strictly before parents).
        let mut fixups = std::mem::take(&mut self.fixups);
        self.fixup_index.clear();
        fixups.sort_by(|a, b| {
            b.path
                .components
                .len()
                .cmp(&a.path.components.len())
                .then_with(|| b.path.canonical.cmp(&a.path.canonical))
        });

        for fixup in fixups {
            if fixup.fixup.is_empty() {
                continue;
            }
            if let Err(err) = self.apply_fixup(&fixup) {
                combine_error(&mut worst_err, err);
            }
        }

        self.invalidate_parent_cache();
        self.base.set_state(ArchiveState::CLOSED);

        if let Some(err) = worst_err {
            self.base.record_error(&err);
            return Err(err);
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Internal helpers: state reset & error cleanup
    // -----------------------------------------------------------------------

    #[inline]
    fn invalidate_parent_cache(&mut self) {
        self.cached_parent = None;
        self.active_parent_meta = None;
    }

    /// Return the active entry's `parent_fd` into `self.cached_parent` for reuse
    /// by subsequent sibling/descendant entries when safe to do so.
    fn recycle_active_parent(&mut self) {
        if self.is_entry_symlink() {
            self.invalidate_parent_cache();
            return;
        }
        if let Some(meta) = self.active_parent_meta.take() {
            if let Some(TargetLocation::Child { parent_fd, .. }) = self.target.take() {
                self.cached_parent = Some(CachedParentDir {
                    meta,
                    fd: parent_fd,
                });
            }
        }
    }

    fn reset_active_entry(&mut self) {
        self.entry = None;
        self.cleaned_path = None;
        self.target = None;
        self.active_parent_meta = None;
        self.tmp_name = None;
        self.fd = None;
        self.cached_stat = None;
        self.todo = TodoFlags::EMPTY;
        self.deferred = TodoFlags::EMPTY;
        self.mode = 0;
        self.uid = self.user_uid;
        self.gid = 0;
        self.offset = 0;
        self.fd_offset = 0;
        self.filesize = -1;
        self.entry_skipped = false;
    }

    fn cleanup_failed_entry(&mut self) {
        self.invalidate_parent_cache();
        self.fd = None;
        if let Some(tmp_name) = self.tmp_name.take() {
            if let Some(TargetLocation::Child { ref parent_fd, .. }) = self.target {
                let _ = unlinkat(parent_fd, OsStr::from_bytes(&tmp_name), AtFlags::empty());
            }
        }
        self.reset_active_entry();
    }

    fn close_and_cleanup_on_failure(&mut self) {
        self.cleanup_failed_entry();
    }

    #[inline]
    fn is_entry_dir(&self) -> bool {
        (self.mode & AE_IFMT) == AE_IFDIR
    }

    #[inline]
    fn is_entry_symlink(&self) -> bool {
        (self.mode & AE_IFMT) == AE_IFLNK
            || self
                .entry
                .as_ref()
                .is_some_and(ArchiveEntry::symlink_is_set)
    }

    // -----------------------------------------------------------------------
    // Dirfd resolution, SECURE_SYMLINKS, and auto-directory creation
    // -----------------------------------------------------------------------

    /// Open the starting directory descriptor for walking `path`.
    fn open_start_dir(&self, is_absolute: bool) -> Result<OwnedFd, Errno> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        if is_absolute {
            openat(CWD, "/", flags, Mode::empty())
        } else if let Some(ref root) = self.root_dir {
            openat(root, ".", flags, Mode::empty())
        } else {
            openat(CWD, ".", flags, Mode::empty())
        }
    }

    /// Resolve `path` to its parent directory descriptor + leaf component,
    /// reusing `self.cached_parent` on exact or prefix matches when TOCTOU-safe.
    fn resolve_target_cached(
        &mut self,
        path: &CleanedPath,
        create_missing: bool,
        enforce_secure_symlinks: bool,
    ) -> ArchiveResult<TargetLocation> {
        if path.is_root_only() {
            return self.resolve_target(path, create_missing, enforce_secure_symlinks);
        }

        let parent_count = path.components.len() - 1;
        let parent_slice = &path.components[..parent_count];
        let cacheable = !parent_slice.iter().any(|c| c.as_slice() == b"..");

        if cacheable {
            if let Some(cached) = self.cached_parent.take() {
                if cached.meta.is_absolute == path.is_absolute
                    && (cached.meta.secure_symlinks || !enforce_secure_symlinks)
                {
                    if cached.meta.components.as_slice() == parent_slice {
                        // Exact parent match: zero `openat` / `close` syscalls!
                        self.active_parent_meta = Some(cached.meta);
                        return Ok(TargetLocation::Child {
                            parent_fd: cached.fd,
                            leaf: path.components[parent_count].clone(),
                        });
                    }
                    let c_len = cached.meta.components.len();
                    if c_len < parent_count
                        && cached.meta.components.as_slice() == &parent_slice[..c_len]
                    {
                        // Strict prefix match: descend only the remaining components.
                        let dir_fd = self.walk_parent_components(
                            cached.fd,
                            path,
                            c_len,
                            parent_count,
                            create_missing,
                            enforce_secure_symlinks,
                        )?;
                        let mut comps = cached.meta.components;
                        comps.extend_from_slice(&parent_slice[c_len..]);
                        self.active_parent_meta = Some(ParentDirMeta {
                            is_absolute: path.is_absolute,
                            secure_symlinks: enforce_secure_symlinks,
                            components: comps,
                        });
                        return Ok(TargetLocation::Child {
                            parent_fd: dir_fd,
                            leaf: path.components[parent_count].clone(),
                        });
                    }
                }
            }
        } else {
            self.cached_parent = None;
        }

        let target = self.resolve_target(path, create_missing, enforce_secure_symlinks)?;
        if cacheable && matches!(target, TargetLocation::Child { .. }) {
            self.active_parent_meta = Some(ParentDirMeta {
                is_absolute: path.is_absolute,
                secure_symlinks: enforce_secure_symlinks,
                components: parent_slice.to_vec(),
            });
        }
        Ok(target)
    }

    /// Resolve `path` to its parent directory descriptor + leaf component.
    ///
    /// When `create_missing` is `true`, missing intermediate directories are
    /// created automatically with `mkdirat` (recording deferred permission
    /// fixups when the temporary writable mode differs from `0o777 & !umask`).
    ///
    /// When `enforce_secure_symlinks` is `true`, every intermediate directory
    /// is opened with `OFlags::NOFOLLOW | OFlags::DIRECTORY`; any intervening
    /// symlink either fails with `ELOOP` or (if `ExtractFlags::UNLINK` is set)
    /// is unlinked before creating a real directory.
    fn resolve_target(
        &mut self,
        path: &CleanedPath,
        create_missing: bool,
        enforce_secure_symlinks: bool,
    ) -> ArchiveResult<TargetLocation> {
        let cur_dir = self.open_start_dir(path.is_absolute).map_err(|e| {
            ArchiveError::fatal(
                e.raw_os_error(),
                format!(
                    "Could not open base directory for {}: {e}",
                    path.display_lossy()
                ),
            )
        })?;

        if path.is_root_only() {
            return Ok(TargetLocation::RootDir(cur_dir));
        }

        let parent_count = path.components.len() - 1;
        let parent_fd = self.walk_parent_components(
            cur_dir,
            path,
            0,
            parent_count,
            create_missing,
            enforce_secure_symlinks,
        )?;
        let leaf = path.components[parent_count].clone();
        Ok(TargetLocation::Child { parent_fd, leaf })
    }

    fn walk_parent_components(
        &mut self,
        mut cur_dir: OwnedFd,
        path: &CleanedPath,
        start_idx: usize,
        parent_count: usize,
        create_missing: bool,
        enforce_secure_symlinks: bool,
    ) -> ArchiveResult<OwnedFd> {
        for i in start_idx..parent_count {
            let comp = &path.components[i];
            let comp_os = OsStr::from_bytes(comp);

            // `..` is only present when SECURE_NODOTDOT is unset.
            if comp == b".." {
                let next_fd = openat(
                    &cur_dir,
                    comp_os,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| {
                    ArchiveError::failed(
                        e.raw_os_error(),
                        format!("Could not traverse '{}': {e}", path.display_lossy()),
                    )
                })?;
                cur_dir = next_fd;
                continue;
            }

            let step_flags = if enforce_secure_symlinks {
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
            } else {
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC
            };

            match openat(&cur_dir, comp_os, step_flags, Mode::empty()) {
                Ok(next_fd) => {
                    cur_dir = next_fd;
                    continue;
                }
                Err(err) => {
                    // Inspect what exists at `comp` without following symlinks.
                    match statat(&cur_dir, comp_os, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(st) => {
                            let ft = RustixFileType::from_raw_mode(st.st_mode);
                            if ft == RustixFileType::Symlink {
                                if enforce_secure_symlinks {
                                    if self.flags.contains(ExtractFlags::UNLINK) {
                                        unlinkat(&cur_dir, comp_os, AtFlags::empty()).map_err(
                                            |ue| {
                                                ArchiveError::failed(
                                                    ue.raw_os_error(),
                                                    format!(
                                                        "Cannot remove intervening symlink {}",
                                                        path.display_lossy()
                                                    ),
                                                )
                                            },
                                        )?;
                                        if !create_missing {
                                            return Err(ArchiveError::failed(
                                                Errno::NOENT.raw_os_error(),
                                                format!(
                                                    "Parent directory missing for '{}'",
                                                    path.display_lossy()
                                                ),
                                            ));
                                        }
                                        cur_dir = self.create_implicit_dir(
                                            &cur_dir,
                                            comp_os,
                                            &path.prefix(i + 1),
                                        )?;
                                        continue;
                                    }
                                    return Err(ArchiveError::failed(
                                        Errno::LOOP.raw_os_error(),
                                        format!(
                                            "Cannot extract through symlink {}",
                                            path.display_lossy()
                                        ),
                                    ));
                                }

                                // SECURE_SYMLINKS is unset: `openat` already tried following the
                                // symlink and failed (broken symlink or symlink to non-dir).
                                if !create_missing {
                                    return Err(ArchiveError::failed(
                                        err.raw_os_error(),
                                        format!(
                                            "Cannot extract through symlink {}",
                                            path.display_lossy()
                                        ),
                                    ));
                                }
                                if self.flags.contains(ExtractFlags::NO_OVERWRITE) {
                                    return Err(ArchiveError::failed(
                                        Errno::EXIST.raw_os_error(),
                                        format!(
                                            "Can't create directory '{}'",
                                            path.prefix(i + 1).display_lossy()
                                        ),
                                    ));
                                }
                                unlinkat(&cur_dir, comp_os, AtFlags::empty()).map_err(|ue| {
                                    ArchiveError::failed(
                                        ue.raw_os_error(),
                                        format!(
                                            "Can't create directory '{}': Conflicting file cannot be removed: {ue}",
                                            path.prefix(i + 1).display_lossy()
                                        ),
                                    )
                                })?;
                                cur_dir = self.create_implicit_dir(
                                    &cur_dir,
                                    comp_os,
                                    &path.prefix(i + 1),
                                )?;
                            } else if ft == RustixFileType::Directory {
                                // Existing directory failed open (e.g. EACCES).
                                return Err(ArchiveError::failed(
                                    err.raw_os_error(),
                                    format!(
                                        "Could not open directory '{}': {err}",
                                        path.prefix(i + 1).display_lossy()
                                    ),
                                ));
                            } else {
                                // Non-directory object in the way of a parent dir.
                                if !create_missing {
                                    return Err(ArchiveError::failed(
                                        Errno::NOTDIR.raw_os_error(),
                                        format!(
                                            "Parent path '{}' is not a directory",
                                            path.prefix(i + 1).display_lossy()
                                        ),
                                    ));
                                }
                                if self.flags.contains(ExtractFlags::NO_OVERWRITE) {
                                    return Err(ArchiveError::failed(
                                        Errno::EXIST.raw_os_error(),
                                        format!(
                                            "Can't create directory '{}'",
                                            path.prefix(i + 1).display_lossy()
                                        ),
                                    ));
                                }
                                unlinkat(&cur_dir, comp_os, AtFlags::empty()).map_err(|ue| {
                                    ArchiveError::failed(
                                        ue.raw_os_error(),
                                        format!(
                                            "Can't create directory '{}': Conflicting file cannot be removed: {ue}",
                                            path.prefix(i + 1).display_lossy()
                                        ),
                                    )
                                })?;
                                cur_dir = self.create_implicit_dir(
                                    &cur_dir,
                                    comp_os,
                                    &path.prefix(i + 1),
                                )?;
                            }
                        }
                        Err(Errno::NOENT) => {
                            if !create_missing {
                                return Err(ArchiveError::failed(
                                    Errno::NOENT.raw_os_error(),
                                    format!(
                                        "Parent directory '{}' does not exist",
                                        path.prefix(i + 1).display_lossy()
                                    ),
                                ));
                            }
                            cur_dir =
                                self.create_implicit_dir(&cur_dir, comp_os, &path.prefix(i + 1))?;
                        }
                        Err(se) => {
                            return Err(ArchiveError::failed(
                                se.raw_os_error(),
                                format!(
                                    "Can't test directory '{}': {se}",
                                    path.prefix(i + 1).display_lossy()
                                ),
                            ));
                        }
                    }
                }
            }
        }

        Ok(cur_dir)
    }

    /// Create a single implicitly-needed parent directory inside `parent_fd`,
    /// scheduling a deferred mode fixup when temporary writable permissions
    /// differ from `DEFAULT_DIR_MODE & !user_umask`.
    fn create_implicit_dir(
        &mut self,
        parent_fd: &OwnedFd,
        comp: &OsStr,
        dir_path: &CleanedPath,
    ) -> ArchiveResult<OwnedFd> {
        let mode_final = DEFAULT_DIR_MODE & !self.user_umask;
        let mode_temp = (mode_final | MINIMUM_DIR_MODE) & MAXIMUM_DIR_MODE;

        match mkdirat(parent_fd, comp, to_mode(mode_temp)) {
            Ok(()) => {
                if mode_temp != mode_final {
                    let fe = self.get_or_create_fixup(dir_path)?;
                    if !fe.fixup.has(TodoFlags::MODE_BASE) {
                        fe.filetype = AE_IFDIR;
                        fe.fixup.insert(TodoFlags::MODE_BASE);
                        fe.mode = AE_IFDIR | mode_final;
                    }
                }
            }
            Err(Errno::EXIST) => {
                // Race or `a/b/../b`: verify it's a directory.
                let st = statat(parent_fd, comp, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
                    ArchiveError::failed(
                        e.raw_os_error(),
                        format!("Failed to create dir '{}': {e}", dir_path.display_lossy()),
                    )
                })?;
                if RustixFileType::from_raw_mode(st.st_mode) != RustixFileType::Directory {
                    return Err(ArchiveError::failed(
                        Errno::NOTDIR.raw_os_error(),
                        format!(
                            "Failed to create dir '{}': Not a directory",
                            dir_path.display_lossy()
                        ),
                    ));
                }
            }
            Err(e) => {
                return Err(ArchiveError::failed(
                    e.raw_os_error(),
                    format!("Failed to create dir '{}': {e}", dir_path.display_lossy()),
                ));
            }
        }

        // Open the newly-created directory with O_NOFOLLOW | O_DIRECTORY to guarantee
        // it cannot be replaced with a symlink before descending.
        openat(
            parent_fd,
            comp,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            ArchiveError::failed(
                e.raw_os_error(),
                format!(
                    "Failed to open created dir '{}': {e}",
                    dir_path.display_lossy()
                ),
            )
        })
    }

    /// Resolve a hardlink target pathname into `(parent_fd, leaf)` while
    /// checking path security (`SECURE_NOABSOLUTEPATHS`, `SECURE_NODOTDOT`,
    /// `SECURE_SYMLINKS`).
    ///
    /// Hardlinks to symlinks themselves are permitted because `linkat` is
    /// called without `AT_SYMLINK_FOLLOW`.
    fn resolve_hardlink_target(&mut self, raw_target: &[u8]) -> ArchiveResult<(OwnedFd, Vec<u8>)> {
        let cleaned_target = CleanedPath::parse(raw_target, self.flags)?;

        // Check self-link on cleaned paths as well (e.g. `./foo` -> `foo`).
        if let Some(ref dest) = self.cleaned_path {
            if dest.canonical == cleaned_target.canonical {
                return Err(ArchiveError::warn(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "Skipping hardlink pointing to itself: {}",
                        dest.display_lossy()
                    ),
                ));
            }
        }

        if cleaned_target.is_root_only() {
            return Err(ArchiveError::failed(
                Errno::PERM.raw_os_error(),
                format!(
                    "Invalid hard-link target '{}'",
                    cleaned_target.display_lossy()
                ),
            ));
        }

        let enforce_symlinks = self.flags.contains(ExtractFlags::SECURE_SYMLINKS);
        match self.resolve_target(&cleaned_target, false, enforce_symlinks)? {
            TargetLocation::Child { parent_fd, leaf } => Ok((parent_fd, leaf)),
            TargetLocation::RootDir(_) => Err(ArchiveError::failed(
                Errno::PERM.raw_os_error(),
                format!(
                    "Invalid hard-link target '{}'",
                    cleaned_target.display_lossy()
                ),
            )),
        }
    }

    // -----------------------------------------------------------------------
    // Main restore & filesystem object creation
    // -----------------------------------------------------------------------

    fn restore_entry(&mut self) -> ArchiveResult<()> {
        let cleaned = self
            .cleaned_path
            .clone()
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Missing entry pathname"))?;

        let enforce_symlinks = self.flags.contains(ExtractFlags::SECURE_SYMLINKS);
        let auto_dir = !self.flags.contains(ExtractFlags::NO_AUTODIR);

        // First resolve the parent directory (reusing cached dirfd when safe,
        // creating missing parents if auto_dir).
        let target = self.resolve_target_cached(&cleaned, auto_dir, enforce_symlinks)?;

        // Handle "." or "/" directory entries directly.
        if let TargetLocation::RootDir(dir_fd) = target {
            if !self.is_entry_dir() {
                return Err(ArchiveError::failed(
                    Errno::ISDIR.raw_os_error(),
                    format!(
                        "Can't replace directory '{}' with non-directory",
                        cleaned.display_lossy()
                    ),
                ));
            }
            if self.flags.contains(ExtractFlags::NO_OVERWRITE) {
                self.todo = TodoFlags::EMPTY;
                self.deferred = TodoFlags::EMPTY;
                self.entry_skipped = true;
                self.target = Some(TargetLocation::RootDir(dir_fd));
                return Ok(());
            }
            if let Ok(st) = fstat(&dir_fd) {
                #[allow(clippy::useless_conversion)]
                let existing_mode = u32::from(st.st_mode);
                if (self.mode & 0o7777) != (existing_mode & 0o7777)
                    && self.todo.has(TodoFlags::MODE_FORCE)
                {
                    self.deferred.insert(self.todo.masked(TodoFlags::MODE));
                }
            }
            self.todo.remove(TodoFlags::MODE);
            if self.todo.has(TodoFlags::TIMES) {
                self.deferred.insert(TodoFlags::TIMES);
                self.todo.remove(TodoFlags::TIMES);
            }
            self.target = Some(TargetLocation::RootDir(dir_fd));
            return Ok(());
        }

        self.target = Some(target);

        // ARCHIVE_EXTRACT_UNLINK: unlink existing non-directory before creating.
        if self.flags.contains(ExtractFlags::UNLINK) && !self.is_entry_dir() {
            self.active_parent_meta = None;
            if let Some(TargetLocation::Child {
                ref parent_fd,
                ref leaf,
            }) = self.target
            {
                let leaf_os = OsStr::from_bytes(leaf);
                match unlinkat(parent_fd, leaf_os, AtFlags::empty()) {
                    Ok(()) => {
                        self.cached_stat = None;
                    }
                    Err(Errno::NOENT) => {}
                    Err(_) => match unlinkat(parent_fd, leaf_os, AtFlags::REMOVEDIR) {
                        Ok(()) => {
                            self.cached_stat = None;
                        }
                        Err(e) => {
                            return Err(ArchiveError::failed(
                                e.raw_os_error(),
                                format!("Could not unlink '{}': {e}", cleaned.display_lossy()),
                            ));
                        }
                    },
                }
            }
        }

        // Attempt to create the filesystem object.
        let mut create_err = match self.create_filesystem_object() {
            Ok(()) => None,
            Err(CreateError::Archive(err)) => return Err(err),
            Err(CreateError::Os(errno)) => Some(errno),
        };

        // Missing hardlink target gets a specific diagnostic matching C libarchive.
        if create_err == Some(Errno::NOENT) {
            if let Some(hl) = self.entry.as_ref().and_then(ArchiveEntry::hardlink_lossy) {
                return Err(ArchiveError::failed(
                    Errno::NOENT.raw_os_error(),
                    format!("Hard-link target '{hl}' does not exist"),
                ));
            }
        }

        // ARCHIVE_EXTRACT_NO_OVERWRITE: leave existing filesystem object untouched.
        if matches!(create_err, Some(Errno::EXIST) | Some(Errno::ISDIR))
            && self.flags.contains(ExtractFlags::NO_OVERWRITE)
        {
            self.todo = TodoFlags::EMPTY;
            self.deferred = TodoFlags::EMPTY;
            self.entry_skipped = true;
            return Ok(());
        }

        // Handle existing object collisions (EISDIR / EEXIST).
        if create_err == Some(Errno::ISDIR) {
            self.active_parent_meta = None;
            if let Some(TargetLocation::Child {
                ref parent_fd,
                ref leaf,
            }) = self.target
            {
                unlinkat(parent_fd, OsStr::from_bytes(leaf), AtFlags::REMOVEDIR).map_err(|e| {
                    ArchiveError::failed(
                        e.raw_os_error(),
                        format!("Can't remove already-existing dir: {e}"),
                    )
                })?;
                self.cached_stat = None;
            }
            create_err = match self.create_filesystem_object() {
                Ok(()) => None,
                Err(CreateError::Archive(err)) => return Err(err),
                Err(CreateError::Os(errno)) => Some(errno),
            };
        } else if create_err == Some(Errno::EXIST) {
            self.active_parent_meta = None;
            let existing = self.stat_existing_for_collision()?;
            let existing_ft = RustixFileType::from_raw_mode(existing.st_mode);
            let existing_is_dir = existing_ft == RustixFileType::Directory;

            // NO_OVERWRITE_NEWER does not apply to directories.
            if self.flags.contains(ExtractFlags::NO_OVERWRITE_NEWER) && !existing_is_dir {
                if let Some(ref entry) = self.entry {
                    if !is_disk_older(&existing, entry) {
                        self.todo = TodoFlags::EMPTY;
                        self.deferred = TodoFlags::EMPTY;
                        self.entry_skipped = true;
                        return Ok(());
                    }
                }
            }

            // Skip-file guard: refuse to overwrite the archive file itself.
            if let Some((skip_dev, skip_ino)) = self.skip_file {
                #[allow(clippy::unnecessary_cast)]
                let existing_dev = existing.st_dev as u64;
                if existing_dev == skip_dev && existing.st_ino as i64 == skip_ino {
                    return Err(ArchiveError::failed(
                        Errno::IO.raw_os_error(),
                        "Refusing to overwrite archive",
                    ));
                }
            }

            if !existing_is_dir {
                let is_regular_payload = !self
                    .entry
                    .as_ref()
                    .is_some_and(|e| e.hardlink_is_set() || e.symlink_is_set())
                    && matches!(self.mode & AE_IFMT, AE_IFREG | 0);

                if self.flags.contains(ExtractFlags::SAFE_WRITES) && is_regular_payload {
                    self.create_safe_temp_file()?;
                    self.cached_stat = None;
                    create_err = None;
                } else {
                    if let Some(TargetLocation::Child {
                        ref parent_fd,
                        ref leaf,
                    }) = self.target
                    {
                        unlinkat(parent_fd, OsStr::from_bytes(leaf), AtFlags::empty()).map_err(
                            |e| {
                                ArchiveError::failed(
                                    e.raw_os_error(),
                                    format!("Can't unlink already-existing object: {e}"),
                                )
                            },
                        )?;
                        self.cached_stat = None;
                    }
                    create_err = match self.create_filesystem_object() {
                        Ok(()) => None,
                        Err(CreateError::Archive(err)) => return Err(err),
                        Err(CreateError::Os(errno)) => Some(errno),
                    };
                }
            } else if !self.is_entry_dir() {
                // Existing directory in the way of a non-directory: remove it if empty.
                if let Some(TargetLocation::Child {
                    ref parent_fd,
                    ref leaf,
                }) = self.target
                {
                    unlinkat(parent_fd, OsStr::from_bytes(leaf), AtFlags::REMOVEDIR).map_err(
                        |e| {
                            ArchiveError::failed(
                                e.raw_os_error(),
                                format!("Can't replace existing directory with non-directory: {e}"),
                            )
                        },
                    )?;
                    self.cached_stat = None;
                }
                create_err = match self.create_filesystem_object() {
                    Ok(()) => None,
                    Err(CreateError::Archive(err)) => return Err(err),
                    Err(CreateError::Os(errno)) => Some(errno),
                };
            } else {
                // Directory in the way of a directory: keep it and defer permission/time fixup.
                #[allow(clippy::useless_conversion)]
                let existing_mode = u32::from(existing.st_mode);
                if (self.mode & 0o7777) != (existing_mode & 0o7777)
                    && self.todo.has(TodoFlags::MODE_FORCE)
                {
                    self.deferred.insert(self.todo.masked(TodoFlags::MODE));
                }
                self.todo.remove(TodoFlags::MODE);
                if self.todo.has(TodoFlags::TIMES) {
                    self.deferred.insert(TodoFlags::TIMES);
                    self.todo.remove(TodoFlags::TIMES);
                }
                create_err = None;
            }
        }

        if let Some(e) = create_err {
            return Err(ArchiveError::failed(
                e.raw_os_error(),
                format!("Can't create '{}': {e}", cleaned.display_lossy()),
            ));
        }

        self.cached_stat = None;
        Ok(())
    }

    /// Stat the existing object at `self.target` when `create_filesystem_object`
    /// returns `EEXIST`.
    fn stat_existing_for_collision(&self) -> ArchiveResult<Stat> {
        let Some(TargetLocation::Child {
            ref parent_fd,
            ref leaf,
        }) = self.target
        else {
            return Err(ArchiveError::failed(
                Errno::INVAL.raw_os_error(),
                "Cannot stat root target",
            ));
        };
        let leaf_os = OsStr::from_bytes(leaf);

        // When extracting a directory without SECURE_SYMLINKS, follow a symlink
        // if it points to an existing directory (matching C libarchive).
        if self.is_entry_dir() && !self.flags.contains(ExtractFlags::SECURE_SYMLINKS) {
            if let Ok(st) = statat(parent_fd, leaf_os, AtFlags::empty()) {
                if RustixFileType::from_raw_mode(st.st_mode) == RustixFileType::Directory {
                    return Ok(st);
                }
            }
        }

        statat(parent_fd, leaf_os, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
            ArchiveError::failed(e.raw_os_error(), format!("Can't stat existing object: {e}"))
        })
    }

    /// Create a unique `tar.XXXXXXXX` temporary file in `parent_fd` for
    /// `ARCHIVE_EXTRACT_SAFE_WRITES`.
    fn create_safe_temp_file(&mut self) -> ArchiveResult<()> {
        let Some(TargetLocation::Child { ref parent_fd, .. }) = self.target else {
            return Err(ArchiveError::failed(
                Errno::INVAL.raw_os_error(),
                "Cannot create temporary file for root directory",
            ));
        };

        let final_mode = self.mode & 0o7777;
        let mut mode = final_mode & 0o777 & !self.user_umask;
        if self.user_uid != 0 && self.todo.has(TodoFlags::XATTR) {
            mode |= 0o200;
        }
        let pid = u64::from(std::process::id());
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::from(d.subsec_nanos()))
            .unwrap_or(0);

        for _ in 0..MAX_MKTEMP_ATTEMPTS {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let token = pid
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(seq.wrapping_mul(0xBF58_476D_1CE4_E5B9))
                ^ nanos;
            let candidate = format!("tar.{:08x}", (token as u32) ^ ((token >> 32) as u32));
            match openat(
                parent_fd,
                candidate.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                to_mode(0o600),
            ) {
                Ok(fd) => {
                    if let Err(e) = fchmod(&fd, to_mode(mode)) {
                        drop(fd);
                        let _ = unlinkat(parent_fd, candidate.as_str(), AtFlags::empty());
                        return Err(ArchiveError::failed(
                            e.raw_os_error(),
                            format!("Can't set permissions on temporary file: {e}"),
                        ));
                    }
                    self.fd = Some(fd);
                    self.tmp_name = Some(candidate.into_bytes());
                    if mode == final_mode && !self.todo.has(TodoFlags::MODE_FORCE) {
                        self.todo.remove(TodoFlags::MODE);
                    }
                    return Ok(());
                }
                Err(Errno::EXIST) => continue,
                Err(e) => {
                    return Err(ArchiveError::failed(
                        e.raw_os_error(),
                        format!("Can't create temporary file: {e}"),
                    ));
                }
            }
        }

        Err(ArchiveError::failed(
            Errno::EXIST.raw_os_error(),
            "Can't create temporary file: too many collisions",
        ))
    }

    /// Perform the single dirfd-relative creation syscall for the active entry.
    fn create_filesystem_object(&mut self) -> Result<(), CreateError> {
        // 1. Hardlink?
        let hardlink_raw = self
            .entry
            .as_ref()
            .and_then(|e| e.hardlink_bytes().map(<[u8]>::to_vec));
        if let Some(hl_raw) = hardlink_raw {
            let (target_parent, target_leaf) = self
                .resolve_hardlink_target(&hl_raw)
                .map_err(CreateError::Archive)?;

            let Some(TargetLocation::Child {
                ref parent_fd,
                ref leaf,
            }) = self.target
            else {
                return Err(CreateError::Os(Errno::ISDIR));
            };
            let leaf_os = OsStr::from_bytes(leaf);
            let target_leaf_os = OsStr::from_bytes(&target_leaf);

            if self.flags.contains(ExtractFlags::SAFE_WRITES)
                && !self.flags.contains(ExtractFlags::NO_OVERWRITE)
                && !self.flags.contains(ExtractFlags::NO_OVERWRITE_NEWER)
            {
                let _ = unlinkat(parent_fd, leaf_os, AtFlags::empty());
            }

            linkat(
                &target_parent,
                target_leaf_os,
                parent_fd,
                leaf_os,
                AtFlags::empty(),
            )
            .map_err(CreateError::Os)?;

            // Hardlinks without data (tar/pax) are non-authoritative for metadata;
            // hardlinks carrying data (newc cpio) open the file for writing.
            if self.filesize <= 0 {
                self.todo = TodoFlags::EMPTY;
                self.deferred = TodoFlags::EMPTY;
            } else {
                let st = statat(parent_fd, leaf_os, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(CreateError::Os)?;
                if RustixFileType::from_raw_mode(st.st_mode) == RustixFileType::RegularFile {
                    let fd = openat(
                        parent_fd,
                        leaf_os,
                        OFlags::WRONLY | OFlags::TRUNC | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                        Mode::empty(),
                    )
                    .map_err(CreateError::Os)?;
                    self.fd = Some(fd);
                }
            }
            return Ok(());
        }

        // 2. Symlink?
        let symlink_raw = self
            .entry
            .as_ref()
            .and_then(|e| e.symlink_bytes().map(<[u8]>::to_vec));
        if let Some(sym_raw) = symlink_raw {
            if sym_raw.contains(&0) {
                return Err(CreateError::Archive(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Symlink target contains NUL byte",
                )));
            }
            let Some(TargetLocation::Child {
                ref parent_fd,
                ref leaf,
            }) = self.target
            else {
                return Err(CreateError::Os(Errno::ISDIR));
            };
            let leaf_os = OsStr::from_bytes(leaf);
            if self.flags.contains(ExtractFlags::SAFE_WRITES)
                && !self.flags.contains(ExtractFlags::NO_OVERWRITE)
                && !self.flags.contains(ExtractFlags::NO_OVERWRITE_NEWER)
            {
                let _ = unlinkat(parent_fd, leaf_os, AtFlags::empty());
            }
            symlinkat(OsStr::from_bytes(&sym_raw), parent_fd, leaf_os).map_err(CreateError::Os)?;
            return Ok(());
        }

        let Some(TargetLocation::Child {
            ref parent_fd,
            ref leaf,
        }) = self.target
        else {
            return Err(CreateError::Os(Errno::ISDIR));
        };
        let leaf_os = OsStr::from_bytes(leaf);

        // Compute creation mode (never restore SUID/SGID/sticky at creation time).
        let final_mode = self.mode & 0o7777;
        let mut mode = final_mode & 0o777 & !self.user_umask;
        if self.user_uid != 0 && self.todo.has(TodoFlags::XATTR) {
            mode |= 0o200;
        }

        match self.mode & AE_IFMT {
            AE_IFDIR => {
                let dir_mode = (mode | MINIMUM_DIR_MODE) & MAXIMUM_DIR_MODE;
                mkdirat(parent_fd, leaf_os, to_mode(dir_mode)).map_err(CreateError::Os)?;

                // Defer dir times and (if needed) dir permissions until close().
                self.deferred.insert(self.todo.masked(TodoFlags::TIMES));
                self.todo.remove(TodoFlags::TIMES);
                if dir_mode != final_mode || self.flags.contains(ExtractFlags::PERM) {
                    self.deferred.insert(self.todo.masked(TodoFlags::MODE));
                }
                self.todo.remove(TodoFlags::MODE);
                return Ok(());
            }
            AE_IFIFO => {
                mkfifoat(parent_fd, leaf_os, to_mode(mode)).map_err(CreateError::Os)?;
            }
            AE_IFCHR => {
                #[allow(clippy::unnecessary_cast)]
                let rdev = self.entry.as_ref().map_or(0, ArchiveEntry::rdev) as Dev;
                mknodat(
                    parent_fd,
                    leaf_os,
                    RustixFileType::CharacterDevice,
                    to_mode(mode),
                    rdev,
                )
                .map_err(CreateError::Os)?;
            }
            AE_IFBLK => {
                #[allow(clippy::unnecessary_cast)]
                let rdev = self.entry.as_ref().map_or(0, ArchiveEntry::rdev) as Dev;
                mknodat(
                    parent_fd,
                    leaf_os,
                    RustixFileType::BlockDevice,
                    to_mode(mode),
                    rdev,
                )
                .map_err(CreateError::Os)?;
            }
            AE_IFSOCK => {
                return Err(CreateError::Archive(ArchiveError::failed(
                    Errno::INVAL.raw_os_error(),
                    "Cannot restore socket",
                )));
            }
            // POSIX treats unset filetype (0) and unrecognized filetypes as regular file.
            _ => {
                self.tmp_name = None;
                let fd = openat(
                    parent_fd,
                    leaf_os,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    to_mode(mode),
                )
                .map_err(CreateError::Os)?;
                self.fd = Some(fd);
            }
        }

        // If the newly-created inode's mode (masked by process umask) already
        // equals `final_mode` and ownership will not change (which could clear
        // bits), skip the redundant `fchmod`/`chmodat` syscall.
        if (mode & !self.user_umask) == final_mode && !self.todo.has(TodoFlags::OWNER) {
            self.todo.remove(TodoFlags::MODE);
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Data writing & sparse hole extraction
    // -----------------------------------------------------------------------

    fn write_data_inner(&mut self, buf: &[u8]) -> ArchiveResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        // If NO_OVERWRITE / NO_OVERWRITE_NEWER skipped this entry, discard data quietly.
        if self.entry_skipped {
            return Ok(buf.len());
        }

        if self.filesize == 0 || self.fd.is_none() {
            let err = ArchiveError::warn(
                Errno::IO.raw_os_error(),
                "Attempt to write to an empty file",
            );
            self.base.record_error(&err);
            return Err(err);
        }

        // Determine sparse block size if ARCHIVE_EXTRACT_SPARSE is requested.
        let block_size: i64 = if self.flags.contains(ExtractFlags::SPARSE) {
            let st = self.lazy_stat()?;
            #[allow(clippy::useless_conversion)]
            let blk = i64::from(st.st_blksize);
            if blk > 0 {
                blk
            } else {
                FALLBACK_SPARSE_BLOCK_SIZE
            }
        } else {
            0
        };

        // Clamp write so it does not run past declared filesize.
        let mut slice = buf;
        if self.filesize >= 0 {
            let remaining = self.filesize.saturating_sub(self.offset);
            let max_len = if remaining <= 0 {
                0usize
            } else {
                usize::try_from(remaining).unwrap_or(usize::MAX)
            };
            if slice.len() > max_len {
                slice = &slice[..max_len];
            }
        }
        let start_size = slice.len();

        while !slice.is_empty() {
            let bytes_to_write = if block_size == 0 {
                slice.len()
            } else {
                // Skip leading zero bytes to create sparse holes.
                let zero_prefix = slice.iter().take_while(|&&b| b == 0).count();
                if zero_prefix > 0 {
                    self.offset = self.offset.checked_add(zero_prefix as i64).ok_or_else(|| {
                        let err = ArchiveError::fatal(
                            Errno::OVERFLOW.raw_os_error(),
                            "File offset overflow while sparsifying",
                        );
                        self.base.record_error(&err);
                        err
                    })?;
                    slice = &slice[zero_prefix..];
                    if slice.is_empty() {
                        break;
                    }
                }

                // Write up to the next block boundary, then re-check for zero runs.
                let next_block = self
                    .offset
                    .checked_div(block_size)
                    .and_then(|q| q.checked_add(1))
                    .and_then(|q| q.checked_mul(block_size));
                match next_block {
                    Some(block_end) if block_end > self.offset => {
                        let to_boundary =
                            usize::try_from(block_end - self.offset).unwrap_or(usize::MAX);
                        slice.len().min(to_boundary)
                    }
                    _ => slice.len(),
                }
            };

            let Some(ref fd) = self.fd else {
                break;
            };

            if self.offset != self.fd_offset {
                let target_u64 = u64::try_from(self.offset).map_err(|_| {
                    let err = ArchiveError::fatal(Errno::INVAL.raw_os_error(), "Seek failed");
                    self.base.record_error(&err);
                    err
                })?;
                seek(fd, SeekFrom::Start(target_u64)).map_err(|e| {
                    let err = ArchiveError::fatal(e.raw_os_error(), format!("Seek failed: {e}"));
                    self.base.record_error(&err);
                    err
                })?;
                self.fd_offset = self.offset;
            }

            let written = write_all_fd(fd, &slice[..bytes_to_write]).map_err(|e| {
                let err = ArchiveError::warn(e.raw_os_error(), format!("Write failed: {e}"));
                self.base.record_error(&err);
                err
            })?;

            slice = &slice[written..];
            self.total_bytes_written = self
                .total_bytes_written
                .saturating_add(i64::try_from(written).unwrap_or(i64::MAX));
            self.offset = self.offset.checked_add(written as i64).ok_or_else(|| {
                let err =
                    ArchiveError::fatal(Errno::OVERFLOW.raw_os_error(), "File offset overflow");
                self.base.record_error(&err);
                err
            })?;
            self.fd_offset = self.offset;
        }

        Ok(start_size - slice.len())
    }

    /// Ensure the extracted file's logical size matches `self.filesize`
    /// (preserving trailing sparse holes via `ftruncate`).
    fn finalize_file_size(&mut self) -> ArchiveResult<()> {
        if self.fd.is_none() || self.filesize < 0 || self.fd_offset == self.filesize {
            return Ok(());
        }
        let target_size = u64::try_from(self.filesize)
            .map_err(|_| ArchiveError::failed(Errno::INVAL.raw_os_error(), "Invalid file size"))?;

        if let Some(ref fd) = self.fd {
            if let Err(e) = ftruncate(fd, target_size) {
                if self.filesize == 0 {
                    return Err(ArchiveError::failed(
                        e.raw_os_error(),
                        format!("File size could not be restored: {e}"),
                    ));
                }
            }
        }

        // Verify via fstat; if ftruncate didn't extend (non-XSI filesystem),
        // write a single NUL byte at `filesize - 1`.
        self.cached_stat = None;
        let st = self.lazy_stat()?;
        if st.st_size < self.filesize {
            if let Some(ref fd) = self.fd {
                let last_byte_pos = (self.filesize - 1) as u64;
                seek(fd, SeekFrom::Start(last_byte_pos)).map_err(|e| {
                    ArchiveError::fatal(e.raw_os_error(), format!("Seek failed: {e}"))
                })?;
                write_all_fd(fd, &[0u8]).map_err(|e| {
                    ArchiveError::fatal(
                        e.raw_os_error(),
                        format!("Write to restore size failed: {e}"),
                    )
                })?;
                self.cached_stat = None;
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Metadata restoration (stat cache, ownership, mode, xattrs, fflags, times)
    // -----------------------------------------------------------------------

    fn lazy_stat(&mut self) -> ArchiveResult<Stat> {
        if let Some(st) = self.cached_stat {
            return Ok(st);
        }
        if let Some(ref fd) = self.fd {
            if let Ok(st) = fstat(fd) {
                self.cached_stat = Some(st);
                return Ok(st);
            }
        }
        let res = match self.target {
            Some(TargetLocation::Child {
                ref parent_fd,
                ref leaf,
            }) => statat(
                parent_fd,
                OsStr::from_bytes(leaf),
                AtFlags::SYMLINK_NOFOLLOW,
            ),
            Some(TargetLocation::RootDir(ref dir_fd)) => fstat(dir_fd),
            None => Err(Errno::BADF),
        };
        match res {
            Ok(st) => {
                self.cached_stat = Some(st);
                Ok(st)
            }
            Err(e) => Err(ArchiveError::warn(
                e.raw_os_error(),
                format!("Couldn't stat file: {e}"),
            )),
        }
    }

    fn set_ownership(&mut self) -> ArchiveResult<()> {
        #[cfg(not(target_os = "linux"))]
        if self.user_uid != 0 && self.user_uid != self.uid {
            return Err(ArchiveError::warn(
                Errno::PERM.raw_os_error(),
                format!("Can't set UID={}", self.uid),
            ));
        }

        let owner = i64_to_uid(self.uid);
        let group = i64_to_gid(self.gid);

        if let Some(ref fd) = self.fd {
            if fchown(fd, owner, group).is_ok() {
                self.todo
                    .remove(TodoFlags::OWNER | TodoFlags::SGID_CHECK | TodoFlags::SUID_CHECK);
                return Ok(());
            }
        }

        let res = match self.target {
            Some(TargetLocation::Child {
                ref parent_fd,
                ref leaf,
            }) => chownat(
                parent_fd,
                OsStr::from_bytes(leaf),
                owner,
                group,
                AtFlags::SYMLINK_NOFOLLOW,
            ),
            Some(TargetLocation::RootDir(ref dir_fd)) => fchown(dir_fd, owner, group),
            None => Err(Errno::BADF),
        };

        match res {
            Ok(()) => {
                self.todo
                    .remove(TodoFlags::OWNER | TodoFlags::SGID_CHECK | TodoFlags::SUID_CHECK);
                Ok(())
            }
            Err(e) => {
                let name = self
                    .cleaned_path
                    .as_ref()
                    .map_or_else(|| "<unknown>".to_owned(), CleanedPath::display_lossy);
                Err(ArchiveError::warn(
                    e.raw_os_error(),
                    format!(
                        "Can't set user={}/group={} for {name}: {e}",
                        self.uid, self.gid
                    ),
                ))
            }
        }
    }

    fn set_mode(&mut self, raw_mode: u32) -> ArchiveResult<()> {
        let mut warn_err: Option<ArchiveError> = None;
        let mut mode = raw_mode & 0o7777;

        if self.todo.has(TodoFlags::SGID_CHECK) {
            let st = self.lazy_stat()?;
            if i64::from(st.st_gid) != self.gid {
                mode &= !AE_ISGID;
                if self.flags.contains(ExtractFlags::OWNER) {
                    combine_error(
                        &mut warn_err,
                        ArchiveError::warn(ARCHIVE_ERRNO_MISC, "Can't restore SGID bit"),
                    );
                }
            }
            if i64::from(st.st_uid) != self.uid && self.todo.has(TodoFlags::SUID) {
                mode &= !AE_ISUID;
                if self.flags.contains(ExtractFlags::OWNER) {
                    combine_error(
                        &mut warn_err,
                        ArchiveError::warn(ARCHIVE_ERRNO_MISC, "Can't restore SUID bit"),
                    );
                }
            }
            self.todo
                .remove(TodoFlags::SGID_CHECK | TodoFlags::SUID_CHECK);
        } else if self.todo.has(TodoFlags::SUID_CHECK) {
            if self.user_uid != self.uid {
                mode &= !AE_ISUID;
                if self.flags.contains(ExtractFlags::OWNER) {
                    combine_error(
                        &mut warn_err,
                        ArchiveError::warn(ARCHIVE_ERRNO_MISC, "Can't make file SUID"),
                    );
                }
            }
            self.todo.remove(TodoFlags::SUID_CHECK);
        }

        let rmode = to_mode(mode);

        if self.is_entry_symlink() {
            if let Some(TargetLocation::Child {
                ref parent_fd,
                ref leaf,
            }) = self.target
            {
                if let Err(e) = chmodat(
                    parent_fd,
                    OsStr::from_bytes(leaf),
                    rmode,
                    AtFlags::SYMLINK_NOFOLLOW,
                ) {
                    if !is_unsupported_errno(e) {
                        combine_error(
                            &mut warn_err,
                            ArchiveError::warn(
                                e.raw_os_error(),
                                format!("Can't set permissions to 0{mode:o}: {e}"),
                            ),
                        );
                    }
                }
            }
        } else if !self.is_entry_dir() {
            let res = if let Some(ref fd) = self.fd {
                fchmod(fd, rmode)
            } else if let Some(TargetLocation::Child {
                ref parent_fd,
                ref leaf,
            }) = self.target
            {
                chmod_nofollow_safe(parent_fd, OsStr::from_bytes(leaf), rmode)
            } else {
                Ok(())
            };

            if let Err(e) = res {
                combine_error(
                    &mut warn_err,
                    ArchiveError::warn(
                        e.raw_os_error(),
                        format!("Can't set permissions to 0{mode:o}: {e}"),
                    ),
                );
            }
        }

        if let Some(err) = warn_err {
            return Err(err);
        }
        Ok(())
    }

    fn set_xattrs(&mut self) -> ArchiveResult<()> {
        let Some(ref entry) = self.entry else {
            return Ok(());
        };
        if entry.xattr_count() == 0 {
            return Ok(());
        }

        let xattrs: Vec<(Vec<u8>, Vec<u8>)> = entry
            .xattrs()
            .iter()
            .map(|x| (x.name_bytes().to_vec(), x.value().to_vec()))
            .collect();

        // For directories (no open `self.fd`), open the dirfd with O_NOFOLLOW so
        // `fsetxattr` works TOCTOU-free without needing a host path.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let dir_fd_for_xattr: Option<OwnedFd> = if self.fd.is_none() && self.is_entry_dir() {
            match self.target {
                Some(TargetLocation::Child {
                    ref parent_fd,
                    ref leaf,
                }) => openat(
                    parent_fd,
                    OsStr::from_bytes(leaf),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .ok(),
                Some(TargetLocation::RootDir(ref fd)) => openat(
                    fd,
                    ".",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .ok(),
                None => None,
            }
        } else {
            None
        };

        let mut failed_names: Vec<String> = Vec::new();
        let mut any_error = false;
        let mut non_unsupported_failure = false;

        for (name, value) in &xattrs {
            if name.is_empty() || name.contains(&0) {
                continue;
            }

            #[cfg(target_os = "linux")]
            {
                if name.as_slice() == b"system.posix_acl_access"
                    || name.as_slice() == b"system.posix_acl_default"
                    || name.as_slice() == b"trusted.SGI_ACL_DEFAULT"
                    || name.as_slice() == b"trusted.SGI_ACL_FILE"
                {
                    continue;
                }
                if name.starts_with(b"xfsroot.") {
                    any_error = true;
                    non_unsupported_failure = true;
                    failed_names.push(String::from_utf8_lossy(name).into_owned());
                    continue;
                }
            }

            let res: Result<(), Option<i32>> = {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                {
                    let active_fd: Option<BorrowedFd<'_>> = self
                        .fd
                        .as_ref()
                        .map(AsFd::as_fd)
                        .or_else(|| dir_fd_for_xattr.as_ref().map(AsFd::as_fd));
                    if let Some(target_fd) = active_fd {
                        rustix::fs::fsetxattr(
                            target_fd,
                            OsStr::from_bytes(name),
                            value,
                            rustix::fs::XattrFlags::empty(),
                        )
                        .map_err(|e| Some(e.raw_os_error()))
                    } else if let Some(host_path) = self.resolve_host_path() {
                        xattr::set(&host_path, OsStr::from_bytes(name), value)
                            .map_err(|e| e.raw_os_error())
                    } else {
                        Err(Some(Errno::NOTSUP.raw_os_error()))
                    }
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                {
                    if let Some(host_path) = self.resolve_host_path() {
                        xattr::set(&host_path, OsStr::from_bytes(name), value)
                            .map_err(|e| e.raw_os_error())
                    } else {
                        Err(Some(Errno::NOTSUP.raw_os_error()))
                    }
                }
            };

            if let Err(raw_errno) = res {
                any_error = true;
                failed_names.push(String::from_utf8_lossy(name).into_owned());
                let is_notsup = raw_errno
                    .map(Errno::from_raw_os_error)
                    .is_some_and(is_unsupported_errno);
                if !is_notsup {
                    non_unsupported_failure = true;
                }
            }
        }

        if any_error {
            if non_unsupported_failure && !failed_names.is_empty() {
                return Err(ArchiveError::warn(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "Cannot restore extended attributes: {}",
                        failed_names.join(" ")
                    ),
                ));
            }
            return Err(ArchiveError::warn(
                ARCHIVE_ERRNO_MISC,
                "Cannot restore extended attributes on this file system",
            ));
        }

        Ok(())
    }

    /// Construct a host `PathBuf` for syscalls that do not have a dirfd-relative
    /// form (such as `lsetxattr` on symlinks/FIFOs).
    fn resolve_host_path(&self) -> Option<PathBuf> {
        let cleaned = self.cleaned_path.as_ref()?;
        let rel = Path::new(OsStr::from_bytes(&cleaned.canonical));
        if cleaned.is_absolute {
            Some(rel.to_path_buf())
        } else if let Some(ref base) = self.root_dir_path {
            Some(base.join(rel))
        } else if self.root_dir.is_none() {
            Some(rel.to_path_buf())
        } else {
            None
        }
    }

    fn set_fflags(&mut self) -> ArchiveResult<()> {
        let Some(ref entry) = self.entry else {
            return Ok(());
        };
        let (set, clear) = entry.fflags();
        if set == 0 && clear == 0 {
            return Ok(());
        }

        let critical_flags: u64 = SF_IMMUTABLE
            | UF_IMMUTABLE
            | SF_APPEND
            | UF_APPEND
            | FS_APPEND_FL
            | FS_IMMUTABLE_FL
            | FS_JOURNAL_DATA_FL;

        if (set & critical_flags) != 0 {
            let cleaned = self
                .cleaned_path
                .clone()
                .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Missing entry pathname"))?;
            let ft = entry.filetype();
            let mode = entry.mode();
            let fe = self.get_or_create_fixup(&cleaned)?;
            fe.filetype = ft;
            fe.fixup.insert(TodoFlags::FFLAGS);
            fe.fflags_set = set;
            if !fe.fixup.has(TodoFlags::MODE) {
                fe.mode = mode;
            }
        }
        // Safe Rust without raw ioctl/chflags FFI treats platform fflags
        // restoration as a no-op (matching libarchive's fallback
        // `set_fflags_platform` when chflags/ioctl are unavailable).
        Ok(())
    }

    fn set_times_from_entry(&self) -> ArchiveResult<()> {
        let Some(ref entry) = self.entry else {
            return Ok(());
        };

        let has_atime = entry.atime_is_set();
        let has_mtime = entry.mtime_is_set();
        let has_birthtime = entry.birthtime_is_set();

        if !has_atime && !has_mtime && !has_birthtime {
            return Ok(());
        }

        let (atime, atime_nsec) = if has_atime {
            (entry.atime(), entry.atime_nsec())
        } else {
            (self.start_time, 0)
        };
        let (mtime, mtime_nsec) = if has_mtime {
            (entry.mtime(), entry.mtime_nsec())
        } else {
            (self.start_time, 0)
        };
        let (birthtime, birthtime_nsec) = if has_birthtime {
            (entry.birthtime(), entry.birthtime_nsec())
        } else {
            (mtime, mtime_nsec)
        };

        let fd = self.fd.as_ref().map(AsFd::as_fd);
        set_times_target(
            fd,
            self.target.as_ref(),
            atime,
            atime_nsec,
            birthtime,
            birthtime_nsec,
            mtime,
            mtime_nsec,
        )
    }

    // -----------------------------------------------------------------------
    // Deferred fixups (recording and depth-first application on `close()`)
    // -----------------------------------------------------------------------

    fn get_or_create_fixup(&mut self, path: &CleanedPath) -> ArchiveResult<&mut FixupEntry> {
        if let Some(&idx) = self.fixup_index.get(&path.canonical) {
            return Ok(&mut self.fixups[idx]);
        }
        if self.fixups.len() >= MAX_FIXUP_ENTRIES {
            return Err(ArchiveError::fatal(
                Errno::NOMEM.raw_os_error(),
                "Exceeded maximum deferred fixup entries",
            ));
        }
        let idx = self.fixups.len();
        self.fixup_index.insert(path.canonical.clone(), idx);
        self.fixups.push(FixupEntry::new(path.clone()));
        Ok(&mut self.fixups[idx])
    }

    fn record_deferred_fixups(&mut self) -> ArchiveResult<()> {
        if self.deferred.is_empty() {
            return Ok(());
        }
        let cleaned = self
            .cleaned_path
            .clone()
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Missing entry pathname"))?;
        let Some(entry) = self.entry.clone() else {
            return Ok(());
        };

        let mode = self.mode;
        let start_time = self.start_time;
        let deferred = self.deferred;
        let need_id_lookup = self
            .todo
            .has(TodoFlags::OWNER | TodoFlags::SUID | TodoFlags::SGID)
            || deferred.has(TodoFlags::SUID | TodoFlags::SGID);
        let uid = if need_id_lookup {
            self.lookup.uid(entry.uname(), entry.uid())
        } else {
            self.uid
        };
        let gid = if need_id_lookup {
            self.lookup.gid(entry.gname(), entry.gid())
        } else {
            self.gid
        };

        let fe = self.get_or_create_fixup(&cleaned)?;
        fe.filetype = entry.filetype();

        if deferred.has(TodoFlags::MODE) {
            fe.fixup.remove(
                TodoFlags::SUID | TodoFlags::SUID_CHECK | TodoFlags::SGID | TodoFlags::SGID_CHECK,
            );
            fe.fixup.insert(TodoFlags::MODE_BASE);
            fe.fixup.insert(deferred.masked(
                TodoFlags::SUID | TodoFlags::SUID_CHECK | TodoFlags::SGID | TodoFlags::SGID_CHECK,
            ));
            fe.mode = mode;
            fe.uid = uid;
            fe.gid = gid;
        } else if need_id_lookup {
            fe.uid = uid;
            fe.gid = gid;
        }

        if deferred.has(TodoFlags::TIMES)
            && (entry.mtime_is_set() || entry.atime_is_set() || entry.birthtime_is_set())
        {
            fe.fixup.insert(TodoFlags::TIMES);
            if !fe.fixup.has(TodoFlags::MODE_BASE) {
                fe.mode = mode;
            }
            if entry.atime_is_set() {
                fe.atime = entry.atime();
                fe.atime_nsec = entry.atime_nsec();
            } else {
                fe.atime = start_time;
                fe.atime_nsec = 0;
            }
            if entry.mtime_is_set() {
                fe.mtime = entry.mtime();
                fe.mtime_nsec = entry.mtime_nsec();
            } else {
                fe.mtime = start_time;
                fe.mtime_nsec = 0;
            }
            if entry.birthtime_is_set() {
                fe.birthtime = entry.birthtime();
                fe.birthtime_nsec = entry.birthtime_nsec();
            } else {
                fe.birthtime = fe.mtime;
                fe.birthtime_nsec = fe.mtime_nsec;
            }
            if entry.ctime_is_set() {
                fe.ctime = entry.ctime();
                fe.ctime_nsec = entry.ctime_nsec();
            }
        }

        if deferred.has(TodoFlags::ACLS) {
            fe.fixup.insert(TodoFlags::ACLS);
            fe.acl = entry.acl().clone();
        }

        if deferred.has(TodoFlags::MAC_METADATA) {
            if let Some(meta) = entry.mac_metadata() {
                if !meta.is_empty() {
                    fe.fixup.insert(TodoFlags::MAC_METADATA);
                    fe.mac_metadata = Some(meta.to_vec());
                }
            }
        }

        if deferred.has(TodoFlags::FFLAGS) {
            let (set, _) = entry.fflags();
            fe.fixup.insert(TodoFlags::FFLAGS);
            fe.fflags_set = set;
        }

        Ok(())
    }

    /// Apply a single deferred [`FixupEntry`] using TOCTOU-free dirfd-relative
    /// operations (`openat` with `O_NOFOLLOW | O_DIRECTORY`, `futimens`,
    /// `fchmod`, falling back to `statat(AT_SYMLINK_NOFOLLOW)` + `utimensat` /
    /// `chmodat` only if the directory cannot be opened directly).
    fn apply_fixup(&mut self, fixup: &FixupEntry) -> ArchiveResult<()> {
        // Resolve the fixup's parent dirfd strictly without following symlinks
        // when SECURE_SYMLINKS is enabled (or always for directory fixups).
        let target = match self.resolve_target(
            &fixup.path,
            false,
            self.flags.contains(ExtractFlags::SECURE_SYMLINKS),
        ) {
            Ok(t) => t,
            Err(_) => return Ok(()),
        };

        let mut open_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        if fixup.filetype == AE_IFDIR {
            open_flags |= OFlags::DIRECTORY;
        }

        let opened_fd: Option<OwnedFd> = match target {
            TargetLocation::Child {
                ref parent_fd,
                ref leaf,
            } => openat(
                parent_fd,
                OsStr::from_bytes(leaf),
                open_flags,
                Mode::empty(),
            )
            .ok(),
            TargetLocation::RootDir(ref dir_fd) => {
                openat(dir_fd, ".", open_flags, Mode::empty()).ok()
            }
        };

        // Verify filetype matches before applying any fixup (prevents symlink
        // replacement attacks between extraction and close()).
        let verified_stat: Stat = if let Some(ref fd) = opened_fd {
            let Ok(st) = fstat(fd) else {
                return Ok(());
            };
            if !verify_filetype(st.st_mode, fixup.filetype) {
                return Ok(());
            }
            st
        } else {
            let stat_res = match target {
                TargetLocation::Child {
                    ref parent_fd,
                    ref leaf,
                } => statat(
                    parent_fd,
                    OsStr::from_bytes(leaf),
                    AtFlags::SYMLINK_NOFOLLOW,
                ),
                TargetLocation::RootDir(ref dir_fd) => fstat(dir_fd),
            };
            let Ok(st) = stat_res else {
                return Ok(());
            };
            if !verify_filetype(st.st_mode, fixup.filetype) {
                return Ok(());
            }
            st
        };

        let mut warn_err: Option<ArchiveError> = None;

        // 1. Apply timestamps BEFORE locking down directory permissions (e.g. 0o500 / 0o000).
        if fixup.fixup.has(TodoFlags::TIMES) {
            if let Err(err) = set_times_target(
                opened_fd.as_ref().map(AsFd::as_fd),
                Some(&target),
                fixup.atime,
                fixup.atime_nsec,
                fixup.birthtime,
                fixup.birthtime_nsec,
                fixup.mtime,
                fixup.mtime_nsec,
            ) {
                combine_error(&mut warn_err, err);
            }
        }

        // 2. Apply deferred permissions (verifying SUID/SGID ownership if flagged).
        if fixup.fixup.has(TodoFlags::MODE_BASE) {
            let mut mode = fixup.mode & 0o7777;
            if fixup.fixup.has(TodoFlags::SGID_CHECK)
                && i64::from(verified_stat.st_gid) != fixup.gid
            {
                mode &= !AE_ISGID;
            }
            if fixup.fixup.has(TodoFlags::SUID_CHECK)
                && i64::from(verified_stat.st_uid) != fixup.uid
            {
                mode &= !AE_ISUID;
            }
            let rmode = to_mode(mode);
            let res = if let Some(ref fd) = opened_fd {
                fchmod(fd, rmode)
            } else {
                match target {
                    TargetLocation::Child {
                        ref parent_fd,
                        ref leaf,
                    } => chmod_nofollow_safe(parent_fd, OsStr::from_bytes(leaf), rmode),
                    TargetLocation::RootDir(ref dir_fd) => fchmod(dir_fd, rmode),
                }
            };
            if let Err(e) = res {
                combine_error(
                    &mut warn_err,
                    ArchiveError::warn(
                        e.raw_os_error(),
                        format!(
                            "Can't set permissions to 0{mode:o} on '{}': {e}",
                            fixup.path.display_lossy()
                        ),
                    ),
                );
            }
        }

        if let Some(err) = warn_err {
            return Err(err);
        }
        Ok(())
    }
}

impl ArchiveMetadata for ArchiveWriteDisk {
    fn archive_base(&self) -> &ArchiveBase {
        &self.base
    }

    fn filter_bytes(&self, n: isize) -> i64 {
        if n == -1 || n == 0 {
            self.total_bytes_written
        } else {
            -1
        }
    }
}

impl Drop for ArchiveWriteDisk {
    fn drop(&mut self) {
        if !self.base.state().contains(ArchiveState::CLOSED) && !self.base.is_fatal() {
            let _ = self.close();
        }
    }
}

// ---------------------------------------------------------------------------
// Low-level safe POSIX syscall helpers
// ---------------------------------------------------------------------------

enum CreateError {
    Os(Errno),
    Archive(ArchiveError),
}

/// Keep the more severe error (smaller `ArchiveStatus::code()`); on equal
/// severity keep the first error, matching C libarchive's `err_combine`.
fn combine_error(slot: &mut Option<ArchiveError>, new_err: ArchiveError) {
    match slot {
        None => *slot = Some(new_err),
        Some(existing) => {
            if new_err.status().code() < existing.status().code() {
                *existing = new_err;
            }
        }
    }
}

/// Write the entire `data` slice to `fd`, retrying on `EINTR` and partial writes.
fn write_all_fd(fd: &OwnedFd, mut data: &[u8]) -> Result<usize, Errno> {
    let total = data.len();
    while !data.is_empty() {
        match rustix::io::write(fd, data) {
            Ok(0) => return Err(Errno::IO),
            Ok(n) => data = &data[n..],
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Set permissions on `leaf` inside `parent_fd` without following symlinks.
///
/// Linux returns `EOPNOTSUPP` for `fchmodat(..., AT_SYMLINK_NOFOLLOW)`. When
/// that happens, verify via `statat(..., AT_SYMLINK_NOFOLLOW)` that the target
/// is not a symlink before invoking `chmodat(..., AtFlags::empty())`.
fn chmod_nofollow_safe(parent_fd: &OwnedFd, leaf: &OsStr, mode: Mode) -> Result<(), Errno> {
    match chmodat(parent_fd, leaf, mode, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(()) => Ok(()),
        Err(e) if is_unsupported_errno(e) => {
            let st = statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW)?;
            if RustixFileType::from_raw_mode(st.st_mode) == RustixFileType::Symlink {
                return Ok(());
            }
            chmodat(parent_fd, leaf, mode, AtFlags::empty())
        }
        Err(e) => Err(e),
    }
}

/// Apply `(atime, birthtime, mtime)` with nanosecond precision via `futimens`
/// (preferred when an open fd is available) or `utimensat(..., AT_SYMLINK_NOFOLLOW)`.
#[allow(clippy::too_many_arguments)]
fn set_times_target(
    fd: Option<BorrowedFd<'_>>,
    target: Option<&TargetLocation>,
    atime: i64,
    atime_nsec: u32,
    birthtime: i64,
    birthtime_nsec: u32,
    mtime: i64,
    mtime_nsec: u32,
) -> ArchiveResult<()> {
    let apply_once = |a_sec: i64, a_ns: u32, m_sec: i64, m_ns: u32| -> Result<(), Errno> {
        let ts = Timestamps {
            last_access: make_timespec(a_sec, a_ns),
            last_modification: make_timespec(m_sec, m_ns),
        };
        if let Some(open_fd) = fd {
            return futimens(open_fd, &ts);
        }
        match target {
            Some(TargetLocation::Child {
                ref parent_fd,
                ref leaf,
            }) => utimensat(
                parent_fd,
                OsStr::from_bytes(leaf),
                &ts,
                AtFlags::SYMLINK_NOFOLLOW,
            ),
            Some(TargetLocation::RootDir(ref dir_fd)) => futimens(dir_fd, &ts),
            None => Err(Errno::BADF),
        }
    };

    // On macOS/BSD, setting an earlier mtime updates birthtime; set birthtime
    // first, then mtime (matching C `set_times()`).
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ))]
    let r1 = if (birthtime, birthtime_nsec) < (mtime, mtime_nsec) {
        apply_once(atime, atime_nsec, birthtime, birthtime_nsec)
    } else {
        Ok(())
    };
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    )))]
    let r1: Result<(), Errno> = {
        let _ = (birthtime, birthtime_nsec);
        Ok(())
    };

    let r2 = apply_once(atime, atime_nsec, mtime, mtime_nsec);

    if let Err(e) = r1.and(r2) {
        return Err(ArchiveError::warn(
            e.raw_os_error(),
            format!("Can't restore time: {e}"),
        ));
    }
    Ok(())
}

#[inline]
fn to_mode(bits: u32) -> Mode {
    #[allow(clippy::unnecessary_cast)]
    Mode::from_bits_truncate(bits as RawMode)
}

#[inline]
fn make_timespec(secs: i64, nsecs: u32) -> Timespec {
    let clamped_nsec = nsecs.min(999_999_999);
    #[allow(clippy::unnecessary_cast)]
    Timespec {
        tv_sec: secs as Secs,
        tv_nsec: clamped_nsec as Nsecs,
    }
}

/// Return `true` if the on-disk file `st` is strictly older than `entry`
/// (with nanosecond precision), matching `older()` in `archive_write_disk_posix.c`.
#[inline]
fn is_disk_older(st: &Stat, entry: &ArchiveEntry) -> bool {
    #[allow(clippy::unnecessary_cast)]
    let disk_sec = st.st_mtime as i64;
    let entry_sec = entry.mtime();
    if disk_sec < entry_sec {
        return true;
    }
    if disk_sec > entry_sec {
        return false;
    }
    #[allow(clippy::unnecessary_cast)]
    let disk_nsec = st.st_mtime_nsec as i64;
    let entry_nsec = i64::from(entry.mtime_nsec());
    disk_nsec < entry_nsec
}

/// Verify that `st_mode` matches the expected libarchive `AE_IF*` filetype,
/// matching `la_verify_filetype()` in `archive_write_disk_posix.c`.
#[inline]
fn verify_filetype(st_mode: RawMode, expected_ae_ft: u32) -> bool {
    let ft = RustixFileType::from_raw_mode(st_mode);
    match expected_ae_ft & AE_IFMT {
        AE_IFREG | 0 => ft == RustixFileType::RegularFile,
        AE_IFDIR => ft == RustixFileType::Directory,
        AE_IFLNK => ft == RustixFileType::Symlink,
        AE_IFCHR => ft == RustixFileType::CharacterDevice,
        AE_IFBLK => ft == RustixFileType::BlockDevice,
        AE_IFIFO => ft == RustixFileType::Fifo,
        AE_IFSOCK => ft == RustixFileType::Socket,
        _ => false,
    }
}

#[inline]
fn i64_to_uid(id: i64) -> Option<Uid> {
    let raw = u32::try_from(id).ok()?;
    if raw == u32::MAX {
        return None;
    }
    Some(Uid::from_raw(raw))
}

#[inline]
fn i64_to_gid(id: i64) -> Option<Gid> {
    let raw = u32::try_from(id).ok()?;
    if raw == u32::MAX {
        return None;
    }
    Some(Gid::from_raw(raw))
}

#[inline]
fn is_unsupported_errno(e: Errno) -> bool {
    e == Errno::NOTSUP || e == Errno::OPNOTSUPP || e == Errno::NOSYS
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    use crate::core::error::ArchiveStatus;
    use crate::core::umask::UmaskGuard;
    use crate::entry::entry::AE_ISVTX;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "libarchive_write_disk_{}_{}_{}",
                tag,
                std::process::id(),
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self { path: dir }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    fn make_writable_recursive(path: &Path) {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_dir() {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
                if let Ok(rd) = fs::read_dir(path) {
                    for entry in rd.flatten() {
                        make_writable_recursive(&entry.path());
                    }
                }
            }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            make_writable_recursive(&self.path);
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_file_entry(name: &str, mode: u32, data: &[u8]) -> ArchiveEntry {
        let mut e = ArchiveEntry::new();
        e.set_pathname(name);
        e.set_mode(AE_IFREG | mode);
        e.set_size(data.len() as i64);
        e
    }

    fn make_dir_entry(name: &str, mode: u32) -> ArchiveEntry {
        let mut e = ArchiveEntry::new();
        e.set_pathname(name);
        e.set_mode(AE_IFDIR | mode);
        e
    }

    #[test]
    fn cleanup_pathname_canonicalization_and_security_guards() {
        // Basic canonicalization.
        assert_eq!(
            cleanup_pathname("./a//b/./c/", ExtractFlags::empty()).unwrap(),
            "a/b/c"
        );
        assert_eq!(cleanup_pathname(".", ExtractFlags::empty()).unwrap(), ".");
        assert_eq!(
            cleanup_pathname("././.", ExtractFlags::empty()).unwrap(),
            "."
        );
        assert_eq!(cleanup_pathname("///", ExtractFlags::empty()).unwrap(), "/");
        assert_eq!(
            cleanup_pathname("/a//b/.", ExtractFlags::empty()).unwrap(),
            "/a/b"
        );

        // Empty and NUL rejected.
        assert!(cleanup_pathname("", ExtractFlags::empty()).is_err());
        assert!(cleanup_pathname_bytes(b"a\0b", ExtractFlags::empty()).is_err());

        // SECURE_NOABSOLUTEPATHS rejects leading slash.
        let err =
            cleanup_pathname("/etc/passwd", ExtractFlags::SECURE_NOABSOLUTEPATHS).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert!(cleanup_pathname("/", ExtractFlags::SECURE_NOABSOLUTEPATHS).is_err());

        // SECURE_NODOTDOT rejects '..' components, allows '..hidden'.
        assert!(cleanup_pathname("..", ExtractFlags::SECURE_NODOTDOT).is_err());
        assert!(cleanup_pathname("a/../b", ExtractFlags::SECURE_NODOTDOT).is_err());
        assert!(cleanup_pathname("a/..", ExtractFlags::SECURE_NODOTDOT).is_err());
        assert_eq!(
            cleanup_pathname("a/..hidden", ExtractFlags::SECURE_NODOTDOT).unwrap(),
            "a/..hidden"
        );

        // Without SECURE_NODOTDOT, '..' is preserved (not collapsed).
        assert_eq!(
            cleanup_pathname("foo/../bar/", ExtractFlags::empty()).unwrap(),
            "foo/../bar"
        );
    }

    #[test]
    fn extract_files_dirs_autodir_and_no_autodir() {
        let tmp = TempDir::new("basic");
        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();

        let data = b"hello safe libarchive!";
        let e = make_file_entry("a/b/c/hello.txt", 0o644, data);
        disk.write_header(&e).unwrap();
        assert!(disk.needs_data());
        assert_eq!(disk.write_data(data).unwrap(), data.len());
        disk.finish_entry().unwrap();
        assert_eq!(disk.total_bytes_written(), data.len() as i64);
        assert_eq!(disk.filter_bytes(-1), data.len() as i64);
        assert_eq!(disk.filter_bytes(0), data.len() as i64);
        assert_eq!(disk.filter_bytes(1), -1);
        assert_eq!(disk.file_count(), 1);
        disk.close().unwrap();
        // Idempotent second close.
        disk.close().unwrap();

        assert_eq!(fs::read(tmp.path().join("a/b/c/hello.txt")).unwrap(), data);

        // NO_AUTODIR fails when parent does not exist.
        let mut disk2 = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        disk2.set_options(ExtractFlags::NO_AUTODIR).unwrap();
        let missing = make_file_entry("missing_parent/file.txt", 0o644, b"x");
        let err = disk2.write_header(&missing).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert_eq!(err.errno(), Errno::NOENT.raw_os_error());
        disk2.close().unwrap();
    }

    #[test]
    fn deferred_readonly_directory_permissions_and_nanosecond_mtimes() {
        let tmp = TempDir::new("deferred_ro_dirs");
        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        disk.set_options(ExtractFlags::PERM | ExtractFlags::TIME)
            .unwrap();

        // Read-only outer dir (0o500), read-only inner dir (0o555), read-only file (0o444).
        let mut outer = make_dir_entry("ro_outer", 0o500);
        outer.set_mtime(1_600_000_000, 123_456_789);
        outer.set_atime(1_600_000_001, 111_222_333);
        disk.write_header(&outer).unwrap();
        assert!(!disk.needs_data());
        disk.finish_entry().unwrap();

        // During extraction, ro_outer must still be writable (0o700) so children can be created!
        let mid_mode = fs::metadata(tmp.path().join("ro_outer")).unwrap().mode() & 0o777;
        assert_eq!(mid_mode & 0o700, 0o700);

        let mut inner = make_dir_entry("ro_outer/ro_inner", 0o555);
        inner.set_mtime(1_600_000_100, 234_567_890);
        disk.write_header(&inner).unwrap();
        disk.finish_entry().unwrap();

        let payload = b"inside read-only hierarchy";
        let mut file = make_file_entry("ro_outer/ro_inner/data.txt", 0o444, payload);
        file.set_mtime(1_600_000_200, 345_678_901);
        disk.write_header(&file).unwrap();
        disk.write_data(payload).unwrap();
        disk.finish_entry().unwrap();

        assert!(disk.pending_fixups() >= 2);
        disk.close().unwrap();
        assert_eq!(disk.pending_fixups(), 0);

        // Verify final modes and timestamps after close() fixup pass.
        let m_outer = fs::metadata(tmp.path().join("ro_outer")).unwrap();
        assert_eq!(m_outer.mode() & 0o7777, 0o500);
        assert_eq!(m_outer.mtime(), 1_600_000_000);
        assert_eq!(m_outer.mtime_nsec(), 123_456_789);

        let m_inner = fs::metadata(tmp.path().join("ro_outer/ro_inner")).unwrap();
        assert_eq!(m_inner.mode() & 0o7777, 0o555);
        assert_eq!(m_inner.mtime(), 1_600_000_100);
        assert_eq!(m_inner.mtime_nsec(), 234_567_890);

        let m_file = fs::metadata(tmp.path().join("ro_outer/ro_inner/data.txt")).unwrap();
        assert_eq!(m_file.mode() & 0o7777, 0o444);
        assert_eq!(m_file.mtime(), 1_600_000_200);
        assert_eq!(m_file.mtime_nsec(), 345_678_901);
        assert_eq!(
            fs::read(tmp.path().join("ro_outer/ro_inner/data.txt")).unwrap(),
            payload
        );
    }

    #[test]
    fn secure_symlinks_blocks_traversal_and_unlinks_leaf_symlinks() {
        let tmp = TempDir::new("sec_symlinks");
        let outside = TempDir::new("sec_symlinks_outside");

        // Create an existing symlink inside extraction dir pointing outside.
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("escape")).unwrap();

        // 1. With SECURE_SYMLINKS, extracting through `escape/pwned.txt` MUST fail.
        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        disk.set_options(ExtractFlags::SECURE_SYMLINKS).unwrap();
        let evil = make_file_entry("escape/pwned.txt", 0o644, b"evil");
        let err = disk.write_header(&evil).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert_eq!(err.errno(), Errno::LOOP.raw_os_error());
        assert!(!outside.path().join("pwned.txt").exists());

        // 2. Extracting over a leaf symlink with SECURE_SYMLINKS unlinks the
        //    symlink rather than overwriting the symlink target.
        let target_file = outside.path().join("precious.txt");
        fs::write(&target_file, b"original").unwrap();
        std::os::unix::fs::symlink(&target_file, tmp.path().join("leaf_link")).unwrap();

        let overwrite_leaf = make_file_entry("leaf_link", 0o644, b"replaced");
        disk.write_header(&overwrite_leaf).unwrap();
        disk.write_data(b"replaced").unwrap();
        disk.finish_entry().unwrap();
        disk.close().unwrap();

        // Target outside untouched; leaf_link is now a regular file with "replaced".
        assert_eq!(fs::read(&target_file).unwrap(), b"original");
        let meta = fs::symlink_metadata(tmp.path().join("leaf_link")).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(fs::read(tmp.path().join("leaf_link")).unwrap(), b"replaced");

        // 3. With SECURE_SYMLINKS | UNLINK, intervening symlink `escape` is
        //    unlinked and replaced with a real directory inside tmp.
        let mut disk_unlink = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        disk_unlink
            .set_options(ExtractFlags::SECURE_SYMLINKS | ExtractFlags::UNLINK)
            .unwrap();
        let safe = make_file_entry("escape/safe.txt", 0o644, b"safe");
        disk_unlink.write_header(&safe).unwrap();
        disk_unlink.write_data(b"safe").unwrap();
        disk_unlink.finish_entry().unwrap();
        disk_unlink.close().unwrap();

        assert!(!outside.path().join("safe.txt").exists());
        assert!(fs::symlink_metadata(tmp.path().join("escape"))
            .unwrap()
            .file_type()
            .is_dir());
        assert_eq!(
            fs::read(tmp.path().join("escape/safe.txt")).unwrap(),
            b"safe"
        );
    }

    #[test]
    fn sparse_holes_via_data_block_and_extract_sparse_flag() {
        let tmp = TempDir::new("sparse");
        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();

        // 1. Explicit sparse regions via write_data_block + trailing hole.
        let total_size = 256 * 1024_i64;
        let mut e = ArchiveEntry::new();
        e.set_pathname("sparse_blocks.bin");
        e.set_mode(AE_IFREG | 0o644);
        e.set_size(total_size);
        disk.write_header(&e).unwrap();
        disk.write_data_block(b"HEAD", 0).unwrap();
        disk.write_data_block(b"MID!", 128 * 1024).unwrap();
        // Leave bytes [128 KiB + 4 .. 256 KiB) as a trailing sparse hole!
        disk.finish_entry().unwrap();

        let content = fs::read(tmp.path().join("sparse_blocks.bin")).unwrap();
        assert_eq!(content.len(), total_size as usize);
        assert_eq!(&content[0..4], b"HEAD");
        assert!(content[4..128 * 1024].iter().all(|&b| b == 0));
        assert_eq!(&content[128 * 1024..128 * 1024 + 4], b"MID!");
        assert!(content[128 * 1024 + 4..].iter().all(|&b| b == 0));

        // 2. Sparsification via ExtractFlags::SPARSE on sequential write_data.
        disk.set_options(ExtractFlags::SPARSE).unwrap();
        let mut buf = vec![0u8; 192 * 1024];
        buf[0..5].copy_from_slice(b"START");
        buf[96 * 1024..96 * 1024 + 6].copy_from_slice(b"CENTER");
        // Trailing zeros stay zero!
        let e2 = make_file_entry("sparsified.bin", 0o644, &buf);
        disk.write_header(&e2).unwrap();
        disk.write_data(&buf).unwrap();
        disk.finish_entry().unwrap();
        disk.close().unwrap();

        let read_back = fs::read(tmp.path().join("sparsified.bin")).unwrap();
        assert_eq!(read_back, buf);
    }

    #[test]
    fn overwrite_policies_no_overwrite_newer_unlink_safe_writes_skip_file() {
        let tmp = TempDir::new("overwrite");

        // Pre-populate file with mtime 1_700_000_000.500_000_000.
        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        disk.set_options(ExtractFlags::TIME).unwrap();
        let mut orig = make_file_entry("doc.txt", 0o644, b"v1");
        orig.set_mtime(1_700_000_000, 500_000_000);
        disk.write_header(&orig).unwrap();
        disk.write_data(b"v1").unwrap();
        disk.finish_entry().unwrap();

        // 1. NO_OVERWRITE leaves v1 intact.
        disk.set_options(ExtractFlags::NO_OVERWRITE).unwrap();
        let mut v2 = make_file_entry("doc.txt", 0o644, b"v2-ignored");
        disk.write_header_entry(&mut v2).unwrap();
        assert!(!disk.needs_data());
        assert_eq!(v2.size(), 0);
        disk.finish_entry().unwrap();
        assert_eq!(fs::read(tmp.path().join("doc.txt")).unwrap(), b"v1");

        // 2. NO_OVERWRITE_NEWER skips equal or older mtime, overwrites when newer (even by 1ns!).
        disk.set_options(ExtractFlags::NO_OVERWRITE_NEWER | ExtractFlags::TIME)
            .unwrap();
        let mut older = make_file_entry("doc.txt", 0o644, b"older");
        older.set_mtime(1_700_000_000, 500_000_000); // equal -> skip
        disk.write_header(&older).unwrap();
        assert!(!disk.needs_data());
        disk.finish_entry().unwrap();
        assert_eq!(fs::read(tmp.path().join("doc.txt")).unwrap(), b"v1");

        let mut newer = make_file_entry("doc.txt", 0o644, b"v3-newer");
        newer.set_mtime(1_700_000_000, 500_000_001); // 1 ns newer -> overwrite!
        disk.write_header(&newer).unwrap();
        assert!(disk.needs_data());
        disk.write_data(b"v3-newer").unwrap();
        disk.finish_entry().unwrap();
        assert_eq!(fs::read(tmp.path().join("doc.txt")).unwrap(), b"v3-newer");

        // 3. UNLINK breaks existing hardlinks before writing new file.
        fs::hard_link(tmp.path().join("doc.txt"), tmp.path().join("doc_alias.txt")).unwrap();
        disk.set_options(ExtractFlags::UNLINK).unwrap();
        let unlinked = make_file_entry("doc.txt", 0o644, b"v4-unlinked");
        disk.write_header(&unlinked).unwrap();
        disk.write_data(b"v4-unlinked").unwrap();
        disk.finish_entry().unwrap();
        assert_eq!(
            fs::read(tmp.path().join("doc.txt")).unwrap(),
            b"v4-unlinked"
        );
        assert_eq!(
            fs::read(tmp.path().join("doc_alias.txt")).unwrap(),
            b"v3-newer"
        );

        // 4. SAFE_WRITES replaces atomically via temporary file + renameat.
        disk.set_options(ExtractFlags::SAFE_WRITES).unwrap();
        let safe = make_file_entry("doc.txt", 0o644, b"v5-atomic");
        disk.write_header(&safe).unwrap();
        disk.write_data(b"v5-atomic").unwrap();
        disk.finish_entry().unwrap();
        assert_eq!(fs::read(tmp.path().join("doc.txt")).unwrap(), b"v5-atomic");

        // 5. skip_file refuses to overwrite the archive file itself.
        let doc_meta = fs::metadata(tmp.path().join("doc.txt")).unwrap();
        disk.set_options(ExtractFlags::empty()).unwrap();
        disk.set_skip_file(doc_meta.dev(), doc_meta.ino() as i64)
            .unwrap();
        let clash = make_file_entry("doc.txt", 0o644, b"should-fail");
        let err = disk.write_header(&clash).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert_eq!(err.errno(), Errno::IO.raw_os_error());
        assert_eq!(fs::read(tmp.path().join("doc.txt")).unwrap(), b"v5-atomic");
        disk.close().unwrap();
    }

    #[test]
    fn default_setuid_setgid_stripping_and_extract_perm() {
        let _umask = UmaskGuard::new(0o022);
        let tmp = TempDir::new("suid_strip");

        // Without EXTRACT_PERM: SUID, SGID, sticky are stripped and umask 0o022 applies.
        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        let e = make_file_entry("stripped.bin", AE_ISUID | AE_ISGID | AE_ISVTX | 0o777, b"x");
        disk.write_header(&e).unwrap();
        disk.write_data(b"x").unwrap();
        disk.finish_entry().unwrap();
        let mode = fs::metadata(tmp.path().join("stripped.bin"))
            .unwrap()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o755);

        // With EXTRACT_PERM: mode bypasses umask (0o777 -> 0o777); SUID with mismatched UID stripped.
        disk.set_options(ExtractFlags::PERM).unwrap();
        let mut e2 = make_file_entry("perm_check.bin", AE_ISUID | 0o777, b"y");
        e2.set_uid(effective_uid().wrapping_add(12345));
        disk.write_header(&e2).unwrap();
        disk.write_data(b"y").unwrap();
        disk.finish_entry().unwrap();
        let mode2 = fs::metadata(tmp.path().join("perm_check.bin"))
            .unwrap()
            .mode()
            & 0o7777;
        assert_eq!(mode2 & AE_ISUID, 0);
        assert_eq!(mode2 & 0o777, 0o777);
        disk.close().unwrap();
    }

    #[test]
    fn deferred_directory_suid_sgid_ownership_verification() {
        let tmp = TempDir::new("deferred_dir_suid_sgid");
        // Probe which of SUID/SGID the host OS/filesystem allows the current user to set
        // on a directory in this temp directory.
        let probe_path = tmp.path().join("probe_dir");
        fs::create_dir(&probe_path).unwrap();
        let _ = fs::set_permissions(
            &probe_path,
            fs::Permissions::from_mode(AE_ISUID | AE_ISGID | 0o755),
        );
        let probe_meta = fs::metadata(&probe_path).unwrap();
        let supported_special = probe_meta.mode() & (AE_ISUID | AE_ISGID);
        let actual_uid = i64::from(probe_meta.uid());
        let actual_gid = i64::from(probe_meta.gid());
        let wrong_uid = actual_uid.wrapping_add(12_345);
        let wrong_gid = actual_gid.wrapping_add(12_345);

        // Pre-create an existing directory to also exercise the collision path in restore_entry().
        fs::create_dir(tmp.path().join("existing_dir")).unwrap();

        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        // ExtractFlags::PERM without ExtractFlags::OWNER.
        disk.set_options(ExtractFlags::PERM).unwrap();
        disk.set_user_lookup(move |name, fallback| match name {
            Some("mapped_wrong_u") => wrong_uid,
            Some("mapped_self_u") => actual_uid,
            _ => fallback,
        })
        .unwrap();
        disk.set_group_lookup(move |name, fallback| match name {
            Some("mapped_wrong_g") => wrong_gid,
            Some("mapped_self_g") => actual_gid,
            _ => fallback,
        })
        .unwrap();

        // 1. Newly-created directory with mismatched numeric uid/gid.
        let mut new_dir = make_dir_entry("new_dir", AE_ISUID | AE_ISGID | 0o755);
        new_dir.set_uid(wrong_uid);
        new_dir.set_gid(wrong_gid);
        disk.write_header(&new_dir).unwrap();
        assert!(!disk.todo.has(TodoFlags::MODE));
        let fe_new = disk
            .fixups
            .iter()
            .find(|f| f.path.canonical == b"new_dir")
            .expect("fixup recorded for new_dir");
        assert!(fe_new.fixup.has(TodoFlags::MODE_BASE));
        assert!(fe_new.fixup.has(TodoFlags::SUID_CHECK));
        assert!(fe_new.fixup.has(TodoFlags::SGID_CHECK));
        assert_eq!(fe_new.uid, wrong_uid);
        assert_eq!(fe_new.gid, wrong_gid);
        disk.finish_entry().unwrap();

        // 2. Newly-created directory whose numeric uid/gid match, but uname/gname resolve to
        //    mismatched IDs via lookup (verifies lookup runs even without ExtractFlags::OWNER).
        let mut lookup_dir = make_dir_entry("lookup_dir", AE_ISUID | AE_ISGID | 0o750);
        lookup_dir.set_uid(actual_uid);
        lookup_dir.set_gid(actual_gid);
        lookup_dir.set_uname("mapped_wrong_u");
        lookup_dir.set_gname("mapped_wrong_g");
        disk.write_header(&lookup_dir).unwrap();
        let fe_lookup = disk
            .fixups
            .iter()
            .find(|f| f.path.canonical == b"lookup_dir")
            .expect("fixup recorded for lookup_dir");
        assert!(fe_lookup.fixup.has(TodoFlags::SUID_CHECK));
        assert!(fe_lookup.fixup.has(TodoFlags::SGID_CHECK));
        assert_eq!(fe_lookup.uid, wrong_uid);
        assert_eq!(fe_lookup.gid, wrong_gid);
        disk.finish_entry().unwrap();

        // 3. Existing directory collision path in restore_entry().
        let mut existing_dir = make_dir_entry("existing_dir", AE_ISUID | AE_ISGID | 0o755);
        existing_dir.set_uid(wrong_uid);
        existing_dir.set_gid(wrong_gid);
        disk.write_header(&existing_dir).unwrap();
        assert!(!disk.todo.has(TodoFlags::MODE));
        let fe_existing = disk
            .fixups
            .iter()
            .find(|f| f.path.canonical == b"existing_dir")
            .expect("fixup recorded for existing_dir");
        assert!(fe_existing.fixup.has(TodoFlags::SUID_CHECK));
        assert!(fe_existing.fixup.has(TodoFlags::SGID_CHECK));
        assert_eq!(fe_existing.uid, wrong_uid);
        assert_eq!(fe_existing.gid, wrong_gid);
        disk.finish_entry().unwrap();

        // 4. RootDir (".") path in restore_entry().
        let mut dot_dir = make_dir_entry(".", AE_ISUID | AE_ISGID | 0o755);
        dot_dir.set_uid(wrong_uid);
        dot_dir.set_gid(wrong_gid);
        disk.write_header(&dot_dir).unwrap();
        assert!(!disk.todo.has(TodoFlags::MODE));
        let fe_dot = disk
            .fixups
            .iter()
            .find(|f| f.path.canonical == b".")
            .expect("fixup recorded for root dir");
        assert!(fe_dot.fixup.has(TodoFlags::SUID_CHECK));
        assert!(fe_dot.fixup.has(TodoFlags::SGID_CHECK));
        assert_eq!(fe_dot.uid, wrong_uid);
        assert_eq!(fe_dot.gid, wrong_gid);
        disk.finish_entry().unwrap();

        // 5. Newly-created directory with matching owner/group via lookup: OS-permitted
        //    SUID/SGID bits should be preserved when owner/group match.
        let mut matching_dir = make_dir_entry("matching_dir", AE_ISUID | AE_ISGID | 0o755);
        matching_dir.set_uid(wrong_uid);
        matching_dir.set_gid(wrong_gid);
        matching_dir.set_uname("mapped_self_u");
        matching_dir.set_gname("mapped_self_g");
        disk.write_header(&matching_dir).unwrap();
        let fe_matching = disk
            .fixups
            .iter()
            .find(|f| f.path.canonical == b"matching_dir")
            .expect("fixup recorded for matching_dir");
        assert!(fe_matching.fixup.has(TodoFlags::SUID_CHECK));
        assert!(fe_matching.fixup.has(TodoFlags::SGID_CHECK));
        assert_eq!(fe_matching.uid, actual_uid);
        assert_eq!(fe_matching.gid, actual_gid);
        disk.finish_entry().unwrap();

        disk.close().unwrap();

        // All mismatched directories must have SUID and SGID stripped while keeping base perms.
        for (name, expected_base) in [
            ("new_dir", 0o755),
            ("lookup_dir", 0o750),
            ("existing_dir", 0o755),
            (".", 0o755),
        ] {
            let mode = fs::metadata(tmp.path().join(name)).unwrap().mode() & 0o7777;
            assert_eq!(
                mode & (AE_ISUID | AE_ISGID),
                0,
                "SUID/SGID must be stripped on {name}, got 0{mode:o}"
            );
            assert_eq!(
                mode & 0o777,
                expected_base,
                "base perms must be preserved on {name}"
            );
        }

        // Matching owner/group directory preserves whichever of SUID/SGID the host OS allows.
        let matching_mode = fs::metadata(tmp.path().join("matching_dir"))
            .unwrap()
            .mode()
            & 0o7777;
        assert_eq!(matching_mode & (AE_ISUID | AE_ISGID), supported_special);
        assert_eq!(matching_mode & 0o777, 0o755);
    }

    #[test]
    fn hardlinks_symlinks_and_fifo_extraction() {
        let tmp = TempDir::new("links_and_fifo");
        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        disk.set_options(ExtractFlags::SECURE_SYMLINKS | ExtractFlags::SECURE_NODOTDOT)
            .unwrap();

        // Create base regular file.
        let orig = make_file_entry("orig.txt", 0o644, b"shared-data");
        disk.write_header(&orig).unwrap();
        disk.write_data(b"shared-data").unwrap();
        disk.finish_entry().unwrap();

        // Create hardlink (tar style: size 0).
        let mut hl = ArchiveEntry::new();
        hl.set_pathname("hardlink.txt");
        hl.set_mode(AE_IFREG | 0o644);
        hl.set_hardlink("orig.txt");
        hl.set_size(0);
        disk.write_header(&hl).unwrap();
        assert!(!disk.needs_data());
        disk.finish_entry().unwrap();

        let m1 = fs::metadata(tmp.path().join("orig.txt")).unwrap();
        let m2 = fs::metadata(tmp.path().join("hardlink.txt")).unwrap();
        assert_eq!(m1.ino(), m2.ino());
        assert_eq!(m1.nlink(), 2);

        // Create hardlink carrying data (newc cpio style).
        let mut hl_data = ArchiveEntry::new();
        hl_data.set_pathname("hardlink2.txt");
        hl_data.set_mode(AE_IFREG | 0o644);
        hl_data.set_hardlink("orig.txt");
        hl_data.set_size(11);
        disk.write_header(&hl_data).unwrap();
        assert!(disk.needs_data());
        disk.write_data(b"updated-all").unwrap();
        disk.finish_entry().unwrap();
        assert_eq!(
            fs::read(tmp.path().join("orig.txt")).unwrap(),
            b"updated-all"
        );
        assert_eq!(
            fs::read(tmp.path().join("hardlink2.txt")).unwrap(),
            b"updated-all"
        );

        // Self-hardlink warns cleanly.
        let mut self_hl = ArchiveEntry::new();
        self_hl.set_pathname("self.txt");
        self_hl.set_hardlink("self.txt");
        let err = disk.write_header(&self_hl).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Warn);

        // Missing hardlink target fails with ENOENT.
        let mut bad_hl = ArchiveEntry::new();
        bad_hl.set_pathname("broken_hl");
        bad_hl.set_hardlink("does_not_exist.txt");
        let err = disk.write_header(&bad_hl).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert_eq!(err.errno(), Errno::NOENT.raw_os_error());

        // Symlink.
        let mut sym = ArchiveEntry::new();
        sym.set_pathname("sym.txt");
        sym.set_mode(AE_IFLNK | 0o777);
        sym.set_symlink("orig.txt");
        disk.write_header(&sym).unwrap();
        assert!(!disk.needs_data());
        disk.finish_entry().unwrap();
        assert_eq!(
            fs::read_link(tmp.path().join("sym.txt")).unwrap(),
            Path::new("orig.txt")
        );

        // FIFO via mkfifoat.
        let mut fifo = ArchiveEntry::new();
        fifo.set_pathname("pipe.fifo");
        fifo.set_mode(AE_IFIFO | 0o600);
        disk.write_header(&fifo).unwrap();
        disk.finish_entry().unwrap();
        let fifo_meta = fs::symlink_metadata(tmp.path().join("pipe.fifo")).unwrap();
        assert!(fifo_meta.file_type().is_fifo());

        disk.close().unwrap();
    }

    #[test]
    fn xattr_restoration_on_readonly_file_and_dir() {
        let tmp = TempDir::new("xattrs");
        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        disk.set_options(ExtractFlags::PERM | ExtractFlags::XATTR)
            .unwrap();

        let mut e = make_file_entry("attr_file.txt", 0o444, b"payload");
        e.xattr_add_entry(b"user.libarchive_test", b"hello-xattr");
        disk.write_header(&e).unwrap();
        disk.write_data(b"payload").unwrap();
        let finish_file = disk.finish_entry();

        let mut d = make_dir_entry("attr_dir", 0o555);
        d.xattr_add_entry(b"user.libarchive_dir", b"dir-xattr");
        disk.write_header(&d).unwrap();
        let finish_dir = disk.finish_entry();
        disk.close().unwrap();

        // File and directory modes must match archive even if xattr succeeded or lacked support.
        let file_path = tmp.path().join("attr_file.txt");
        let dir_path = tmp.path().join("attr_dir");
        assert_eq!(fs::metadata(&file_path).unwrap().mode() & 0o777, 0o444);
        assert_eq!(fs::metadata(&dir_path).unwrap().mode() & 0o777, 0o555);

        match finish_file {
            Ok(()) => {
                let got = xattr::get(&file_path, "user.libarchive_test")
                    .unwrap()
                    .expect("file xattr should be persisted");
                assert_eq!(got, b"hello-xattr");
            }
            Err(err) => {
                assert_eq!(err.status(), ArchiveStatus::Warn);
            }
        }
        match finish_dir {
            Ok(()) => {
                let got = xattr::get(&dir_path, "user.libarchive_dir")
                    .unwrap()
                    .expect("dir xattr should be persisted");
                assert_eq!(got, b"dir-xattr");
            }
            Err(err) => {
                assert_eq!(err.status(), ArchiveStatus::Warn);
            }
        }
    }

    #[test]
    fn lookup_table_and_dotdot_side_effect() {
        let tmp = TempDir::new("lookup_dotdot");
        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();

        disk.set_user_lookup(|name, fallback| match name {
            Some("custom_u") => 4242,
            _ => fallback,
        })
        .unwrap();
        disk.set_group_lookup(|name, fallback| match name {
            Some("custom_g") => 5353,
            _ => fallback,
        })
        .unwrap();
        assert_eq!(disk.uid(Some("custom_u"), 1), 4242);
        assert_eq!(disk.uid(Some("other"), 99), 99);
        assert_eq!(disk.gid(Some("custom_g"), 2), 5353);

        // Without SECURE_NODOTDOT, `side_dir/../sibling.txt` creates `side_dir`
        // and extracts `sibling.txt` in the root dir.
        let e = make_file_entry("side_dir/../sibling.txt", 0o644, b"ok");
        disk.write_header(&e).unwrap();
        disk.write_data(b"ok").unwrap();
        disk.finish_entry().unwrap();
        disk.close().unwrap();

        assert!(tmp.path().join("side_dir").is_dir());
        assert_eq!(fs::read(tmp.path().join("sibling.txt")).unwrap(), b"ok");
    }

    #[test]
    fn zero_mode_directory_implicit_parent_coalescing_and_dot_entry() {
        let tmp = TempDir::new("zero_dir_and_dot");
        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        disk.set_options(ExtractFlags::PERM | ExtractFlags::TIME)
            .unwrap();

        // 1. Explicit `.` directory entry with custom mtime.
        let mut dot = make_dir_entry(".", 0o755);
        dot.set_mtime(1_650_000_000, 12_345_678);
        disk.write_header(&dot).unwrap();
        disk.finish_entry().unwrap();

        // 2. Mode 0o000 directory containing a nested file.
        let mut locked = make_dir_entry("locked", 0o000);
        locked.set_mtime(1_650_000_010, 99_887_766);
        disk.write_header(&locked).unwrap();
        disk.finish_entry().unwrap();

        let inner = make_file_entry("locked/secret.txt", 0o600, b"hidden");
        disk.write_header(&inner).unwrap();
        disk.write_data(b"hidden").unwrap();
        disk.finish_entry().unwrap();

        // 3. Implicit parent dir created first, then explicit dir entry later with 0o500 + mtime.
        let child = make_file_entry("later_dir/child.txt", 0o644, b"child");
        disk.write_header(&child).unwrap();
        disk.write_data(b"child").unwrap();
        disk.finish_entry().unwrap();

        let mut explicit_later = make_dir_entry("later_dir", 0o500);
        explicit_later.set_mtime(1_650_000_020, 444_555_666);
        disk.write_header(&explicit_later).unwrap();
        disk.finish_entry().unwrap();

        disk.close().unwrap();

        let m_locked = fs::metadata(tmp.path().join("locked")).unwrap();
        assert_eq!(m_locked.mode() & 0o777, 0o000);
        assert_eq!(m_locked.mtime(), 1_650_000_010);
        assert_eq!(m_locked.mtime_nsec(), 99_887_766);

        let m_later = fs::metadata(tmp.path().join("later_dir")).unwrap();
        assert_eq!(m_later.mode() & 0o777, 0o500);
        assert_eq!(m_later.mtime(), 1_650_000_020);
        assert_eq!(m_later.mtime_nsec(), 444_555_666);

        let m_dot = fs::metadata(tmp.path()).unwrap();
        assert_eq!(m_dot.mtime(), 1_650_000_000);
        assert_eq!(m_dot.mtime_nsec(), 12_345_678);
    }

    #[test]
    fn secure_symlinks_dir_over_symlink_and_hardlink_security() {
        let tmp = TempDir::new("sec_dir_hl");
        let outside = TempDir::new("sec_dir_hl_outside");

        // Symlink pointing to outside dir.
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("symdir")).unwrap();

        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        disk.set_options(
            ExtractFlags::SECURE_SYMLINKS
                | ExtractFlags::SECURE_NODOTDOT
                | ExtractFlags::SECURE_NOABSOLUTEPATHS
                | ExtractFlags::PERM,
        )
        .unwrap();

        // Extracting a directory over a leaf symlink-to-dir unlinks the symlink and
        // creates a real dir without modifying `outside`.
        let d = make_dir_entry("symdir", 0o700);
        disk.write_header(&d).unwrap();
        disk.finish_entry().unwrap();
        assert!(fs::symlink_metadata(tmp.path().join("symdir"))
            .unwrap()
            .file_type()
            .is_dir());

        // Hardlink with '..' or absolute target is rejected.
        let mut hl_dotdot = ArchiveEntry::new();
        hl_dotdot.set_pathname("bad1");
        hl_dotdot.set_hardlink("../outside");
        assert_eq!(
            disk.write_header(&hl_dotdot).unwrap_err().status(),
            ArchiveStatus::Failed
        );

        let mut hl_abs = ArchiveEntry::new();
        hl_abs.set_pathname("bad2");
        hl_abs.set_hardlink("/etc/passwd");
        assert_eq!(
            disk.write_header(&hl_abs).unwrap_err().status(),
            ArchiveStatus::Failed
        );

        // Hardlink TO a symlink itself is allowed (linkat does not follow symlinks).
        let mut sym = ArchiveEntry::new();
        sym.set_pathname("orig_sym");
        sym.set_mode(AE_IFLNK | 0o777);
        sym.set_symlink("some_target");
        disk.write_header(&sym).unwrap();
        disk.finish_entry().unwrap();

        let mut hl_to_sym = ArchiveEntry::new();
        hl_to_sym.set_pathname("hl_to_sym");
        hl_to_sym.set_hardlink("orig_sym");
        hl_to_sym.set_size(0);
        disk.write_header(&hl_to_sym).unwrap();
        disk.finish_entry().unwrap();

        let m_orig = fs::symlink_metadata(tmp.path().join("orig_sym")).unwrap();
        let m_copy = fs::symlink_metadata(tmp.path().join("hl_to_sym")).unwrap();
        assert!(m_copy.file_type().is_symlink());
        assert_eq!(m_orig.ino(), m_copy.ino());

        disk.close().unwrap();
    }

    #[test]
    fn type_replacement_symlink_mtime_excess_data_and_state_machine() {
        let tmp = TempDir::new("misc_edge");
        let mut disk = ArchiveWriteDisk::in_dir(tmp.path()).unwrap();
        disk.set_options(ExtractFlags::TIME).unwrap();

        // 1. Replace empty directory with regular file, then replace file with directory.
        fs::create_dir(tmp.path().join("morph")).unwrap();
        let f = make_file_entry("morph", 0o644, b"now-a-file");
        disk.write_header(&f).unwrap();
        disk.write_data(b"now-a-file").unwrap();
        // Deliberately skip finish_entry() to test auto-finish on next write_header().
        let d = make_dir_entry("morph", 0o755);
        disk.write_header(&d).unwrap();
        disk.finish_entry().unwrap();
        assert!(tmp.path().join("morph").is_dir());

        // 2. Symlink timestamp restoration via utimensat(AT_SYMLINK_NOFOLLOW) does not alter target.
        let mut target = make_file_entry("target.txt", 0o644, b"t");
        target.set_mtime(1_600_000_000, 100);
        disk.write_header(&target).unwrap();
        disk.write_data(b"t").unwrap();
        disk.finish_entry().unwrap();

        let mut sym = ArchiveEntry::new();
        sym.set_pathname("link_with_time");
        sym.set_mode(AE_IFLNK | 0o777);
        sym.set_symlink("target.txt");
        sym.set_mtime(1_500_000_000, 222_333_444);
        disk.write_header(&sym).unwrap();
        disk.finish_entry().unwrap();

        let m_target = fs::symlink_metadata(tmp.path().join("target.txt")).unwrap();
        let m_sym = fs::symlink_metadata(tmp.path().join("link_with_time")).unwrap();
        assert_eq!(m_target.mtime(), 1_600_000_000);
        assert_eq!(m_sym.mtime(), 1_500_000_000);
        assert_eq!(m_sym.mtime_nsec(), 222_333_444);

        // 3. Excess data in write_data_block truncates and returns ARCHIVE_WARN (EOVERFLOW).
        let small = make_file_entry("small.txt", 0o644, b"1234");
        disk.write_header(&small).unwrap();
        let err = disk.write_data_block(b"12345678", 0).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Warn);
        assert_eq!(err.errno(), Errno::OVERFLOW.raw_os_error());
        disk.finish_entry().unwrap();
        assert_eq!(fs::read(tmp.path().join("small.txt")).unwrap(), b"1234");

        // 4. Deep path (60 nested components) works without chdir/PATH_MAX issues.
        let deep_path = format!("{}/leaf.txt", vec!["d"; 60].join("/"));
        let deep = make_file_entry(&deep_path, 0o644, b"deep");
        disk.write_header(&deep).unwrap();
        disk.write_data(b"deep").unwrap();
        disk.finish_entry().unwrap();
        assert_eq!(fs::read(tmp.path().join(&deep_path)).unwrap(), b"deep");

        // 5. Raw non-UTF-8 byte path canonicalization preserves arbitrary bytes.
        let raw =
            cleanup_pathname_bytes(b"./dir/\xff\xfe/file/", ExtractFlags::SECURE_NODOTDOT).unwrap();
        assert_eq!(raw, b"dir/\xff\xfe/file");

        // 6. State machine rejects write_data in HEADER state.
        let state_err = disk.write_data(b"illegal").unwrap_err();
        assert_eq!(state_err.status(), ArchiveStatus::Fatal);
        assert!(disk.state().contains(ArchiveState::FATAL));
    }
}
