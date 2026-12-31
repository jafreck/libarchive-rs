//! Safe-API POSIX directory tree traversal and streaming disk reader
//! (`ArchiveReadDisk`), mirroring `libarchive/archive_read_disk_posix.c` in
//! 100% safe Rust (`#![forbid(unsafe_code)]`).
//!
//! Uses dirfd-relative `rustix` `*at` syscalls (`openat`, `statat`,
//! `readlinkat`, `futimens`, `utimensat`, `fstatfs`, `fstatvfs`, and
//! `Dir::read_from`) so directory traversals never mutate the process working
//! directory (`fchdir`), remain thread-safe and TOCTOU-resistant, and keep
//! open file descriptors bounded to O(1) for physical directory hierarchies.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::core::codes::ReadDiskFlags;
use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC};
use crate::core::state::{ArchiveBase, ArchiveMagic, ArchiveState};
use crate::entry::entry::{ArchiveEntry, FileType};
use crate::entry::sparse::SparseEntry;
use rustix::fs::{AtFlags, Dir, Mode, Nsecs, OFlags, SeekFrom, Stat, Timespec, Timestamps};
use rustix::io::Errno;

use crate::disk::lookup::ReadLookupTable;
use crate::disk::read_entry::{
    entry_from_file, stat_to_entry_stat, EntryFromFileOptions, EntryFromFileOutcome,
    DEFAULT_MAX_SPARSE_ENTRIES, DEFAULT_MAX_SYMLINK_LEN, DEFAULT_MAX_XATTR_ENTRIES,
    DEFAULT_MAX_XATTR_VALUE_BYTES,
};

// ---------------------------------------------------------------------------
// Constants & security bounds
// ---------------------------------------------------------------------------

/// Default streaming file read buffer size (64 KiB, matching C libarchive's
/// `setup_suitable_read_buffer` target).
pub const DEFAULT_READ_BUFFER_SIZE: usize = 64 * 1024;

/// Minimum allowed streaming read buffer size (4 KiB).
pub const MIN_READ_BUFFER_SIZE: usize = 4 * 1024;

/// Maximum allowed streaming read buffer size (4 MiB).
pub const MAX_READ_BUFFER_SIZE: usize = 4 * 1024 * 1024;

/// Maximum number of distinct filesystems tracked in one `ArchiveReadDisk`
/// handle (`MAX_FILESYSTEM_ID` in `archive_read_disk_posix.c`).
pub const MAX_FILESYSTEM_ID: usize = 1_000_000;

/// Default maximum directory traversal depth to prevent unbounded stack growth
/// on pathological directory trees.
pub const DEFAULT_MAX_DEPTH: usize = 4_096;

/// Default maximum accumulated pathname byte length during tree traversal
/// (1 MiB) to bound memory allocation on hostile trees.
pub const DEFAULT_MAX_PATH_LEN: usize = 1024 * 1024;

// Platform mount / filesystem magic ABI constants (avoiding raw `libc` import).
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
const MNT_LOCAL_FLAG: u32 = 0x0000_1000;

#[cfg(any(target_os = "macos", target_os = "ios"))]
const MNT_NOATIME_FLAG: u32 = 0x1000_0000;

#[cfg(target_os = "freebsd")]
const MNT_NOATIME_FLAG: u32 = 0x2000_0000;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_fs_magic {
    pub const AFS_SUPER_MAGIC: i64 = 0x5346_414f;
    pub const CIFS_SUPER_MAGIC: i64 = 0xff53_4d42;
    pub const CODA_SUPER_MAGIC: i64 = 0x7375_7245;
    pub const DEVFS_SUPER_MAGIC: i64 = 0x1373;
    pub const NCP_SUPER_MAGIC: i64 = 0x564c;
    pub const NFS_SUPER_MAGIC: i64 = 0x6969;
    pub const PROC_SUPER_MAGIC: i64 = 0x9fa0;
    pub const SMB_SUPER_MAGIC: i64 = 0x517b;
    pub const SMB2_SUPER_MAGIC: i64 = 0xfe53_4d42;
    pub const SYSFS_SUPER_MAGIC: i64 = 0x6265_6572;
    pub const USBDEVICE_SUPER_MAGIC: i64 = 0x9fa2;
}

// ---------------------------------------------------------------------------
// Public configuration & hook types
// ---------------------------------------------------------------------------

/// Symbolic link traversal mode corresponding to the BSD `-P`, `-L`, and `-H`
/// conventions (`archive_read_disk_set_symlink_*`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SymlinkMode {
    /// Physical mode (`-P`): never follow symbolic links (default).
    #[default]
    Physical,
    /// Logical mode (`-L`): follow all symbolic links (with ancestor loop detection).
    Logical,
    /// Hybrid mode (`-H`): follow a symbolic link on the initial path only, then
    /// treat all descendants in physical mode.
    Hybrid,
}

/// Pluggable entry matcher interface corresponding to `archive_match` hooks
/// invoked during `ArchiveReadDisk` tree traversal (`archive_read_disk_set_matching`).
///
/// The three methods mirror the three exact filtering points in
/// `next_entry()` of `archive_read_disk_posix.c`:
/// 1. [`path_excluded`](Self::path_excluded) immediately after setting the
///    entry pathname (before `stat`).
/// 2. [`time_excluded`](Self::time_excluded) after `stat` metadata is copied
///    (before `uname`/`gname` lookup).
/// 3. [`owner_excluded`](Self::owner_excluded) after `uname`/`gname` lookup
///    (before `entry_from_file`).
pub trait DiskMatcher: Send {
    /// Return `Ok(true)` if `entry` is excluded by pathname patterns.
    fn path_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool>;

    /// Return `Ok(true)` if `entry` is excluded by timestamp filters.
    fn time_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool>;

    /// Return `Ok(true)` if `entry` is excluded by owner (uid/gid/uname/gname) filters.
    fn owner_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool>;
}

/// Callback invoked when a [`DiskMatcher`] excludes an entry
/// (`archive_read_disk_set_matching`).
///
/// Receives `&mut ArchiveReadDisk` so callers (such as `bsdtar`) can still
/// invoke [`ArchiveReadDisk::can_descend`] and [`ArchiveReadDisk::descend`]
/// when a directory is excluded by timestamp or ownership filters.
pub type ExcludedCallback = Box<dyn FnMut(&mut ArchiveReadDisk, &ArchiveEntry) + Send>;

/// Callback invoked on every non-excluded entry right before reading extended
/// on-disk metadata (`archive_read_disk_set_metadata_filter_callback`).
///
/// Return `true` to keep the entry or `false` to skip it (`ARCHIVE_RETRY`).
/// Callers (such as `bsdtar`) may inspect or modify `entry`, query filesystem
/// properties, and call [`ArchiveReadDisk::descend`] inside the callback.
pub type MetadataFilterCallback =
    Box<dyn FnMut(&mut ArchiveReadDisk, &mut ArchiveEntry) -> bool + Send>;

// ---------------------------------------------------------------------------
// Internal tree-walker structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TreeVisit {
    None,
    Regular,
    PostDescent,
    PostAscent,
    ErrorDir,
    ErrorFatal,
}

#[derive(Debug, Clone)]
struct RestoreTime {
    name: OsString,
    mtime: i64,
    mtime_nsec: u32,
    atime: i64,
    atime_nsec: u32,
    filetype: FileType,
    noatime: bool,
}

impl RestoreTime {
    fn from_entry(entry: &ArchiveEntry, name: &OsStr, noatime: bool) -> Self {
        Self {
            name: name.to_os_string(),
            mtime: entry.mtime(),
            mtime_nsec: entry.mtime_nsec(),
            atime: entry.atime(),
            atime_nsec: entry.atime_nsec(),
            filetype: entry.file_type(),
            noatime,
        }
    }
}

#[derive(Debug)]
struct TreeEntry {
    depth: usize,
    /// Index of the parent directory frame in `Tree::stack` (invariant: always
    /// strictly less than this entry's own stack index).
    parent: Option<usize>,
    /// Component name (initial path for the root frame, basename for subdirs).
    name: Vec<u8>,
    /// Length of `Tree::path` before this entry was appended.
    dirname_length: usize,
    /// `(st_dev, st_ino)` for descended directories; `None` for the initial
    /// sentinel frame before first visit.
    dev_ino: Option<(u64, i64)>,
    /// Symlinked directory or initial root directory (ascends via saved fd
    /// rather than `openat("..")`).
    is_dir_link: bool,
    needs_first_visit: bool,
    needs_descent: bool,
    needs_open: bool,
    needs_ascent: bool,
    /// Saved parent directory fd for ascending out of `is_dir_link` frames.
    symlink_parent_fd: Option<OwnedFd>,
    /// Directory timestamps to restore upon ascending when `RESTORE_ATIME` is active.
    restore_time: Option<RestoreTime>,
}

#[derive(Debug, Clone)]
struct FilesystemInfo {
    dev: u64,
    synthetic: i32,
    remote: i32,
    noatime: bool,
    read_buf_size: usize,
}

impl FilesystemInfo {
    const fn unknown(dev: u64) -> Self {
        Self {
            dev,
            synthetic: -1,
            remote: -1,
            noatime: false,
            read_buf_size: DEFAULT_READ_BUFFER_SIZE,
        }
    }
}

#[derive(Debug)]
struct Tree {
    stack: Vec<TreeEntry>,
    /// Index of the currently active frame in `stack` (either the root frame on
    /// `needs_first_visit` or the currently open directory frame while reading
    /// its children).
    current: Option<usize>,
    /// Open directory stream for the current directory (at most one at a time).
    dir: Option<Dir>,
    visit_type: TreeVisit,
    tree_errno: Option<Errno>,

    /// Accumulated full pathname relative to the initial directory.
    path: Vec<u8>,
    /// Byte offset of the final component (access path relative to `working_dir_fd`).
    basename_offset: usize,
    /// Byte length of the leading directory prefix in `path`.
    dirname_length: usize,

    depth: usize,
    open_count: usize,
    max_open_count: usize,

    /// Directory fd captured at `open()` time (represents `.` at open time).
    initial_dir_fd: Option<OwnedFd>,
    /// Directory fd for the currently visited directory (all `*at` operations
    /// use this descriptor).
    working_dir_fd: Option<OwnedFd>,
    /// Captured process CWD at `open()` time, used only as a fallback base path
    /// when a path-only syscall (such as `llistxattr` on a symlink) needs a
    /// full path without mutating process CWD.
    initial_cwd: Option<PathBuf>,

    /// Cached `lstat` and `stat` results for the current entry.
    cached_lstat: Option<Stat>,
    cached_stat: Option<Stat>,
    descend: bool,
    nlink: u32,
    needs_restore_times: bool,
    restore_time: Option<RestoreTime>,

    /// Active sparse segment list for streaming data reads of the current entry.
    sparse_list: Vec<SparseEntry>,
    current_sparse_idx: usize,

    initial_symlink_mode: SymlinkMode,
    symlink_mode: SymlinkMode,

    filesystem_table: Vec<FilesystemInfo>,
    initial_filesystem_id: Option<usize>,
    current_filesystem_id: Option<usize>,

    /// Streaming data reader state for the current entry.
    entry_fd: Option<OwnedFd>,
    entry_eof: bool,
    entry_remaining_bytes: i64,
    entry_total: i64,
    read_buf: Vec<u8>,

    /// Buffered slice state used by `read_data()` on top of `read_data_block()`.
    buffered_start: usize,
    buffered_end: usize,
    buffered_offset: i64,
    read_data_output_offset: i64,

    /// Path length bound inherited from `ArchiveReadDisk`.
    max_path_len: usize,
}

impl Tree {
    fn open(
        path: &[u8],
        symlink_mode: SymlinkMode,
        restore_times: bool,
        max_path_len: usize,
    ) -> ArchiveResult<Self> {
        let mut tree = Self {
            stack: Vec::new(),
            current: None,
            dir: None,
            visit_type: TreeVisit::None,
            tree_errno: None,
            path: Vec::with_capacity(64),
            basename_offset: 0,
            dirname_length: 0,
            depth: 0,
            open_count: 0,
            max_open_count: 0,
            initial_dir_fd: None,
            working_dir_fd: None,
            initial_cwd: None,
            cached_lstat: None,
            cached_stat: None,
            descend: false,
            nlink: 0,
            needs_restore_times: restore_times,
            restore_time: None,
            sparse_list: Vec::new(),
            current_sparse_idx: 0,
            initial_symlink_mode: symlink_mode,
            symlink_mode,
            filesystem_table: Vec::new(),
            initial_filesystem_id: None,
            current_filesystem_id: None,
            entry_fd: None,
            entry_eof: false,
            entry_remaining_bytes: 0,
            entry_total: 0,
            read_buf: Vec::new(),
            buffered_start: 0,
            buffered_end: 0,
            buffered_offset: 0,
            read_data_output_offset: 0,
            max_path_len,
        };
        tree.reopen(path, restore_times, max_path_len)?;
        Ok(tree)
    }

    fn reopen(
        &mut self,
        path: &[u8],
        restore_times: bool,
        max_path_len: usize,
    ) -> ArchiveResult<()> {
        self.close();

        self.needs_restore_times = restore_times;
        self.max_path_len = max_path_len;
        self.visit_type = TreeVisit::None;
        self.tree_errno = None;
        self.dirname_length = 0;
        self.basename_offset = 0;
        self.depth = 0;
        self.descend = false;
        self.current = None;
        self.dir = None;
        self.cached_lstat = None;
        self.cached_stat = None;
        self.restore_time = None;
        self.symlink_mode = self.initial_symlink_mode;
        self.path.clear();
        self.sparse_list.clear();
        self.current_sparse_idx = 0;
        self.entry_fd = None;
        self.entry_eof = false;
        self.entry_remaining_bytes = 0;
        self.entry_total = 0;
        self.buffered_start = 0;
        self.buffered_end = 0;
        self.buffered_offset = 0;
        self.read_data_output_offset = 0;
        self.initial_filesystem_id = None;
        self.current_filesystem_id = None;
        self.initial_cwd = std::env::current_dir().ok();

        let initial_fd = open_initial_dot().map_err(|err| {
            ArchiveError::failed(
                err.raw_os_error(),
                format!(
                    "Couldn't open initial directory '.': {}",
                    io::Error::from(err)
                ),
            )
        })?;
        let working_fd = dup_cloexec(initial_fd.as_fd()).map_err(|err| {
            ArchiveError::failed(
                err.raw_os_error(),
                format!(
                    "Couldn't duplicate initial directory descriptor: {}",
                    io::Error::from(err)
                ),
            )
        })?;

        self.initial_dir_fd = Some(initial_fd);
        self.working_dir_fd = Some(working_fd);
        self.open_count = 1;
        self.max_open_count = 1;

        self.push(path, None, None, false);
        if let Some(root) = self.stack.last_mut() {
            root.needs_first_visit = true;
            root.needs_descent = false;
            root.needs_open = false;
            root.needs_ascent = false;
        }
        Ok(())
    }

    fn close(&mut self) {
        if let Some(fd) = self.entry_fd.take() {
            let rt = self.restore_time.as_ref();
            close_and_restore_time(
                fd,
                self.needs_restore_times,
                self.working_dir_fd.as_ref().map(AsFd::as_fd),
                rt,
            );
        }
        self.dir = None;
        while let Some(mut entry) = self.stack.pop() {
            let _ = entry.symlink_parent_fd.take();
        }
        self.current = None;
        self.working_dir_fd = None;
        self.initial_dir_fd = None;
        self.cached_lstat = None;
        self.cached_stat = None;
        self.entry_eof = true;
        self.entry_remaining_bytes = 0;
        self.buffered_start = 0;
        self.buffered_end = 0;
    }

    fn reset_read_data_buffer(&mut self) {
        self.buffered_start = 0;
        self.buffered_end = 0;
        self.buffered_offset = 0;
        self.read_data_output_offset = 0;
    }

    fn push(
        &mut self,
        name: &[u8],
        dev_ino: Option<(u64, i64)>,
        restore_time: Option<RestoreTime>,
        is_dir_link: bool,
    ) {
        let parent = self.current;
        let depth = parent
            .and_then(|idx| self.stack.get(idx))
            .map_or(0, |p| p.depth.saturating_add(1));
        self.stack.push(TreeEntry {
            depth,
            parent,
            name: name.to_vec(),
            dirname_length: self.dirname_length,
            dev_ino,
            is_dir_link,
            needs_first_visit: false,
            needs_descent: true,
            needs_open: true,
            needs_ascent: true,
            symlink_parent_fd: None,
            restore_time,
        });
    }

    /// Append a path component to `self.path`, mirroring `tree_append()` in
    /// `archive_read_disk_posix.c`.
    ///
    /// Returns `Err(Errno::NAMETOOLONG)` if appending would exceed `self.max_path_len`.
    fn append(&mut self, name: &[u8]) -> Result<(), Errno> {
        self.path.truncate(self.dirname_length);

        // Strip trailing '/' from name, unless entire name is "/".
        let mut trimmed_len = name.len();
        while trimmed_len > 1 && name[trimmed_len - 1] == b'/' {
            trimmed_len -= 1;
        }
        let trimmed = &name[..trimmed_len];

        let needs_sep = self.dirname_length > 0 && self.path.last().copied() != Some(b'/');
        let extra = trimmed.len().saturating_add(usize::from(needs_sep));
        let new_len = self.dirname_length.saturating_add(extra);
        if new_len > self.max_path_len {
            return Err(Errno::NAMETOOLONG);
        }

        if needs_sep {
            self.path.push(b'/');
        }
        self.basename_offset = self.path.len();
        self.path.extend_from_slice(trimmed);
        Ok(())
    }

    /// Pop the top frame from `self.stack`, restoring `dirname_length`,
    /// `basename_offset`, and `current`, while preserving the popped directory's
    /// full path in `self.path` (matching `tree_pop()` in `archive_read_disk_posix.c`).
    fn pop(&mut self) {
        self.path.truncate(self.dirname_length);
        let top_idx = self.stack.len().saturating_sub(1);
        let Some(te) = self.stack.pop() else {
            self.current = None;
            return;
        };
        if self.current == Some(top_idx) {
            self.current = te.parent;
        }
        self.dirname_length = te.dirname_length;
        let mut base = self.dirname_length.min(self.path.len());
        while base < self.path.len() && self.path[base] == b'/' {
            base += 1;
        }
        self.basename_offset = base;
    }

    #[inline]
    fn current_path(&self) -> &[u8] {
        &self.path
    }

    #[inline]
    fn current_access_path(&self) -> &[u8] {
        let off = self.basename_offset.min(self.path.len());
        &self.path[off..]
    }

    #[inline]
    fn current_dir_fd(&self) -> Option<BorrowedFd<'_>> {
        self.working_dir_fd.as_ref().map(AsFd::as_fd)
    }

    /// Compute a process-CWD-independent full path for fallback path-only
    /// syscalls (e.g., `llistxattr` on symlinks when `dirfd` cannot be used).
    fn current_full_path(&self) -> Option<PathBuf> {
        let rel = OsStr::from_bytes(self.current_path());
        if self.current_path().starts_with(b"/") {
            Some(PathBuf::from(rel))
        } else {
            self.initial_cwd.as_ref().map(|cwd| cwd.join(rel))
        }
    }

    fn current_lstat(&mut self) -> Result<Stat, Errno> {
        if let Some(st) = self.cached_lstat {
            return Ok(st);
        }
        let dirfd = self.working_dir_fd.as_ref().ok_or(Errno::BADF)?;
        let access = OsStr::from_bytes(self.current_access_path());
        let st = rustix::fs::statat(dirfd.as_fd(), access, AtFlags::SYMLINK_NOFOLLOW)?;
        self.cached_lstat = Some(st);
        Ok(st)
    }

    fn current_stat(&mut self) -> Result<Stat, Errno> {
        if let Some(st) = self.cached_stat {
            return Ok(st);
        }
        let dirfd = self.working_dir_fd.as_ref().ok_or(Errno::BADF)?;
        let access = OsStr::from_bytes(self.current_access_path());
        let st = rustix::fs::statat(dirfd.as_fd(), access, AtFlags::empty())?;
        self.cached_stat = Some(st);
        Ok(st)
    }

    /// Equivalent to `S_ISDIR(tree_current_stat()->st_mode)`, avoiding extra
    /// syscalls when `lstat` is already cached.
    #[allow(clippy::unnecessary_cast)]
    fn current_is_dir(&mut self) -> bool {
        if let Some(lst) = self.cached_lstat {
            let ft = FileType::from_mode(lst.st_mode as u32);
            if ft == FileType::Directory {
                return true;
            }
            if ft != FileType::Symlink {
                return false;
            }
        }
        match self.current_stat() {
            Ok(st) => FileType::from_mode(st.st_mode as u32) == FileType::Directory,
            Err(_) => false,
        }
    }

    /// Equivalent to `S_ISDIR(tree_current_lstat()->st_mode)`.
    #[allow(clippy::unnecessary_cast)]
    fn current_is_physical_dir(&mut self) -> bool {
        if let Some(st) = self.cached_stat {
            if FileType::from_mode(st.st_mode as u32) != FileType::Directory {
                return false;
            }
        }
        match self.current_lstat() {
            Ok(lst) => FileType::from_mode(lst.st_mode as u32) == FileType::Directory,
            Err(_) => false,
        }
    }

    /// Check whether `(st.st_dev, st.st_ino)` matches the current directory or
    /// any of its ancestor directories on the stack, preventing symlink loops
    /// in logical (`-L`) mode.
    #[allow(clippy::unnecessary_cast)]
    fn target_is_same_as_parent(&self, st: &Stat) -> bool {
        let target = (st.st_dev as u64, st.st_ino as i64);
        let mut cur = self.current;
        while let Some(idx) = cur {
            let Some(frame) = self.stack.get(idx) else {
                break;
            };
            if frame.dev_ino == Some(target) {
                return true;
            }
            cur = frame.parent;
        }
        false
    }

    /// Return `true` if the current entry is a symlink target residing on a
    /// different filesystem from the symlink itself.
    #[allow(clippy::unnecessary_cast)]
    fn current_is_symlink_target_on_other_fs(&mut self, current_fs_dev: u64) -> bool {
        let Ok(lst) = self.current_lstat() else {
            return false;
        };
        let Ok(st) = self.current_stat() else {
            return false;
        };
        (st.st_dev as u64) == current_fs_dev && st.st_dev != lst.st_dev
    }

    /// Descend into the directory at the top of `self.stack` using `openat`
    /// with `O_RDONLY | O_CLOEXEC | O_DIRECTORY`.
    fn descent(&mut self) -> TreeVisit {
        self.dirname_length = self.path.len();

        let Some(working_fd) = self.working_dir_fd.as_ref() else {
            self.tree_errno = Some(Errno::BADF);
            return TreeVisit::ErrorDir;
        };
        let Some(top) = self.stack.last() else {
            return TreeVisit::None;
        };

        let name = OsStr::from_bytes(&top.name);
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY;
        let new_fd = match rustix::fs::openat(working_fd.as_fd(), name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(err) => {
                self.tree_errno = Some(err);
                return TreeVisit::ErrorDir;
            }
        };

        self.depth = self.depth.saturating_add(1);
        let old_working_fd = self.working_dir_fd.replace(new_fd);
        if let Some(top_mut) = self.stack.last_mut() {
            if top_mut.is_dir_link {
                top_mut.symlink_parent_fd = old_working_fd;
                self.open_count = self.open_count.saturating_add(1);
                if self.open_count > self.max_open_count {
                    self.max_open_count = self.open_count;
                }
            }
            // Else: `old_working_fd` is dropped immediately, keeping open
            // dirfds O(1) across arbitrarily deep physical directory trees.
        }
        TreeVisit::PostDescent
    }

    /// Ascend out of the directory at the top of `self.stack`, restoring
    /// parent `working_dir_fd` and optionally restoring the exited directory's
    /// timestamps.
    fn ascend(&mut self) -> TreeVisit {
        let Some(top) = self.stack.last_mut() else {
            return TreeVisit::PostAscent;
        };
        let is_dir_link = top.is_dir_link;
        let saved_parent = top.symlink_parent_fd.take();
        let restore_time = top.restore_time.clone();

        let new_fd = if is_dir_link {
            match saved_parent {
                Some(fd) => fd,
                None => {
                    self.tree_errno = Some(Errno::BADF);
                    return TreeVisit::ErrorFatal;
                }
            }
        } else {
            let Some(cur_fd) = self.working_dir_fd.as_ref() else {
                self.tree_errno = Some(Errno::BADF);
                return TreeVisit::ErrorFatal;
            };
            match open_parent_dotdot(cur_fd.as_fd()) {
                Ok(fd) => fd,
                Err(err) => {
                    self.tree_errno = Some(err);
                    return TreeVisit::ErrorFatal;
                }
            }
        };

        let prev_dir_fd = self.working_dir_fd.replace(new_fd);
        if let Some(prev_fd) = prev_dir_fd {
            close_and_restore_time(
                prev_fd,
                self.needs_restore_times,
                self.working_dir_fd.as_ref().map(AsFd::as_fd),
                restore_time.as_ref(),
            );
        }
        if is_dir_link {
            self.open_count = self.open_count.saturating_sub(1);
        }
        self.depth = self.depth.saturating_sub(1);
        TreeVisit::PostAscent
    }

    /// Pull the next directory entry from the currently open `Dir` (opening it
    /// via `Dir::read_from(working_dir_fd)` if not yet opened).
    fn dir_next_posix(&mut self) -> TreeVisit {
        if self.dir.is_none() {
            let open_res = match self.working_dir_fd.as_ref() {
                Some(fd) => Dir::read_from(fd.as_fd()),
                None => Err(Errno::BADF),
            };
            match open_res {
                Ok(dir) => {
                    self.dir = Some(dir);
                }
                Err(open_err) => {
                    let ascend_res = self.ascend();
                    self.pop();
                    self.tree_errno = Some(open_err);
                    self.visit_type = if ascend_res == TreeVisit::ErrorFatal {
                        TreeVisit::ErrorFatal
                    } else {
                        TreeVisit::ErrorDir
                    };
                    return self.visit_type;
                }
            }
        }

        loop {
            let next_item = self.dir.as_mut().and_then(Dir::read);
            match next_item {
                None => {
                    self.dir = None;
                    return TreeVisit::None;
                }
                Some(Err(err)) => {
                    self.dir = None;
                    self.tree_errno = Some(err);
                    self.visit_type = TreeVisit::ErrorDir;
                    return self.visit_type;
                }
                Some(Ok(dirent)) => {
                    let name = dirent.file_name().to_bytes();
                    self.cached_lstat = None;
                    self.cached_stat = None;
                    if name == b"." || name == b".." {
                        continue;
                    }
                    if let Err(err) = self.append(name) {
                        self.tree_errno = Some(err);
                        self.visit_type = TreeVisit::ErrorDir;
                        return self.visit_type;
                    }
                    self.visit_type = TreeVisit::Regular;
                    return self.visit_type;
                }
            }
        }
    }

    /// Advance the directory tree state machine by one step (`tree_next`).
    fn next(&mut self) -> TreeVisit {
        while !self.stack.is_empty() {
            // Drain any currently open directory before descending into stacked children.
            if self.dir.is_some() {
                let r = self.dir_next_posix();
                if r == TreeVisit::None {
                    continue;
                }
                return r;
            }

            let top_idx = self.stack.len() - 1;
            let (needs_first, needs_descent, needs_open, needs_ascent) = {
                let top = &self.stack[top_idx];
                (
                    top.needs_first_visit,
                    top.needs_descent,
                    top.needs_open,
                    top.needs_ascent,
                )
            };

            if needs_first {
                self.current = Some(top_idx);
                let name = self.stack[top_idx].name.clone();
                self.stack[top_idx].needs_first_visit = false;
                if let Err(err) = self.append(&name) {
                    self.tree_errno = Some(err);
                    self.visit_type = TreeVisit::ErrorDir;
                    return self.visit_type;
                }
                self.visit_type = TreeVisit::Regular;
                return self.visit_type;
            } else if needs_descent {
                self.current = Some(top_idx);
                let name = self.stack[top_idx].name.clone();
                self.stack[top_idx].needs_descent = false;
                if let Err(err) = self.append(&name) {
                    self.pop();
                    self.tree_errno = Some(err);
                    self.visit_type = TreeVisit::ErrorDir;
                    return self.visit_type;
                }
                let r = self.descent();
                if r != TreeVisit::PostDescent {
                    self.pop();
                    self.visit_type = r;
                } else {
                    self.visit_type = TreeVisit::PostDescent;
                }
                return self.visit_type;
            } else if needs_open {
                self.stack[top_idx].needs_open = false;
                let r = self.dir_next_posix();
                if r == TreeVisit::None {
                    continue;
                }
                return r;
            } else if needs_ascent {
                let r = self.ascend();
                self.pop();
                self.visit_type = if r == TreeVisit::ErrorFatal {
                    TreeVisit::ErrorFatal
                } else {
                    TreeVisit::PostAscent
                };
                return self.visit_type;
            } else {
                // Dead sentinel frame (e.g. root item after its initial visit & descent).
                self.pop();
                self.cached_lstat = None;
                self.cached_stat = None;
            }
        }
        self.visit_type = TreeVisit::None;
        TreeVisit::None
    }

    fn current_filesystem_info(&self) -> Option<&FilesystemInfo> {
        self.current_filesystem_id
            .and_then(|id| self.filesystem_table.get(id))
    }

    /// Look up or register `dev` in `filesystem_table`, populating platform
    /// filesystem properties (remote/synthetic/noatime/preferred buffer size).
    fn update_current_filesystem(&mut self, dev: u64) -> ArchiveResult<()> {
        if let Some(id) = self.current_filesystem_id {
            if self
                .filesystem_table
                .get(id)
                .is_some_and(|fs| fs.dev == dev)
            {
                return Ok(());
            }
        }

        if let Some(pos) = self.filesystem_table.iter().position(|fs| fs.dev == dev) {
            self.current_filesystem_id = Some(pos);
            return Ok(());
        }

        let fid = self.filesystem_table.len();
        if fid >= MAX_FILESYSTEM_ID {
            return Err(ArchiveError::fatal(
                Errno::NOMEM.raw_os_error(),
                "Too many filesystems",
            ));
        }

        let mut info = FilesystemInfo::unknown(dev);
        self.probe_filesystem_info(&mut info);
        self.filesystem_table.push(info);
        self.current_filesystem_id = Some(fid);
        Ok(())
    }

    fn probe_filesystem_info(&mut self, info: &mut FilesystemInfo) {
        let is_cross_fs_symlink = self.current_is_symlink_target_on_other_fs(info.dev);
        if is_cross_fs_symlink {
            if let Some(dirfd) = self.working_dir_fd.as_ref() {
                let access = OsStr::from_bytes(self.current_access_path());
                if let Ok(fd) = rustix::fs::openat(
                    dirfd.as_fd(),
                    access,
                    OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    fill_filesystem_info_from_fd(fd.as_fd(), info);
                    return;
                }
            }
        }

        if let Some(dirfd) = self.working_dir_fd.as_ref() {
            fill_filesystem_info_from_fd(dirfd.as_fd(), info);
        }
    }

    fn ensure_read_buffer(&mut self) {
        let desired = self
            .current_filesystem_info()
            .map_or(DEFAULT_READ_BUFFER_SIZE, |fs| fs.read_buf_size)
            .clamp(MIN_READ_BUFFER_SIZE, MAX_READ_BUFFER_SIZE);
        if self.read_buf.len() < desired {
            self.read_buf.resize(desired, 0);
        }
    }

    fn setup_sparse(&mut self, entry: &ArchiveEntry) {
        self.sparse_list.clear();
        let entries = entry.sparse_entries();
        if entries.is_empty() {
            self.sparse_list.push(SparseEntry {
                offset: 0,
                length: entry.size(),
            });
        } else {
            self.sparse_list.reserve(entries.len().saturating_add(1));
            self.sparse_list.extend_from_slice(entries);
            // Trailing sentinel matching `setup_sparse` in `archive_read_disk_posix.c`.
            self.sparse_list.push(SparseEntry {
                offset: entry.size(),
                length: 0,
            });
        }
        self.current_sparse_idx = 0;
    }
}

// ---------------------------------------------------------------------------
// Platform filesystem, fd, timestamp, and nodump helpers
// ---------------------------------------------------------------------------

fn open_initial_dot() -> Result<OwnedFd, Errno> {
    let res = rustix::fs::open(
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    );
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        res.or_else(|_| {
            rustix::fs::open(
                ".",
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        res
    }
}

fn open_parent_dotdot(cur_dir_fd: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    let res = rustix::fs::openat(
        cur_dir_fd,
        "..",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    );
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        res.or_else(|_| {
            rustix::fs::openat(
                cur_dir_fd,
                "..",
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        res
    }
}

fn dup_cloexec(fd: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    rustix::io::fcntl_dupfd_cloexec(fd, 0)
}

/// Close `fd` after restoring its original `(atime, mtime)` if
/// `needs_restore_times` is enabled and the filesystem/open did not suppress
/// atime updates.
fn close_and_restore_time(
    fd: OwnedFd,
    needs_restore_times: bool,
    parent_dir_fd: Option<BorrowedFd<'_>>,
    rt: Option<&RestoreTime>,
) {
    if !needs_restore_times {
        drop(fd);
        return;
    }
    let Some(rt) = rt else {
        drop(fd);
        return;
    };
    if rt.noatime {
        drop(fd);
        return;
    }

    let timestamps = Timestamps {
        last_access: Timespec {
            tv_sec: rt.atime,
            tv_nsec: rt.atime_nsec as Nsecs,
        },
        last_modification: Timespec {
            tv_sec: rt.mtime,
            tv_nsec: rt.mtime_nsec as Nsecs,
        },
    };

    if rustix::fs::futimens(fd.as_fd(), &timestamps).is_ok() {
        drop(fd);
        return;
    }
    drop(fd);

    if let Some(dirfd) = parent_dir_fd {
        let flags = if rt.filetype == FileType::Symlink {
            AtFlags::SYMLINK_NOFOLLOW
        } else {
            AtFlags::empty()
        };
        let _ = rustix::fs::utimensat(dirfd, rt.name.as_os_str(), &timestamps, flags);
    }
}

#[allow(clippy::unnecessary_cast)]
fn compute_read_buf_size(block_size: u64) -> usize {
    let unit = usize::try_from(block_size).unwrap_or(4096);
    if unit == 0 || unit > MAX_READ_BUFFER_SIZE {
        return DEFAULT_READ_BUFFER_SIZE;
    }
    let mut size = unit;
    while size < DEFAULT_READ_BUFFER_SIZE {
        match size.checked_add(unit) {
            Some(next) if next <= MAX_READ_BUFFER_SIZE => size = next,
            _ => break,
        }
    }
    size.clamp(MIN_READ_BUFFER_SIZE, MAX_READ_BUFFER_SIZE)
}

#[allow(clippy::unnecessary_cast)]
fn fill_filesystem_info_from_fd(fd: BorrowedFd<'_>, info: &mut FilesystemInfo) {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        if let Ok(sfs) = rustix::fs::fstatfs(fd) {
            let flags = sfs.f_flags as u32;
            info.remote = if (flags & MNT_LOCAL_FLAG) != 0 { 0 } else { 1 };
            info.noatime = (flags & MNT_NOATIME_FLAG) != 0;
            let io_unit = if sfs.f_iosize > 0 {
                sfs.f_iosize as u64
            } else if sfs.f_bsize > 0 {
                sfs.f_bsize as u64
            } else {
                4096
            };
            info.read_buf_size = compute_read_buf_size(io_unit);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Ok(sfs) = rustix::fs::fstatfs(fd) {
            let magic = sfs.f_type as i64;
            match magic {
                linux_fs_magic::AFS_SUPER_MAGIC
                | linux_fs_magic::CIFS_SUPER_MAGIC
                | linux_fs_magic::CODA_SUPER_MAGIC
                | linux_fs_magic::NCP_SUPER_MAGIC
                | linux_fs_magic::NFS_SUPER_MAGIC
                | linux_fs_magic::SMB_SUPER_MAGIC
                | linux_fs_magic::SMB2_SUPER_MAGIC => {
                    info.remote = 1;
                    info.synthetic = 0;
                }
                linux_fs_magic::DEVFS_SUPER_MAGIC
                | linux_fs_magic::PROC_SUPER_MAGIC
                | linux_fs_magic::SYSFS_SUPER_MAGIC
                | linux_fs_magic::USBDEVICE_SUPER_MAGIC => {
                    info.remote = 0;
                    info.synthetic = 1;
                }
                _ => {
                    info.remote = 0;
                    info.synthetic = 0;
                }
            }
            if sfs.f_bsize > 0 {
                info.read_buf_size = compute_read_buf_size(sfs.f_bsize as u64);
            }
        }
        if let Ok(svfs) = rustix::fs::fstatvfs(fd) {
            info.noatime = svfs.f_flag.contains(rustix::fs::StatVfsMountFlags::NOATIME);
            if svfs.f_bsize > 0 {
                info.read_buf_size = compute_read_buf_size(svfs.f_bsize);
            }
        }
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        if let Ok(svfs) = rustix::fs::fstatvfs(fd) {
            if svfs.f_bsize > 0 {
                info.read_buf_size = compute_read_buf_size(svfs.f_bsize);
            }
        }
    }
}

/// Check whether `st` (or an opened fd on Linux) has the OS `nodump` flag set.
#[allow(unused_variables)]
fn check_nodump(tree: &mut Tree, st: &Stat, follow_symlinks: bool) -> bool {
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
        (crate::disk::read_entry::stat_file_flags(st) & UF_NODUMP) != 0
    }

    #[cfg(target_os = "linux")]
    {
        use crate::entry::fflags::FS_NODUMP_FL;
        let ft = FileType::from_mode(st.st_mode);
        if matches!(ft, FileType::Regular | FileType::Directory) {
            if let Some(dirfd) = tree.working_dir_fd.as_ref() {
                let mut oflags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
                if !follow_symlinks {
                    oflags |= OFlags::NOFOLLOW;
                }
                let access = OsStr::from_bytes(tree.current_access_path());
                if let Ok(fd) = rustix::fs::openat(dirfd.as_fd(), access, oflags, Mode::empty()) {
                    let is_nodump = rustix::fs::ioctl_getflags(fd.as_fd())
                        .is_ok_and(|iflags| (u64::from(iflags.bits()) & FS_NODUMP_FL) != 0);
                    if is_nodump {
                        drop(fd);
                        return true;
                    }
                    // Retain the opened fd for `entry_from_file`, matching C.
                    tree.entry_fd = Some(fd);
                }
            }
        }
        false
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        false
    }
}

/// Check whether `path` has a macOS AppleDouble basename (`._*`).
#[cfg(target_os = "macos")]
#[inline]
fn is_mac_appledouble_basename(path: &[u8]) -> bool {
    let bname = match path.iter().rposition(|&b| b == b'/') {
        Some(idx) => &path[idx + 1..],
        None => path,
    };
    bname.starts_with(b"._")
}

#[inline]
fn display_path_bytes(bytes: &[u8]) -> String {
    Path::new(OsStr::from_bytes(bytes)).display().to_string()
}

// ---------------------------------------------------------------------------
// Internal next_entry outcome
// ---------------------------------------------------------------------------

enum NextEntryOutcome {
    Entry(ArchiveStatus),
    Eof,
    Retry,
}

// ---------------------------------------------------------------------------
// ArchiveReadDisk
// ---------------------------------------------------------------------------

/// Safe-API POSIX directory tree traverser and streaming disk reader,
/// mirroring `struct archive_read_disk` in `archive_read_disk_posix.c`.
pub struct ArchiveReadDisk {
    base: ArchiveBase,
    symlink_mode: SymlinkMode,
    follow_symlinks: bool,
    flags: ReadDiskFlags,
    tree: Option<Tree>,
    lookup: ReadLookupTable,
    matcher: Option<Box<dyn DiskMatcher>>,
    excluded_cb: Option<ExcludedCallback>,
    metadata_filter: Option<MetadataFilterCallback>,
    max_depth: usize,
    max_path_len: usize,
    max_symlink_len: usize,
    max_xattr_value_bytes: usize,
    max_xattr_entries: usize,
    max_sparse_entries: usize,
}

impl fmt::Debug for ArchiveReadDisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchiveReadDisk")
            .field("state", &self.base.state())
            .field("symlink_mode", &self.symlink_mode)
            .field("follow_symlinks", &self.follow_symlinks)
            .field("flags", &self.flags)
            .field("file_count", &self.base.file_count())
            .field("has_tree", &self.tree.is_some())
            .field("has_matcher", &self.matcher.is_some())
            .field("has_metadata_filter", &self.metadata_filter.is_some())
            .finish()
    }
}

impl Default for ArchiveReadDisk {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ArchiveReadDisk {
    fn drop(&mut self) {
        if let Some(tree) = self.tree.as_mut() {
            tree.close();
        }
    }
}

impl ArchiveReadDisk {
    /// Allocate a new [`ArchiveReadDisk`] handle in [`ArchiveState::NEW`],
    /// matching `archive_read_disk_new()`.
    ///
    /// Defaults match libarchive 3.8.12:
    /// - Symlink mode: [`SymlinkMode::Physical`] (`-P`)
    /// - Flags: [`ReadDiskFlags::MAC_COPYFILE`]
    /// - User/group lookup: trivial (returns `None`); call
    ///   [`set_standard_lookup`](Self::set_standard_lookup) to enable cached
    ///   POSIX lookups.
    pub fn new() -> Self {
        Self {
            base: ArchiveBase::new(ArchiveMagic::ReadDisk),
            symlink_mode: SymlinkMode::Physical,
            follow_symlinks: false,
            flags: ReadDiskFlags::MAC_COPYFILE,
            tree: None,
            lookup: ReadLookupTable::new(),
            matcher: None,
            excluded_cb: None,
            metadata_filter: None,
            max_depth: DEFAULT_MAX_DEPTH,
            max_path_len: DEFAULT_MAX_PATH_LEN,
            max_symlink_len: DEFAULT_MAX_SYMLINK_LEN,
            max_xattr_value_bytes: DEFAULT_MAX_XATTR_VALUE_BYTES,
            max_xattr_entries: DEFAULT_MAX_XATTR_ENTRIES,
            max_sparse_entries: DEFAULT_MAX_SPARSE_ENTRIES,
        }
    }

    // -----------------------------------------------------------------------
    // Lifecycle, state, and error accessors
    // -----------------------------------------------------------------------

    /// Current archive lifecycle state.
    #[inline]
    pub const fn state(&self) -> ArchiveState {
        self.base.state()
    }

    /// Number of entries returned by this handle (`archive_file_count`).
    #[inline]
    pub const fn file_count(&self) -> i32 {
        self.base.file_count()
    }

    /// Most recent errno recorded on this handle (`archive_errno`).
    #[inline]
    pub const fn errno(&self) -> i32 {
        self.base.errno()
    }

    /// Most recent error or warning message (`archive_error_string`).
    #[inline]
    pub fn error_string(&self) -> Option<&str> {
        self.base.error_string()
    }

    /// Clear stored error state (`archive_clear_error`).
    #[inline]
    pub fn clear_error(&mut self) {
        self.base.clear_error();
    }

    // -----------------------------------------------------------------------
    // Symlink modes (`-L`, `-P`, `-H`)
    // -----------------------------------------------------------------------

    /// Configure symlink traversal mode (`-L`, `-P`, or `-H`).
    pub fn set_symlink_mode(&mut self, mode: SymlinkMode) -> ArchiveResult<()> {
        let fn_name = match mode {
            SymlinkMode::Logical => "archive_read_disk_set_symlink_logical",
            SymlinkMode::Physical => "archive_read_disk_set_symlink_physical",
            SymlinkMode::Hybrid => "archive_read_disk_set_symlink_hybrid",
        };
        self.base
            .check_magic(ArchiveMagic::ReadDisk, ArchiveState::ANY, fn_name)?;
        self.symlink_mode = mode;
        self.follow_symlinks = matches!(mode, SymlinkMode::Logical | SymlinkMode::Hybrid);
        if let Some(tree) = self.tree.as_mut() {
            tree.initial_symlink_mode = mode;
            tree.symlink_mode = mode;
        }
        Ok(())
    }

    /// Follow all symbolic links (`archive_read_disk_set_symlink_logical`, `-L`).
    #[inline]
    pub fn set_symlink_logical(&mut self) -> ArchiveResult<()> {
        self.set_symlink_mode(SymlinkMode::Logical)
    }

    /// Follow no symbolic links (`archive_read_disk_set_symlink_physical`, `-P`).
    #[inline]
    pub fn set_symlink_physical(&mut self) -> ArchiveResult<()> {
        self.set_symlink_mode(SymlinkMode::Physical)
    }

    /// Follow symbolic links on the initial path only (`archive_read_disk_set_symlink_hybrid`, `-H`).
    #[inline]
    pub fn set_symlink_hybrid(&mut self) -> ArchiveResult<()> {
        self.set_symlink_mode(SymlinkMode::Hybrid)
    }

    /// Return the configured symlink mode.
    #[inline]
    pub const fn symlink_mode(&self) -> SymlinkMode {
        self.symlink_mode
    }

    /// Return whether the reader is currently following symlinks for the active entry.
    #[inline]
    pub const fn follow_symlinks(&self) -> bool {
        self.follow_symlinks
    }

    // -----------------------------------------------------------------------
    // Behavior flags & security bounds
    // -----------------------------------------------------------------------

    /// Request restoration of access times on visited files and directories
    /// (`archive_read_disk_set_atime_restored`).
    pub fn set_atime_restored(&mut self) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY,
            "archive_read_disk_set_atime_restored",
        )?;
        self.flags.insert(ReadDiskFlags::RESTORE_ATIME);
        if let Some(tree) = self.tree.as_mut() {
            tree.needs_restore_times = true;
        }
        Ok(())
    }

    /// Replace the [`ReadDiskFlags`] behavior bitmask
    /// (`archive_read_disk_set_behavior`).
    pub fn set_behavior(&mut self, flags: ReadDiskFlags) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY,
            "archive_read_disk_set_behavior",
        )?;
        self.flags = flags;
        if let Some(tree) = self.tree.as_mut() {
            tree.needs_restore_times = flags.contains(ReadDiskFlags::RESTORE_ATIME);
        }
        Ok(())
    }

    /// Return the active [`ReadDiskFlags`] bitmask.
    #[inline]
    pub const fn behavior(&self) -> ReadDiskFlags {
        self.flags
    }

    /// Override the maximum allowed directory traversal depth.
    #[inline]
    pub fn set_max_depth(&mut self, max_depth: usize) {
        self.max_depth = max_depth;
    }

    /// Return the configured maximum directory traversal depth.
    #[inline]
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Override the maximum accumulated pathname byte length.
    #[inline]
    pub fn set_max_path_len(&mut self, max_path_len: usize) {
        self.max_path_len = max_path_len;
        if let Some(tree) = self.tree.as_mut() {
            tree.max_path_len = max_path_len;
        }
    }

    /// Return the configured maximum accumulated pathname byte length.
    #[inline]
    pub const fn max_path_len(&self) -> usize {
        self.max_path_len
    }

    /// Override the maximum allowed symlink target byte length.
    #[inline]
    pub fn set_max_symlink_len(&mut self, max_len: usize) {
        self.max_symlink_len = max_len;
    }

    /// Override the maximum allowed extended attribute value size in bytes.
    #[inline]
    pub fn set_max_xattr_value_bytes(&mut self, max_bytes: usize) {
        self.max_xattr_value_bytes = max_bytes;
    }

    /// Override the maximum allowed extended attributes per entry.
    #[inline]
    pub fn set_max_xattr_entries(&mut self, max_entries: usize) {
        self.max_xattr_entries = max_entries;
    }

    /// Override the maximum allowed sparse segments per entry.
    #[inline]
    pub fn set_max_sparse_entries(&mut self, max_entries: usize) {
        self.max_sparse_entries = max_entries;
    }

    // -----------------------------------------------------------------------
    // User / group lookup integration (`ReadLookupTable`)
    // -----------------------------------------------------------------------

    /// Enable standard cached POSIX `uid`/`gid` -> `uname`/`gname` lookups
    /// (`archive_read_disk_set_standard_lookup`).
    pub fn set_standard_lookup(&mut self) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY,
            "archive_read_disk_set_standard_lookup",
        )?;
        self.lookup.set_standard_lookup();
        Ok(())
    }

    /// Install a custom `uid` -> `uname` lookup callback
    /// (`archive_read_disk_set_uname_lookup`).
    pub fn set_uname_lookup<F>(&mut self, func: F) -> ArchiveResult<()>
    where
        F: FnMut(i64) -> Option<String> + Send + 'static,
    {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY,
            "archive_read_disk_set_uname_lookup",
        )?;
        self.lookup.set_uname_lookup(func);
        Ok(())
    }

    /// Reset `uname` lookup to the trivial default (returns `None`).
    pub fn clear_uname_lookup(&mut self) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY,
            "archive_read_disk_set_uname_lookup",
        )?;
        self.lookup.clear_uname_lookup();
        Ok(())
    }

    /// Install a custom `gid` -> `gname` lookup callback
    /// (`archive_read_disk_set_gname_lookup`).
    pub fn set_gname_lookup<F>(&mut self, func: F) -> ArchiveResult<()>
    where
        F: FnMut(i64) -> Option<String> + Send + 'static,
    {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY,
            "archive_read_disk_set_gname_lookup",
        )?;
        self.lookup.set_gname_lookup(func);
        Ok(())
    }

    /// Reset `gname` lookup to the trivial default (returns `None`).
    pub fn clear_gname_lookup(&mut self) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY,
            "archive_read_disk_set_gname_lookup",
        )?;
        self.lookup.clear_gname_lookup();
        Ok(())
    }

    /// Resolve a username for `uid` using the configured lookup table
    /// (`archive_read_disk_uname`).
    pub fn uname(&mut self, uid: i64) -> Option<Cow<'_, str>> {
        if self
            .base
            .check_magic(
                ArchiveMagic::ReadDisk,
                ArchiveState::ANY,
                "archive_read_disk_uname",
            )
            .is_err()
        {
            return None;
        }
        self.lookup.uname(uid)
    }

    /// Resolve a group name for `gid` using the configured lookup table
    /// (`archive_read_disk_gname`).
    pub fn gname(&mut self, gid: i64) -> Option<Cow<'_, str>> {
        if self
            .base
            .check_magic(
                ArchiveMagic::ReadDisk,
                ArchiveState::ANY,
                "archive_read_disk_gname",
            )
            .is_err()
        {
            return None;
        }
        self.lookup.gname(gid)
    }

    /// Borrow the underlying [`ReadLookupTable`].
    #[inline]
    pub const fn lookup(&self) -> &ReadLookupTable {
        &self.lookup
    }

    /// Mutably borrow the underlying [`ReadLookupTable`].
    #[inline]
    pub fn lookup_mut(&mut self) -> &mut ReadLookupTable {
        &mut self.lookup
    }

    // -----------------------------------------------------------------------
    // Matching & metadata filter hooks
    // -----------------------------------------------------------------------

    /// Install a [`DiskMatcher`] and optional excluded-entry callback
    /// (`archive_read_disk_set_matching`).
    pub fn set_matching(
        &mut self,
        matcher: Option<Box<dyn DiskMatcher>>,
        excluded_cb: Option<ExcludedCallback>,
    ) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY,
            "archive_read_disk_set_matching",
        )?;
        self.matcher = matcher;
        self.excluded_cb = excluded_cb;
        Ok(())
    }

    /// Remove any installed [`DiskMatcher`] and excluded-entry callback.
    pub fn clear_matching(&mut self) -> ArchiveResult<()> {
        self.set_matching(None, None)
    }

    /// Install a metadata filter callback invoked before populating extended
    /// disk metadata (`archive_read_disk_set_metadata_filter_callback`).
    pub fn set_metadata_filter_callback<F>(&mut self, func: F) -> ArchiveResult<()>
    where
        F: FnMut(&mut ArchiveReadDisk, &mut ArchiveEntry) -> bool + Send + 'static,
    {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY,
            "archive_read_disk_set_metadata_filter_callback",
        )?;
        self.metadata_filter = Some(Box::new(func));
        Ok(())
    }

    /// Remove any installed metadata filter callback.
    pub fn clear_metadata_filter_callback(&mut self) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY,
            "archive_read_disk_set_metadata_filter_callback",
        )?;
        self.metadata_filter = None;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Open / close
    // -----------------------------------------------------------------------

    /// Start traversing the directory or file rooted at `path`
    /// (`archive_read_disk_open`).
    ///
    /// May be called in [`ArchiveState::NEW`] or [`ArchiveState::CLOSED`]
    /// (reusing the filesystem table and read buffer across traversals).
    pub fn open(&mut self, path: impl AsRef<Path>) -> ArchiveResult<()> {
        self.open_bytes(path.as_ref().as_os_str().as_bytes())
    }

    /// Start traversing the raw UNIX byte path `path` (`archive_read_disk_open`).
    pub fn open_bytes(&mut self, path: &[u8]) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::NEW | ArchiveState::CLOSED,
            "archive_read_disk_open",
        )?;
        self.base.clear_error();

        let restore_times = self.flags.contains(ReadDiskFlags::RESTORE_ATIME);
        let res = if let Some(tree) = self.tree.as_mut() {
            tree.initial_symlink_mode = self.symlink_mode;
            tree.reopen(path, restore_times, self.max_path_len)
        } else {
            match Tree::open(path, self.symlink_mode, restore_times, self.max_path_len) {
                Ok(tree) => {
                    self.tree = Some(tree);
                    Ok(())
                }
                Err(err) => Err(err),
            }
        };

        if let Err(err) = res {
            let fatal = err.with_status(ArchiveStatus::Fatal);
            self.base.record_error(&fatal);
            return Err(fatal);
        }

        self.base.set_state(ArchiveState::HEADER);
        Ok(())
    }

    /// Close the active traversal and release open file descriptors
    /// (`archive_read_close`).
    pub fn close(&mut self) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY | ArchiveState::FATAL,
            "archive_read_close",
        )?;
        if !self.base.is_fatal() {
            self.base.set_state(ArchiveState::CLOSED);
        }
        if let Some(tree) = self.tree.as_mut() {
            tree.close();
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Descent & filesystem queries
    // -----------------------------------------------------------------------

    /// Return `true` if the most recently yielded entry can be descended into
    /// (`archive_read_disk_can_descend`).
    pub fn can_descend(&self) -> bool {
        if !self
            .base
            .state()
            .intersects(ArchiveState::HEADER | ArchiveState::DATA)
        {
            return false;
        }
        self.tree
            .as_ref()
            .is_some_and(|t| t.visit_type == TreeVisit::Regular && t.descend)
    }

    /// Schedule the current directory entry to be descended into on subsequent
    /// [`next_header_into`](Self::next_header_into) calls
    /// (`archive_read_disk_descend`).
    ///
    /// Ignored (returns `Ok(())`) if the current entry cannot be descended.
    pub fn descend(&mut self) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::HEADER | ArchiveState::DATA,
            "archive_read_disk_descend",
        )?;

        if !self.can_descend() {
            return Ok(());
        }

        let Some(tree) = self.tree.as_mut() else {
            return Ok(());
        };

        if tree.depth >= self.max_depth {
            let err = ArchiveError::failed(
                Errno::LOOP.raw_os_error(),
                format!(
                    "{}: Directory traversal depth exceeds maximum ({})",
                    display_path_bytes(tree.current_path()),
                    self.max_depth
                ),
            );
            self.base.record_error(&err);
            return Err(err);
        }

        let rt = tree.restore_time.clone();
        let name = tree.current_access_path().to_vec();

        // Treat the initial path like a symlink dir (`is_dir_link = true`) so
        // ascending never calls `openat("..")` outside the starting root.
        let parent_has_parent = tree
            .current
            .and_then(|idx| tree.stack.get(idx))
            .and_then(|frame| frame.parent)
            .is_some();

        #[allow(clippy::unnecessary_cast)]
        if tree.current_is_physical_dir() {
            if let Ok(lst) = tree.current_lstat() {
                let dev_ino = Some((lst.st_dev as u64, lst.st_ino as i64));
                let is_dir_link = !parent_has_parent;
                tree.push(&name, dev_ino, rt, is_dir_link);
            }
        } else if tree.current_is_dir() {
            if let Ok(st) = tree.current_stat() {
                let dev_ino = Some((st.st_dev as u64, st.st_ino as i64));
                tree.push(&name, dev_ino, rt, true);
            }
        }

        tree.descend = false;
        Ok(())
    }

    /// Return the index of the current entry's filesystem within this handle's
    /// filesystem table (`archive_read_disk_current_filesystem`).
    pub fn current_filesystem(&mut self) -> ArchiveResult<i32> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::HEADER | ArchiveState::DATA,
            "archive_read_disk_current_filesystem",
        )?;
        let Some(id) = self.tree.as_ref().and_then(|t| t.current_filesystem_id) else {
            return Ok(-1);
        };
        Ok(i32::try_from(id).unwrap_or(i32::MAX))
    }

    /// Return `1` if the current filesystem is synthetic (e.g. `procfs`/`sysfs`),
    /// `0` if not, or `-1` if unknown
    /// (`archive_read_disk_current_filesystem_is_synthetic`).
    pub fn current_filesystem_is_synthetic(&mut self) -> ArchiveResult<i32> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::HEADER | ArchiveState::DATA,
            "archive_read_disk_current_filesystem_is_synthetic",
        )?;
        Ok(self
            .tree
            .as_ref()
            .and_then(Tree::current_filesystem_info)
            .map_or(-1, |fs| fs.synthetic))
    }

    /// Return `1` if the current filesystem is remote (e.g. NFS/SMB/CIFS),
    /// `0` if local, or `-1` if unknown
    /// (`archive_read_disk_current_filesystem_is_remote`).
    pub fn current_filesystem_is_remote(&mut self) -> ArchiveResult<i32> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::HEADER | ArchiveState::DATA,
            "archive_read_disk_current_filesystem_is_remote",
        )?;
        Ok(self
            .tree
            .as_ref()
            .and_then(Tree::current_filesystem_info)
            .map_or(-1, |fs| fs.remote))
    }

    /// Borrow the directory file descriptor for the currently visited directory.
    #[inline]
    pub fn current_dir_fd(&self) -> Option<BorrowedFd<'_>> {
        self.tree.as_ref().and_then(Tree::current_dir_fd)
    }

    /// Return the current entry's full accumulated path bytes, if a traversal is active.
    #[inline]
    pub fn current_path(&self) -> Option<&[u8]> {
        self.tree.as_ref().map(Tree::current_path)
    }

    /// Return the current entry's component path relative to [`current_dir_fd`](Self::current_dir_fd).
    #[inline]
    pub fn current_access_path(&self) -> Option<&[u8]> {
        self.tree.as_ref().map(Tree::current_access_path)
    }

    /// Return the current directory traversal depth (`0` at the initial path).
    #[inline]
    pub fn current_depth(&self) -> usize {
        self.tree.as_ref().map_or(0, |t| t.depth)
    }

    // -----------------------------------------------------------------------
    // Entry traversal (`next_header_into` / `next_header`)
    // -----------------------------------------------------------------------

    /// Advance to the next entry in the directory tree and populate `entry`
    /// (`archive_read_next_header2`).
    ///
    /// Return values:
    /// - `Ok(ArchiveStatus::Ok)` — `entry` is populated with no warnings.
    /// - `Ok(ArchiveStatus::Warn)` — `entry` is populated with a non-fatal
    ///   warning recorded in [`error_string`](Self::error_string).
    /// - `Ok(ArchiveStatus::Eof)` — traversal has finished; handle transitions
    ///   to [`ArchiveState::EOF`].
    /// - `Err(err)` with `ArchiveStatus::Failed` — recoverable error (for
    ///   example, an unreadable subdirectory); callers may log the error and
    ///   call `next_header_into` again to continue visiting remaining entries.
    /// - `Err(err)` with `ArchiveStatus::Fatal` — unrecoverable error; handle
    ///   transitions to [`ArchiveState::FATAL`].
    pub fn next_header_into(&mut self, entry: &mut ArchiveEntry) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::HEADER | ArchiveState::DATA,
            "archive_read_next_header2",
        )?;

        if let Some(tree) = self.tree.as_mut() {
            if let Some(fd) = tree.entry_fd.take() {
                close_and_restore_time(
                    fd,
                    tree.needs_restore_times,
                    tree.working_dir_fd.as_ref().map(AsFd::as_fd),
                    tree.restore_time.as_ref(),
                );
            }
            tree.reset_read_data_buffer();
        }

        entry.clear();
        self.base.clear_error();

        let outcome = loop {
            let res = self.next_entry_step(entry);

            // Close any temporary fd opened during header probing (e.g. Linux nodump).
            if let Some(tree) = self.tree.as_mut() {
                let _ = tree.entry_fd.take();
            }

            match res {
                Ok(NextEntryOutcome::Retry) => {
                    entry.clear();
                    continue;
                }
                Ok(other) => break Ok(other),
                Err(err) => break Err(err),
            }
        };

        self.base.reset_read_data();

        match outcome {
            Ok(NextEntryOutcome::Eof) => {
                self.base.set_state(ArchiveState::EOF);
                Ok(ArchiveStatus::Eof)
            }
            Ok(NextEntryOutcome::Entry(status)) => {
                if let Some(tree) = self.tree.as_mut() {
                    // Overwrite sourcepath with the path relative to the initial directory,
                    // matching `_archive_read_next_header2` in `archive_read_disk_posix.c`.
                    entry.set_sourcepath_bytes(tree.current_path());
                    tree.entry_total = 0;
                    if entry.file_type() == FileType::Regular {
                        tree.nlink = entry.nlink();
                        tree.entry_remaining_bytes = entry.size();
                        tree.entry_eof = tree.entry_remaining_bytes <= 0;
                        if !tree.entry_eof {
                            tree.setup_sparse(entry);
                        }
                    } else {
                        tree.entry_remaining_bytes = 0;
                        tree.entry_eof = true;
                    }
                    tree.reset_read_data_buffer();
                }
                self.base.increment_file_count();
                self.base.set_state(ArchiveState::DATA);
                Ok(status)
            }
            Ok(NextEntryOutcome::Retry) => unreachable!("retry handled in loop"),
            Err(err) => {
                self.base.record_error(&err);
                Err(err)
            }
        }
    }

    /// Convenience wrapper allocating a fresh [`ArchiveEntry`] and advancing
    /// via [`next_header_into`](Self::next_header_into).
    ///
    /// Returns `Ok(None)` at EOF, `Ok(Some((entry, status)))` for `Ok`/`Warn`,
    /// or `Err(err)` for `Failed`/`Fatal`.
    pub fn next_header(&mut self) -> ArchiveResult<Option<(ArchiveEntry, ArchiveStatus)>> {
        let mut entry = ArchiveEntry::new();
        match self.next_header_into(&mut entry)? {
            ArchiveStatus::Eof => Ok(None),
            status => Ok(Some((entry, status))),
        }
    }

    /// Invoke the installed excluded callback (if any) without holding a
    /// conflicting borrow on `self`.
    fn notify_excluded(&mut self, entry: &ArchiveEntry) {
        if let Some(mut cb) = self.excluded_cb.take() {
            cb(self, entry);
            if self.excluded_cb.is_none() {
                self.excluded_cb = Some(cb);
            }
        }
    }

    #[allow(clippy::unnecessary_cast)]
    fn next_entry_step(&mut self, entry: &mut ArchiveEntry) -> ArchiveResult<NextEntryOutcome> {
        let mut delayed_warn = false;
        let mut delayed_errno: i32 = 0;
        let mut delayed_paths = String::new();

        let lst: Stat = {
            let Some(tree) = self.tree.as_mut() else {
                return Ok(NextEntryOutcome::Eof);
            };
            tree.descend = false;

            loop {
                match tree.next() {
                    TreeVisit::ErrorFatal => {
                        let errno = tree.tree_errno.unwrap_or(Errno::IO).raw_os_error();
                        let msg = format!(
                            "{}: Unable to continue traversing directory tree",
                            display_path_bytes(tree.current_path())
                        );
                        return Err(ArchiveError::fatal(errno, msg));
                    }
                    TreeVisit::ErrorDir => {
                        let errno = tree.tree_errno.unwrap_or(Errno::IO).raw_os_error();
                        let msg = format!(
                            "{}: Couldn't visit directory",
                            display_path_bytes(tree.current_path())
                        );
                        return Err(ArchiveError::failed(errno, msg));
                    }
                    TreeVisit::None => {
                        return Ok(NextEntryOutcome::Eof);
                    }
                    TreeVisit::PostDescent | TreeVisit::PostAscent => continue,
                    TreeVisit::Regular => match tree.current_lstat() {
                        Ok(st) => break st,
                        Err(err) => {
                            if err == Errno::NOENT && tree.depth > 0 {
                                delayed_warn = true;
                                delayed_errno = err.raw_os_error();
                                if !delayed_paths.is_empty() {
                                    delayed_paths.push(' ');
                                }
                                delayed_paths.push_str(&display_path_bytes(tree.current_path()));
                            } else {
                                let msg = format!(
                                    "{}: Cannot stat",
                                    display_path_bytes(tree.current_path())
                                );
                                return Err(ArchiveError::failed(err.raw_os_error(), msg));
                            }
                        }
                    },
                }
            }
        };

        // On macOS with MAC_COPYFILE enabled, skip "._*" AppleDouble files,
        // matching `archive_read_disk_posix.c`.
        #[cfg(target_os = "macos")]
        if self.flags.contains(ReadDiskFlags::MAC_COPYFILE) {
            if let Some(tree) = self.tree.as_ref() {
                if is_mac_appledouble_basename(tree.current_path()) {
                    return Ok(NextEntryOutcome::Retry);
                }
            }
        }

        if let Some(tree) = self.tree.as_ref() {
            entry.set_pathname_bytes(tree.current_path());
        }

        // Stage 1 matching: path exclusion (before stat / symlink resolution).
        if let Some(mut matcher) = self.matcher.take() {
            let res = matcher.path_excluded(entry);
            if self.matcher.is_none() {
                self.matcher = Some(matcher);
            }
            if res? {
                self.notify_excluded(entry);
                return Ok(NextEntryOutcome::Retry);
            }
        }

        // Distinguish 'H' / 'L' / 'P' symlink following.
        let (st, mut descend, current_follow_symlinks) = {
            let Some(tree) = self.tree.as_mut() else {
                return Ok(NextEntryOutcome::Eof);
            };
            let mode = tree.symlink_mode;
            if mode == SymlinkMode::Hybrid {
                // After the first item, traverse descendants in Physical mode.
                tree.symlink_mode = SymlinkMode::Physical;
            }
            match mode {
                SymlinkMode::Hybrid | SymlinkMode::Logical => {
                    let is_dir = tree.current_is_dir();
                    if let Ok(target_st) = tree.current_stat() {
                        if !tree.target_is_same_as_parent(&target_st) {
                            (target_st, is_dir, true)
                        } else {
                            // Symlink loop detected: fall back to Physical for this entry.
                            (lst, tree.current_is_physical_dir(), false)
                        }
                    } else {
                        // Broken symlink: archive as symlink rather than failing.
                        (lst, tree.current_is_physical_dir(), false)
                    }
                }
                SymlinkMode::Physical => (lst, tree.current_is_physical_dir(), false),
            }
        };

        self.follow_symlinks = current_follow_symlinks;

        // Track filesystem boundaries and enforce NO_TRAVERSE_MOUNTS.
        let (current_noatime, is_nodump) = {
            let Some(tree) = self.tree.as_mut() else {
                return Ok(NextEntryOutcome::Eof);
            };
            tree.update_current_filesystem(st.st_dev as u64)?;
            if tree.initial_filesystem_id.is_none() {
                tree.initial_filesystem_id = tree.current_filesystem_id;
            }
            if self.flags.contains(ReadDiskFlags::NO_TRAVERSE_MOUNTS)
                && tree.initial_filesystem_id != tree.current_filesystem_id
            {
                descend = false;
            }
            tree.descend = descend;

            let nodump = if self.flags.contains(ReadDiskFlags::HONOR_NODUMP) {
                check_nodump(tree, &st, current_follow_symlinks)
            } else {
                false
            };

            let noatime = tree.current_filesystem_info().is_some_and(|fs| fs.noatime);
            (noatime, nodump)
        };

        if is_nodump {
            return Ok(NextEntryOutcome::Retry);
        }

        // Copy stat metadata into `entry` and snapshot timestamps for RESTORE_ATIME
        // before any callback can call `descend()`.
        entry.copy_stat(&stat_to_entry_stat(&st));
        if let Some(tree) = self.tree.as_mut() {
            let access = OsStr::from_bytes(tree.current_access_path());
            tree.restore_time = Some(RestoreTime::from_entry(entry, access, current_noatime));
        }

        // Stage 2 matching: timestamp exclusion.
        if let Some(mut matcher) = self.matcher.take() {
            let res = matcher.time_excluded(entry);
            if self.matcher.is_none() {
                self.matcher = Some(matcher);
            }
            if res? {
                self.notify_excluded(entry);
                return Ok(NextEntryOutcome::Retry);
            }
        }

        // Resolve uname / gname before owner matching and metadata filter.
        if let Some(uname) = self.lookup.uname(entry.uid()) {
            entry.set_uname(&uname);
        }
        if let Some(gname) = self.lookup.gname(entry.gid()) {
            entry.set_gname(&gname);
        }

        // Stage 3 matching: owner exclusion.
        if let Some(mut matcher) = self.matcher.take() {
            let res = matcher.owner_excluded(entry);
            if self.matcher.is_none() {
                self.matcher = Some(matcher);
            }
            if res? {
                self.notify_excluded(entry);
                return Ok(NextEntryOutcome::Retry);
            }
        }

        // Invoke metadata filter callback (may call `descend()` or veto entry).
        if let Some(mut filter) = self.metadata_filter.take() {
            let keep = filter(self, entry);
            if self.metadata_filter.is_none() {
                self.metadata_filter = Some(filter);
            }
            if !keep {
                return Ok(NextEntryOutcome::Retry);
            }
        }

        // Populate extended on-disk metadata (fflags, symlink target, xattrs, sparse map)
        // via dirfd-relative `entry_from_file`.
        let full_path_buf = self.tree.as_ref().and_then(Tree::current_full_path);
        let outcome = {
            let Some(tree) = self.tree.as_ref() else {
                return Ok(NextEntryOutcome::Eof);
            };
            entry.set_sourcepath_bytes(tree.current_access_path());

            let mut opts = EntryFromFileOptions::new()
                .with_flags(self.flags)
                .with_follow_symlinks(current_follow_symlinks)
                .with_stat_already_copied(true)
                .with_max_symlink_len(self.max_symlink_len)
                .with_max_xattr_value_bytes(self.max_xattr_value_bytes)
                .with_max_sparse_entries(self.max_sparse_entries);
            opts.max_xattr_entries = self.max_xattr_entries;

            if let Some(dfd) = tree.current_dir_fd() {
                opts = opts.with_dirfd(dfd);
            }
            if let Some(ref fp) = full_path_buf {
                opts = opts.with_full_path(fp.as_path());
            }

            let open_fd = tree.entry_fd.as_ref().map(AsFd::as_fd);
            entry_from_file(entry, open_fd, Some(&st), &mut self.lookup, &opts)?
        };

        if outcome.status == ArchiveStatus::Warn {
            if let Some(last) = outcome.last_warning() {
                self.base.record_error(last);
            }
            return Ok(NextEntryOutcome::Entry(ArchiveStatus::Warn));
        }

        if delayed_warn {
            let msg = format!("{delayed_paths}: File removed before we read it");
            self.base.set_error(delayed_errno, msg);
            return Ok(NextEntryOutcome::Entry(ArchiveStatus::Warn));
        }

        Ok(NextEntryOutcome::Entry(ArchiveStatus::Ok))
    }

    // -----------------------------------------------------------------------
    // Streaming file data reads (`read_data_block`, `read_data`, `read_data_skip`)
    // -----------------------------------------------------------------------

    /// Read the next block of file data for the current entry, skipping sparse
    /// holes via `lseek` (`archive_read_data_block`).
    ///
    /// Returns:
    /// - `Ok(Some((bytes, offset)))` — data slice at logical byte `offset`.
    ///   For fully sparse files or trailing holes, `bytes` may be empty with
    ///   `offset` indicating the end of the hole.
    /// - `Ok(None)` — end of data for the current entry (`ARCHIVE_EOF`).
    /// - `Err(err)` — `ArchiveStatus::Failed` (e.g. open failure) or
    ///   `ArchiveStatus::Fatal` (seek/read/state error).
    pub fn read_data_block(&mut self) -> ArchiveResult<Option<(&[u8], i64)>> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::DATA,
            "archive_read_data_block",
        )?;

        let follow_symlinks = self.follow_symlinks;
        let Some(tree) = self.tree.as_mut() else {
            return Ok(None);
        };

        if tree.entry_eof || tree.entry_remaining_bytes <= 0 {
            if let Some(fd) = tree.entry_fd.take() {
                close_and_restore_time(
                    fd,
                    tree.needs_restore_times,
                    tree.working_dir_fd.as_ref().map(AsFd::as_fd),
                    tree.restore_time.as_ref(),
                );
            }
            return Ok(None);
        }

        // Open the current regular file lazily relative to `working_dir_fd`.
        if tree.entry_fd.is_none() {
            let Some(dirfd) = tree.working_dir_fd.as_ref() else {
                let err = ArchiveError::fatal(Errno::BADF.raw_os_error(), "Invalid directory fd");
                self.base.record_error(&err);
                return Err(err);
            };
            let access = OsStr::from_bytes(tree.current_access_path());
            let mut flags = OFlags::RDONLY | OFlags::CLOEXEC;
            if !follow_symlinks {
                flags |= OFlags::NOFOLLOW;
            }

            #[cfg(any(target_os = "linux", target_os = "android"))]
            let opened = {
                let want_noatime = tree.needs_restore_times
                    && tree.restore_time.as_ref().is_none_or(|rt| !rt.noatime);
                if want_noatime {
                    match rustix::fs::openat(
                        dirfd.as_fd(),
                        access,
                        flags | OFlags::NOATIME,
                        Mode::empty(),
                    ) {
                        Ok(fd) => {
                            if let Some(rt) = tree.restore_time.as_mut() {
                                rt.noatime = true;
                            }
                            Ok(fd)
                        }
                        Err(Errno::PERM) => {
                            rustix::fs::openat(dirfd.as_fd(), access, flags, Mode::empty())
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    rustix::fs::openat(dirfd.as_fd(), access, flags, Mode::empty())
                }
            };

            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let opened = rustix::fs::openat(dirfd.as_fd(), access, flags, Mode::empty());

            match opened {
                Ok(fd) => {
                    tree.entry_fd = Some(fd);
                }
                Err(err) => {
                    let msg = format!("Couldn't open {}", display_path_bytes(tree.current_path()));
                    let aerr = ArchiveError::failed(err.raw_os_error(), msg);
                    self.base.record_error(&aerr);
                    return Err(aerr);
                }
            }
        }

        tree.ensure_read_buffer();

        if tree.current_sparse_idx >= tree.sparse_list.len() {
            tree.entry_eof = true;
            if let Some(fd) = tree.entry_fd.take() {
                close_and_restore_time(
                    fd,
                    tree.needs_restore_times,
                    tree.working_dir_fd.as_ref().map(AsFd::as_fd),
                    tree.restore_time.as_ref(),
                );
            }
            return Ok(None);
        }

        let cur_sparse = tree.sparse_list[tree.current_sparse_idx];
        let empty_sparse_region = cur_sparse.length == 0;
        let max_to_read = if cur_sparse.length <= 0 {
            0usize
        } else {
            let cap_u64 = u64::try_from(cur_sparse.length).unwrap_or(0);
            let remaining_u64 = u64::try_from(tree.entry_remaining_bytes).unwrap_or(0);
            let bounded = cap_u64.min(remaining_u64);
            usize::try_from(bounded)
                .unwrap_or(tree.read_buf.len())
                .min(tree.read_buf.len())
        };

        // Skip sparse hole if current sparse extent starts past `entry_total`.
        if cur_sparse.offset > tree.entry_total {
            let target_off = u64::try_from(cur_sparse.offset).map_err(|_| {
                let err = ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Negative sparse offset");
                self.base.record_error(&err);
                err
            })?;
            let seek_res = tree
                .entry_fd
                .as_ref()
                .ok_or(Errno::BADF)
                .and_then(|fd| rustix::fs::seek(fd.as_fd(), SeekFrom::Start(target_off)));
            match seek_res {
                Ok(pos) if pos == target_off => {
                    let sparse_bytes = cur_sparse.offset.saturating_sub(tree.entry_total);
                    tree.entry_remaining_bytes =
                        tree.entry_remaining_bytes.saturating_sub(sparse_bytes);
                    tree.entry_total = cur_sparse.offset;
                }
                Ok(_) => {
                    if let Some(fd) = tree.entry_fd.take() {
                        close_and_restore_time(
                            fd,
                            tree.needs_restore_times,
                            tree.working_dir_fd.as_ref().map(AsFd::as_fd),
                            tree.restore_time.as_ref(),
                        );
                    }
                    let err = ArchiveError::fatal(Errno::IO.raw_os_error(), "Seek error");
                    self.base.record_error(&err);
                    return Err(err);
                }
                Err(err) => {
                    if let Some(fd) = tree.entry_fd.take() {
                        close_and_restore_time(
                            fd,
                            tree.needs_restore_times,
                            tree.working_dir_fd.as_ref().map(AsFd::as_fd),
                            tree.restore_time.as_ref(),
                        );
                    }
                    let aerr = ArchiveError::fatal(err.raw_os_error(), "Seek error");
                    self.base.record_error(&aerr);
                    return Err(aerr);
                }
            }
        }

        // Read file contents (retrying on EINTR).
        let bytes_read = if max_to_read > 0 {
            let mut n_res = Ok(0usize);
            if let Some(fd) = tree.entry_fd.as_ref() {
                loop {
                    match rustix::io::read(fd.as_fd(), &mut tree.read_buf[..max_to_read]) {
                        Ok(n) => {
                            n_res = Ok(n);
                            break;
                        }
                        Err(Errno::INTR) => continue,
                        Err(err) => {
                            n_res = Err(err);
                            break;
                        }
                    }
                }
            }
            match n_res {
                Ok(n) => n,
                Err(err) => {
                    if let Some(fd) = tree.entry_fd.take() {
                        close_and_restore_time(
                            fd,
                            tree.needs_restore_times,
                            tree.working_dir_fd.as_ref().map(AsFd::as_fd),
                            tree.restore_time.as_ref(),
                        );
                    }
                    let aerr = ArchiveError::fatal(err.raw_os_error(), "Read error");
                    self.base.record_error(&aerr);
                    return Err(aerr);
                }
            }
        } else {
            0
        };

        // Return EOF unless this is an explicit empty sparse marker (e.g., all-hole
        // file or trailing sparse hole sentinel).
        if bytes_read == 0 && !empty_sparse_region {
            tree.entry_eof = true;
            if let Some(fd) = tree.entry_fd.take() {
                close_and_restore_time(
                    fd,
                    tree.needs_restore_times,
                    tree.working_dir_fd.as_ref().map(AsFd::as_fd),
                    tree.restore_time.as_ref(),
                );
            }
            return Ok(None);
        }

        let block_offset = tree.entry_total;
        let bytes_i64 = i64::try_from(bytes_read).unwrap_or(i64::MAX);
        tree.entry_total = tree.entry_total.saturating_add(bytes_i64);
        tree.entry_remaining_bytes = tree.entry_remaining_bytes.saturating_sub(bytes_i64);

        if tree.entry_remaining_bytes <= 0 {
            if let Some(fd) = tree.entry_fd.take() {
                close_and_restore_time(
                    fd,
                    tree.needs_restore_times,
                    tree.working_dir_fd.as_ref().map(AsFd::as_fd),
                    tree.restore_time.as_ref(),
                );
            }
            tree.entry_eof = true;
        }

        if let Some(seg) = tree.sparse_list.get_mut(tree.current_sparse_idx) {
            seg.offset = seg.offset.saturating_add(bytes_i64);
            seg.length = seg.length.saturating_sub(bytes_i64);
            if seg.length <= 0 && !tree.entry_eof {
                tree.current_sparse_idx = tree.current_sparse_idx.saturating_add(1);
            }
        }

        Ok(Some((&tree.read_buf[..bytes_read], block_offset)))
    }

    /// Stream logical file bytes into `buf`, automatically zero-filling sparse
    /// holes in O(1) memory (`archive_read_data`).
    ///
    /// Returns `Ok(0)` at EOF for the current entry.
    pub fn read_data(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::DATA,
            "archive_read_data",
        )?;

        if buf.is_empty() {
            return Ok(0);
        }

        let mut written = 0usize;
        while written < buf.len() {
            // Check if we have pending hole zeros or buffered bytes from the last block.
            let (out_off, blk_off, blk_start, blk_end) = match self.tree.as_ref() {
                Some(t) => (
                    t.read_data_output_offset,
                    t.buffered_offset,
                    t.buffered_start,
                    t.buffered_end,
                ),
                None => return Ok(written),
            };

            if out_off < blk_off {
                let hole_rem = u64::try_from(blk_off.saturating_sub(out_off)).unwrap_or(0);
                let dst_rem = buf.len() - written;
                let fill = usize::try_from(hole_rem).unwrap_or(dst_rem).min(dst_rem);
                buf[written..written + fill].fill(0);
                written += fill;
                if let Some(t) = self.tree.as_mut() {
                    t.read_data_output_offset = t
                        .read_data_output_offset
                        .saturating_add(i64::try_from(fill).unwrap_or(i64::MAX));
                }
                continue;
            }

            if blk_start < blk_end {
                let avail = blk_end - blk_start;
                let to_copy = avail.min(buf.len() - written);
                if let Some(t) = self.tree.as_mut() {
                    buf[written..written + to_copy]
                        .copy_from_slice(&t.read_buf[blk_start..blk_start + to_copy]);
                    t.buffered_start += to_copy;
                    t.buffered_offset = t
                        .buffered_offset
                        .saturating_add(i64::try_from(to_copy).unwrap_or(i64::MAX));
                    t.read_data_output_offset = t
                        .read_data_output_offset
                        .saturating_add(i64::try_from(to_copy).unwrap_or(i64::MAX));
                }
                written += to_copy;
                continue;
            }

            // Need the next data block.
            match self.read_data_block()? {
                Some((slice, offset)) => {
                    let len = slice.len();
                    if let Some(t) = self.tree.as_mut() {
                        t.buffered_start = 0;
                        t.buffered_end = len;
                        t.buffered_offset = offset;
                    }
                    // If this block is an empty marker at `offset == out_off`
                    // (e.g. leading `(0, 0)` on a fully sparse file), loop immediately
                    // to fetch the trailing sentinel at `offset == file_size`.
                    if len == 0 && offset <= out_off {
                        continue;
                    }
                }
                None => break,
            }
        }

        Ok(written)
    }

    /// Skip any remaining unread data for the current entry, closing its file
    /// descriptor and restoring timestamps if requested (`archive_read_data_skip`).
    pub fn read_data_skip(&mut self) -> ArchiveResult<()> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::DATA,
            "archive_read_data_skip",
        )?;

        if let Some(tree) = self.tree.as_mut() {
            if let Some(fd) = tree.entry_fd.take() {
                close_and_restore_time(
                    fd,
                    tree.needs_restore_times,
                    tree.working_dir_fd.as_ref().map(AsFd::as_fd),
                    tree.restore_time.as_ref(),
                );
            }
            tree.entry_eof = true;
            tree.entry_remaining_bytes = 0;
            tree.reset_read_data_buffer();
        }
        self.base.reset_read_data();
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Standalone entry population helper
    // -----------------------------------------------------------------------

    /// Populate `entry` with metadata from an on-disk file using this handle's
    /// configured flags, symlink mode, security bounds, and lookup table
    /// (`archive_read_disk_entry_from_file`).
    pub fn entry_from_file(
        &mut self,
        entry: &mut ArchiveEntry,
        fd: Option<BorrowedFd<'_>>,
        stat: Option<&Stat>,
    ) -> ArchiveResult<EntryFromFileOutcome> {
        self.base.check_magic(
            ArchiveMagic::ReadDisk,
            ArchiveState::ANY,
            "archive_read_disk_entry_from_file",
        )?;

        let mut opts = EntryFromFileOptions::new()
            .with_flags(self.flags)
            .with_follow_symlinks(self.follow_symlinks)
            .with_max_symlink_len(self.max_symlink_len)
            .with_max_xattr_value_bytes(self.max_xattr_value_bytes)
            .with_max_sparse_entries(self.max_sparse_entries);
        opts.max_xattr_entries = self.max_xattr_entries;

        let outcome = entry_from_file(entry, fd, stat, &mut self.lookup, &opts)?;
        if let Some(last) = outcome.last_warning() {
            self.base.record_error(last);
        }
        Ok(outcome)
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, File};
    use std::io::{Seek, Write};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("libarchive_tree_{prefix}_{pid}_{id}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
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
            // Ensure any chmod-000 test dirs are made removable before cleanup.
            let _ = make_writable_recursive(&self.path);
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_writable_recursive(path: &Path) -> io::Result<()> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.is_dir() {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
                if let Ok(entries) = fs::read_dir(path) {
                    for entry in entries.flatten() {
                        let _ = make_writable_recursive(&entry.path());
                    }
                }
            }
        }
        Ok(())
    }

    /// Helper: traverse all entries under `root`, descending into every directory,
    /// collecting `(relative_pathname, FileType, symlink_target, file_bytes)`.
    fn collect_tree(
        disk: &mut ArchiveReadDisk,
        root: &Path,
    ) -> BTreeMap<String, (FileType, Option<String>, Vec<u8>)> {
        disk.open(root).unwrap();
        let root_str = root.to_string_lossy().into_owned();
        let mut out = BTreeMap::new();
        while let Some((entry, _status)) = disk.next_header().unwrap() {
            let full = entry.pathname().unwrap().to_owned();
            let rel = if full == root_str {
                ".".to_owned()
            } else {
                full.strip_prefix(&format!("{root_str}/"))
                    .unwrap_or(&full)
                    .to_owned()
            };
            let mut data = Vec::new();
            if entry.file_type() == FileType::Regular {
                let mut chunk = [0u8; 4096];
                loop {
                    let n = disk.read_data(&mut chunk).unwrap();
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&chunk[..n]);
                }
            }
            if disk.can_descend() {
                disk.descend().unwrap();
            }
            out.insert(
                rel,
                (entry.file_type(), entry.symlink().map(str::to_owned), data),
            );
        }
        disk.close().unwrap();
        out
    }

    #[test]
    fn physical_traversal_reads_files_subdirs_and_preserves_symlinks() {
        let dir = TempDir::new("physical");
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("top.txt"), b"hello top").unwrap();
        fs::write(dir.join("a/mid.txt"), b"middle payload").unwrap();
        fs::write(dir.join("a/b/leaf.bin"), vec![0x42u8; 100_000]).unwrap();
        symlink("top.txt", dir.join("link_to_file")).unwrap();
        symlink("a", dir.join("link_to_dir")).unwrap();
        symlink("does/not/exist", dir.join("broken_link")).unwrap();

        let mut disk = ArchiveReadDisk::new();
        disk.set_symlink_physical().unwrap();
        let collected = collect_tree(&mut disk, dir.path());

        assert_eq!(collected["."].0, FileType::Directory);
        assert_eq!(collected["top.txt"].0, FileType::Regular);
        assert_eq!(collected["top.txt"].2, b"hello top");
        assert_eq!(collected["a"].0, FileType::Directory);
        assert_eq!(collected["a/mid.txt"].2, b"middle payload");
        assert_eq!(collected["a/b"].0, FileType::Directory);
        assert_eq!(collected["a/b/leaf.bin"].2, vec![0x42u8; 100_000]);

        // Physical mode preserves all symlinks as symlinks and does NOT descend into link_to_dir.
        assert_eq!(collected["link_to_file"].0, FileType::Symlink);
        assert_eq!(collected["link_to_file"].1.as_deref(), Some("top.txt"));
        assert_eq!(collected["link_to_dir"].0, FileType::Symlink);
        assert_eq!(collected["link_to_dir"].1.as_deref(), Some("a"));
        assert!(!collected.contains_key("link_to_dir/mid.txt"));
        assert_eq!(collected["broken_link"].0, FileType::Symlink);
        assert_eq!(
            collected["broken_link"].1.as_deref(),
            Some("does/not/exist")
        );
    }

    #[test]
    fn logical_traversal_follows_symlinks_handles_broken_and_breaks_cycles() {
        let dir = TempDir::new("logical");
        fs::create_dir_all(dir.join("real/sub")).unwrap();
        fs::write(dir.join("real/data.txt"), b"followed content").unwrap();
        fs::write(dir.join("real/sub/inner.txt"), b"inner").unwrap();

        // Symlink to file, symlink to directory, broken symlink, self-loop, and ancestor loop.
        symlink("real/data.txt", dir.join("file_link")).unwrap();
        symlink("real", dir.join("dir_link")).unwrap();
        symlink("missing_target", dir.join("broken")).unwrap();
        symlink(".", dir.join("self_loop")).unwrap();
        symlink("..", dir.join("real/sub/parent_loop")).unwrap();

        let mut disk = ArchiveReadDisk::new();
        disk.set_symlink_logical().unwrap();
        let collected = collect_tree(&mut disk, dir.path());

        // Symlink to regular file becomes a regular file with the target's contents.
        assert_eq!(collected["file_link"].0, FileType::Regular);
        assert_eq!(collected["file_link"].1, None);
        assert_eq!(collected["file_link"].2, b"followed content");

        // Symlink to directory is followed and descended into!
        assert_eq!(collected["dir_link"].0, FileType::Directory);
        assert_eq!(collected["dir_link/data.txt"].0, FileType::Regular);
        assert_eq!(collected["dir_link/data.txt"].2, b"followed content");
        assert_eq!(collected["dir_link/sub/inner.txt"].2, b"inner");

        // Broken symlink falls back to symlink rather than failing.
        assert_eq!(collected["broken"].0, FileType::Symlink);
        assert_eq!(collected["broken"].1.as_deref(), Some("missing_target"));

        // Self-loop and ancestor-loop symlinks are detected and archived as symlinks,
        // never causing infinite recursion.
        assert_eq!(collected["self_loop"].0, FileType::Symlink);
        assert_eq!(collected["self_loop"].1.as_deref(), Some("."));
        assert_eq!(collected["real/sub/parent_loop"].0, FileType::Symlink);
        assert_eq!(collected["real/sub/parent_loop"].1.as_deref(), Some(".."));
        assert_eq!(collected["dir_link/sub/parent_loop"].0, FileType::Symlink);
    }

    #[test]
    fn hybrid_traversal_follows_root_symlink_only_and_resets_on_reopen() {
        let dir = TempDir::new("hybrid");
        let real = dir.join("real");
        fs::create_dir_all(real.join("nested")).unwrap();
        fs::write(real.join("nested/file.txt"), b"nested data").unwrap();
        symlink("nested", real.join("nested_link")).unwrap();

        let top_link = dir.join("top_link");
        symlink(&real, &top_link).unwrap();

        let mut disk = ArchiveReadDisk::new();
        disk.set_symlink_hybrid().unwrap();

        // First traversal: top_link is followed as a directory, nested_link is NOT followed.
        let first = collect_tree(&mut disk, &top_link);
        assert_eq!(first["."].0, FileType::Directory);
        assert_eq!(first["nested"].0, FileType::Directory);
        assert_eq!(first["nested/file.txt"].2, b"nested data");
        assert_eq!(first["nested_link"].0, FileType::Symlink);
        assert_eq!(first["nested_link"].1.as_deref(), Some("nested"));
        assert!(!first.contains_key("nested_link/file.txt"));

        // Second traversal (reopen): Hybrid mode must reset so top_link is followed again.
        let second = collect_tree(&mut disk, &top_link);
        assert_eq!(first, second);
    }

    #[test]
    fn selective_and_non_descending_traversal() {
        let dir = TempDir::new("selective");
        fs::create_dir_all(dir.join("include_dir")).unwrap();
        fs::create_dir_all(dir.join("skip_dir")).unwrap();
        fs::write(dir.join("include_dir/kept.txt"), b"yes").unwrap();
        fs::write(dir.join("skip_dir/skipped.txt"), b"no").unwrap();

        // 1. Never calling descend() yields only the root directory.
        let mut disk = ArchiveReadDisk::new();
        disk.open(dir.path()).unwrap();
        let (first, status) = disk.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(first.file_type(), FileType::Directory);
        assert!(disk.can_descend());
        assert!(disk.next_header().unwrap().is_none());
        disk.close().unwrap();

        // 2. Descending selectively skips `skip_dir` contents.
        disk.open(dir.path()).unwrap();
        let mut visited = BTreeSet::new();
        while let Some((entry, _)) = disk.next_header().unwrap() {
            let p = entry.pathname().unwrap().to_owned();
            if disk.can_descend() && !p.ends_with("skip_dir") {
                disk.descend().unwrap();
            }
            visited.insert(p);
        }
        disk.close().unwrap();

        assert!(visited.iter().any(|p| p.ends_with("include_dir/kept.txt")));
        assert!(visited.iter().any(|p| p.ends_with("skip_dir")));
        assert!(!visited.iter().any(|p| p.ends_with("skip_dir/skipped.txt")));
    }

    #[test]
    fn no_traverse_mounts_blocks_descent_on_filesystem_id_change() {
        let dir = TempDir::new("mounts");
        fs::create_dir(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/file.txt"), b"inside").unwrap();

        let mut disk = ArchiveReadDisk::new();
        disk.set_behavior(ReadDiskFlags::NO_TRAVERSE_MOUNTS)
            .unwrap();
        disk.open(dir.path()).unwrap();

        // First entry (root dir) establishes initial_filesystem_id.
        let (root_entry, _) = disk.next_header().unwrap().unwrap();
        assert_eq!(root_entry.file_type(), FileType::Directory);
        assert!(disk.can_descend());
        assert_eq!(disk.current_filesystem().unwrap(), 0);
        assert!(matches!(
            disk.current_filesystem_is_remote().unwrap(),
            -1..=1
        ));
        assert!(matches!(
            disk.current_filesystem_is_synthetic().unwrap(),
            -1..=1
        ));
        disk.descend().unwrap();

        // Simulate `sub` living on a different filesystem by altering
        // `initial_filesystem_id` to a synthetic non-matching ID.
        disk.tree.as_mut().unwrap().initial_filesystem_id = Some(999);

        let (sub_entry, _) = disk.next_header().unwrap().unwrap();
        assert_eq!(sub_entry.file_type(), FileType::Directory);
        // Mountpoint directory itself is returned, but descent is suppressed!
        assert!(!disk.can_descend());
        // Calling descend() when !can_descend() is a safe no-op.
        disk.descend().unwrap();
        assert!(disk.next_header().unwrap().is_none());
        disk.close().unwrap();
    }

    #[test]
    fn matcher_three_stages_and_excluded_callback_descent() {
        let dir = TempDir::new("matcher");
        fs::create_dir(dir.join("sub")).unwrap();
        fs::write(dir.join("skip_path.txt"), b"excluded by path").unwrap();
        fs::write(dir.join("sub/keep.txt"), b"kept").unwrap();
        fs::write(dir.join("sub/skip_owner.txt"), b"excluded by owner").unwrap();

        struct TestMatcher {
            excluded_names: Arc<Mutex<Vec<String>>>,
        }

        impl DiskMatcher for TestMatcher {
            fn path_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool> {
                let p = entry.pathname().unwrap_or("");
                Ok(p.ends_with("skip_path.txt"))
            }

            fn time_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool> {
                // Exclude the `sub` directory itself by time, while allowing excluded_cb
                // to descend into it (matching `bsdtar --newer` behavior!).
                let p = entry.pathname().unwrap_or("");
                Ok(p.ends_with("/sub"))
            }

            fn owner_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool> {
                let p = entry.pathname().unwrap_or("");
                if p.ends_with("skip_owner.txt") {
                    // Verify uname was populated BEFORE owner_excluded is invoked.
                    assert_eq!(entry.uname(), Some("custom_user"));
                    self.excluded_names
                        .lock()
                        .unwrap()
                        .push("owner_checked".to_owned());
                    return Ok(true);
                }
                Ok(false)
            }
        }

        let log = Arc::new(Mutex::new(Vec::<String>::new()));
        let excluded_cb_log = Arc::new(Mutex::new(Vec::<String>::new()));
        let excluded_cb_log_clone = Arc::clone(&excluded_cb_log);

        let mut disk = ArchiveReadDisk::new();
        disk.set_uname_lookup(|_| Some("custom_user".to_owned()))
            .unwrap();
        disk.set_matching(
            Some(Box::new(TestMatcher {
                excluded_names: Arc::clone(&log),
            })),
            Some(Box::new(move |d, entry| {
                excluded_cb_log_clone
                    .lock()
                    .unwrap()
                    .push(entry.pathname().unwrap_or("").to_owned());
                if d.can_descend() {
                    let _ = d.descend();
                }
            })),
        )
        .unwrap();

        let collected = collect_tree(&mut disk, dir.path());

        assert!(!collected.contains_key("skip_path.txt"));
        assert!(!collected.contains_key("sub"));
        assert!(!collected.contains_key("sub/skip_owner.txt"));
        // Even though `sub` was excluded by time, `excluded_cb` called `descend()`,
        // so `sub/keep.txt` was visited!
        assert_eq!(collected["sub/keep.txt"].2, b"kept");
        assert_eq!(log.lock().unwrap().as_slice(), &["owner_checked"]);
        assert_eq!(excluded_cb_log.lock().unwrap().len(), 3);
    }

    #[test]
    fn metadata_filter_can_veto_modify_and_descend() {
        let dir = TempDir::new("meta_filter");
        fs::create_dir(dir.join("child")).unwrap();
        fs::write(dir.join("child/kept.txt"), b"ok").unwrap();
        fs::write(dir.join("child/vetoed.txt"), b"nope").unwrap();

        let mut disk = ArchiveReadDisk::new();
        disk.set_metadata_filter_callback(|d, entry| {
            let p = entry.pathname().unwrap_or("");
            if p.ends_with("vetoed.txt") {
                return false;
            }
            if d.can_descend() {
                let _ = d.descend();
            }
            entry.set_uname("filtered_owner");
            true
        })
        .unwrap();

        disk.open(dir.path()).unwrap();
        let mut names = BTreeSet::new();
        while let Some((entry, status)) = disk.next_header().unwrap() {
            assert_eq!(status, ArchiveStatus::Ok);
            // Note: lookup is trivial so entry_from_file leaves our modified uname intact.
            assert_eq!(entry.uname(), Some("filtered_owner"));
            names.insert(entry.pathname().unwrap().to_owned());
        }
        disk.close().unwrap();

        assert!(names.iter().any(|p| p.ends_with("child/kept.txt")));
        assert!(!names.iter().any(|p| p.ends_with("child/vetoed.txt")));
    }

    #[test]
    fn sparse_streaming_read_data_block_and_read_data_zero_expansion() {
        let dir = TempDir::new("sparse_stream");

        // 1. Multi-segment sparse file: hole [0..1MiB), 4KiB of 0xAA at 1MiB,
        //    hole, 4KiB of 0xBB at 3MiB, trailing hole to 4MiB.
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

        // Read via read_data_block and reconstruct the logical image.
        let mut disk = ArchiveReadDisk::new();
        disk.open(&sparse_path).unwrap();
        let (entry, status) = disk.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(entry.size(), 4 * 1024 * 1024);

        let mut reconstructed = vec![0u8; 4 * 1024 * 1024];
        let mut blocks = 0usize;
        while let Some((chunk, offset)) = disk.read_data_block().unwrap() {
            let off = usize::try_from(offset).unwrap();
            reconstructed[off..off + chunk.len()].copy_from_slice(chunk);
            blocks += 1;
        }
        assert!(blocks >= 1);
        assert!(reconstructed[..1024 * 1024].iter().all(|&b| b == 0));
        assert!(reconstructed[1024 * 1024..1024 * 1024 + 4096]
            .iter()
            .all(|&b| b == 0xAA));
        assert!(reconstructed[1024 * 1024 + 4096..3 * 1024 * 1024]
            .iter()
            .all(|&b| b == 0));
        assert!(reconstructed[3 * 1024 * 1024..3 * 1024 * 1024 + 4096]
            .iter()
            .all(|&b| b == 0xBB));
        assert!(reconstructed[3 * 1024 * 1024 + 4096..]
            .iter()
            .all(|&b| b == 0));
        disk.close().unwrap();

        // Read via read_data (small odd-sized buffer) and verify exact byte match.
        disk.open(&sparse_path).unwrap();
        let _ = disk.next_header().unwrap().unwrap();
        let mut streamed = Vec::with_capacity(4 * 1024 * 1024);
        let mut small_buf = [0u8; 7919];
        loop {
            let n = disk.read_data(&mut small_buf).unwrap();
            if n == 0 {
                break;
            }
            streamed.extend_from_slice(&small_buf[..n]);
        }
        assert_eq!(streamed.len(), reconstructed.len());
        assert_eq!(streamed, reconstructed);
        disk.close().unwrap();

        // 2. Fully sparse (all-hole) 1 MiB file.
        let all_hole_path = dir.join("all_hole.bin");
        {
            let f = File::create(&all_hole_path).unwrap();
            f.set_len(1024 * 1024).unwrap();
            f.sync_all().unwrap();
        }
        disk.open(&all_hole_path).unwrap();
        let (hole_entry, _) = disk.next_header().unwrap().unwrap();
        assert_eq!(hole_entry.size(), 1024 * 1024);
        let mut hole_bytes = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            let n = disk.read_data(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            hole_bytes.extend_from_slice(&buf[..n]);
        }
        assert_eq!(hole_bytes.len(), 1024 * 1024);
        assert!(hole_bytes.iter().all(|&b| b == 0));
        disk.close().unwrap();
    }

    #[test]
    fn read_data_skip_and_atime_restoration() {
        let dir = TempDir::new("atime_skip");
        let f1 = dir.join("a_read.txt");
        let f2 = dir.join("b_skip.txt");
        fs::write(&f1, b"read me completely").unwrap();
        fs::write(&f2, b"skip my payload").unwrap();

        // Set a distinct historical atime/mtime on f1.
        let target_ts = Timestamps {
            last_access: Timespec {
                tv_sec: 1_600_000_000,
                tv_nsec: 123_456_000 as Nsecs,
            },
            last_modification: Timespec {
                tv_sec: 1_600_000_100,
                tv_nsec: 654_321_000 as Nsecs,
            },
        };
        rustix::fs::utimensat(rustix::fs::CWD, &f1, &target_ts, AtFlags::empty()).unwrap();
        let before = rustix::fs::lstat(&f1).unwrap();

        let mut disk = ArchiveReadDisk::new();
        disk.set_atime_restored().unwrap();
        disk.open(dir.path()).unwrap();

        let mut saw_f1 = false;
        let mut saw_f2 = false;
        while let Some((entry, _)) = disk.next_header().unwrap() {
            let p = entry.pathname().unwrap();
            if p.ends_with("a_read.txt") {
                saw_f1 = true;
                let mut buf = [0u8; 64];
                let n = disk.read_data(&mut buf).unwrap();
                assert_eq!(&buf[..n], b"read me completely");
                assert_eq!(disk.read_data(&mut buf).unwrap(), 0);
            } else if p.ends_with("b_skip.txt") {
                saw_f2 = true;
                disk.read_data_skip().unwrap();
                // Subsequent read_data returns EOF immediately.
                let mut buf = [0u8; 16];
                assert_eq!(disk.read_data(&mut buf).unwrap(), 0);
            }
            if disk.can_descend() {
                disk.descend().unwrap();
            }
        }
        disk.close().unwrap();

        assert!(saw_f1 && saw_f2);
        let after = rustix::fs::lstat(&f1).unwrap();
        assert_eq!(after.st_atime, before.st_atime);
        assert_eq!(after.st_mtime, before.st_mtime);
    }

    #[test]
    fn unreadable_subdirectory_fails_recoverably_and_continues_siblings() {
        // Skip permission-denial assertion when running as root (uid 0 ignores mode 000).
        if crate::disk::lookup::effective_uid() == 0 {
            return;
        }

        let dir = TempDir::new("unreadable");
        let good = dir.join("good_sub");
        let bad = dir.join("bad_sub");
        fs::create_dir(&good).unwrap();
        fs::create_dir(&bad).unwrap();
        fs::write(good.join("ok.txt"), b"reachable").unwrap();
        fs::write(bad.join("secret.txt"), b"hidden").unwrap();
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o000)).unwrap();

        let mut disk = ArchiveReadDisk::new();
        disk.open(dir.path()).unwrap();

        let mut seen_files = BTreeSet::new();
        let mut dir_errors = Vec::new();

        loop {
            let mut entry = ArchiveEntry::new();
            match disk.next_header_into(&mut entry) {
                Ok(ArchiveStatus::Eof) => break,
                Ok(_) => {
                    seen_files.insert(entry.pathname().unwrap().to_owned());
                    if disk.can_descend() {
                        disk.descend().unwrap();
                    }
                }
                Err(err) if err.status() == ArchiveStatus::Failed => {
                    dir_errors.push(err.message().to_owned());
                    // Must remain non-fatal and recover on next call.
                    assert_ne!(disk.state(), ArchiveState::FATAL);
                }
                Err(err) => panic!("unexpected fatal error: {err}"),
            }
        }
        disk.close().unwrap();

        assert_eq!(dir_errors.len(), 1);
        assert!(dir_errors[0].contains("Couldn't visit directory"));
        assert!(dir_errors[0].contains("bad_sub"));
        assert!(seen_files.iter().any(|p| p.ends_with("good_sub/ok.txt")));
        assert!(!seen_files.iter().any(|p| p.ends_with("secret.txt")));
    }

    #[test]
    fn nonexistent_path_state_machine_and_depth_bounds() {
        let dir = TempDir::new("bounds");
        fs::create_dir_all(dir.join("l1/l2/l3")).unwrap();
        fs::write(dir.join("l1/l2/l3/deep.txt"), b"deep").unwrap();

        // 1. Nonexistent initial path returns Failed with "Cannot stat", then EOF.
        let mut disk = ArchiveReadDisk::new();
        let missing = dir.join("no_such_entry");
        disk.open(&missing).unwrap();
        let err = disk.next_header().unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert!(err.message().contains("Cannot stat"));
        assert!(disk.next_header().unwrap().is_none());
        disk.close().unwrap();

        // 2. Depth bound prevents descending past `max_depth`.
        disk.set_max_depth(2);
        disk.open(dir.path()).unwrap();
        let mut hit_depth_limit = false;
        while let Some((_entry, _)) = disk.next_header().unwrap() {
            if disk.can_descend() {
                if let Err(err) = disk.descend() {
                    assert_eq!(err.status(), ArchiveStatus::Failed);
                    assert!(err.message().contains("depth exceeds maximum"));
                    hit_depth_limit = true;
                }
            }
        }
        assert!(hit_depth_limit);
        disk.close().unwrap();

        // 3. Invalid state transitions return Fatal without panicking.
        let mut fresh = ArchiveReadDisk::new();
        let err = fresh.next_header().unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Fatal);
        assert_eq!(fresh.state(), ArchiveState::FATAL);
    }

    #[test]
    fn path_append_normalization_and_trailing_slashes() {
        let dir = TempDir::new("slashes");
        fs::write(dir.join("item.txt"), b"x").unwrap();

        // Opening with trailing slashes strips them cleanly without double slashes.
        let with_slashes = format!("{}///", dir.path().display());
        let mut disk = ArchiveReadDisk::new();
        disk.open(&with_slashes).unwrap();
        let (root_entry, _) = disk.next_header().unwrap().unwrap();
        assert_eq!(root_entry.pathname().unwrap(), dir.path().to_string_lossy());
        disk.descend().unwrap();
        let (child_entry, _) = disk.next_header().unwrap().unwrap();
        assert_eq!(
            child_entry.pathname().unwrap(),
            format!("{}/item.txt", dir.path().display())
        );
        disk.close().unwrap();

        // Verify Tree::append handles "/" without producing "//foo".
        let mut tree =
            Tree::open(b"/", SymlinkMode::Physical, false, DEFAULT_MAX_PATH_LEN).unwrap();
        tree.append(b"/").unwrap();
        assert_eq!(tree.current_path(), b"/");
        tree.dirname_length = tree.current_path().len();
        tree.append(b"etc").unwrap();
        assert_eq!(tree.current_path(), b"/etc");
        assert_eq!(tree.current_access_path(), b"etc");
        tree.close();
    }

    #[test]
    fn standalone_entry_from_file_and_standard_lookup() {
        let dir = TempDir::new("standalone");
        let file = dir.join("sample.txt");
        fs::write(&file, b"standalone").unwrap();

        let mut disk = ArchiveReadDisk::new();
        disk.set_standard_lookup().unwrap();

        let mut entry = ArchiveEntry::new();
        entry.set_pathname_os(file.as_os_str());
        let outcome = disk.entry_from_file(&mut entry, None, None).unwrap();
        assert!(outcome.is_ok());
        assert_eq!(entry.file_type(), FileType::Regular);
        assert_eq!(entry.size(), 10);
        assert_eq!(entry.uid(), crate::disk::lookup::effective_uid());
        assert_eq!(disk.uname(entry.uid()).as_deref(), entry.uname());
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn honor_nodump_skips_nodump_flagged_entries() {
        use crate::entry::fflags::UF_NODUMP;

        let dir = TempDir::new("nodump");
        let f = dir.join("flag.txt");
        fs::write(&f, b"data").unwrap();

        // Verify helper behavior on a synthetic Stat carrying UF_NODUMP.
        let mut st = rustix::fs::lstat(&f).unwrap();
        let mut tree = Tree::open(
            dir.path().as_os_str().as_bytes(),
            SymlinkMode::Physical,
            false,
            DEFAULT_MAX_PATH_LEN,
        )
        .unwrap();

        st.st_flags = 0;
        assert!(!check_nodump(&mut tree, &st, false));
        st.st_flags = UF_NODUMP as u32;
        assert!(check_nodump(&mut tree, &st, false));
        tree.close();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_copyfile_flag_filters_appledouble_basenames() {
        let dir = TempDir::new("mac_copyfile");
        fs::write(dir.join("normal.txt"), b"ok").unwrap();
        fs::write(dir.join("._normal.txt"), b"appledouble").unwrap();

        // Default flags include MAC_COPYFILE -> skips "._*".
        let mut disk = ArchiveReadDisk::new();
        let default_entries = collect_tree(&mut disk, dir.path());
        assert!(default_entries.contains_key("normal.txt"));
        assert!(!default_entries.contains_key("._normal.txt"));

        // Clearing MAC_COPYFILE includes "._*".
        disk.set_behavior(ReadDiskFlags::empty()).unwrap();
        let all_entries = collect_tree(&mut disk, dir.path());
        assert!(all_entries.contains_key("normal.txt"));
        assert!(all_entries.contains_key("._normal.txt"));
    }

    #[test]
    fn dot_initial_path_does_not_mutate_cwd() {
        let cwd_before = std::env::current_dir().unwrap();
        let mut disk = ArchiveReadDisk::new();
        disk.open(".").unwrap();
        let (entry, status) = disk.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(entry.pathname(), Some("."));
        assert_eq!(entry.file_type(), FileType::Directory);
        assert!(disk.can_descend());
        disk.close().unwrap();
        assert_eq!(std::env::current_dir().unwrap(), cwd_before);
    }
}
