//! Core [`ArchiveEntry`] metadata representation matching `archive_entry.h`,
//! `archive_entry_private.h`, `archive_entry_locale.h`, and `archive_entry.c`.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs::Metadata;
use std::path::PathBuf;

use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use crate::core::pack_dev::{native_major, native_makedev, native_minor};
use crate::core::string::{ArchiveMString, StringConv};

use crate::entry::acl::{AclEntry, ArchiveAcl};
use crate::entry::fflags::{fflags_to_str, str_to_fflags, wcs_to_fflags};
use crate::entry::sparse::{SparseEntry, SparseList};
use crate::entry::stat::{normalize_stat_time, EntryStat};
use crate::entry::strmode::{format_strmode, format_strmode_bytes, STRMODE_LEN};
use crate::entry::xattr::{XattrEntry, XattrList};

// ---------------------------------------------------------------------------
// File-type and permission mode constants (`archive_entry.h`)
// ---------------------------------------------------------------------------

/// File-type bitmask (`AE_IFMT`).
pub const AE_IFMT: u32 = 0o170000;
/// Regular file (`AE_IFREG`).
pub const AE_IFREG: u32 = 0o100000;
/// Symbolic link (`AE_IFLNK`).
pub const AE_IFLNK: u32 = 0o120000;
/// Socket (`AE_IFSOCK`).
pub const AE_IFSOCK: u32 = 0o140000;
/// Character device (`AE_IFCHR`).
pub const AE_IFCHR: u32 = 0o020000;
/// Block device (`AE_IFBLK`).
pub const AE_IFBLK: u32 = 0o060000;
/// Directory (`AE_IFDIR`).
pub const AE_IFDIR: u32 = 0o040000;
/// FIFO / named pipe (`AE_IFIFO`).
pub const AE_IFIFO: u32 = 0o010000;

/// Set-user-ID mode bit (`S_ISUID`).
pub const AE_ISUID: u32 = 0o004000;
/// Set-group-ID mode bit (`S_ISGID`).
pub const AE_ISGID: u32 = 0o002000;
/// Sticky / restricted deletion mode bit (`S_ISVTX`).
pub const AE_ISVTX: u32 = 0o001000;

// ---------------------------------------------------------------------------
// Symlink type constants (`archive_entry.h`)
// ---------------------------------------------------------------------------

/// Symlink target type not specified (`AE_SYMLINK_TYPE_UNDEFINED`).
pub const AE_SYMLINK_TYPE_UNDEFINED: i32 = 0;
/// Symlink targets a file (`AE_SYMLINK_TYPE_FILE`).
pub const AE_SYMLINK_TYPE_FILE: i32 = 1;
/// Symlink targets a directory (`AE_SYMLINK_TYPE_DIRECTORY`).
pub const AE_SYMLINK_TYPE_DIRECTORY: i32 = 2;

// ---------------------------------------------------------------------------
// Encryption flag constants (`archive_entry_private.h`)
// ---------------------------------------------------------------------------

/// Entry is not encrypted (`AE_ENCRYPTION_NONE`).
pub const AE_ENCRYPTION_NONE: u8 = 0;
/// Entry data stream is encrypted (`AE_ENCRYPTION_DATA`).
pub const AE_ENCRYPTION_DATA: u8 = 1;
/// Entry metadata/header is encrypted (`AE_ENCRYPTION_METADATA`).
pub const AE_ENCRYPTION_METADATA: u8 = 2;

// ---------------------------------------------------------------------------
// Digest type constants (`archive_entry.h`)
// ---------------------------------------------------------------------------

/// MD5 digest (16 bytes, `ARCHIVE_ENTRY_DIGEST_MD5`).
pub const ARCHIVE_ENTRY_DIGEST_MD5: i32 = 0x0000_0001;
/// RIPEMD-160 digest (20 bytes, `ARCHIVE_ENTRY_DIGEST_RMD160`).
pub const ARCHIVE_ENTRY_DIGEST_RMD160: i32 = 0x0000_0002;
/// SHA-1 digest (20 bytes, `ARCHIVE_ENTRY_DIGEST_SHA1`).
pub const ARCHIVE_ENTRY_DIGEST_SHA1: i32 = 0x0000_0003;
/// SHA-256 digest (32 bytes, `ARCHIVE_ENTRY_DIGEST_SHA256`).
pub const ARCHIVE_ENTRY_DIGEST_SHA256: i32 = 0x0000_0004;
/// SHA-384 digest (48 bytes, `ARCHIVE_ENTRY_DIGEST_SHA384`).
pub const ARCHIVE_ENTRY_DIGEST_SHA384: i32 = 0x0000_0005;
/// SHA-512 digest (64 bytes, `ARCHIVE_ENTRY_DIGEST_SHA512`).
pub const ARCHIVE_ENTRY_DIGEST_SHA512: i32 = 0x0000_0006;

// ---------------------------------------------------------------------------
// Field-presence bitmask constants (`archive_entry_private.h`)
// ---------------------------------------------------------------------------

/// Hardlink target is set (`AE_SET_HARDLINK`).
pub const AE_SET_HARDLINK: u32 = 1 << 0;
/// Symlink target is set (`AE_SET_SYMLINK`).
pub const AE_SET_SYMLINK: u32 = 1 << 1;
/// Access time is set (`AE_SET_ATIME`).
pub const AE_SET_ATIME: u32 = 1 << 2;
/// Status-change time is set (`AE_SET_CTIME`).
pub const AE_SET_CTIME: u32 = 1 << 3;
/// Modification time is set (`AE_SET_MTIME`).
pub const AE_SET_MTIME: u32 = 1 << 4;
/// Birth/creation time is set (`AE_SET_BIRTHTIME`).
pub const AE_SET_BIRTHTIME: u32 = 1 << 5;
/// Logical file size is set (`AE_SET_SIZE`).
pub const AE_SET_SIZE: u32 = 1 << 6;
/// Inode number is set (`AE_SET_INO`).
pub const AE_SET_INO: u32 = 1 << 7;
/// Device ID is set (`AE_SET_DEV`).
pub const AE_SET_DEV: u32 = 1 << 8;
/// Permission bits are set (`AE_SET_PERM`).
pub const AE_SET_PERM: u32 = 1 << 9;
/// File type bits are set (`AE_SET_FILETYPE`).
pub const AE_SET_FILETYPE: u32 = 1 << 10;
/// Owner user ID is set (`AE_SET_UID`).
pub const AE_SET_UID: u32 = 1 << 11;
/// Owner group ID is set (`AE_SET_GID`).
pub const AE_SET_GID: u32 = 1 << 12;
/// Special-file device ID is set (`AE_SET_RDEV`).
pub const AE_SET_RDEV: u32 = 1 << 13;

// Digest presence bitmask (`AE_MSET_DIGEST_*`)
const AE_MSET_DIGEST_MD5: u32 = 1 << 0;
const AE_MSET_DIGEST_RMD160: u32 = 1 << 1;
const AE_MSET_DIGEST_SHA1: u32 = 1 << 2;
const AE_MSET_DIGEST_SHA256: u32 = 1 << 3;
const AE_MSET_DIGEST_SHA384: u32 = 1 << 4;
const AE_MSET_DIGEST_SHA512: u32 = 1 << 5;

/// Typed representation of POSIX / libarchive file types (`AE_IF*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FileType {
    /// Regular file (`AE_IFREG`).
    Regular,
    /// Directory (`AE_IFDIR`).
    Directory,
    /// Symbolic link (`AE_IFLNK`).
    Symlink,
    /// Character device (`AE_IFCHR`).
    CharDevice,
    /// Block device (`AE_IFBLK`).
    BlockDevice,
    /// FIFO / named pipe (`AE_IFIFO`).
    Fifo,
    /// Unix domain socket (`AE_IFSOCK`).
    Socket,
    /// Unset (`0`) or unrecognized file-type bits.
    Other(u32),
}

impl FileType {
    /// Decode the file type from a mode or filetype bitfield (`mode & AE_IFMT`).
    #[inline]
    pub const fn from_mode(mode: u32) -> Self {
        match mode & AE_IFMT {
            AE_IFREG => Self::Regular,
            AE_IFDIR => Self::Directory,
            AE_IFLNK => Self::Symlink,
            AE_IFCHR => Self::CharDevice,
            AE_IFBLK => Self::BlockDevice,
            AE_IFIFO => Self::Fifo,
            AE_IFSOCK => Self::Socket,
            other => Self::Other(other),
        }
    }

    /// Encode this file type back into its `AE_IF*` mode bits.
    #[inline]
    pub const fn to_mode(self) -> u32 {
        match self {
            Self::Regular => AE_IFREG,
            Self::Directory => AE_IFDIR,
            Self::Symlink => AE_IFLNK,
            Self::CharDevice => AE_IFCHR,
            Self::BlockDevice => AE_IFBLK,
            Self::Fifo => AE_IFIFO,
            Self::Socket => AE_IFSOCK,
            Self::Other(bits) => bits & AE_IFMT,
        }
    }

    /// Canonical string identifier matching `libarchive-probe` JSON output.
    #[inline]
    pub const fn as_probe_str(self) -> &'static str {
        match self {
            Self::Regular => "file",
            Self::Directory => "dir",
            Self::Symlink => "symlink",
            Self::CharDevice => "char",
            Self::BlockDevice => "block",
            Self::Fifo => "fifo",
            Self::Socket => "socket",
            Self::Other(_) => "other",
        }
    }
}

/// Symbolic link target classification (`AE_SYMLINK_TYPE_*`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SymlinkType {
    /// Target type unspecified (`AE_SYMLINK_TYPE_UNDEFINED`).
    #[default]
    Undefined,
    /// Target is a file (`AE_SYMLINK_TYPE_FILE`).
    File,
    /// Target is a directory (`AE_SYMLINK_TYPE_DIRECTORY`).
    Directory,
}

impl SymlinkType {
    /// Convert from raw `AE_SYMLINK_TYPE_*` integer code.
    #[inline]
    pub const fn from_raw(code: i32) -> Self {
        match code {
            AE_SYMLINK_TYPE_FILE => Self::File,
            AE_SYMLINK_TYPE_DIRECTORY => Self::Directory,
            _ => Self::Undefined,
        }
    }

    /// Convert to raw `AE_SYMLINK_TYPE_*` integer code.
    #[inline]
    pub const fn as_raw(self) -> i32 {
        match self {
            Self::Undefined => AE_SYMLINK_TYPE_UNDEFINED,
            Self::File => AE_SYMLINK_TYPE_FILE,
            Self::Directory => AE_SYMLINK_TYPE_DIRECTORY,
        }
    }
}

/// Cryptographic digest types stored in an [`ArchiveEntry`] (`ARCHIVE_ENTRY_DIGEST_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DigestType {
    /// MD5 (16 bytes).
    Md5,
    /// RIPEMD-160 (20 bytes).
    Rmd160,
    /// SHA-1 (20 bytes).
    Sha1,
    /// SHA-256 (32 bytes).
    Sha256,
    /// SHA-384 (48 bytes).
    Sha384,
    /// SHA-512 (64 bytes).
    Sha512,
}

impl DigestType {
    /// Parse from a raw `ARCHIVE_ENTRY_DIGEST_*` constant.
    #[inline]
    pub const fn from_raw(code: i32) -> Option<Self> {
        match code {
            ARCHIVE_ENTRY_DIGEST_MD5 => Some(Self::Md5),
            ARCHIVE_ENTRY_DIGEST_RMD160 => Some(Self::Rmd160),
            ARCHIVE_ENTRY_DIGEST_SHA1 => Some(Self::Sha1),
            ARCHIVE_ENTRY_DIGEST_SHA256 => Some(Self::Sha256),
            ARCHIVE_ENTRY_DIGEST_SHA384 => Some(Self::Sha384),
            ARCHIVE_ENTRY_DIGEST_SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Return the raw `ARCHIVE_ENTRY_DIGEST_*` constant.
    #[inline]
    pub const fn as_raw(self) -> i32 {
        match self {
            Self::Md5 => ARCHIVE_ENTRY_DIGEST_MD5,
            Self::Rmd160 => ARCHIVE_ENTRY_DIGEST_RMD160,
            Self::Sha1 => ARCHIVE_ENTRY_DIGEST_SHA1,
            Self::Sha256 => ARCHIVE_ENTRY_DIGEST_SHA256,
            Self::Sha384 => ARCHIVE_ENTRY_DIGEST_SHA384,
            Self::Sha512 => ARCHIVE_ENTRY_DIGEST_SHA512,
        }
    }

    /// Expected digest byte length.
    #[inline]
    pub const fn len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Rmd160 | Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Always returns `false` (all digest variants have non-zero length).
    #[inline]
    pub const fn is_empty(self) -> bool {
        false
    }

    #[inline]
    const fn mset_bit(self) -> u32 {
        match self {
            Self::Md5 => AE_MSET_DIGEST_MD5,
            Self::Rmd160 => AE_MSET_DIGEST_RMD160,
            Self::Sha1 => AE_MSET_DIGEST_SHA1,
            Self::Sha256 => AE_MSET_DIGEST_SHA256,
            Self::Sha384 => AE_MSET_DIGEST_SHA384,
            Self::Sha512 => AE_MSET_DIGEST_SHA512,
        }
    }
}

/// Internal portable stat storage matching `struct aest` in `archive_entry_private.h`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct AeStat {
    atime: i64,
    atime_nsec: u32,
    ctime: i64,
    ctime_nsec: u32,
    mtime: i64,
    mtime_nsec: u32,
    birthtime: i64,
    birthtime_nsec: u32,
    gid: i64,
    ino: i64,
    nlink: u32,
    size: u64,
    uid: i64,
    dev_is_broken_down: bool,
    dev: u64,
    devmajor: u32,
    devminor: u32,
    rdev_is_broken_down: bool,
    rdev: u64,
    rdevmajor: u32,
    rdevminor: u32,
}

/// Internal digest storage matching `struct ae_digest` in `archive_entry_private.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AeDigest {
    md5: [u8; 16],
    rmd160: [u8; 20],
    sha1: [u8; 20],
    sha256: [u8; 32],
    sha384: [u8; 48],
    sha512: [u8; 64],
}

impl Default for AeDigest {
    fn default() -> Self {
        Self {
            md5: [0u8; 16],
            rmd160: [0u8; 20],
            sha1: [0u8; 20],
            sha256: [0u8; 32],
            sha384: [0u8; 48],
            sha512: [0u8; 64],
        }
    }
}

/// Complete archive entry metadata object matching `struct archive_entry`.
///
/// Preserves raw byte strings (including arbitrary non-UTF-8 UNIX paths), nanosecond
/// timestamps, lazy device major/minor breakdown, BSD/Linux file flags, cryptographic
/// digests, AppleDouble metadata, ACLs, extended attributes, and sparse segment maps.
#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    ae_stat: AeStat,
    ae_set: u32,

    ae_fflags_text: ArchiveMString,
    ae_fflags_set: u64,
    ae_fflags_clear: u64,

    ae_gname: ArchiveMString,
    ae_linkname: ArchiveMString,
    ae_pathname: ArchiveMString,
    ae_uname: ArchiveMString,
    ae_sourcepath: ArchiveMString,

    encryption: u8,
    mac_metadata: Option<Vec<u8>>,

    mset_digest: u32,
    digest: AeDigest,

    acl: ArchiveAcl,
    xattr: XattrList,
    sparse: SparseList,

    symlink_type: i32,

    // Ephemeral caches (excluded from PartialEq)
    cached_stat: EntryStat,
    stat_valid: bool,
    strmode_buf: [u8; STRMODE_LEN],
}

impl Default for ArchiveEntry {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for ArchiveEntry {
    fn eq(&self, other: &Self) -> bool {
        self.ae_stat == other.ae_stat
            && self.ae_set == other.ae_set
            && self.ae_fflags_text == other.ae_fflags_text
            && self.ae_fflags_set == other.ae_fflags_set
            && self.ae_fflags_clear == other.ae_fflags_clear
            && self.ae_gname == other.ae_gname
            && self.ae_linkname == other.ae_linkname
            && self.ae_pathname == other.ae_pathname
            && self.ae_uname == other.ae_uname
            && self.ae_sourcepath == other.ae_sourcepath
            && self.encryption == other.encryption
            && self.mac_metadata == other.mac_metadata
            && self.mset_digest == other.mset_digest
            && self.digest == other.digest
            && self.acl == other.acl
            && self.xattr == other.xattr
            && self.sparse == other.sparse
            && self.symlink_type == other.symlink_type
    }
}

impl Eq for ArchiveEntry {}

impl ArchiveEntry {
    /// Allocate a fresh, empty [`ArchiveEntry`] (`archive_entry_new`).
    pub fn new() -> Self {
        Self {
            ae_stat: AeStat::default(),
            ae_set: 0,
            ae_fflags_text: ArchiveMString::new(),
            ae_fflags_set: 0,
            ae_fflags_clear: 0,
            ae_gname: ArchiveMString::new(),
            ae_linkname: ArchiveMString::new(),
            ae_pathname: ArchiveMString::new(),
            ae_uname: ArchiveMString::new(),
            ae_sourcepath: ArchiveMString::new(),
            encryption: AE_ENCRYPTION_NONE,
            mac_metadata: None,
            mset_digest: 0,
            digest: AeDigest::default(),
            acl: ArchiveAcl::new(),
            xattr: XattrList::new(),
            sparse: SparseList::new(),
            symlink_type: AE_SYMLINK_TYPE_UNDEFINED,
            cached_stat: EntryStat::default(),
            stat_valid: false,
            strmode_buf: [b' '; STRMODE_LEN],
        }
    }

    /// Reset all fields of this entry to their initial unset state (`archive_entry_clear`).
    pub fn clear(&mut self) {
        *self = Self::new();
    }

    /// Deep-copy this entry (`archive_entry_clone`).
    #[inline]
    pub fn clone_entry(&self) -> Self {
        self.clone()
    }

    // -----------------------------------------------------------------------
    // Timestamps (atime, birthtime, ctime, mtime)
    // -----------------------------------------------------------------------

    /// Return access time seconds (`archive_entry_atime`).
    #[inline]
    pub const fn atime(&self) -> i64 {
        self.ae_stat.atime
    }

    /// Return access time nanoseconds (`archive_entry_atime_nsec`).
    #[inline]
    pub const fn atime_nsec(&self) -> u32 {
        self.ae_stat.atime_nsec
    }

    /// Return `true` if access time has been set (`archive_entry_atime_is_set`).
    #[inline]
    pub const fn atime_is_set(&self) -> bool {
        (self.ae_set & AE_SET_ATIME) != 0
    }

    /// Set access time with nanosecond normalization (`archive_entry_set_atime`).
    pub fn set_atime(&mut self, secs: i64, nsecs: i64) {
        let (t, ns) = normalize_stat_time(secs, nsecs);
        self.stat_valid = false;
        self.ae_set |= AE_SET_ATIME;
        self.ae_stat.atime = t;
        self.ae_stat.atime_nsec = ns;
    }

    /// Clear access time (`archive_entry_unset_atime`).
    pub fn unset_atime(&mut self) {
        self.set_atime(0, 0);
        self.ae_set &= !AE_SET_ATIME;
    }

    /// Return birth/creation time seconds (`archive_entry_birthtime`).
    #[inline]
    pub const fn birthtime(&self) -> i64 {
        self.ae_stat.birthtime
    }

    /// Return birth/creation time nanoseconds (`archive_entry_birthtime_nsec`).
    #[inline]
    pub const fn birthtime_nsec(&self) -> u32 {
        self.ae_stat.birthtime_nsec
    }

    /// Return `true` if birthtime has been set (`archive_entry_birthtime_is_set`).
    #[inline]
    pub const fn birthtime_is_set(&self) -> bool {
        (self.ae_set & AE_SET_BIRTHTIME) != 0
    }

    /// Set birthtime with nanosecond normalization (`archive_entry_set_birthtime`).
    pub fn set_birthtime(&mut self, secs: i64, nsecs: i64) {
        let (t, ns) = normalize_stat_time(secs, nsecs);
        self.stat_valid = false;
        self.ae_set |= AE_SET_BIRTHTIME;
        self.ae_stat.birthtime = t;
        self.ae_stat.birthtime_nsec = ns;
    }

    /// Clear birthtime (`archive_entry_unset_birthtime`).
    pub fn unset_birthtime(&mut self) {
        self.set_birthtime(0, 0);
        self.ae_set &= !AE_SET_BIRTHTIME;
    }

    /// Return status-change time seconds (`archive_entry_ctime`).
    #[inline]
    pub const fn ctime(&self) -> i64 {
        self.ae_stat.ctime
    }

    /// Return status-change time nanoseconds (`archive_entry_ctime_nsec`).
    #[inline]
    pub const fn ctime_nsec(&self) -> u32 {
        self.ae_stat.ctime_nsec
    }

    /// Return `true` if ctime has been set (`archive_entry_ctime_is_set`).
    #[inline]
    pub const fn ctime_is_set(&self) -> bool {
        (self.ae_set & AE_SET_CTIME) != 0
    }

    /// Set ctime with nanosecond normalization (`archive_entry_set_ctime`).
    pub fn set_ctime(&mut self, secs: i64, nsecs: i64) {
        let (t, ns) = normalize_stat_time(secs, nsecs);
        self.stat_valid = false;
        self.ae_set |= AE_SET_CTIME;
        self.ae_stat.ctime = t;
        self.ae_stat.ctime_nsec = ns;
    }

    /// Clear ctime (`archive_entry_unset_ctime`).
    pub fn unset_ctime(&mut self) {
        self.set_ctime(0, 0);
        self.ae_set &= !AE_SET_CTIME;
    }

    /// Return modification time seconds (`archive_entry_mtime`).
    #[inline]
    pub const fn mtime(&self) -> i64 {
        self.ae_stat.mtime
    }

    /// Return modification time nanoseconds (`archive_entry_mtime_nsec`).
    #[inline]
    pub const fn mtime_nsec(&self) -> u32 {
        self.ae_stat.mtime_nsec
    }

    /// Return `true` if mtime has been set (`archive_entry_mtime_is_set`).
    #[inline]
    pub const fn mtime_is_set(&self) -> bool {
        (self.ae_set & AE_SET_MTIME) != 0
    }

    /// Set mtime with nanosecond normalization (`archive_entry_set_mtime`).
    pub fn set_mtime(&mut self, secs: i64, nsecs: i64) {
        let (t, ns) = normalize_stat_time(secs, nsecs);
        self.stat_valid = false;
        self.ae_set |= AE_SET_MTIME;
        self.ae_stat.mtime = t;
        self.ae_stat.mtime_nsec = ns;
    }

    /// Clear mtime (`archive_entry_unset_mtime`).
    pub fn unset_mtime(&mut self) {
        self.set_mtime(0, 0);
        self.ae_set &= !AE_SET_MTIME;
    }

    // -----------------------------------------------------------------------
    // Device numbers (dev / rdev with lazy major/minor breakdown)
    // -----------------------------------------------------------------------

    /// Return device ID (`archive_entry_dev`).
    pub fn dev(&self) -> u64 {
        if self.ae_stat.dev_is_broken_down {
            native_makedev(self.ae_stat.devmajor, self.ae_stat.devminor)
        } else {
            self.ae_stat.dev
        }
    }

    /// Return `true` if `dev` has been set (`archive_entry_dev_is_set`).
    #[inline]
    pub const fn dev_is_set(&self) -> bool {
        (self.ae_set & AE_SET_DEV) != 0
    }

    /// Return device major number (`archive_entry_devmajor`).
    pub fn devmajor(&self) -> u32 {
        if self.ae_stat.dev_is_broken_down {
            self.ae_stat.devmajor
        } else {
            native_major(self.ae_stat.dev)
        }
    }

    /// Return device minor number (`archive_entry_devminor`).
    pub fn devminor(&self) -> u32 {
        if self.ae_stat.dev_is_broken_down {
            self.ae_stat.devminor
        } else {
            native_minor(self.ae_stat.dev)
        }
    }

    /// Set combined device ID (`archive_entry_set_dev`).
    pub fn set_dev(&mut self, dev: u64) {
        self.stat_valid = false;
        self.ae_set |= AE_SET_DEV;
        self.ae_stat.dev_is_broken_down = false;
        self.ae_stat.dev = dev;
    }

    /// Set device major number (`archive_entry_set_devmajor`).
    pub fn set_devmajor(&mut self, major: u32) {
        self.stat_valid = false;
        self.ae_set |= AE_SET_DEV;
        self.ae_stat.dev_is_broken_down = true;
        self.ae_stat.devmajor = major;
    }

    /// Set device minor number (`archive_entry_set_devminor`).
    pub fn set_devminor(&mut self, minor: u32) {
        self.stat_valid = false;
        self.ae_set |= AE_SET_DEV;
        self.ae_stat.dev_is_broken_down = true;
        self.ae_stat.devminor = minor;
    }

    /// Return `true` if `rdev` has been set (`archive_entry_rdev_is_set`).
    #[inline]
    pub const fn rdev_is_set(&self) -> bool {
        (self.ae_set & AE_SET_RDEV) != 0
    }

    /// Return special-file device ID, or `0` if unset (`archive_entry_rdev`).
    pub fn rdev(&self) -> u64 {
        if !self.rdev_is_set() {
            return 0;
        }
        if self.ae_stat.rdev_is_broken_down {
            native_makedev(self.ae_stat.rdevmajor, self.ae_stat.rdevminor)
        } else {
            self.ae_stat.rdev
        }
    }

    /// Return special-file device major number, or `0` if unset (`archive_entry_rdevmajor`).
    pub fn rdevmajor(&self) -> u32 {
        if !self.rdev_is_set() {
            return 0;
        }
        if self.ae_stat.rdev_is_broken_down {
            self.ae_stat.rdevmajor
        } else {
            native_major(self.ae_stat.rdev)
        }
    }

    /// Return special-file device minor number, or `0` if unset (`archive_entry_rdevminor`).
    pub fn rdevminor(&self) -> u32 {
        if !self.rdev_is_set() {
            return 0;
        }
        if self.ae_stat.rdev_is_broken_down {
            self.ae_stat.rdevminor
        } else {
            native_minor(self.ae_stat.rdev)
        }
    }

    /// Set combined special-file device ID (`archive_entry_set_rdev`).
    pub fn set_rdev(&mut self, rdev: u64) {
        self.stat_valid = false;
        self.ae_stat.rdev = rdev;
        self.ae_stat.rdev_is_broken_down = false;
        self.ae_stat.rdevmajor = 0;
        self.ae_stat.rdevminor = 0;
        self.ae_set |= AE_SET_RDEV;
    }

    /// Set special-file device major number (`archive_entry_set_rdevmajor`).
    pub fn set_rdevmajor(&mut self, major: u32) {
        self.stat_valid = false;
        self.ae_stat.rdev_is_broken_down = true;
        self.ae_stat.rdev = 0;
        self.ae_stat.rdevmajor = major;
        self.ae_set |= AE_SET_RDEV;
    }

    /// Set special-file device minor number (`archive_entry_set_rdevminor`).
    pub fn set_rdevminor(&mut self, minor: u32) {
        self.stat_valid = false;
        self.ae_stat.rdev_is_broken_down = true;
        self.ae_stat.rdev = 0;
        self.ae_stat.rdevminor = minor;
        self.ae_set |= AE_SET_RDEV;
    }

    // -----------------------------------------------------------------------
    // Mode, filetype, permissions, uid, gid, ino, nlink, size
    // -----------------------------------------------------------------------

    /// Return full mode bits (`filetype | perm`) (`archive_entry_mode`).
    #[inline]
    pub const fn mode(&self) -> u32 {
        self.acl.mode
    }

    /// Set full mode bits (`filetype | perm`) (`archive_entry_set_mode`).
    pub fn set_mode(&mut self, mode: u32) {
        self.stat_valid = false;
        self.acl.mode = mode;
        self.ae_set |= AE_SET_PERM | AE_SET_FILETYPE;
    }

    /// Return raw `AE_IF*` filetype bits (`archive_entry_filetype`).
    #[inline]
    pub const fn filetype(&self) -> u32 {
        self.acl.mode & AE_IFMT
    }

    /// Return typed [`FileType`] (`FileType::from_mode(self.filetype())`).
    #[inline]
    pub const fn file_type(&self) -> FileType {
        FileType::from_mode(self.acl.mode)
    }

    /// Return `true` if filetype has been set (`archive_entry_filetype_is_set`).
    #[inline]
    pub const fn filetype_is_set(&self) -> bool {
        (self.ae_set & AE_SET_FILETYPE) != 0
    }

    /// Set raw `AE_IF*` filetype bits without disturbing permissions (`archive_entry_set_filetype`).
    pub fn set_filetype(&mut self, filetype: u32) {
        self.stat_valid = false;
        self.acl.mode = (self.acl.mode & !AE_IFMT) | (filetype & AE_IFMT);
        self.ae_set |= AE_SET_FILETYPE;
    }

    /// Return permission bits (`~AE_IFMT & mode`) (`archive_entry_perm`).
    #[inline]
    pub const fn perm(&self) -> u32 {
        self.acl.mode & !AE_IFMT
    }

    /// Return `true` if permissions have been set (`archive_entry_perm_is_set`).
    #[inline]
    pub const fn perm_is_set(&self) -> bool {
        (self.ae_set & AE_SET_PERM) != 0
    }

    /// Set permission bits without disturbing filetype (`archive_entry_set_perm`).
    pub fn set_perm(&mut self, perm: u32) {
        self.stat_valid = false;
        self.acl.mode = (self.acl.mode & AE_IFMT) | (perm & !AE_IFMT);
        self.ae_set |= AE_SET_PERM;
    }

    /// Return owner UID (`archive_entry_uid`).
    #[inline]
    pub const fn uid(&self) -> i64 {
        self.ae_stat.uid
    }

    /// Return `true` if UID has been set (`archive_entry_uid_is_set`).
    #[inline]
    pub const fn uid_is_set(&self) -> bool {
        (self.ae_set & AE_SET_UID) != 0
    }

    /// Set owner UID, clamping negative values to `0` (`archive_entry_set_uid`).
    pub fn set_uid(&mut self, uid: i64) {
        self.stat_valid = false;
        self.ae_stat.uid = uid.max(0);
        self.ae_set |= AE_SET_UID;
    }

    /// Return owner GID (`archive_entry_gid`).
    #[inline]
    pub const fn gid(&self) -> i64 {
        self.ae_stat.gid
    }

    /// Return `true` if GID has been set (`archive_entry_gid_is_set`).
    #[inline]
    pub const fn gid_is_set(&self) -> bool {
        (self.ae_set & AE_SET_GID) != 0
    }

    /// Set owner GID, clamping negative values to `0` (`archive_entry_set_gid`).
    pub fn set_gid(&mut self, gid: i64) {
        self.stat_valid = false;
        self.ae_stat.gid = gid.max(0);
        self.ae_set |= AE_SET_GID;
    }

    /// Return inode number (`archive_entry_ino`).
    #[inline]
    pub const fn ino(&self) -> i64 {
        self.ae_stat.ino
    }

    /// Return 64-bit inode number (`archive_entry_ino64`).
    #[inline]
    pub const fn ino64(&self) -> i64 {
        self.ae_stat.ino
    }

    /// Return `true` if inode number has been set (`archive_entry_ino_is_set`).
    #[inline]
    pub const fn ino_is_set(&self) -> bool {
        (self.ae_set & AE_SET_INO) != 0
    }

    /// Set inode number; negative values unset `AE_SET_INO` (`archive_entry_set_ino`).
    pub fn set_ino(&mut self, ino: i64) {
        self.stat_valid = false;
        if ino < 0 {
            self.ae_set &= !AE_SET_INO;
            return;
        }
        self.ae_set |= AE_SET_INO;
        self.ae_stat.ino = ino;
    }

    /// Set 64-bit inode number (`archive_entry_set_ino64`).
    #[inline]
    pub fn set_ino64(&mut self, ino: i64) {
        self.set_ino(ino);
    }

    /// Return hard-link count (`archive_entry_nlink`).
    #[inline]
    pub const fn nlink(&self) -> u32 {
        self.ae_stat.nlink
    }

    /// Set hard-link count (`archive_entry_set_nlink`).
    pub fn set_nlink(&mut self, nlink: u32) {
        self.stat_valid = false;
        self.ae_stat.nlink = nlink;
    }

    /// Return logical file size in bytes (`archive_entry_size`).
    #[inline]
    pub const fn size(&self) -> i64 {
        self.ae_stat.size as i64
    }

    /// Return `true` if file size has been set (`archive_entry_size_is_set`).
    #[inline]
    pub const fn size_is_set(&self) -> bool {
        (self.ae_set & AE_SET_SIZE) != 0
    }

    /// Set logical file size, clamping negative values to `0` (`archive_entry_set_size`).
    pub fn set_size(&mut self, size: i64) {
        self.stat_valid = false;
        self.ae_stat.size = size.max(0) as u64;
        self.ae_set |= AE_SET_SIZE;
    }

    /// Clear file size and reset stored size to `0` (`archive_entry_unset_size`).
    pub fn unset_size(&mut self) {
        self.set_size(0);
        self.ae_set &= !AE_SET_SIZE;
    }

    // -----------------------------------------------------------------------
    // Pathname
    // -----------------------------------------------------------------------

    /// Borrow pathname as UTF-8 `&str` if set and valid UTF-8.
    pub fn pathname(&self) -> Option<&str> {
        mstring_as_utf8(&self.ae_pathname)
    }

    /// Borrow raw pathname bytes (preserving arbitrary non-UTF-8 UNIX paths).
    #[inline]
    pub fn pathname_bytes(&self) -> Option<&[u8]> {
        self.ae_pathname.as_raw_bytes()
    }

    /// Borrow or convert pathname to lossy UTF-8 without mutating.
    #[inline]
    pub fn pathname_lossy(&self) -> Option<Cow<'_, str>> {
        self.ae_pathname.to_utf8_lossy()
    }

    /// Convert pathname to a platform [`OsString`], preserving raw bytes on Unix.
    #[inline]
    pub fn pathname_os(&self) -> Option<OsString> {
        self.ae_pathname.to_os_string()
    }

    /// Convert pathname to a [`PathBuf`], preserving raw bytes on Unix.
    #[inline]
    pub fn pathname_path(&self) -> Option<PathBuf> {
        self.ae_pathname.to_path_buf()
    }

    /// Borrow the underlying [`ArchiveMString`] for pathname.
    #[inline]
    pub const fn pathname_mstring(&self) -> &ArchiveMString {
        &self.ae_pathname
    }

    /// Mutably borrow the underlying [`ArchiveMString`] for pathname.
    #[inline]
    pub fn pathname_mstring_mut(&mut self) -> &mut ArchiveMString {
        &mut self.ae_pathname
    }

    /// Retrieve pathname MBS bytes, lazily converting if needed and falling back to UTF-8
    /// on `EILSEQ` (mirrors `archive_entry_pathname`).
    pub fn pathname_mbs(
        &mut self,
        from_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&[u8]>> {
        if !self.ae_pathname.has_mbs() {
            match self.ae_pathname.get_mbs(from_utf8_sconv) {
                Ok(Some(_)) => {}
                Ok(None) => return Ok(None),
                Err(err) if err.is_warn() => {
                    return self
                        .ae_pathname
                        .get_utf8(None)
                        .map(|opt| opt.map(str::as_bytes));
                }
                Err(err) => return Err(err),
            }
        }
        Ok(self.ae_pathname.as_raw_bytes())
    }

    /// Retrieve pathname as UTF-8, lazily converting if needed (`archive_entry_pathname_utf8`).
    pub fn pathname_utf8(
        &mut self,
        to_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&str>> {
        self.ae_pathname.get_utf8(to_utf8_sconv)
    }

    /// Retrieve pathname as wide characters (`archive_entry_pathname_w`).
    pub fn pathname_w(&mut self) -> ArchiveResult<Option<&[char]>> {
        self.ae_pathname.get_wcs()
    }

    /// Retrieve pathname converted into `sconv`'s target charset (`archive_entry_pathname_l`).
    pub fn pathname_l(
        &mut self,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<(&[u8], bool)>> {
        self.ae_pathname.get_mbs_l(sconv)
    }

    /// Set pathname from a UTF-8 `&str` (`archive_entry_set_pathname`).
    pub fn set_pathname(&mut self, name: &str) {
        self.ae_pathname.copy_utf8(Some(name));
    }

    /// Clear pathname.
    pub fn unset_pathname(&mut self) {
        self.ae_pathname.clean();
    }

    /// Set pathname from raw MBS bytes (preserving non-UTF-8 bytes).
    pub fn set_pathname_bytes(&mut self, name: &[u8]) {
        self.ae_pathname.copy_mbs(Some(name));
    }

    /// Set pathname explicitly as UTF-8 (`archive_entry_set_pathname_utf8`).
    pub fn set_pathname_utf8(&mut self, name: &str) {
        self.ae_pathname.copy_utf8(Some(name));
    }

    /// Set pathname from a platform [`OsStr`], preserving raw bytes on Unix.
    pub fn set_pathname_os(&mut self, path: &OsStr) {
        self.ae_pathname = ArchiveMString::from_os_str(path);
    }

    /// Copy optional raw MBS pathname (`archive_entry_copy_pathname`).
    pub fn copy_pathname(&mut self, name: Option<&[u8]>) {
        self.ae_pathname.copy_mbs(name);
    }

    /// Copy optional UTF-8 pathname.
    pub fn copy_pathname_utf8(&mut self, name: Option<&str>) {
        self.ae_pathname.copy_utf8(name);
    }

    /// Copy optional wide-character pathname (`archive_entry_copy_pathname_w`).
    pub fn copy_pathname_w(&mut self, name: Option<&[char]>) {
        self.ae_pathname.copy_wcs(name);
    }

    /// Proactively update UTF-8, MBS, and WCS pathname (`archive_entry_update_pathname_utf8`).
    pub fn update_pathname_utf8(
        &mut self,
        name: Option<&str>,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        self.ae_pathname.update_utf8(name, sconv)
    }

    /// Convert and copy pathname using `sconv` (`archive_entry_copy_pathname_l`).
    pub fn copy_pathname_l(
        &mut self,
        name: &[u8],
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        self.ae_pathname.copy_mbs_len_l(name, sconv)
    }

    // -----------------------------------------------------------------------
    // Owner username (`uname`)
    // -----------------------------------------------------------------------

    /// Borrow uname as UTF-8 `&str` if set and valid UTF-8.
    pub fn uname(&self) -> Option<&str> {
        mstring_as_utf8(&self.ae_uname)
    }

    /// Borrow raw uname bytes.
    #[inline]
    pub fn uname_bytes(&self) -> Option<&[u8]> {
        self.ae_uname.as_raw_bytes()
    }

    /// Borrow or convert uname to lossy UTF-8 without mutating.
    #[inline]
    pub fn uname_lossy(&self) -> Option<Cow<'_, str>> {
        self.ae_uname.to_utf8_lossy()
    }

    /// Retrieve uname MBS bytes (`archive_entry_uname`).
    pub fn uname_mbs(
        &mut self,
        from_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&[u8]>> {
        self.ae_uname.get_mbs(from_utf8_sconv)
    }

    /// Retrieve uname as UTF-8 (`archive_entry_uname_utf8`).
    pub fn uname_utf8(
        &mut self,
        to_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&str>> {
        self.ae_uname.get_utf8(to_utf8_sconv)
    }

    /// Retrieve uname as wide characters (`archive_entry_uname_w`).
    pub fn uname_w(&mut self) -> ArchiveResult<Option<&[char]>> {
        self.ae_uname.get_wcs()
    }

    /// Retrieve uname converted into `sconv`'s target charset (`archive_entry_uname_l`).
    pub fn uname_l(&mut self, sconv: Option<&StringConv>) -> ArchiveResult<Option<(&[u8], bool)>> {
        self.ae_uname.get_mbs_l(sconv)
    }

    /// Set uname from UTF-8 `&str` (`archive_entry_set_uname`).
    pub fn set_uname(&mut self, name: &str) {
        self.ae_uname.copy_utf8(Some(name));
    }

    /// Clear uname.
    pub fn unset_uname(&mut self) {
        self.ae_uname.clean();
    }

    /// Set uname from raw MBS bytes.
    pub fn set_uname_bytes(&mut self, name: &[u8]) {
        self.ae_uname.copy_mbs(Some(name));
    }

    /// Set uname explicitly as UTF-8 (`archive_entry_set_uname_utf8`).
    pub fn set_uname_utf8(&mut self, name: &str) {
        self.ae_uname.copy_utf8(Some(name));
    }

    /// Copy optional raw MBS uname (`archive_entry_copy_uname`).
    pub fn copy_uname(&mut self, name: Option<&[u8]>) {
        self.ae_uname.copy_mbs(name);
    }

    /// Copy optional UTF-8 uname.
    pub fn copy_uname_utf8(&mut self, name: Option<&str>) {
        self.ae_uname.copy_utf8(name);
    }

    /// Copy optional wide-character uname (`archive_entry_copy_uname_w`).
    pub fn copy_uname_w(&mut self, name: Option<&[char]>) {
        self.ae_uname.copy_wcs(name);
    }

    /// Proactively update UTF-8, MBS, and WCS uname (`archive_entry_update_uname_utf8`).
    pub fn update_uname_utf8(
        &mut self,
        name: Option<&str>,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        self.ae_uname.update_utf8(name, sconv)
    }

    /// Convert and copy uname using `sconv` (`archive_entry_copy_uname_l`).
    pub fn copy_uname_l(&mut self, name: &[u8], sconv: Option<&StringConv>) -> ArchiveResult<bool> {
        self.ae_uname.copy_mbs_len_l(name, sconv)
    }

    // -----------------------------------------------------------------------
    // Owner groupname (`gname`)
    // -----------------------------------------------------------------------

    /// Borrow gname as UTF-8 `&str` if set and valid UTF-8.
    pub fn gname(&self) -> Option<&str> {
        mstring_as_utf8(&self.ae_gname)
    }

    /// Borrow raw gname bytes.
    #[inline]
    pub fn gname_bytes(&self) -> Option<&[u8]> {
        self.ae_gname.as_raw_bytes()
    }

    /// Borrow or convert gname to lossy UTF-8 without mutating.
    #[inline]
    pub fn gname_lossy(&self) -> Option<Cow<'_, str>> {
        self.ae_gname.to_utf8_lossy()
    }

    /// Retrieve gname MBS bytes (`archive_entry_gname`).
    pub fn gname_mbs(
        &mut self,
        from_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&[u8]>> {
        self.ae_gname.get_mbs(from_utf8_sconv)
    }

    /// Retrieve gname as UTF-8 (`archive_entry_gname_utf8`).
    pub fn gname_utf8(
        &mut self,
        to_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&str>> {
        self.ae_gname.get_utf8(to_utf8_sconv)
    }

    /// Retrieve gname as wide characters (`archive_entry_gname_w`).
    pub fn gname_w(&mut self) -> ArchiveResult<Option<&[char]>> {
        self.ae_gname.get_wcs()
    }

    /// Retrieve gname converted into `sconv`'s target charset (`archive_entry_gname_l`).
    pub fn gname_l(&mut self, sconv: Option<&StringConv>) -> ArchiveResult<Option<(&[u8], bool)>> {
        self.ae_gname.get_mbs_l(sconv)
    }

    /// Set gname from UTF-8 `&str` (`archive_entry_set_gname`).
    pub fn set_gname(&mut self, name: &str) {
        self.ae_gname.copy_utf8(Some(name));
    }

    /// Clear gname.
    pub fn unset_gname(&mut self) {
        self.ae_gname.clean();
    }

    /// Set gname from raw MBS bytes.
    pub fn set_gname_bytes(&mut self, name: &[u8]) {
        self.ae_gname.copy_mbs(Some(name));
    }

    /// Set gname explicitly as UTF-8 (`archive_entry_set_gname_utf8`).
    pub fn set_gname_utf8(&mut self, name: &str) {
        self.ae_gname.copy_utf8(Some(name));
    }

    /// Copy optional raw MBS gname (`archive_entry_copy_gname`).
    pub fn copy_gname(&mut self, name: Option<&[u8]>) {
        self.ae_gname.copy_mbs(name);
    }

    /// Copy optional UTF-8 gname.
    pub fn copy_gname_utf8(&mut self, name: Option<&str>) {
        self.ae_gname.copy_utf8(name);
    }

    /// Copy optional wide-character gname (`archive_entry_copy_gname_w`).
    pub fn copy_gname_w(&mut self, name: Option<&[char]>) {
        self.ae_gname.copy_wcs(name);
    }

    /// Proactively update UTF-8, MBS, and WCS gname (`archive_entry_update_gname_utf8`).
    pub fn update_gname_utf8(
        &mut self,
        name: Option<&str>,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        self.ae_gname.update_utf8(name, sconv)
    }

    /// Convert and copy gname using `sconv` (`archive_entry_copy_gname_l`).
    pub fn copy_gname_l(&mut self, name: &[u8], sconv: Option<&StringConv>) -> ArchiveResult<bool> {
        self.ae_gname.copy_mbs_len_l(name, sconv)
    }

    // -----------------------------------------------------------------------
    // Hardlink, symlink, and generic link target (`ae_linkname`)
    // -----------------------------------------------------------------------

    /// Return `true` if a hardlink target is set (`archive_entry_hardlink_is_set`).
    #[inline]
    pub const fn hardlink_is_set(&self) -> bool {
        (self.ae_set & AE_SET_HARDLINK) != 0
    }

    /// Return `true` if a symlink target is set.
    #[inline]
    pub const fn symlink_is_set(&self) -> bool {
        (self.ae_set & AE_SET_SYMLINK) != 0
    }

    /// Reclassify the stored linkname as a hardlink (`archive_entry_set_link_to_hardlink`).
    pub fn set_link_to_hardlink(&mut self) {
        self.ae_set &= !AE_SET_SYMLINK;
        self.ae_set |= AE_SET_HARDLINK;
    }

    /// Reclassify the stored linkname as a symlink (`archive_entry_set_link_to_symlink`).
    pub fn set_link_to_symlink(&mut self) {
        self.ae_set &= !AE_SET_HARDLINK;
        self.ae_set |= AE_SET_SYMLINK;
    }

    /// Borrow hardlink target as UTF-8 `&str` if hardlink is set and valid UTF-8.
    pub fn hardlink(&self) -> Option<&str> {
        if !self.hardlink_is_set() {
            return None;
        }
        mstring_as_utf8(&self.ae_linkname)
    }

    /// Borrow raw hardlink target bytes if hardlink is set.
    pub fn hardlink_bytes(&self) -> Option<&[u8]> {
        if !self.hardlink_is_set() {
            return None;
        }
        self.ae_linkname.as_raw_bytes()
    }

    /// Borrow or convert hardlink target to lossy UTF-8 without mutating.
    pub fn hardlink_lossy(&self) -> Option<Cow<'_, str>> {
        if !self.hardlink_is_set() {
            return None;
        }
        self.ae_linkname.to_utf8_lossy()
    }

    /// Convert hardlink target to [`OsString`] if hardlink is set.
    pub fn hardlink_os(&self) -> Option<OsString> {
        if !self.hardlink_is_set() {
            return None;
        }
        self.ae_linkname.to_os_string()
    }

    /// Retrieve hardlink MBS bytes (`archive_entry_hardlink`).
    pub fn hardlink_mbs(
        &mut self,
        from_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&[u8]>> {
        if !self.hardlink_is_set() {
            return Ok(None);
        }
        self.ae_linkname.get_mbs(from_utf8_sconv)
    }

    /// Retrieve hardlink as UTF-8 (`archive_entry_hardlink_utf8`).
    pub fn hardlink_utf8(
        &mut self,
        to_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&str>> {
        if !self.hardlink_is_set() {
            return Ok(None);
        }
        self.ae_linkname.get_utf8(to_utf8_sconv)
    }

    /// Retrieve hardlink as wide characters (`archive_entry_hardlink_w`).
    pub fn hardlink_w(&mut self) -> ArchiveResult<Option<&[char]>> {
        if !self.hardlink_is_set() {
            return Ok(None);
        }
        self.ae_linkname.get_wcs()
    }

    /// Retrieve hardlink converted into `sconv`'s target charset (`archive_entry_hardlink_l`).
    pub fn hardlink_l(
        &mut self,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<(&[u8], bool)>> {
        if !self.hardlink_is_set() {
            return Ok(None);
        }
        self.ae_linkname.get_mbs_l(sconv)
    }

    /// Set hardlink target from UTF-8 `&str` (`archive_entry_set_hardlink`).
    pub fn set_hardlink(&mut self, target: &str) {
        self.copy_hardlink_utf8(Some(target));
    }

    /// Unset hardlink target; does nothing if a symlink is currently set.
    pub fn unset_hardlink(&mut self) {
        self.copy_hardlink(None);
    }

    /// Set hardlink target from raw MBS bytes.
    pub fn set_hardlink_bytes(&mut self, target: &[u8]) {
        self.copy_hardlink(Some(target));
    }

    /// Set hardlink target explicitly as UTF-8 (`archive_entry_set_hardlink_utf8`).
    pub fn set_hardlink_utf8(&mut self, target: &str) {
        self.copy_hardlink_utf8(Some(target));
    }

    /// Set hardlink target from a platform [`OsStr`].
    pub fn set_hardlink_os(&mut self, target: &OsStr) {
        self.ae_linkname = ArchiveMString::from_os_str(target);
        self.ae_set |= AE_SET_HARDLINK;
        self.ae_set &= !AE_SET_SYMLINK;
    }

    /// Copy optional raw MBS hardlink (`archive_entry_copy_hardlink`).
    ///
    /// Passing `None` while a symlink is set is a no-op, matching `archive_entry.c`.
    pub fn copy_hardlink(&mut self, target: Option<&[u8]>) {
        if target.is_none() && self.symlink_is_set() {
            return;
        }
        self.ae_linkname.copy_mbs(target);
        if target.is_some() {
            self.ae_set |= AE_SET_HARDLINK;
            self.ae_set &= !AE_SET_SYMLINK;
        } else {
            self.ae_set &= !AE_SET_HARDLINK;
        }
    }

    /// Copy optional UTF-8 hardlink (`archive_entry_set_hardlink_utf8`).
    pub fn copy_hardlink_utf8(&mut self, target: Option<&str>) {
        if target.is_none() && self.symlink_is_set() {
            return;
        }
        self.ae_linkname.copy_utf8(target);
        if target.is_some() {
            self.ae_set |= AE_SET_HARDLINK;
            self.ae_set &= !AE_SET_SYMLINK;
        } else {
            self.ae_set &= !AE_SET_HARDLINK;
        }
    }

    /// Copy optional wide-character hardlink (`archive_entry_copy_hardlink_w`).
    pub fn copy_hardlink_w(&mut self, target: Option<&[char]>) {
        if target.is_none() && self.symlink_is_set() {
            return;
        }
        self.ae_linkname.copy_wcs(target);
        if target.is_some() {
            self.ae_set |= AE_SET_HARDLINK;
            self.ae_set &= !AE_SET_SYMLINK;
        } else {
            self.ae_set &= !AE_SET_HARDLINK;
        }
    }

    /// Proactively update UTF-8 hardlink (`archive_entry_update_hardlink_utf8`).
    pub fn update_hardlink_utf8(
        &mut self,
        target: Option<&str>,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        if target.is_none() && self.symlink_is_set() {
            return Ok(false);
        }
        if target.is_some() {
            self.ae_set |= AE_SET_HARDLINK;
            self.ae_set &= !AE_SET_SYMLINK;
        } else {
            self.ae_set &= !AE_SET_HARDLINK;
        }
        self.ae_linkname.update_utf8(target, sconv)
    }

    /// Convert and copy hardlink using `sconv` (`archive_entry_copy_hardlink_l`).
    pub fn copy_hardlink_l(
        &mut self,
        target: Option<&[u8]>,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        if target.is_none() && self.symlink_is_set() {
            return Ok(true);
        }
        let Some(bytes) = target else {
            self.ae_linkname.clean();
            self.ae_set &= !AE_SET_HARDLINK;
            return Ok(true);
        };
        let ok = self.ae_linkname.copy_mbs_len_l(bytes, sconv)?;
        if ok {
            self.ae_set |= AE_SET_HARDLINK;
            self.ae_set &= !AE_SET_SYMLINK;
        } else {
            self.ae_set &= !AE_SET_HARDLINK;
        }
        Ok(ok)
    }

    /// Borrow symlink target as UTF-8 `&str` if symlink is set and valid UTF-8.
    pub fn symlink(&self) -> Option<&str> {
        if !self.symlink_is_set() {
            return None;
        }
        mstring_as_utf8(&self.ae_linkname)
    }

    /// Borrow raw symlink target bytes if symlink is set.
    pub fn symlink_bytes(&self) -> Option<&[u8]> {
        if !self.symlink_is_set() {
            return None;
        }
        self.ae_linkname.as_raw_bytes()
    }

    /// Borrow or convert symlink target to lossy UTF-8 without mutating.
    pub fn symlink_lossy(&self) -> Option<Cow<'_, str>> {
        if !self.symlink_is_set() {
            return None;
        }
        self.ae_linkname.to_utf8_lossy()
    }

    /// Convert symlink target to [`OsString`] if symlink is set.
    pub fn symlink_os(&self) -> Option<OsString> {
        if !self.symlink_is_set() {
            return None;
        }
        self.ae_linkname.to_os_string()
    }

    /// Retrieve symlink MBS bytes (`archive_entry_symlink`).
    pub fn symlink_mbs(
        &mut self,
        from_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&[u8]>> {
        if !self.symlink_is_set() {
            return Ok(None);
        }
        self.ae_linkname.get_mbs(from_utf8_sconv)
    }

    /// Retrieve symlink as UTF-8 (`archive_entry_symlink_utf8`).
    pub fn symlink_utf8(
        &mut self,
        to_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&str>> {
        if !self.symlink_is_set() {
            return Ok(None);
        }
        self.ae_linkname.get_utf8(to_utf8_sconv)
    }

    /// Retrieve symlink as wide characters (`archive_entry_symlink_w`).
    pub fn symlink_w(&mut self) -> ArchiveResult<Option<&[char]>> {
        if !self.symlink_is_set() {
            return Ok(None);
        }
        self.ae_linkname.get_wcs()
    }

    /// Retrieve symlink converted into `sconv`'s target charset (`archive_entry_symlink_l`).
    pub fn symlink_l(
        &mut self,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<(&[u8], bool)>> {
        if !self.symlink_is_set() {
            return Ok(None);
        }
        self.ae_linkname.get_mbs_l(sconv)
    }

    /// Return typed [`SymlinkType`] (`archive_entry_symlink_type`).
    #[inline]
    pub const fn symlink_type(&self) -> SymlinkType {
        SymlinkType::from_raw(self.symlink_type)
    }

    /// Return raw `AE_SYMLINK_TYPE_*` integer code (`archive_entry_symlink_type`).
    #[inline]
    pub const fn symlink_type_raw(&self) -> i32 {
        self.symlink_type
    }

    /// Set typed [`SymlinkType`] (`archive_entry_set_symlink_type`).
    pub fn set_symlink_type(&mut self, kind: SymlinkType) {
        self.symlink_type = kind.as_raw();
    }

    /// Set raw `AE_SYMLINK_TYPE_*` integer code (`archive_entry_set_symlink_type`).
    pub fn set_symlink_type_raw(&mut self, kind: i32) {
        self.symlink_type = kind;
    }

    /// Set symlink target from UTF-8 `&str` (`archive_entry_set_symlink`).
    pub fn set_symlink(&mut self, target: &str) {
        self.copy_symlink_utf8(Some(target));
    }

    /// Unset symlink target; does nothing if a hardlink is currently set.
    pub fn unset_symlink(&mut self) {
        self.copy_symlink(None);
    }

    /// Set symlink target from raw MBS bytes.
    pub fn set_symlink_bytes(&mut self, target: &[u8]) {
        self.copy_symlink(Some(target));
    }

    /// Set symlink target explicitly as UTF-8 (`archive_entry_set_symlink_utf8`).
    pub fn set_symlink_utf8(&mut self, target: &str) {
        self.copy_symlink_utf8(Some(target));
    }

    /// Set symlink target from a platform [`OsStr`].
    pub fn set_symlink_os(&mut self, target: &OsStr) {
        self.ae_linkname = ArchiveMString::from_os_str(target);
        self.ae_set &= !AE_SET_HARDLINK;
        self.ae_set |= AE_SET_SYMLINK;
    }

    /// Copy optional raw MBS symlink (`archive_entry_copy_symlink`).
    ///
    /// Passing `None` while a hardlink is set is a no-op, matching `archive_entry.c`.
    pub fn copy_symlink(&mut self, target: Option<&[u8]>) {
        if target.is_none() && self.hardlink_is_set() {
            return;
        }
        self.ae_linkname.copy_mbs(target);
        self.ae_set &= !AE_SET_HARDLINK;
        if target.is_some() {
            self.ae_set |= AE_SET_SYMLINK;
        } else {
            self.ae_set &= !AE_SET_SYMLINK;
        }
    }

    /// Copy optional UTF-8 symlink (`archive_entry_set_symlink_utf8`).
    pub fn copy_symlink_utf8(&mut self, target: Option<&str>) {
        if target.is_none() && self.hardlink_is_set() {
            return;
        }
        self.ae_linkname.copy_utf8(target);
        self.ae_set &= !AE_SET_HARDLINK;
        if target.is_some() {
            self.ae_set |= AE_SET_SYMLINK;
        } else {
            self.ae_set &= !AE_SET_SYMLINK;
        }
    }

    /// Copy optional wide-character symlink (`archive_entry_copy_symlink_w`).
    pub fn copy_symlink_w(&mut self, target: Option<&[char]>) {
        if target.is_none() && self.hardlink_is_set() {
            return;
        }
        self.ae_linkname.copy_wcs(target);
        self.ae_set &= !AE_SET_HARDLINK;
        if target.is_some() {
            self.ae_set |= AE_SET_SYMLINK;
        } else {
            self.ae_set &= !AE_SET_SYMLINK;
        }
    }

    /// Proactively update UTF-8 symlink (`archive_entry_update_symlink_utf8`).
    pub fn update_symlink_utf8(
        &mut self,
        target: Option<&str>,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        if target.is_none() && self.hardlink_is_set() {
            return Ok(false);
        }
        self.ae_set &= !AE_SET_HARDLINK;
        if target.is_some() {
            self.ae_set |= AE_SET_SYMLINK;
        } else {
            self.ae_set &= !AE_SET_SYMLINK;
        }
        self.ae_linkname.update_utf8(target, sconv)
    }

    /// Convert and copy symlink using `sconv` (`archive_entry_copy_symlink_l`).
    pub fn copy_symlink_l(
        &mut self,
        target: Option<&[u8]>,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        if target.is_none() && self.hardlink_is_set() {
            return Ok(true);
        }
        self.ae_set &= !AE_SET_HARDLINK;
        let Some(bytes) = target else {
            self.ae_linkname.clean();
            self.ae_set &= !AE_SET_SYMLINK;
            return Ok(true);
        };
        let ok = self.ae_linkname.copy_mbs_len_l(bytes, sconv)?;
        if ok {
            self.ae_set |= AE_SET_SYMLINK;
        } else {
            self.ae_set &= !AE_SET_SYMLINK;
        }
        Ok(ok)
    }

    /// Set link target: updates symlink if symlink is already set, else sets hardlink
    /// (`archive_entry_set_link`).
    pub fn set_link(&mut self, target: &str) {
        self.ae_linkname.copy_utf8(Some(target));
        if !self.symlink_is_set() {
            self.ae_set |= AE_SET_HARDLINK;
        }
    }

    /// Set raw MBS link target (updates symlink if set, else hardlink).
    pub fn set_link_bytes(&mut self, target: &[u8]) {
        self.copy_link(Some(target));
    }

    /// Set UTF-8 link target (`archive_entry_set_link_utf8`).
    pub fn set_link_utf8(&mut self, target: &str) {
        self.copy_link_utf8(Some(target));
    }

    /// Copy optional raw MBS link target (`archive_entry_copy_link`).
    pub fn copy_link(&mut self, target: Option<&[u8]>) {
        self.ae_linkname.copy_mbs(target);
        if !self.symlink_is_set() {
            self.ae_set |= AE_SET_HARDLINK;
        }
    }

    /// Copy optional UTF-8 link target.
    pub fn copy_link_utf8(&mut self, target: Option<&str>) {
        self.ae_linkname.copy_utf8(target);
        if !self.symlink_is_set() {
            self.ae_set |= AE_SET_HARDLINK;
        }
    }

    /// Copy optional wide-character link target (`archive_entry_copy_link_w`).
    pub fn copy_link_w(&mut self, target: Option<&[char]>) {
        self.ae_linkname.copy_wcs(target);
        if !self.symlink_is_set() {
            self.ae_set |= AE_SET_HARDLINK;
        }
    }

    /// Proactively update UTF-8 link target (`archive_entry_update_link_utf8`).
    pub fn update_link_utf8(
        &mut self,
        target: Option<&str>,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        let ok = self.ae_linkname.update_utf8(target, sconv)?;
        if !self.symlink_is_set() {
            self.ae_set |= AE_SET_HARDLINK;
        }
        Ok(ok)
    }

    /// Convert and copy link target using `sconv` (`archive_entry_copy_link_l`).
    pub fn copy_link_l(
        &mut self,
        target: &[u8],
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        let ok = self.ae_linkname.copy_mbs_len_l(target, sconv)?;
        if !self.symlink_is_set() {
            self.ae_set |= AE_SET_HARDLINK;
        }
        Ok(ok)
    }

    // -----------------------------------------------------------------------
    // Sourcepath
    // -----------------------------------------------------------------------

    /// Borrow sourcepath as UTF-8 `&str` if set and valid UTF-8.
    pub fn sourcepath(&self) -> Option<&str> {
        mstring_as_utf8(&self.ae_sourcepath)
    }

    /// Borrow raw sourcepath bytes.
    #[inline]
    pub fn sourcepath_bytes(&self) -> Option<&[u8]> {
        self.ae_sourcepath.as_raw_bytes()
    }

    /// Borrow or convert sourcepath to lossy UTF-8 without mutating.
    #[inline]
    pub fn sourcepath_lossy(&self) -> Option<Cow<'_, str>> {
        self.ae_sourcepath.to_utf8_lossy()
    }

    /// Convert sourcepath to [`OsString`], preserving raw bytes on Unix.
    #[inline]
    pub fn sourcepath_os(&self) -> Option<OsString> {
        self.ae_sourcepath.to_os_string()
    }

    /// Convert sourcepath to [`PathBuf`], preserving raw bytes on Unix.
    #[inline]
    pub fn sourcepath_path(&self) -> Option<PathBuf> {
        self.ae_sourcepath.to_path_buf()
    }

    /// Retrieve sourcepath MBS bytes (`archive_entry_sourcepath`).
    pub fn sourcepath_mbs(
        &mut self,
        from_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&[u8]>> {
        self.ae_sourcepath.get_mbs(from_utf8_sconv)
    }

    /// Retrieve sourcepath as wide characters (`archive_entry_sourcepath_w`).
    pub fn sourcepath_w(&mut self) -> ArchiveResult<Option<&[char]>> {
        self.ae_sourcepath.get_wcs()
    }

    /// Set sourcepath from UTF-8 `&str`.
    pub fn set_sourcepath(&mut self, path: &str) {
        self.ae_sourcepath.copy_utf8(Some(path));
    }

    /// Clear sourcepath.
    pub fn unset_sourcepath(&mut self) {
        self.ae_sourcepath.clean();
    }

    /// Set sourcepath from raw MBS bytes.
    pub fn set_sourcepath_bytes(&mut self, path: &[u8]) {
        self.ae_sourcepath.copy_mbs(Some(path));
    }

    /// Set sourcepath from a platform [`OsStr`].
    pub fn set_sourcepath_os(&mut self, path: &OsStr) {
        self.ae_sourcepath = ArchiveMString::from_os_str(path);
    }

    /// Copy optional raw MBS sourcepath (`archive_entry_copy_sourcepath`).
    pub fn copy_sourcepath(&mut self, path: Option<&[u8]>) {
        self.ae_sourcepath.copy_mbs(path);
    }

    /// Copy optional wide-character sourcepath (`archive_entry_copy_sourcepath_w`).
    pub fn copy_sourcepath_w(&mut self, path: Option<&[char]>) {
        self.ae_sourcepath.copy_wcs(path);
    }

    // -----------------------------------------------------------------------
    // File flags (`fflags`)
    // -----------------------------------------------------------------------

    /// Return `(set, clear)` file flag bitmasks (`archive_entry_fflags`).
    #[inline]
    pub const fn fflags(&self) -> (u64, u64) {
        (self.ae_fflags_set, self.ae_fflags_clear)
    }

    /// Set file flag bitmasks and clear any cached text (`archive_entry_set_fflags`).
    pub fn set_fflags(&mut self, set: u64, clear: u64) {
        self.ae_fflags_text.clean();
        self.ae_fflags_set = set;
        self.ae_fflags_clear = clear;
    }

    /// Return text representation of file flags (`archive_entry_fflags_text`).
    ///
    /// If text was explicitly supplied via `copy_fflags_text`, returns it verbatim;
    /// otherwise formats `(ae_fflags_set, ae_fflags_clear)` canonically and caches it.
    pub fn fflags_text(&mut self) -> Option<&str> {
        if self.ae_fflags_text.is_set() {
            return self.ae_fflags_text.get_utf8(None).ok().flatten();
        }
        if self.ae_fflags_set == 0 && self.ae_fflags_clear == 0 {
            return None;
        }
        let formatted = fflags_to_str(self.ae_fflags_set, self.ae_fflags_clear)?;
        self.ae_fflags_text.copy_utf8(Some(&formatted));
        self.ae_fflags_text.get_utf8(None).ok().flatten()
    }

    /// Non-mutating view of file flags text (verbatim if stored, else canonically formatted).
    pub fn fflags_text_lossy(&self) -> Option<Cow<'_, str>> {
        if let Some(text) = self.ae_fflags_text.to_utf8_lossy() {
            return Some(text);
        }
        if self.ae_fflags_set == 0 && self.ae_fflags_clear == 0 {
            return None;
        }
        fflags_to_str(self.ae_fflags_set, self.ae_fflags_clear).map(Cow::Owned)
    }

    /// Store fflags text verbatim and parse recognized tokens into `(set, clear)` bitmasks
    /// (`archive_entry_copy_fflags_text`).
    ///
    /// Returns the slice starting at the first unrecognized token, or `None` if all
    /// tokens were recognized.
    pub fn copy_fflags_text<'a>(&mut self, flags: &'a str) -> Option<&'a str> {
        self.ae_fflags_text.copy_utf8(Some(flags));
        let parsed = str_to_fflags(flags);
        self.ae_fflags_set = parsed.set;
        self.ae_fflags_clear = parsed.clear;
        parsed.first_invalid
    }

    /// Store wide-character fflags text and parse recognized tokens
    /// (`archive_entry_copy_fflags_text_w`).
    ///
    /// Returns the character index of the first unrecognized token, or `None` if all
    /// tokens were recognized.
    pub fn copy_fflags_text_w(&mut self, flags: &[char]) -> Option<usize> {
        self.ae_fflags_text.copy_wcs(Some(flags));
        let (set, clear, invalid) = wcs_to_fflags(flags);
        self.ae_fflags_set = set;
        self.ae_fflags_clear = clear;
        invalid
    }

    // -----------------------------------------------------------------------
    // Encryption flags
    // -----------------------------------------------------------------------

    /// Return `true` if entry data is encrypted (`archive_entry_is_data_encrypted`).
    #[inline]
    pub const fn is_data_encrypted(&self) -> bool {
        (self.encryption & AE_ENCRYPTION_DATA) == AE_ENCRYPTION_DATA
    }

    /// Return `true` if entry metadata is encrypted (`archive_entry_is_metadata_encrypted`).
    #[inline]
    pub const fn is_metadata_encrypted(&self) -> bool {
        (self.encryption & AE_ENCRYPTION_METADATA) == AE_ENCRYPTION_METADATA
    }

    /// Return `true` if data or metadata is encrypted (`archive_entry_is_encrypted`).
    #[inline]
    pub const fn is_encrypted(&self) -> bool {
        (self.encryption & (AE_ENCRYPTION_DATA | AE_ENCRYPTION_METADATA)) != 0
    }

    /// Set whether entry data is encrypted (`archive_entry_set_is_data_encrypted`).
    pub fn set_is_data_encrypted(&mut self, encrypted: bool) {
        if encrypted {
            self.encryption |= AE_ENCRYPTION_DATA;
        } else {
            self.encryption &= !AE_ENCRYPTION_DATA;
        }
    }

    /// Set whether entry metadata is encrypted (`archive_entry_set_is_metadata_encrypted`).
    pub fn set_is_metadata_encrypted(&mut self, encrypted: bool) {
        if encrypted {
            self.encryption |= AE_ENCRYPTION_METADATA;
        } else {
            self.encryption &= !AE_ENCRYPTION_METADATA;
        }
    }

    // -----------------------------------------------------------------------
    // Mac OS AppleDouble metadata
    // -----------------------------------------------------------------------

    /// Borrow stored AppleDouble metadata blob, if any (`archive_entry_mac_metadata`).
    #[inline]
    pub fn mac_metadata(&self) -> Option<&[u8]> {
        self.mac_metadata.as_deref()
    }

    /// Copy AppleDouble metadata blob; `None` or empty slice clears it
    /// (`archive_entry_copy_mac_metadata`).
    pub fn copy_mac_metadata(&mut self, data: Option<&[u8]>) {
        match data {
            Some(bytes) if !bytes.is_empty() => {
                self.mac_metadata = Some(bytes.to_vec());
            }
            _ => {
                self.mac_metadata = None;
            }
        }
    }

    // -----------------------------------------------------------------------
    // File digests
    // -----------------------------------------------------------------------

    /// Return `true` if a digest of `kind` has been explicitly set on this entry.
    #[inline]
    pub const fn digest_is_set(&self, kind: DigestType) -> bool {
        (self.mset_digest & kind.mset_bit()) != 0
    }

    /// Borrow the raw digest bytes for `kind` if it has been set (`archive_entry_digest`).
    pub fn digest(&self, kind: DigestType) -> Option<&[u8]> {
        if !self.digest_is_set(kind) {
            return None;
        }
        Some(self.digest_or_zero(kind))
    }

    /// Borrow the raw digest slice for `kind`, returning all-zero bytes if unset
    /// (matches C `archive_entry_digest` direct buffer access).
    pub fn digest_or_zero(&self, kind: DigestType) -> &[u8] {
        match kind {
            DigestType::Md5 => &self.digest.md5,
            DigestType::Rmd160 => &self.digest.rmd160,
            DigestType::Sha1 => &self.digest.sha1,
            DigestType::Sha256 => &self.digest.sha256,
            DigestType::Sha384 => &self.digest.sha384,
            DigestType::Sha512 => &self.digest.sha512,
        }
    }

    /// Store raw digest bytes for `kind` (`archive_entry_set_digest`).
    ///
    /// Returns an `ARCHIVE_WARN` error if `digest.len() != kind.len()`.
    pub fn set_digest(&mut self, kind: DigestType, digest: &[u8]) -> ArchiveResult<()> {
        if digest.len() != kind.len() {
            return Err(ArchiveError::warn(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Invalid digest length {} for {:?} (expected {})",
                    digest.len(),
                    kind,
                    kind.len()
                ),
            ));
        }
        match kind {
            DigestType::Md5 => self.digest.md5.copy_from_slice(digest),
            DigestType::Rmd160 => self.digest.rmd160.copy_from_slice(digest),
            DigestType::Sha1 => self.digest.sha1.copy_from_slice(digest),
            DigestType::Sha256 => self.digest.sha256.copy_from_slice(digest),
            DigestType::Sha384 => self.digest.sha384.copy_from_slice(digest),
            DigestType::Sha512 => self.digest.sha512.copy_from_slice(digest),
        }
        self.mset_digest |= kind.mset_bit();
        Ok(())
    }

    /// Store raw digest bytes using a raw `ARCHIVE_ENTRY_DIGEST_*` code.
    pub fn set_digest_raw(&mut self, kind_code: i32, digest: &[u8]) -> ArchiveResult<()> {
        let kind = DigestType::from_raw(kind_code).ok_or_else(|| {
            ArchiveError::warn(
                ARCHIVE_ERRNO_MISC,
                format!("Unsupported digest type {kind_code}"),
            )
        })?;
        self.set_digest(kind, digest)
    }

    // -----------------------------------------------------------------------
    // Symbolic mode string (`strmode`)
    // -----------------------------------------------------------------------

    /// Format and return the 11-byte `ls -l`-style mode string (e.g. `"drwxr-xr-x "`,
    /// `"-rw-r--r--+"`) (`archive_entry_strmode`).
    pub fn strmode(&mut self) -> &str {
        let is_hardlink = self.hardlink_is_set() && self.ae_linkname.is_set();
        let has_acl = self.acl.types() != 0;
        self.strmode_buf = format_strmode_bytes(self.acl.mode, is_hardlink, has_acl);
        std::str::from_utf8(&self.strmode_buf).unwrap_or("---------- ")
    }

    /// Non-mutating helper returning the 11-character `strmode` string.
    pub fn format_strmode(&self) -> String {
        let is_hardlink = self.hardlink_is_set() && self.ae_linkname.is_set();
        let has_acl = self.acl.types() != 0;
        format_strmode(self.acl.mode, is_hardlink, has_acl)
    }

    // -----------------------------------------------------------------------
    // Stat conversion (`archive_entry_stat` / `archive_entry_copy_stat`)
    // -----------------------------------------------------------------------

    /// Build a snapshot [`EntryStat`] from this entry without mutating cache state.
    pub fn to_stat(&self) -> EntryStat {
        let raw_size = self.size();
        let st_size = if raw_size < 0 { 0 } else { raw_size };
        let birthtime = if self.birthtime_is_set() {
            Some((self.birthtime(), self.birthtime_nsec()))
        } else {
            None
        };
        EntryStat {
            dev: self.dev(),
            ino: self.ino64(),
            mode: self.mode(),
            nlink: self.nlink(),
            uid: self.uid(),
            gid: self.gid(),
            rdev: self.rdev(),
            size: st_size,
            atime: self.atime(),
            atime_nsec: self.atime_nsec(),
            mtime: self.mtime(),
            mtime_nsec: self.mtime_nsec(),
            ctime: self.ctime(),
            ctime_nsec: self.ctime_nsec(),
            birthtime,
        }
    }

    /// Return a lazily-cached [`EntryStat`] reflecting current metadata (`archive_entry_stat`).
    pub fn stat(&mut self) -> &EntryStat {
        if !self.stat_valid {
            self.cached_stat = self.to_stat();
            self.stat_valid = true;
        }
        &self.cached_stat
    }

    /// Copy all stat metadata fields from `st` into this entry (`archive_entry_copy_stat`).
    pub fn copy_stat(&mut self, st: &EntryStat) {
        self.set_atime(st.atime, i64::from(st.atime_nsec));
        self.set_ctime(st.ctime, i64::from(st.ctime_nsec));
        self.set_mtime(st.mtime, i64::from(st.mtime_nsec));
        if let Some((bt, bt_ns)) = st.birthtime {
            self.set_birthtime(bt, i64::from(bt_ns));
        } else {
            self.unset_birthtime();
        }
        self.set_dev(st.dev);
        self.set_gid(st.gid);
        self.set_uid(st.uid);
        self.set_ino(st.ino);
        self.set_nlink(st.nlink);
        self.set_rdev(st.rdev);
        self.set_size(st.size);
        self.set_mode(st.mode);
    }

    /// Copy metadata directly from [`std::fs::Metadata`].
    pub fn copy_metadata(&mut self, meta: &Metadata) {
        let st = EntryStat::from_metadata(meta);
        self.copy_stat(&st);
    }

    // -----------------------------------------------------------------------
    // ACL delegation
    // -----------------------------------------------------------------------

    /// Borrow the entry's [`ArchiveAcl`] (`archive_entry_acl`).
    #[inline]
    pub const fn acl(&self) -> &ArchiveAcl {
        &self.acl
    }

    /// Mutably borrow the entry's [`ArchiveAcl`].
    #[inline]
    pub fn acl_mut(&mut self) -> &mut ArchiveAcl {
        &mut self.acl
    }

    /// Clear ACL entries without modifying `mode` (`archive_entry_acl_clear`).
    #[inline]
    pub fn acl_clear(&mut self) {
        self.acl.clear();
    }

    /// Return bitmask of ACL types present (`archive_entry_acl_types`).
    #[inline]
    pub const fn acl_types(&self) -> i32 {
        self.acl.types()
    }

    /// Return number of ACL entries matching `want_type` (`archive_entry_acl_count`).
    #[inline]
    pub fn acl_count(&self, want_type: i32) -> usize {
        self.acl.count(want_type)
    }

    /// Add an ACL entry (`archive_entry_acl_add_entry`).
    #[inline]
    pub fn acl_add_entry(
        &mut self,
        acl_type: i32,
        permset: i32,
        tag: i32,
        id: i32,
        name: Option<&str>,
    ) -> ArchiveResult<()> {
        self.acl.add_entry(acl_type, permset, tag, id, name)
    }

    /// Reset ACL iterator (`archive_entry_acl_reset`).
    #[inline]
    pub fn acl_reset(&mut self, want_type: i32) -> usize {
        self.acl.reset(want_type)
    }

    /// Retrieve next ACL entry matching `want_type` (`archive_entry_acl_next`).
    #[inline]
    pub fn acl_next(&mut self, want_type: i32) -> Option<&AclEntry> {
        self.acl.next_entry(want_type)
    }

    /// Render ACL text (`archive_entry_acl_to_text`).
    #[inline]
    pub fn acl_to_text(&self, flags: i32) -> ArchiveResult<Option<String>> {
        self.acl.to_text_l(flags, None)
    }

    /// Render ACL text with explicit charset conversion (`archive_entry_acl_to_text_l`).
    #[inline]
    pub fn acl_to_text_l(
        &self,
        flags: i32,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<String>> {
        self.acl.to_text_l(flags, sconv)
    }

    /// Parse ACL text (`archive_entry_acl_from_text`).
    #[inline]
    pub fn acl_from_text(&mut self, text: &str, acl_type: i32) -> ArchiveResult<()> {
        self.acl.from_text_l(text, acl_type, None)
    }

    /// Parse ACL text with explicit charset conversion (`archive_entry_acl_from_text_l`).
    #[inline]
    pub fn acl_from_text_l(
        &mut self,
        text: &str,
        acl_type: i32,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<()> {
        self.acl.from_text_l(text, acl_type, sconv)
    }

    // -----------------------------------------------------------------------
    // Extended attribute (xattr) delegation
    // -----------------------------------------------------------------------

    /// Clear all extended attributes (`archive_entry_xattr_clear`).
    #[inline]
    pub fn xattr_clear(&mut self) {
        self.xattr.clear();
    }

    /// Add an extended attribute (`archive_entry_xattr_add_entry`).
    #[inline]
    pub fn xattr_add_entry(&mut self, name: &[u8], value: &[u8]) {
        self.xattr.add_entry(name, value);
    }

    /// Return extended attribute count (`archive_entry_xattr_count`).
    #[inline]
    pub fn xattr_count(&self) -> usize {
        self.xattr.count()
    }

    /// Reset extended attribute iterator (`archive_entry_xattr_reset`).
    #[inline]
    pub fn xattr_reset(&mut self) -> usize {
        self.xattr.reset()
    }

    /// Advance extended attribute iterator (`archive_entry_xattr_next`).
    #[inline]
    pub fn xattr_next(&mut self) -> Option<(&[u8], &[u8])> {
        self.xattr.next_entry()
    }

    /// Borrow all extended attributes.
    #[inline]
    pub fn xattrs(&self) -> &[XattrEntry] {
        self.xattr.entries()
    }

    // -----------------------------------------------------------------------
    // Sparse segment delegation
    // -----------------------------------------------------------------------

    /// Clear all sparse segments (`archive_entry_sparse_clear`).
    #[inline]
    pub fn sparse_clear(&mut self) {
        self.sparse.clear();
    }

    /// Add a sparse data segment (`archive_entry_sparse_add_entry`).
    #[inline]
    pub fn sparse_add_entry(&mut self, offset: i64, length: i64) -> bool {
        self.sparse.add_entry(offset, length, self.size())
    }

    /// Return sparse segment count (`archive_entry_sparse_count`).
    #[inline]
    pub fn sparse_count(&mut self) -> usize {
        self.sparse.count(self.size())
    }

    /// Reset sparse segment iterator (`archive_entry_sparse_reset`).
    #[inline]
    pub fn sparse_reset(&mut self) -> usize {
        self.sparse.reset(self.size())
    }

    /// Advance sparse segment iterator (`archive_entry_sparse_next`).
    #[inline]
    pub fn sparse_next(&mut self) -> Option<(i64, i64)> {
        self.sparse.next_entry()
    }

    /// Borrow all stored sparse segments.
    #[inline]
    pub fn sparse_entries(&self) -> &[SparseEntry] {
        self.sparse.entries()
    }

    // -----------------------------------------------------------------------
    // Idiomatic Rust constructors, typed accessors, and fluent builders
    // -----------------------------------------------------------------------

    /// Create a regular-file entry with default mode `0o644` and `nlink = 1`.
    pub fn new_file(path: impl AsRef<std::path::Path>, size: u64) -> Self {
        let mut entry = Self::new();
        entry.set_path(path);
        entry.set_file_type(FileType::Regular);
        entry.set_perm(0o644);
        entry.set_nlink(1);
        entry.set_size_u64(size);
        entry
    }

    /// Create a directory entry with default mode `0o755` and `nlink = 2`.
    pub fn new_directory(path: impl AsRef<std::path::Path>) -> Self {
        let mut entry = Self::new();
        entry.set_path(path);
        entry.set_file_type(FileType::Directory);
        entry.set_perm(0o755);
        entry.set_nlink(2);
        entry.set_size(0);
        entry
    }

    /// Create a symbolic-link entry targeting `target` with mode `0o777`.
    pub fn new_symlink(
        path: impl AsRef<std::path::Path>,
        target: impl AsRef<std::path::Path>,
    ) -> Self {
        let mut entry = Self::new();
        entry.set_path(path);
        entry.set_file_type(FileType::Symlink);
        entry.set_perm(0o777);
        entry.set_nlink(1);
        entry.set_symlink_os(target.as_ref().as_os_str());
        entry
    }

    /// Create a hard-link entry targeting `target`.
    pub fn new_hardlink(
        path: impl AsRef<std::path::Path>,
        target: impl AsRef<std::path::Path>,
    ) -> Self {
        let mut entry = Self::new();
        entry.set_path(path);
        entry.set_file_type(FileType::Regular);
        entry.set_perm(0o644);
        entry.set_hardlink_os(target.as_ref().as_os_str());
        entry
    }

    /// Return the entry pathname as a [`PathBuf`], if set.
    #[inline]
    pub fn path(&self) -> Option<PathBuf> {
        self.pathname_path()
    }

    /// Set the entry pathname from any [`std::path::Path`]-like value.
    #[inline]
    pub fn set_path(&mut self, path: impl AsRef<std::path::Path>) {
        self.set_pathname_os(path.as_ref().as_os_str());
    }

    /// Set the entry file type using the typed [`FileType`] enum.
    #[inline]
    pub fn set_file_type(&mut self, file_type: FileType) {
        self.set_filetype(file_type.to_mode());
    }

    /// Return the entry size as `u64` if set and non-negative.
    #[inline]
    pub fn size_u64(&self) -> Option<u64> {
        let sz = self.size();
        if self.size_is_set() && sz >= 0 {
            Some(sz as u64)
        } else {
            None
        }
    }

    /// Set the logical entry size from a `u64` (saturating at `i64::MAX`).
    #[inline]
    pub fn set_size_u64(&mut self, size: u64) {
        self.set_size(i64::try_from(size).unwrap_or(i64::MAX));
    }

    /// Return the modification time as a [`std::time::SystemTime`], if set.
    pub fn mtime_system_time(&self) -> Option<std::time::SystemTime> {
        if !self.mtime_is_set() {
            return None;
        }
        let secs = self.mtime();
        let nsecs = self.mtime_nsec();
        if secs >= 0 {
            std::time::UNIX_EPOCH.checked_add(std::time::Duration::new(secs as u64, nsecs))
        } else {
            let abs_secs = secs.unsigned_abs();
            let base = std::time::UNIX_EPOCH.checked_sub(std::time::Duration::new(abs_secs, 0))?;
            base.checked_add(std::time::Duration::new(0, nsecs))
        }
    }

    /// Set the modification time from a [`std::time::SystemTime`].
    pub fn set_mtime_system_time(&mut self, time: std::time::SystemTime) {
        let (secs, nsecs) = crate::entry::stat::system_time_to_unix(time);
        self.set_mtime(secs, i64::from(nsecs));
    }

    /// Builder-style setter for the entry pathname.
    #[must_use]
    pub fn with_path(mut self, path: impl AsRef<std::path::Path>) -> Self {
        self.set_path(path);
        self
    }

    /// Builder-style setter for the entry [`FileType`].
    #[must_use]
    pub fn with_file_type(mut self, file_type: FileType) -> Self {
        self.set_file_type(file_type);
        self
    }

    /// Builder-style setter for permission bits (e.g. `0o644` or `0o755`).
    #[must_use]
    pub fn with_perm(mut self, perm: u32) -> Self {
        self.set_perm(perm);
        self
    }

    /// Builder-style setter for logical byte size.
    #[must_use]
    pub fn with_size(mut self, size: u64) -> Self {
        self.set_size_u64(size);
        self
    }

    /// Builder-style setter for modification time.
    #[must_use]
    pub fn with_mtime(mut self, time: std::time::SystemTime) -> Self {
        self.set_mtime_system_time(time);
        self
    }

    /// Builder-style setter for owner UID.
    #[must_use]
    pub fn with_uid(mut self, uid: i64) -> Self {
        self.set_uid(uid);
        self
    }

    /// Builder-style setter for owner GID.
    #[must_use]
    pub fn with_gid(mut self, gid: i64) -> Self {
        self.set_gid(gid);
        self
    }

    /// Builder-style setter for owner username.
    #[must_use]
    pub fn with_uname(mut self, uname: impl AsRef<str>) -> Self {
        self.set_uname(uname.as_ref());
        self
    }

    /// Builder-style setter for owner group name.
    #[must_use]
    pub fn with_gname(mut self, gname: impl AsRef<str>) -> Self {
        self.set_gname(gname.as_ref());
        self
    }
}

/// Non-mutating helper extracting `&str` from an [`ArchiveMString`] if already UTF-8
/// or valid UTF-8 MBS bytes.
#[inline]
fn mstring_as_utf8(ms: &ArchiveMString) -> Option<&str> {
    let bytes = ms.as_raw_bytes()?;
    std::str::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::error::ArchiveStatus;
    use crate::core::string::Normalization;
    use crate::entry::acl::{
        ARCHIVE_ENTRY_ACL_READ, ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_ENTRY_ACL_USER,
    };
    use crate::entry::fflags::{platform_fileflags, str_to_fflags_with_table};

    #[test]
    fn default_clear_and_clone_semantics() {
        let mut entry = ArchiveEntry::new();
        assert!(!entry.atime_is_set());
        assert!(!entry.birthtime_is_set());
        assert!(!entry.ctime_is_set());
        assert!(!entry.mtime_is_set());
        assert!(!entry.dev_is_set());
        assert!(!entry.rdev_is_set());
        assert!(!entry.ino_is_set());
        assert!(!entry.uid_is_set());
        assert!(!entry.gid_is_set());
        assert!(!entry.size_is_set());
        assert!(!entry.filetype_is_set());
        assert!(!entry.perm_is_set());
        assert!(!entry.hardlink_is_set());
        assert!(!entry.symlink_is_set());
        assert!(!entry.is_encrypted());
        assert_eq!(entry.pathname(), None);
        assert_eq!(entry.mac_metadata(), None);

        entry.set_pathname("dir/file.txt");
        entry.set_uname("alice");
        entry.set_gname("staff");
        entry.set_sourcepath("/tmp/src/file.txt");
        entry.set_mode(AE_IFREG | 0o640);
        entry.set_uid(1000);
        entry.set_gid(20);
        entry.set_ino(4242);
        entry.set_nlink(2);
        entry.set_size(4096);
        entry.set_dev(0x1234);
        entry.set_rdevmajor(3);
        entry.set_rdevminor(7);
        entry.set_mtime(1_700_000_000, 123_456_789);
        entry.set_is_data_encrypted(true);
        entry.copy_mac_metadata(Some(b"\x00\x05\x16\x07appledouble"));
        entry.set_digest(DigestType::Sha256, &[0xAB; 32]).unwrap();
        entry.xattr_add_entry(b"user.key", b"val");
        assert!(entry.sparse_add_entry(0, 512));
        assert!(entry.sparse_add_entry(2048, 512));
        entry
            .acl_add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_READ,
                ARCHIVE_ENTRY_ACL_USER,
                501,
                Some("bob"),
            )
            .unwrap();

        let mut cloned = entry.clone_entry();
        assert_eq!(cloned, entry);
        assert_eq!(cloned.digest(DigestType::Sha256), Some(&[0xAB; 32][..]));
        assert_eq!(
            cloned.mac_metadata(),
            Some(&b"\x00\x05\x16\x07appledouble"[..])
        );
        assert_eq!(cloned.xattr_count(), 1);
        assert_eq!(cloned.sparse_count(), 2);
        // 3 standard POSIX.1e base entries (USER_OBJ/GROUP_OBJ/OTHER) + 1 extended user entry.
        assert_eq!(cloned.acl_count(ARCHIVE_ENTRY_ACL_TYPE_ACCESS), 4);

        // Mutating clone leaves original untouched.
        cloned.set_pathname("other.txt");
        cloned.set_size(99);
        assert_eq!(entry.pathname(), Some("dir/file.txt"));
        assert_eq!(entry.size(), 4096);

        // Clearing resets every field.
        entry.clear();
        assert_eq!(entry, ArchiveEntry::new());
        assert_eq!(entry.mode(), 0);
        assert_eq!(entry.pathname(), None);
        assert_eq!(entry.digest(DigestType::Sha256), None);
        assert_eq!(entry.mac_metadata(), None);
        assert_eq!(entry.xattr_count(), 0);
        assert_eq!(entry.sparse_count(), 0);
        assert_eq!(entry.acl_types(), 0);
    }

    #[test]
    fn timestamps_normalization_and_unset() {
        let mut e = ArchiveEntry::new();

        // Positive nanosecond overflow rolls into seconds.
        e.set_mtime(100, 2_500_000_000);
        assert!(e.mtime_is_set());
        assert_eq!(e.mtime(), 102);
        assert_eq!(e.mtime_nsec(), 500_000_000);

        // Negative nanoseconds borrow from seconds (matches FIX_NS in archive_entry.c).
        e.set_atime(10, -1);
        assert!(e.atime_is_set());
        assert_eq!(e.atime(), 9);
        assert_eq!(e.atime_nsec(), 999_999_999);

        e.set_ctime(10, -1_500_000_000);
        assert!(e.ctime_is_set());
        assert_eq!(e.ctime(), 8);
        assert_eq!(e.ctime_nsec(), 500_000_000);

        e.set_birthtime(-5, -1_000_000_000);
        assert!(e.birthtime_is_set());
        assert_eq!(e.birthtime(), -6);
        assert_eq!(e.birthtime_nsec(), 0);

        e.unset_atime();
        e.unset_birthtime();
        e.unset_ctime();
        e.unset_mtime();
        assert!(!e.atime_is_set() && e.atime() == 0 && e.atime_nsec() == 0);
        assert!(!e.birthtime_is_set() && e.birthtime() == 0 && e.birthtime_nsec() == 0);
        assert!(!e.ctime_is_set() && e.ctime() == 0 && e.ctime_nsec() == 0);
        assert!(!e.mtime_is_set() && e.mtime() == 0 && e.mtime_nsec() == 0);
    }

    #[test]
    fn numeric_clamping_devices_and_mode_fields() {
        let mut e = ArchiveEntry::new();

        // Clamping negative uid/gid/size; negative ino unsets AE_SET_INO.
        e.set_uid(-10);
        assert!(e.uid_is_set());
        assert_eq!(e.uid(), 0);

        e.set_gid(-5);
        assert!(e.gid_is_set());
        assert_eq!(e.gid(), 0);

        e.set_size(-123);
        assert!(e.size_is_set());
        assert_eq!(e.size(), 0);

        e.set_size(12345);
        assert_eq!(e.size(), 12345);
        e.unset_size();
        assert!(!e.size_is_set());
        assert_eq!(e.size(), 0);

        e.set_ino(999);
        assert!(e.ino_is_set());
        assert_eq!(e.ino(), 999);
        e.set_ino(-1);
        assert!(!e.ino_is_set());
        assert_eq!(e.ino(), 999);

        // Mode, filetype, perm independence.
        e.set_filetype(AE_IFDIR);
        assert!(e.filetype_is_set());
        assert!(!e.perm_is_set());
        assert_eq!(e.filetype(), AE_IFDIR);
        assert_eq!(e.file_type(), FileType::Directory);
        assert_eq!(e.file_type().as_probe_str(), "dir");

        e.set_perm(0o750 | AE_ISGID);
        assert!(e.perm_is_set());
        assert_eq!(e.filetype(), AE_IFDIR);
        assert_eq!(e.perm(), 0o2750);
        assert_eq!(e.mode(), AE_IFDIR | 0o2750);

        // Lazy dev/rdev breakdown.
        assert_eq!(e.rdev(), 0);
        assert_eq!(e.rdevmajor(), 0);
        assert_eq!(e.rdevminor(), 0);

        e.set_devmajor(4);
        e.set_devminor(12);
        assert!(e.dev_is_set());
        assert_eq!(e.devmajor(), 4);
        assert_eq!(e.devminor(), 12);
        assert_eq!(e.dev(), native_makedev(4, 12));

        let combined_rdev = native_makedev(8, 2);
        e.set_rdev(combined_rdev);
        assert!(e.rdev_is_set());
        assert_eq!(e.rdev(), combined_rdev);
        assert_eq!(e.rdevmajor(), 8);
        assert_eq!(e.rdevminor(), 2);

        e.set_rdevmajor(10);
        assert_eq!(e.rdevmajor(), 10);
        assert_eq!(e.rdevminor(), 0);
        e.set_rdevminor(22);
        assert_eq!(e.rdevmajor(), 10);
        assert_eq!(e.rdevminor(), 22);
        assert_eq!(e.rdev(), native_makedev(10, 22));
    }

    #[test]
    fn hardlink_symlink_exclusivity_and_link_helpers() {
        let mut e = ArchiveEntry::new();

        // Setting hardlink sets AE_SET_HARDLINK and clears AE_SET_SYMLINK.
        e.set_hardlink("orig.txt");
        assert!(e.hardlink_is_set());
        assert!(!e.symlink_is_set());
        assert_eq!(e.hardlink(), Some("orig.txt"));
        assert_eq!(e.symlink(), None);

        // Clearing symlink while hardlink is set is a no-op.
        e.unset_symlink();
        assert!(e.hardlink_is_set());
        assert_eq!(e.hardlink(), Some("orig.txt"));

        // Setting symlink switches from hardlink to symlink.
        e.set_symlink("/target/path");
        assert!(e.symlink_is_set());
        assert!(!e.hardlink_is_set());
        assert_eq!(e.symlink(), Some("/target/path"));
        assert_eq!(e.hardlink(), None);

        // Clearing hardlink while symlink is set is a no-op.
        e.unset_hardlink();
        assert!(e.symlink_is_set());
        assert_eq!(e.symlink(), Some("/target/path"));

        // set_link updates symlink when symlink is already set.
        e.set_link("/new/symlink");
        assert!(e.symlink_is_set());
        assert!(!e.hardlink_is_set());
        assert_eq!(e.symlink(), Some("/new/symlink"));

        // Reclassify symlink -> hardlink -> symlink.
        e.set_link_to_hardlink();
        assert!(e.hardlink_is_set());
        assert!(!e.symlink_is_set());
        assert_eq!(e.hardlink(), Some("/new/symlink"));

        e.set_link_to_symlink();
        assert!(e.symlink_is_set());
        assert!(!e.hardlink_is_set());
        assert_eq!(e.symlink(), Some("/new/symlink"));

        // Symlink type.
        assert_eq!(e.symlink_type(), SymlinkType::Undefined);
        e.set_symlink_type(SymlinkType::Directory);
        assert_eq!(e.symlink_type(), SymlinkType::Directory);
        assert_eq!(e.symlink_type_raw(), AE_SYMLINK_TYPE_DIRECTORY);

        // Unset symlink properly when symlink is active.
        e.unset_symlink();
        assert!(!e.symlink_is_set());
        assert_eq!(e.symlink(), None);

        // Now set_link sets hardlink since symlink is unset.
        e.set_link("hard_target");
        assert!(e.hardlink_is_set());
        assert!(!e.symlink_is_set());
        assert_eq!(e.hardlink(), Some("hard_target"));
    }

    #[test]
    fn charset_aware_and_raw_byte_string_fields() {
        let mut e = ArchiveEntry::new();

        // Raw non-UTF-8 UNIX path bytes preserved intact.
        let raw = b"dir/non_utf8_\xFF\xFE.bin";
        e.set_pathname_bytes(raw);
        assert_eq!(e.pathname_bytes(), Some(raw.as_slice()));
        assert_eq!(e.pathname(), None);
        assert_eq!(
            e.pathname_lossy().as_deref(),
            Some("dir/non_utf8_\u{FFFD}\u{FFFD}.bin")
        );
        assert!(e.pathname_utf8(None).is_err());

        // CP437 -> UTF-8 via copy_pathname_l and back via pathname_l.
        let cp437_to_u8 =
            StringConv::with_normalization("CP437", "UTF-8", Normalization::None, false).unwrap();
        let u8_to_cp437 =
            StringConv::with_normalization("UTF-8", "CP437", Normalization::None, false).unwrap();

        assert!(e
            .copy_pathname_l(b"caf\x82.txt", Some(&cp437_to_u8))
            .unwrap());
        assert_eq!(e.pathname(), Some("café.txt"));
        assert_eq!(e.pathname_utf8(None).unwrap(), Some("café.txt"));

        let (encoded, clean) = e.pathname_l(Some(&u8_to_cp437)).unwrap().unwrap();
        assert!(clean);
        assert_eq!(encoded, b"caf\x82.txt");

        // pathname_mbs falls back to UTF-8 if target locale charset cannot represent the chars.
        let u8_to_ascii = StringConv::between("UTF-8", "US-ASCII", false).unwrap();
        let mut e2 = ArchiveEntry::new();
        e2.set_pathname_utf8("日本語.txt");
        let fallback_bytes = e2.pathname_mbs(Some(&u8_to_ascii)).unwrap().unwrap();
        assert_eq!(fallback_bytes, "日本語.txt".as_bytes());

        // Wide char & update_utf8 round-trips for uname/gname/sourcepath.
        assert!(e2.update_uname_utf8(Some("üser"), None).unwrap());
        assert_eq!(e2.uname(), Some("üser"));
        assert_eq!(e2.uname_w().unwrap(), Some(&['ü', 's', 'e', 'r'][..]));

        let gname_w: Vec<char> = "gröup".chars().collect();
        e2.copy_gname_w(Some(&gname_w));
        assert_eq!(e2.gname_utf8(None).unwrap(), Some("gröup"));

        e2.set_sourcepath("/var/tmp/test");
        assert_eq!(e2.sourcepath(), Some("/var/tmp/test"));
        assert_eq!(e2.sourcepath_path(), Some(PathBuf::from("/var/tmp/test")));
    }

    #[test]
    fn fflags_text_preservation_and_regeneration() {
        let mut e = ArchiveEntry::new();
        assert_eq!(e.fflags(), (0, 0));
        assert_eq!(e.fflags_text(), None);

        // Parsing preserves original text verbatim even with an unrecognized token.
        let invalid = e.copy_fflags_text("nodump,bogusflag,sappnd");
        assert_eq!(invalid, Some("bogusflag,sappnd"));
        assert_eq!(e.fflags_text(), Some("nodump,bogusflag,sappnd"));

        let expected = str_to_fflags_with_table("nodump,sappnd", platform_fileflags());
        assert_eq!(e.fflags(), (expected.set, expected.clear));
        assert_ne!(expected.set, 0);

        // Re-setting bitmaps clears verbatim text and regenerates canonical form.
        let (set, clear) = e.fflags();
        e.set_fflags(set, clear);
        let canonical = e.fflags_text().expect("canonical fflags text");
        assert!(canonical.contains("sappnd"));
        assert!(canonical.contains("nodump"));
        assert!(!canonical.contains("bogusflag"));

        // Wide-char fflags parsing.
        let wide: Vec<char> = "nosappnd dump unknown,,,".chars().collect();
        let bad_idx = e.copy_fflags_text_w(&wide);
        assert_eq!(bad_idx, Some(14));
        let (s2, c2) = e.fflags();
        assert_eq!(s2, 0);
        assert_eq!(c2, expected.set);
    }

    #[test]
    fn digests_encryption_and_strmode_with_acl() {
        let mut e = ArchiveEntry::new();

        // All 6 digest variants.
        assert_eq!(e.digest(DigestType::Md5), None);
        assert_eq!(e.digest_or_zero(DigestType::Md5), &[0u8; 16]);
        e.set_digest(DigestType::Md5, &[1u8; 16]).unwrap();
        e.set_digest(DigestType::Rmd160, &[2u8; 20]).unwrap();
        e.set_digest(DigestType::Sha1, &[3u8; 20]).unwrap();
        e.set_digest(DigestType::Sha256, &[4u8; 32]).unwrap();
        e.set_digest(DigestType::Sha384, &[5u8; 48]).unwrap();
        e.set_digest(DigestType::Sha512, &[6u8; 64]).unwrap();

        assert_eq!(e.digest(DigestType::Md5), Some(&[1u8; 16][..]));
        assert_eq!(e.digest(DigestType::Rmd160), Some(&[2u8; 20][..]));
        assert_eq!(e.digest(DigestType::Sha1), Some(&[3u8; 20][..]));
        assert_eq!(e.digest(DigestType::Sha256), Some(&[4u8; 32][..]));
        assert_eq!(e.digest(DigestType::Sha384), Some(&[5u8; 48][..]));
        assert_eq!(e.digest(DigestType::Sha512), Some(&[6u8; 64][..]));

        // Wrong digest length & invalid raw digest code return ARCHIVE_WARN.
        let err_len = e.set_digest(DigestType::Md5, &[0u8; 15]).unwrap_err();
        assert_eq!(err_len.status(), ArchiveStatus::Warn);
        let err_code = e.set_digest_raw(999, &[0u8; 16]).unwrap_err();
        assert_eq!(err_code.status(), ArchiveStatus::Warn);

        // Encryption flags.
        assert!(!e.is_encrypted());
        e.set_is_data_encrypted(true);
        assert!(e.is_data_encrypted());
        assert!(!e.is_metadata_encrypted());
        assert!(e.is_encrypted());
        e.set_is_metadata_encrypted(true);
        assert!(e.is_metadata_encrypted());
        e.set_is_data_encrypted(false);
        assert!(!e.is_data_encrypted());
        assert!(e.is_encrypted());
        e.set_is_metadata_encrypted(false);
        assert!(!e.is_encrypted());

        // strmode + ACL '+' indicator + acl_clear preserves mode!
        e.set_mode(AE_IFREG | 0o644);
        assert_eq!(e.strmode(), "-rw-r--r-- ");
        e.acl_add_entry(
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            ARCHIVE_ENTRY_ACL_READ,
            ARCHIVE_ENTRY_ACL_USER,
            1000,
            Some("alice"),
        )
        .unwrap();
        assert_eq!(e.strmode(), "-rw-r--r--+");
        e.acl_clear();
        assert_eq!(e.mode(), AE_IFREG | 0o644);
        assert_eq!(e.strmode(), "-rw-r--r-- ");

        // Unset filetype with hardlink produces 'h'.
        let mut h = ArchiveEntry::new();
        h.set_perm(0o755);
        h.set_hardlink("target");
        assert_eq!(h.strmode(), "hrwxr-xr-x ");
    }

    #[test]
    fn stat_caching_and_copy_stat_roundtrip() {
        let mut e = ArchiveEntry::new();
        let src = EntryStat {
            dev: native_makedev(1, 5),
            ino: 777_777,
            mode: AE_IFREG | 0o640,
            nlink: 3,
            uid: 501,
            gid: 20,
            rdev: native_makedev(0, 0),
            size: 8192,
            atime: 1_700_000_001,
            atime_nsec: 111_222_333,
            mtime: 1_700_000_002,
            mtime_nsec: 444_555_666,
            ctime: 1_700_000_003,
            ctime_nsec: 777_888_999,
            birthtime: Some((1_699_000_000, 123)),
        };

        e.copy_stat(&src);
        assert_eq!(*e.stat(), src);

        // Mutating a field invalidates the cached stat.
        e.set_size(16384);
        assert_eq!(e.stat().size, 16384);

        // Copying stat without birthtime unsets birthtime.
        let no_bt = EntryStat {
            birthtime: None,
            ..src
        };
        e.copy_stat(&no_bt);
        assert!(!e.birthtime_is_set());
        assert_eq!(e.stat().birthtime, None);

        // Copy real filesystem metadata from temp_dir without panicking.
        let meta = std::fs::metadata(std::env::temp_dir()).unwrap();
        let mut disk_entry = ArchiveEntry::new();
        disk_entry.copy_metadata(&meta);
        assert_eq!(disk_entry.file_type(), FileType::Directory);
        assert!(disk_entry.mtime_is_set());
    }

    #[test]
    fn sparse_and_xattr_stub_delegation() {
        let mut e = ArchiveEntry::new();
        e.set_size(4096);

        // Adjacent sparse segments coalesce.
        assert!(e.sparse_add_entry(0, 512));
        assert!(e.sparse_add_entry(512, 512));
        assert!(e.sparse_add_entry(2048, 1024));
        // Out-of-order / past-end / negative rejected cleanly.
        assert!(!e.sparse_add_entry(1024, 512));
        assert!(!e.sparse_add_entry(4000, 200));
        assert!(!e.sparse_add_entry(-1, 10));

        assert_eq!(e.sparse_reset(), 2);
        assert_eq!(e.sparse_next(), Some((0, 1024)));
        assert_eq!(e.sparse_next(), Some((2048, 1024)));
        assert_eq!(e.sparse_next(), None);

        // Single segment spanning the entire file is cleared as non-sparse.
        e.sparse_clear();
        assert!(e.sparse_add_entry(0, 4096));
        assert_eq!(e.sparse_count(), 0);

        // Xattrs preserve order and raw binary values.
        e.xattr_add_entry(b"user.a", b"\x00\x01\x02");
        e.xattr_add_entry(b"user.b", b"hello");
        assert_eq!(e.xattr_reset(), 2);
        assert_eq!(e.xattr_next(), Some((&b"user.a"[..], &b"\x00\x01\x02"[..])));
        assert_eq!(e.xattr_next(), Some((&b"user.b"[..], &b"hello"[..])));
        assert_eq!(e.xattr_next(), None);
    }
}
