//! Internal state, option flags, and constants for `bsdtar`.
//!
//! Mirrors `tar/bsdtar.h` and initialization defaults from `tar/bsdtar.c`.

use std::env;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use libarchive_cli::fe::{ModeSpec, Zeroizing};
use libarchive_pure::compat::{
    ArchiveMatch, ArchiveReadDisk, ExtractFlags, LinkResolver, LocalTimeZone, ReadDiskFlags,
    ARCHIVE_EXTRACT_SECURE_NODOTDOT, ARCHIVE_EXTRACT_SECURE_SYMLINKS, ARCHIVE_VERSION_ONLY_STRING,
};

use crate::creation_set::CreationSet;
use crate::subst::Substitution;

/// `bsdtar` version string (matches `BSDTAR_VERSION_STRING` / libarchive 3.8.12).
pub const BSDTAR_VERSION_STRING: &str = ARCHIVE_VERSION_ONLY_STRING;

/// Default tape/archive blocking size (`20 * 512 = 10240` bytes).
pub const DEFAULT_BYTES_PER_BLOCK: usize = 20 * 512;

/// Environment variable providing default archive reader options.
#[allow(dead_code)] // Used by read/write modules.
pub const ENV_READER_OPTIONS: &str = "TAR_READER_OPTIONS";

/// Environment variable providing default archive writer options.
#[allow(dead_code)] // Used by write module.
pub const ENV_WRITER_OPTIONS: &str = "TAR_WRITER_OPTIONS";

/// Magic prefix instructing libarchive to ignore options for inactive modules.
#[allow(dead_code)] // Used by read/write modules.
pub const IGNORE_WRONG_MODULE_NAME: &str = "__ignore_wrong_module_name__,";

/// Sentinel filename representing stdin/stdout.
pub const PATH_STDIO: &str = "-";

/// Default security extraction flags enabled unless `-P` is specified.
pub const SECURITY_EXTRACT_FLAGS: ExtractFlags = ExtractFlags::from_bits_truncate(
    ARCHIVE_EXTRACT_SECURE_SYMLINKS | ARCHIVE_EXTRACT_SECURE_NODOTDOT,
);

/// Default tape device path shown in `--help` and probed when `$TAPE` is unset.
#[cfg(target_os = "linux")]
pub const DEFAULT_TAPE_PATH: Option<&str> = Some("/dev/st0");
#[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
pub const DEFAULT_TAPE_PATH: Option<&str> = Some("/dev/tape");
#[cfg(not(all(unix, not(target_os = "macos"))))]
pub const DEFAULT_TAPE_PATH: Option<&str> = None;

/// Display string for default archive path in `--help`.
pub const DEFAULT_TAPE_DISPLAY: &str = match DEFAULT_TAPE_PATH {
    Some(path) => path,
    None => PATH_STDIO,
};

// ---------------------------------------------------------------------------
// Boolean option bitfield constants (`OPTFLAG_*` from `tar/bsdtar.h`)
// ---------------------------------------------------------------------------

/// `-a` / `--auto-compress`
pub const OPTFLAG_AUTO_COMPRESS: u32 = 0x0000_0001;
/// `-P` / `--absolute-paths` / `--insecure`
pub const OPTFLAG_ABSOLUTE_PATHS: u32 = 0x0000_0002;
/// `--chroot`
pub const OPTFLAG_CHROOT: u32 = 0x0000_0004;
/// `-q` / `--fast-read`
pub const OPTFLAG_FAST_READ: u32 = 0x0000_0008;
/// `--ignore-zeros`
pub const OPTFLAG_IGNORE_ZEROS: u32 = 0x0000_0010;
/// `-w` / `--confirmation` / `--interactive`
pub const OPTFLAG_INTERACTIVE: u32 = 0x0000_0020;
/// `-o` in extract mode (no owner)
pub const OPTFLAG_NO_OWNER: u32 = 0x0000_0040;
/// `-n` / `--no-recursion` / `--norecurse`
pub const OPTFLAG_NO_SUBDIRS: u32 = 0x0000_0080;
/// `--null`
pub const OPTFLAG_NULL: u32 = 0x0000_0100;
/// `--numeric-owner`
pub const OPTFLAG_NUMERIC_OWNER: u32 = 0x0000_0200;
/// `-o` (mode-dependent: old format in `-c`, no-owner in `-x`)
pub const OPTFLAG_O: u32 = 0x0000_0400;
/// `-O` / `--to-stdout`
pub const OPTFLAG_STDOUT: u32 = 0x0000_0800;
/// `--totals`
pub const OPTFLAG_TOTALS: u32 = 0x0000_1000;
/// `-U` / `--unlink` / `--unlink-first`
pub const OPTFLAG_UNLINK_FIRST: u32 = 0x0000_2000;
/// `-l` / `--check-links`
pub const OPTFLAG_WARN_LINKS: u32 = 0x0000_4000;
/// `--no-xattrs` / `--no-xattr`
pub const OPTFLAG_NO_XATTRS: u32 = 0x0000_8000;
/// `--xattrs`
pub const OPTFLAG_XATTRS: u32 = 0x0001_0000;
/// `--no-acls`
pub const OPTFLAG_NO_ACLS: u32 = 0x0002_0000;
/// `--acls`
pub const OPTFLAG_ACLS: u32 = 0x0004_0000;
/// `--no-fflags`
pub const OPTFLAG_NO_FFLAGS: u32 = 0x0008_0000;
/// `--fflags`
pub const OPTFLAG_FFLAGS: u32 = 0x0010_0000;
/// `--no-mac-metadata` / `--disable-copyfile`
pub const OPTFLAG_NO_MAC_METADATA: u32 = 0x0020_0000;
/// `--mac-metadata`
pub const OPTFLAG_MAC_METADATA: u32 = 0x0040_0000;
/// `--no-read-sparse`
pub const OPTFLAG_NO_READ_SPARSE: u32 = 0x0080_0000;
/// `--read-sparse`
pub const OPTFLAG_READ_SPARSE: u32 = 0x0100_0000;

/// VCS metadata file patterns excluded by `--exclude-vcs` (matches `vcs_files[]`
/// in `tar/bsdtar.c`).
pub const VCS_FILES: &[&str] = &[
    // CVS
    "CVS",
    ".cvsignore",
    // RCS
    "RCS",
    // SCCS
    "SCCS",
    // SVN
    ".svn",
    // git
    ".git",
    ".gitignore",
    ".gitattributes",
    ".gitmodules",
    // Arch
    ".arch-ids",
    "{arch}",
    "=RELEASE-ID",
    "=meta-update",
    "=update",
    // Bazaar
    ".bzr",
    ".bzrignore",
    ".bzrtags",
    // Mercurial
    ".hg",
    ".hgignore",
    ".hgtags",
    // darcs
    "_darcs",
];

// ---------------------------------------------------------------------------
// Parsed option identifiers (short chars + long-only `OPTION_*` enum)
// ---------------------------------------------------------------------------

/// Option identifier returned by [`crate::cmdline::bsdtar_getopt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TarOption {
    /// A single-character short option (e.g. `'c'`, `'x'`, `'f'`, `'z'`).
    Short(char),
    /// Long-only option without a single-character short equivalent.
    Acls,
    B64Encode,
    CheckLinks,
    Chroot,
    ClearNochangeFflags,
    Exclude,
    ExcludeVcs,
    Fflags,
    Format,
    Gid,
    Gname,
    Group,
    Grzip,
    Help,
    HfsCompression,
    IgnoreZeros,
    Include,
    KeepNewerFiles,
    Lrzip,
    Lz4,
    Lzip,
    Lzma,
    Lzop,
    MacMetadata,
    NewerCtime,
    NewerCtimeThan,
    NewerMtime,
    NewerMtimeThan,
    Nodump,
    NoPreserveHfsCompression,
    NoAcls,
    NoFflags,
    NoMacMetadata,
    NoReadSparse,
    NoSafeWrites,
    NoSameOwner,
    NoSamePermissions,
    NoXattrs,
    Null,
    NumericOwner,
    OlderCtime,
    OlderCtimeThan,
    OlderMtime,
    OlderMtimeThan,
    OneFileSystem,
    Options,
    Owner,
    Passphrase,
    Posix,
    ReadSparse,
    SafeWrites,
    SameOwner,
    StripComponents,
    Totals,
    Uid,
    Uname,
    UseCompressProgram,
    Uuencode,
    Version,
    Xattrs,
    Zstd,
    Mtime,
    ClampMtime,
    Mode,
    /// Unrecognized, ambiguous, or malformed option (mirrors `'?'` in C).
    Unknown,
}

/// Internal state machine for [`crate::cmdline::bsdtar_getopt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GetoptState {
    #[default]
    Start,
    OldTar,
    NextWord,
    Short,
    Long,
}

/// Full runtime state for `bsdtar`, mirroring `struct bsdtar` in `tar/bsdtar.h`.
#[allow(dead_code)] // Fields are populated by cmdline and consumed by read/write/subst.
pub struct Bsdtar {
    // Options
    /// `-f filename` (`None` means stdio after `-` resolution).
    pub filename: Option<String>,
    /// Deferred `-C dir` target.
    pub pending_chdir: Option<String>,
    /// `-T` / `-I` file list path.
    pub names_from_file: Option<String>,
    /// `-b` block size in bytes (default `20 * 512`).
    pub bytes_per_block: usize,
    /// Last-block padding size (`None` lets libarchive choose its default).
    pub bytes_in_last_block: Option<usize>,
    /// Verbosity level (`-v`, also incremented by `-t`).
    pub verbose: i32,
    /// Bitfield of `OPTFLAG_*` boolean flags.
    pub flags: u32,
    /// Extraction behavior flags (`ARCHIVE_EXTRACT_*`).
    pub extract_flags: ExtractFlags,
    /// Disk-reading behavior flags (`ARCHIVE_READDISK_*`).
    pub readdisk_flags: ReadDiskFlags,
    /// `--strip-components` count.
    pub strip_components: usize,
    /// `--gid` / `--group` numeric GID override.
    pub gid: Option<i64>,
    /// `--gname` / `--group` group name override.
    pub gname: Option<String>,
    /// `--uid` / `--owner` numeric UID override.
    pub uid: Option<i64>,
    /// `--uname` / `--owner` user name override.
    pub uname: Option<String>,
    /// `--mode` compiled symbolic/octal mode specification.
    pub file_mode: Option<ModeSpec>,
    /// `--passphrase` secret (automatically zeroized on drop).
    pub passphrase: Option<Zeroizing<String>>,
    /// Program mode: `'c'`, `'t'`, `'r'`, `'u'`, or `'x'`.
    pub mode: Option<char>,
    /// Symlink traversal mode: `'H'` or `'L'`.
    pub symlink_mode: Option<char>,
    /// `--options` raw comma-separated option string.
    pub option_options: Option<String>,
    /// Whether to display day before month in `-tv` output.
    pub day_first: bool,
    /// Whether `--mtime` was specified.
    pub has_mtime: bool,
    /// Whether `--clamp-mtime` was specified.
    pub clamp_mtime: bool,
    /// `--mtime` Unix epoch timestamp in seconds.
    pub mtime: i64,
    /// Output format and compression filter chain.
    pub cset: CreationSet,

    // Option parser state
    /// Current state of `bsdtar_getopt`.
    pub getopt_state: GetoptState,
    /// Current argument word being scanned by `bsdtar_getopt`.
    pub getopt_word: String,
    /// Current byte offset within `getopt_word`.
    pub getopt_pos: usize,

    // Argument vector & miscellaneous state
    /// Full command-line argument vector (including `argv[0]`).
    pub args: Vec<String>,
    /// Cursor into `args` pointing at the next unconsumed argument.
    pub arg_index: usize,
    /// Option argument captured by the most recent `bsdtar_getopt` call.
    pub argument: Option<String>,
    /// Dynamic column width for group + size/rdev in `list_item_verbose`.
    pub gs_width: usize,
    /// Dynamic column width for owner in `list_item_verbose`.
    pub u_width: usize,
    /// Effective UID of the current process.
    pub user_uid: u32,
    /// Process exit status (`0` on success, `1` on delayed error).
    pub return_value: i32,
    /// Whether a leading `'/'` or drive-letter strip warning was already emitted.
    pub warned_lead_slash: bool,
    /// State flag for `-C` handling while streaming `-T` filenames.
    pub next_line_is_dir: bool,
    /// Reference startup timestamp (Unix seconds) for `--mtime` & `-tv`.
    pub now: i64,
    /// Local timezone used for `-tv` date formatting.
    pub tz: LocalTimeZone,

    // Subsystem state
    /// Active disk reader used during archive creation/update (`write.rs`).
    pub diskreader: Option<ArchiveReadDisk>,
    /// Hardlink resolver used during archive creation/update (`write.rs`).
    pub resolver: Option<LinkResolver>,
    /// Reusable I/O copy buffer (`write.rs`).
    pub buff: Vec<u8>,
    /// Pattern, time, and owner inclusion/exclusion matcher.
    pub matching: ArchiveMatch,
    /// Compiled `-s` pathname substitution rules (`subst.rs`).
    pub substitution: Option<Substitution>,
    /// Reusable zeroizing buffer for interactive passphrase prompts (`util.rs`).
    pub ppbuff: Option<Zeroizing<String>>,
}

impl Default for Bsdtar {
    fn default() -> Self {
        Self::new()
    }
}

impl Bsdtar {
    /// Construct a new `Bsdtar` instance with standard 3.8.12 defaults.
    pub fn new() -> Self {
        let user_uid = current_effective_uid();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Self::with_env(user_uid, now, LocalTimeZone::local(), true)
    }

    /// Construct a `Bsdtar` instance with explicit `user_uid`, `now`, and
    /// `LocalTimeZone` (useful for deterministic unit tests).
    pub fn with_env(user_uid: u32, now: i64, tz: LocalTimeZone, probe_env: bool) -> Self {
        let mut extract_flags = ExtractFlags::TIME | SECURITY_EXTRACT_FLAGS;

        #[cfg(unix)]
        if user_uid == 0 {
            extract_flags |= ExtractFlags::OWNER
                | ExtractFlags::PERM
                | ExtractFlags::ACL
                | ExtractFlags::XATTR
                | ExtractFlags::FFLAGS
                | ExtractFlags::MAC_METADATA;
        }

        #[allow(unused_mut)]
        let mut readdisk_flags = ReadDiskFlags::MAC_COPYFILE;
        #[cfg(target_os = "macos")]
        {
            if probe_env && env::var_os("COPYFILE_DISABLE").is_some() {
                readdisk_flags -= ReadDiskFlags::MAC_COPYFILE;
            }
            // On macOS ACLs are archived with copyfile() (--mac-metadata);
            // translation to NFSv4 ACLs must be requested explicitly via --acls.
            readdisk_flags |= ReadDiskFlags::NO_ACL;
        }

        let default_filename = if probe_env {
            resolve_default_filename()
        } else {
            PATH_STDIO.to_owned()
        };

        Self {
            filename: Some(default_filename),
            pending_chdir: None,
            names_from_file: None,
            bytes_per_block: DEFAULT_BYTES_PER_BLOCK,
            bytes_in_last_block: None,
            verbose: 0,
            flags: 0,
            extract_flags,
            readdisk_flags,
            strip_components: 0,
            gid: None,
            gname: None,
            uid: None,
            uname: None,
            file_mode: None,
            passphrase: None,
            mode: None,
            symlink_mode: None,
            option_options: None,
            day_first: false,
            has_mtime: false,
            clamp_mtime: false,
            mtime: 0,
            cset: CreationSet::new(),
            getopt_state: GetoptState::Start,
            getopt_word: String::new(),
            getopt_pos: 0,
            args: Vec::new(),
            arg_index: 0,
            argument: None,
            gs_width: 0,
            u_width: 0,
            user_uid,
            return_value: 0,
            warned_lead_slash: false,
            next_line_is_dir: false,
            now,
            tz,
            diskreader: None,
            resolver: None,
            buff: Vec::new(),
            matching: ArchiveMatch::with_now(now),
            substitution: None,
            ppbuff: None,
        }
    }

    /// Return the slice of unconsumed positional arguments after option parsing.
    #[allow(dead_code)] // Used by read/write modules and tests.
    #[inline]
    pub fn remaining_args(&self) -> &[String] {
        self.args.get(self.arg_index..).unwrap_or(&[])
    }

    /// Return `true` if all bits in `flag` are set in `self.flags`.
    #[inline]
    pub const fn has_flag(&self, flag: u32) -> bool {
        (self.flags & flag) != 0
    }

    /// Set a bit in `self.flags`.
    #[inline]
    pub fn set_flag(&mut self, flag: u32) {
        self.flags |= flag;
    }

    /// Clear a bit in `self.flags`.
    #[inline]
    pub fn clear_flag(&mut self, flag: u32) {
        self.flags &= !flag;
    }
}

/// Signal-report check matching `need_report()` in `tar/bsdtar.c`.
///
/// Always returns `false` in 100% safe Rust without raw signal handlers.
#[allow(dead_code)] // Used by read/write modules.
#[inline]
pub const fn need_report() -> bool {
    false
}

/// Safe lookup of the process's effective UID.
#[cfg(unix)]
fn current_effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(not(unix))]
fn current_effective_uid() -> u32 {
    1000
}

/// Resolve the default archive path from `$TAPE`, platform default tape device
/// (if present on disk), or `"-"` (stdio).
fn resolve_default_filename() -> String {
    if let Ok(tape) = env::var("TAPE") {
        return tape;
    }
    if let Some(deftape) = DEFAULT_TAPE_PATH {
        if Path::new(deftape).exists() {
            return deftape.to_owned();
        }
    }
    PATH_STDIO.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_bsdtar_3_8_12() {
        let non_root = Bsdtar::with_env(1000, 1_700_000_000, LocalTimeZone::utc(), false);
        assert_eq!(non_root.bytes_per_block, 10_240);
        assert_eq!(non_root.bytes_in_last_block, None);
        assert_eq!(non_root.filename.as_deref(), Some("-"));
        assert!(non_root.extract_flags.contains(ExtractFlags::TIME));
        assert!(non_root
            .extract_flags
            .contains(ExtractFlags::SECURE_SYMLINKS));
        assert!(non_root
            .extract_flags
            .contains(ExtractFlags::SECURE_NODOTDOT));
        assert!(!non_root.extract_flags.contains(ExtractFlags::OWNER));
        assert!(!non_root.extract_flags.contains(ExtractFlags::PERM));
        assert_eq!(non_root.return_value, 0);
        assert_eq!(non_root.uid, None);
        assert_eq!(non_root.gid, None);
        assert!(!need_report());

        #[cfg(unix)]
        {
            let root = Bsdtar::with_env(0, 1_700_000_000, LocalTimeZone::utc(), false);
            assert!(root.extract_flags.contains(ExtractFlags::OWNER));
            assert!(root.extract_flags.contains(ExtractFlags::PERM));
            assert!(root.extract_flags.contains(ExtractFlags::ACL));
            assert!(root.extract_flags.contains(ExtractFlags::XATTR));
            assert!(root.extract_flags.contains(ExtractFlags::FFLAGS));
            assert!(root.extract_flags.contains(ExtractFlags::MAC_METADATA));
        }
    }

    #[test]
    fn flag_helpers_set_and_clear_bits() {
        let mut bsdtar = Bsdtar::with_env(1000, 0, LocalTimeZone::utc(), false);
        assert!(!bsdtar.has_flag(OPTFLAG_AUTO_COMPRESS));
        bsdtar.set_flag(OPTFLAG_AUTO_COMPRESS | OPTFLAG_TOTALS);
        assert!(bsdtar.has_flag(OPTFLAG_AUTO_COMPRESS));
        assert!(bsdtar.has_flag(OPTFLAG_TOTALS));
        bsdtar.clear_flag(OPTFLAG_AUTO_COMPRESS);
        assert!(!bsdtar.has_flag(OPTFLAG_AUTO_COMPRESS));
        assert!(bsdtar.has_flag(OPTFLAG_TOTALS));
    }
}
