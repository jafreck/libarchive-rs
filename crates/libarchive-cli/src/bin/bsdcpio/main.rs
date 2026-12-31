//! `bsdcpio` CLI frontend routed through `libarchive` and `libarchive-fe`.

#![forbid(unsafe_code)]

mod cmdline;

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use libarchive_cli::fe::{
    lafe_errc, lafe_getline, lafe_getprogname, lafe_readpassphrase, lafe_setprogname, lafe_warnc,
    lafe_warnc_to, LineReader, Zeroizing,
};
use libarchive_pure::compat::unix_to_local_with_tz;
use libarchive_pure::compat::{
    archive_version_details, ArchiveEntry, ArchiveMetadata, ArchiveReadDisk, ArchiveReader,
    ArchiveReaderExt, ArchiveResult, ArchiveStatus, ArchiveWriteDisk, ArchiveWriter,
    ArchiveWriterExt, ExtractFlags, LinkResolver, LocalTimeZone, AE_IFBLK, AE_IFCHR, AE_IFDIR,
    AE_IFREG, ARCHIVE_VERSION_ONLY_STRING,
};
use rustix::fs::{
    futimens, linkat, mkdirat, openat, statat, unlinkat, utimensat, AtFlags,
    FileType as RustixFileType, Mode, Nsecs, OFlags, RawMode, Secs, Stat, Timespec, Timestamps,
    CWD,
};
use rustix::io::Errno;

use crate::cmdline::{
    owner_parse, parse_blocksize, Cpio, CpioAddFilter, CpioCompress, CpioMode, CpioOption,
};

/// Fixed hash-table size for UID/GID -> name caches, matching `cpio/cpio.c`.
const NAME_CACHE_SIZE: usize = 101;

/// Maximum interactive passphrase byte length, matching `PPBUFF_SIZE` in `cpio/cpio.c`.
const PASSPHRASE_MAX_LEN: usize = 1024;

/// Streaming file copy buffer size (16 KiB, matching `entry_to_archive` in `cpio/cpio.c`).
const COPY_BUF_SIZE: usize = 16 * 1024;

/// Maximum number of path components permitted during dirfd-relative traversal
/// (matches `MAX_PATH_COMPONENTS` in `libarchive-disk`).
const MAX_PATH_COMPONENTS: usize = 4_096;

/// Half-year threshold (in seconds) for switching `ls -l`-style verbose dates
/// between `HH:MM` and `YYYY`, matching `365.0 * 86400 / 2` in `cpio/cpio.c`.
const HALF_YEAR_SECS: i64 = 365 * 86_400 / 2;

const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

const LONG_HELP_MSG: &str = "\
First option must be a mode specifier:
  -i Input  -o Output  -p Pass
Common Options:
  -v Verbose filenames     -V  one dot per file
Create: %p -o [options]  < [list of files] > [archive]
  -J,-y,-z,--lzma  Compress archive with xz/bzip2/gzip/lzma
  --format {pwb|bin|odc|newc|ustar}  Select archive format
List: %p -it < [archive]
Extract: %p -i [options] < [archive]
";

/// Outcome of parsing and validating `bsdcpio` command-line options.
#[derive(Debug, PartialEq, Eq)]
enum ParseAction {
    /// Options and positional arguments are valid; execute the selected mode.
    Execute,
    /// Print `--help` output followed by version info and exit 0.
    Help,
    /// Print `--version` output and exit 0.
    Version,
    /// Print brief usage to stderr and exit 1.
    Usage,
    /// Emit a fatal error diagnostic via `lafe_errc(1, 0, ...)` and exit 1.
    Error(String),
}

/// Fatal execution error that terminates `bsdcpio` with exit status 1.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FatalError {
    errno: i32,
    message: String,
    already_reported: bool,
}

impl FatalError {
    fn new(errno: i32, message: impl Into<String>) -> Self {
        Self {
            errno,
            message: message.into(),
            already_reported: false,
        }
    }

    fn already_reported() -> Self {
        Self {
            errno: 0,
            message: String::new(),
            already_reported: true,
        }
    }
}

/// Runtime I/O streams and injectable hooks for `mode_out`, `mode_in`,
/// `mode_list`, and `mode_pass`.
struct RunHooks<'a> {
    stdout: &'a mut dyn Write,
    stderr: &'a mut dyn Write,
    rename_entry: &'a mut dyn FnMut(&mut ArchiveEntry),
    passphrase_prompt: Option<&'a mut (dyn FnMut() -> Option<String> + Send)>,
    extract_root: Option<&'a Path>,
}

impl<'a> RunHooks<'a> {
    fn warn(&mut self, errno: i32, msg: impl fmt::Display) {
        let _ = lafe_warnc_to(&mut self.stderr, errno, msg);
    }

    fn warn_io(&mut self, err: &io::Error, msg: impl fmt::Display) {
        if let Some(code) = err.raw_os_error() {
            let _ = lafe_warnc_to(&mut self.stderr, code, msg);
        } else {
            let _ = lafe_warnc_to(&mut self.stderr, 0, format_args!("{msg}: {err}"));
        }
    }

    fn write_block_count(&mut self, bytes: u64) {
        let blocks = bytes.saturating_add(511) / 512;
        let unit = if blocks == 1 { "block" } else { "blocks" };
        let _ = writeln!(self.stderr, "{blocks} {unit}");
    }
}

// ---------------------------------------------------------------------------
// Fixed-size UID/GID -> name caches (struct name_cache in cpio/cpio.c)
// ---------------------------------------------------------------------------

struct NameCache {
    slots: Vec<Option<(i64, String)>>,
}

impl NameCache {
    fn new() -> Self {
        Self {
            slots: vec![None; NAME_CACHE_SIZE],
        }
    }

    fn lookup_or_insert<F>(&mut self, id: i64, lookup_fn: F) -> &str
    where
        F: FnOnce(i64) -> Option<String>,
    {
        let slot = (id.unsigned_abs() % (NAME_CACHE_SIZE as u64)) as usize;
        let hit = matches!(self.slots[slot].as_ref(), Some((cached_id, _)) if *cached_id == id);
        if !hit {
            let resolved = lookup_fn(id).unwrap_or_else(|| id.to_string());
            self.slots[slot] = Some((id, resolved));
        }
        self.slots[slot]
            .as_ref()
            .map(|(_, name)| name.as_str())
            .unwrap_or("")
    }
}

struct NameCaches {
    uname: NameCache,
    gname: NameCache,
}

impl NameCaches {
    fn new() -> Self {
        Self {
            uname: NameCache::new(),
            gname: NameCache::new(),
        }
    }
}

fn system_uname(id: i64) -> Option<String> {
    let uid_u32 = u32::try_from(id).ok()?;
    let user = uzers::get_user_by_uid(uid_u32)?;
    Some(user.name().to_string_lossy().into_owned())
}

fn system_gname(id: i64) -> Option<String> {
    let gid_u32 = u32::try_from(id).ok()?;
    let group = uzers::get_group_by_gid(gid_u32)?;
    Some(group.name().to_string_lossy().into_owned())
}

// ---------------------------------------------------------------------------
// Unified output target abstraction for mode_out (ArchiveWriter) and
// mode_pass (ArchiveWriteDisk)
// ---------------------------------------------------------------------------

trait OutputTarget {
    fn write_header_entry(&mut self, entry: &mut ArchiveEntry) -> ArchiveResult<ArchiveStatus>;
    fn write_data(&mut self, buf: &[u8]) -> ArchiveResult<usize>;
    fn error_string(&self) -> Option<&str>;
}

impl OutputTarget for ArchiveWriter<'_> {
    fn write_header_entry(&mut self, entry: &mut ArchiveEntry) -> ArchiveResult<ArchiveStatus> {
        self.write_header(entry)
    }

    fn write_data(&mut self, buf: &[u8]) -> ArchiveResult<usize> {
        ArchiveWriter::write_data(self, buf)
    }

    fn error_string(&self) -> Option<&str> {
        ArchiveWriter::error_string(self)
    }
}

impl OutputTarget for ArchiveWriteDisk {
    fn write_header_entry(&mut self, entry: &mut ArchiveEntry) -> ArchiveResult<ArchiveStatus> {
        ArchiveWriteDisk::write_header_entry(self, entry).map(|()| ArchiveStatus::Ok)
    }

    fn write_data(&mut self, buf: &[u8]) -> ArchiveResult<usize> {
        ArchiveWriteDisk::write_data(self, buf)
    }

    fn error_string(&self) -> Option<&str> {
        ArchiveWriteDisk::error_string(self)
    }
}

// ---------------------------------------------------------------------------
// Platform path byte helpers
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn bytes_to_path(bytes: &[u8]) -> Cow<'_, Path> {
    Cow::Borrowed(Path::new(OsStr::from_bytes(bytes)))
}

#[cfg(not(unix))]
fn bytes_to_path(bytes: &[u8]) -> Cow<'_, Path> {
    match String::from_utf8_lossy(bytes) {
        Cow::Borrowed(s) => Cow::Borrowed(Path::new(s)),
        Cow::Owned(s) => Cow::Owned(std::path::PathBuf::from(s)),
    }
}

#[cfg(unix)]
fn os_str_to_bytes(s: &OsStr) -> Cow<'_, [u8]> {
    Cow::Borrowed(s.as_bytes())
}

#[cfg(not(unix))]
fn os_str_to_bytes(s: &OsStr) -> Cow<'_, [u8]> {
    match s.to_string_lossy() {
        Cow::Borrowed(text) => Cow::Borrowed(text.as_bytes()),
        Cow::Owned(text) => Cow::Owned(text.into_bytes()),
    }
}

/// Apply all command-line options and mode-combination sanity checks to `cpio`,
/// matching `main()` in `cpio/cpio.c`.
fn parse_options(cpio: &mut Cpio) -> ParseAction {
    while let Some(opt) = cpio.getopt() {
        match opt {
            CpioOption::Short(b'0') => cpio.option_null = true,
            CpioOption::Short(b'6') => cpio.option_pwb = true,
            CpioOption::Short(b'7') => cpio.format = Some("bin".to_owned()),
            CpioOption::Short(b'A') => cpio.option_append = true,
            CpioOption::Short(b'a') => cpio.option_atime_restore = true,
            CpioOption::Short(b'B') => cpio.bytes_per_block = 5120,
            CpioOption::B64Encode => cpio.add_filter = Some(CpioAddFilter::B64Encode),
            CpioOption::Short(b'C') => {
                let arg = cpio
                    .argument
                    .as_deref()
                    .map(|s| s.to_string_lossy())
                    .unwrap_or_default();
                match parse_blocksize(&arg) {
                    Ok(bs) => cpio.bytes_per_block = bs,
                    Err(msg) => return ParseAction::Error(msg),
                }
            }
            CpioOption::Short(b'c') => cpio.format = Some("odc".to_owned()),
            CpioOption::Short(b'd') => cpio.extract_flags.remove(ExtractFlags::NO_AUTODIR),
            CpioOption::Short(b'E') => {
                if let Some(path) = cpio.argument.take() {
                    if let Err(err) = cpio
                        .matching
                        .include_pattern_from_file(Path::new(&path), cpio.option_null)
                    {
                        return ParseAction::Error(err.message().to_owned());
                    }
                }
            }
            CpioOption::Short(b'F') | CpioOption::Short(b'I') | CpioOption::Short(b'O') => {
                cpio.filename = cpio.argument.take();
            }
            CpioOption::Short(b'f') => {
                if let Some(pat) = cpio.argument.take() {
                    let pat_str = pat.to_string_lossy();
                    if let Err(err) = cpio.matching.exclude_pattern(&pat_str) {
                        return ParseAction::Error(err.message().to_owned());
                    }
                }
            }
            CpioOption::Grzip => cpio.compress = Some(CpioCompress::Grzip),
            CpioOption::Short(b'H') => {
                cpio.format = cpio
                    .argument
                    .take()
                    .map(|s| s.to_string_lossy().into_owned());
            }
            CpioOption::Short(b'h') => return ParseAction::Help,
            CpioOption::Short(b'i') => {
                if let Some(prev) = cpio.mode {
                    if prev != CpioMode::In {
                        return ParseAction::Error(format!(
                            "Cannot use both -i and -{}",
                            prev.flag_char()
                        ));
                    }
                }
                cpio.mode = Some(CpioMode::In);
            }
            CpioOption::Short(b'J') => cpio.compress = Some(CpioCompress::Xz),
            CpioOption::Short(b'j') | CpioOption::Short(b'y') => {
                cpio.compress = Some(CpioCompress::Bzip2);
            }
            CpioOption::Insecure => {
                cpio.extract_flags.remove(
                    ExtractFlags::SECURE_SYMLINKS
                        | ExtractFlags::SECURE_NODOTDOT
                        | ExtractFlags::SECURE_NOABSOLUTEPATHS,
                );
            }
            CpioOption::Short(b'L') => cpio.option_follow_links = true,
            CpioOption::Short(b'l') => cpio.option_link = true,
            CpioOption::Lrzip => cpio.compress = Some(CpioCompress::Lrzip),
            CpioOption::Lz4 => cpio.compress = Some(CpioCompress::Lz4),
            CpioOption::Lzma => cpio.compress = Some(CpioCompress::Lzma),
            CpioOption::Lzop => cpio.compress = Some(CpioCompress::Lzop),
            CpioOption::Zstd => cpio.compress = Some(CpioCompress::Zstd),
            CpioOption::Short(b'm') => cpio.extract_flags.insert(ExtractFlags::TIME),
            CpioOption::Short(b'n') => cpio.option_numeric_uid_gid = true,
            CpioOption::NoPreserveOwner => cpio.extract_flags.remove(ExtractFlags::OWNER),
            CpioOption::Short(b'o') => {
                if let Some(prev) = cpio.mode {
                    if prev != CpioMode::Out {
                        return ParseAction::Error(format!(
                            "Cannot use both -o and -{}",
                            prev.flag_char()
                        ));
                    }
                }
                cpio.mode = Some(CpioMode::Out);
            }
            CpioOption::Short(b'p') => {
                if let Some(prev) = cpio.mode {
                    if prev != CpioMode::Pass {
                        return ParseAction::Error(format!(
                            "Cannot use both -p and -{}",
                            prev.flag_char()
                        ));
                    }
                }
                cpio.mode = Some(CpioMode::Pass);
                cpio.extract_flags
                    .remove(ExtractFlags::SECURE_NODOTDOT | ExtractFlags::SECURE_NOABSOLUTEPATHS);
            }
            CpioOption::Passphrase => {
                cpio.passphrase = cpio
                    .argument
                    .take()
                    .map(|s| Zeroizing::new(s.to_string_lossy().into_owned()));
            }
            CpioOption::PreserveOwner => cpio.extract_flags.insert(ExtractFlags::OWNER),
            CpioOption::Quiet => cpio.quiet = true,
            CpioOption::Short(b'R') => {
                let spec = cpio
                    .argument
                    .as_deref()
                    .map(|s| s.to_string_lossy())
                    .unwrap_or_default();
                match owner_parse(&spec) {
                    Ok(owner) => cpio.apply_owner(owner),
                    Err(errmsg) => {
                        lafe_warnc(0, &errmsg);
                        return ParseAction::Usage;
                    }
                }
            }
            CpioOption::Short(b'r') => cpio.option_rename = true,
            CpioOption::Short(b't') => cpio.option_list = true,
            CpioOption::Short(b'u') => cpio.extract_flags.remove(ExtractFlags::NO_OVERWRITE_NEWER),
            CpioOption::Uuencode => cpio.add_filter = Some(CpioAddFilter::Uuencode),
            CpioOption::Short(b'v') => cpio.verbose = cpio.verbose.saturating_add(1),
            CpioOption::Short(b'V') => cpio.dot = cpio.dot.saturating_add(1),
            CpioOption::Version => return ParseAction::Version,
            CpioOption::Short(b'Z') => cpio.compress = Some(CpioCompress::Compress),
            CpioOption::Short(b'z') => cpio.compress = Some(CpioCompress::Gzip),
            CpioOption::Short(_) | CpioOption::Unknown => return ParseAction::Usage,
        }
    }

    // Sanity-check option combinations, matching `cpio/cpio.c`.
    if cpio.option_list && cpio.mode.is_none() {
        cpio.mode = Some(CpioMode::In);
    }
    if cpio.option_list && cpio.mode != Some(CpioMode::In) {
        return ParseAction::Error("Option -t requires -i".to_owned());
    }
    if cpio.option_numeric_uid_gid && !cpio.option_list {
        return ParseAction::Error("Option -n requires -it".to_owned());
    }
    if cpio.format.is_some() && cpio.mode != Some(CpioMode::Out) {
        return ParseAction::Error("Option --format requires -o".to_owned());
    }
    if cpio.option_link && cpio.mode != Some(CpioMode::Pass) {
        return ParseAction::Error("Option -l requires -p".to_owned());
    }
    if cpio.dot > 0 && cpio.verbose > 0 {
        cpio.dot = 0;
    }

    match cpio.mode {
        Some(CpioMode::Out) => {
            if cpio.format.is_none() {
                cpio.format = Some(if cpio.option_pwb { "pwb" } else { "cpio" }.to_owned());
            }
            let remaining = cpio.remaining_args().len();
            if remaining > 0 {
                return ParseAction::Error(format!(
                    "Too many arguments for -o mode (got {remaining}, expected 0)"
                ));
            }
        }
        Some(CpioMode::In) => {
            while let Some(arg) = cpio.pop_arg() {
                let pat = arg.to_string_lossy();
                if let Err(err) = cpio.matching.include_pattern(&pat) {
                    return ParseAction::Error(err.message().to_owned());
                }
            }
        }
        Some(CpioMode::Pass) => {
            let remaining = cpio.remaining_args();
            if remaining.is_empty() || remaining[0].is_empty() {
                return ParseAction::Error("-p mode requires a target directory".to_owned());
            }
            if remaining.len() > 1 {
                return ParseAction::Error(format!(
                    "Too many arguments for -p mode (got {}, expected 1)",
                    remaining.len()
                ));
            }
            cpio.destdir = cpio.pop_arg();
        }
        None => {
            return ParseAction::Error("Must specify one of -i, -o, or -p".to_owned());
        }
    }

    ParseAction::Execute
}

// ---------------------------------------------------------------------------
// Path normalization, passphrase prompting, and interactive rename
// ---------------------------------------------------------------------------

/// Strip leading Windows UNC/device prefixes, drive letters, slashes, and
/// leading `/..` segments, matching `remove_leading_slash()` in `cpio/cpio.c`.
fn remove_leading_slash(mut p: &[u8]) -> &[u8] {
    let is_sep = |b: u8| b == b'/' || b == b'\\';

    // Remove leading "//./", "//?/", or "//?/UNC/" (Windows absolute prefixes).
    if p.len() >= 4
        && is_sep(p[0])
        && is_sep(p[1])
        && (p[2] == b'.' || p[2] == b'?')
        && is_sep(p[3])
    {
        if p[2] == b'?'
            && p.len() >= 8
            && p[4].eq_ignore_ascii_case(&b'u')
            && p[5].eq_ignore_ascii_case(&b'n')
            && p[6].eq_ignore_ascii_case(&b'c')
            && is_sep(p[7])
        {
            p = &p[8..];
        } else {
            p = &p[4..];
        }
    }

    loop {
        let before = p;
        // Remove leading Windows drive letter ("C:").
        if p.len() >= 2 && p[0].is_ascii_alphabetic() && p[1] == b':' {
            p = &p[2..];
        }
        // Remove leading "/../", "//", etc.
        while let Some(&first) = p.first() {
            if !is_sep(first) {
                break;
            }
            if p.len() >= 4 && p[1] == b'.' && p[2] == b'.' && is_sep(p[3]) {
                // Remove "/..", leaving the next "/" for the next pass.
                p = &p[3..];
            } else {
                p = &p[1..];
            }
        }
        if p.len() == before.len() {
            break;
        }
    }

    p
}

/// Interactive passphrase callback matching `passphrase_callback()` in `cpio/cpio.c`.
fn read_passphrase_interactive() -> Option<String> {
    let pp = lafe_readpassphrase("Enter passphrase:", PASSPHRASE_MAX_LEN).ok()?;
    Some(pp.as_str().to_owned())
}

/// Prompt interactively on `/dev/tty` for a new entry pathname (`-r`),
/// matching `cpio_rename()` in `cpio/cpio.c`.
fn cpio_rename(entry: &mut ArchiveEntry) {
    let Ok(tty) = OpenOptions::new().read(true).write(true).open("/dev/tty") else {
        return;
    };
    let mut reader = BufReader::new(&tty);
    let mut writer = &tty;
    cpio_rename_with_io(entry, &mut reader, &mut writer);
}

/// Core interactive rename logic operating over arbitrary buffered reader and
/// prompt writer streams (POSIX.1-1996 semantics: blank/EOF skips entry, `.`
/// preserves original name, any other text sets the new name).
fn cpio_rename_with_io<R: BufRead, W: Write>(
    entry: &mut ArchiveEntry,
    input: &mut R,
    output: &mut W,
) {
    let orig = entry.pathname_bytes().unwrap_or(b"");
    let _ = output.write_all(orig);
    let _ = output.write_all(b" (Enter/./(new name))? ");
    let _ = output.flush();

    let mut buf = Vec::new();
    let n = match lafe_getline(input, &mut buf) {
        Ok(n) => n,
        Err(_) => {
            entry.unset_pathname();
            return;
        }
    };
    if n == 0 {
        // End-of-file is treated as a blank line (skip entry).
        entry.unset_pathname();
        return;
    }

    let mut start = 0usize;
    while start < buf.len() && (buf[start] == b' ' || buf[start] == b'\t') {
        start += 1;
    }
    let rest = &buf[start..];

    if rest.is_empty() || rest[0] == b'\n' || rest[0] == 0 {
        // Blank line skips this entry.
        entry.unset_pathname();
        return;
    }
    if rest.len() >= 2 && rest[0] == b'.' && rest[1] == b'\n' {
        // Single period preserves the original pathname.
        return;
    }

    let end = rest
        .iter()
        .position(|&b| b == b'\n' || b == 0)
        .unwrap_or(rest.len());
    entry.set_pathname_bytes(&rest[..end]);
}

// ---------------------------------------------------------------------------
// Access-time restoration (-a)
// ---------------------------------------------------------------------------

fn make_timespec(secs: i64, nsecs: u32) -> Timespec {
    let clamped_nsec = nsecs.min(999_999_999);
    #[allow(clippy::unnecessary_cast)]
    Timespec {
        tv_sec: secs as Secs,
        tv_nsec: clamped_nsec as Nsecs,
    }
}

/// Restore original `(atime, mtime)` on `srcpath` after reading it when `-a`
/// is enabled, matching `restore_time()` in `cpio/cpio.c`.
fn restore_time(
    cpio: &Cpio,
    entry: &ArchiveEntry,
    srcpath: &Path,
    mut file: Option<File>,
    hooks: &mut RunHooks<'_>,
) {
    if !cpio.option_atime_restore {
        return;
    }

    let times = Timestamps {
        last_access: make_timespec(entry.atime(), entry.atime_nsec()),
        last_modification: make_timespec(entry.mtime(), entry.mtime_nsec()),
    };

    if let Some(ref f) = file {
        if futimens(f.as_fd(), &times).is_ok() {
            return;
        }
    }

    // Some platforms cannot restore times while the file descriptor is open.
    drop(file.take());

    if let Err(errno) = utimensat(CWD, srcpath, &times, AtFlags::SYMLINK_NOFOLLOW) {
        let io_err = io::Error::from(errno);
        hooks.warn_io(
            &io_err,
            format_args!("Can't update time for {}", srcpath.display()),
        );
    }
}

// ---------------------------------------------------------------------------
// Shared copy-out / copy-pass entry ingestion (file_to_archive & entry_to_archive)
// ---------------------------------------------------------------------------

#[inline]
fn to_mode(bits: u32) -> Mode {
    #[allow(clippy::unnecessary_cast)]
    Mode::from_bits_truncate(bits as RawMode)
}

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

/// If `destpath` targets inside (or directly equals) `destdir_prefix` (which
/// always ends with `/`), return the relative path beneath `destdir`, stripping
/// any extra leading `/` bytes so `ArchiveWriteDisk::in_dir` never treats a
/// `destdir//foo` path as filesystem-root-absolute.
fn strip_destdir_prefix<'a>(destpath: &'a [u8], destdir_prefix: &[u8]) -> Option<&'a [u8]> {
    if let Some(mut rest) = destpath.strip_prefix(destdir_prefix) {
        while let Some(tail) = rest.strip_prefix(b"/") {
            rest = tail;
        }
        return Some(if rest.is_empty() { b"." } else { rest });
    }
    if destdir_prefix.len() > 1 && destpath == &destdir_prefix[..destdir_prefix.len() - 1] {
        return Some(b".");
    }
    None
}

struct RootedDest {
    dir_fd: OwnedFd,
    writer: ArchiveWriteDisk,
}

/// Lazily initialized disk writers for copy-pass (`-p`) mode.
///
/// Entries targeting `destdir/` are anchored via an opened `destdir` dirfd so
/// absolute destination prefixes (e.g. macOS `/var -> private/var`) do not have
/// to be walked from `/`, while entries renamed outside `destdir/` via `-r` are
/// routed through a CWD-relative `ArchiveWriteDisk`. Creation of a nonexistent
/// `destdir` (under `-d`) is deferred until an entry targeting `destdir/` is
/// actually written.
struct PassWriter<'a> {
    destdir_path: &'a Path,
    destdir_prefix: &'a [u8],
    extract_root: Option<&'a Path>,
    extract_flags: ExtractFlags,
    rooted: Option<RootedDest>,
    cwd_writer: Option<ArchiveWriteDisk>,
    abs_writers: HashMap<PathBuf, ArchiveWriteDisk>,
}

impl<'a> PassWriter<'a> {
    fn new(
        destdir_path: &'a Path,
        destdir_prefix: &'a [u8],
        extract_root: Option<&'a Path>,
        extract_flags: ExtractFlags,
    ) -> Self {
        Self {
            destdir_path,
            destdir_prefix,
            extract_root,
            extract_flags,
            rooted: None,
            cwd_writer: None,
            abs_writers: HashMap::new(),
        }
    }

    fn rel_inside_destdir<'b>(&self, destpath: &'b [u8]) -> Option<&'b [u8]> {
        if self.extract_root.is_some() {
            return None;
        }
        strip_destdir_prefix(destpath, self.destdir_prefix)
    }

    fn open_rooted_dest(&self) -> Result<RootedDest, io::Error> {
        let dir_fd = openat(
            CWD,
            self.destdir_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        let mut writer = ArchiveWriteDisk::in_dir(self.destdir_path)
            .map_err(|err| io::Error::other(err.to_string()))?;
        writer
            .set_options(self.extract_flags)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let _ = writer.set_standard_lookup();
        Ok(RootedDest { dir_fd, writer })
    }

    /// Lazily open (and, when `-d` is enabled, create) `destdir` as a rooted
    /// dirfd + `ArchiveWriteDisk`. Returns `Ok(None)` when `destdir` does not
    /// exist with `NO_AUTODIR` or is not an openable directory, allowing the
    /// caller to route through `cwd_writer` for standard `ArchiveWriteDisk`
    /// error handling.
    fn ensure_rooted(&mut self) -> Result<Option<&mut RootedDest>, io::Error> {
        if self.rooted.is_some() {
            return Ok(self.rooted.as_mut());
        }
        match openat(
            CWD,
            self.destdir_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(dir_fd) => {
                let mut writer = ArchiveWriteDisk::in_dir(self.destdir_path)
                    .map_err(|err| io::Error::other(err.to_string()))?;
                writer
                    .set_options(self.extract_flags)
                    .map_err(|err| io::Error::other(err.to_string()))?;
                let _ = writer.set_standard_lookup();
                self.rooted = Some(RootedDest { dir_fd, writer });
                Ok(self.rooted.as_mut())
            }
            Err(Errno::NOENT) => {
                if self.extract_flags.contains(ExtractFlags::NO_AUTODIR) {
                    return Ok(None);
                }
                std::fs::create_dir_all(self.destdir_path)?;
                let rooted = self.open_rooted_dest()?;
                self.rooted = Some(rooted);
                Ok(self.rooted.as_mut())
            }
            Err(_) => Ok(None),
        }
    }

    fn ensure_cwd_writer(&mut self) -> Result<&mut ArchiveWriteDisk, FatalError> {
        if self.cwd_writer.is_none() {
            let mut wd = match self.extract_root {
                Some(dir) => ArchiveWriteDisk::in_dir(dir)
                    .map_err(|err| FatalError::new(0, err.to_string()))?,
                None => ArchiveWriteDisk::new(),
            };
            if let Err(err) = wd.set_options(self.extract_flags) {
                return Err(FatalError::new(0, err.to_string()));
            }
            let _ = wd.set_standard_lookup();
            self.cwd_writer = Some(wd);
        }
        self.cwd_writer
            .as_mut()
            .ok_or_else(|| FatalError::new(0, "Failed to initialize disk writer"))
    }

    fn ensure_abs_writer(
        &mut self,
        anchor_path: &Path,
    ) -> Result<&mut ArchiveWriteDisk, FatalError> {
        if !self.abs_writers.contains_key(anchor_path) {
            let mut wd = ArchiveWriteDisk::in_dir(anchor_path)
                .map_err(|err| FatalError::new(0, err.to_string()))?;
            if let Err(err) = wd.set_options(self.extract_flags) {
                return Err(FatalError::new(0, err.to_string()));
            }
            let _ = wd.set_standard_lookup();
            self.abs_writers.insert(anchor_path.to_path_buf(), wd);
        }
        self.abs_writers
            .get_mut(anchor_path)
            .ok_or_else(|| FatalError::new(0, "Failed to initialize disk writer"))
    }

    fn close(mut self) -> Result<u64, FatalError> {
        let mut total_written = 0u64;
        let mut first_err: Option<FatalError> = None;

        if let Some(mut rooted) = self.rooted.take() {
            if let Err(err) = rooted.writer.close() {
                first_err = Some(FatalError::new(0, err.to_string()));
            }
            total_written = total_written
                .saturating_add(u64::try_from(rooted.writer.total_bytes_written()).unwrap_or(0));
        }

        if let Some(mut wd) = self.cwd_writer.take() {
            if let Err(err) = wd.close() {
                if first_err.is_none() {
                    first_err = Some(FatalError::new(0, err.to_string()));
                }
            }
            total_written =
                total_written.saturating_add(u64::try_from(wd.total_bytes_written()).unwrap_or(0));
        }

        for (_, mut wd) in std::mem::take(&mut self.abs_writers) {
            if let Err(err) = wd.close() {
                if first_err.is_none() {
                    first_err = Some(FatalError::new(0, err.to_string()));
                }
            }
            total_written =
                total_written.saturating_add(u64::try_from(wd.total_bytes_written()).unwrap_or(0));
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(total_written)
    }
}

struct AbsAnchor {
    dir_fd: OwnedFd,
    dir_path: PathBuf,
    rel_path: Vec<u8>,
}

/// For an absolute path outside `destdir/` (e.g. from `-r` interactive rename),
/// open the deepest existing non-symlink ancestor directory so extraction does
/// not need `O_RDONLY` on restricted root ancestors (e.g. `/Users` in a sandbox
/// or `0o711` parent dirs), while still enforcing `SECURE_SYMLINKS` on the
/// ancestor and every component beneath it.
fn open_abs_anchor(
    abs_dest: &[u8],
    flags: ExtractFlags,
) -> Result<Option<AbsAnchor>, (i32, String)> {
    if !abs_dest.starts_with(b"/") || abs_dest.contains(&0) {
        return Ok(None);
    }

    let dest_disp = String::from_utf8_lossy(abs_dest);
    let mut components: Vec<&[u8]> = Vec::new();
    for comp in abs_dest.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." && flags.contains(ExtractFlags::SECURE_NODOTDOT) {
            return Err((0, "Path contains '..'".to_owned()));
        }
        if components.len() >= MAX_PATH_COMPONENTS {
            return Err((
                Errno::NAMETOOLONG.raw_os_error(),
                "Pathname exceeds maximum component depth".to_owned(),
            ));
        }
        components.push(comp);
    }

    if components.len() <= 1 {
        return Ok(None);
    }

    let parent_count = components.len() - 1;
    let max_anchor_len = components[..parent_count]
        .iter()
        .position(|&c| c == b"..")
        .unwrap_or(parent_count);
    if max_anchor_len == 0 {
        return Ok(None);
    }

    let enforce_symlinks = flags.contains(ExtractFlags::SECURE_SYMLINKS);
    let open_flags = if enforce_symlinks {
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
    } else {
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC
    };

    for anchor_len in (1..=max_anchor_len).rev() {
        let mut ancestor_bytes = Vec::new();
        for &comp in &components[..anchor_len] {
            ancestor_bytes.push(b'/');
            ancestor_bytes.extend_from_slice(comp);
        }
        let ancestor_path = bytes_to_path(&ancestor_bytes).into_owned();

        match openat(CWD, &ancestor_path, open_flags, Mode::empty()) {
            Ok(fd) => {
                if enforce_symlinks {
                    let mut hit_unlinkable_symlink = false;
                    for check_len in (1..anchor_len).rev() {
                        let mut prefix_bytes = Vec::new();
                        for &comp in &components[..check_len] {
                            prefix_bytes.push(b'/');
                            prefix_bytes.extend_from_slice(comp);
                        }
                        let prefix_path = bytes_to_path(&prefix_bytes);
                        match statat(CWD, prefix_path.as_ref(), AtFlags::SYMLINK_NOFOLLOW) {
                            Ok(st)
                                if RustixFileType::from_raw_mode(st.st_mode)
                                    == RustixFileType::Symlink =>
                            {
                                if flags.contains(ExtractFlags::UNLINK) {
                                    hit_unlinkable_symlink = true;
                                    break;
                                }
                                return Err((
                                    Errno::LOOP.raw_os_error(),
                                    format!("Cannot extract through symlink {dest_disp}"),
                                ));
                            }
                            Ok(_) => {}
                            Err(Errno::PERM | Errno::ACCESS) => break,
                            Err(_) => {}
                        }
                    }
                    if hit_unlinkable_symlink {
                        continue;
                    }
                }
                let mut rel = Vec::new();
                for (idx, &comp) in components[anchor_len..].iter().enumerate() {
                    if idx > 0 {
                        rel.push(b'/');
                    }
                    rel.extend_from_slice(comp);
                }
                return Ok(Some(AbsAnchor {
                    dir_fd: fd,
                    dir_path: ancestor_path,
                    rel_path: rel,
                }));
            }
            Err(Errno::NOENT) => continue,
            Err(err) => match statat(CWD, &ancestor_path, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    let ft = RustixFileType::from_raw_mode(st.st_mode);
                    if ft == RustixFileType::Symlink {
                        if enforce_symlinks && !flags.contains(ExtractFlags::UNLINK) {
                            return Err((
                                Errno::LOOP.raw_os_error(),
                                format!("Cannot extract through symlink {dest_disp}"),
                            ));
                        }
                        continue;
                    } else if ft == RustixFileType::Directory {
                        return Err((
                            err.raw_os_error(),
                            format!("Could not open directory '{}'", ancestor_path.display()),
                        ));
                    } else {
                        continue;
                    }
                }
                Err(Errno::NOENT) => continue,
                Err(_) => {
                    return Err((
                        err.raw_os_error(),
                        format!("Could not open directory '{}'", ancestor_path.display()),
                    ));
                }
            },
        }
    }

    Ok(None)
}

enum WriteTarget<'a, 'b, 'w> {
    Out(&'a mut ArchiveWriter<'w>),
    Pass(&'a mut PassWriter<'b>),
}

/// Create a single intermediate directory inside `parent_fd` and open it with
/// `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` to prevent TOCTOU races.
fn create_dir_in_fd(parent_fd: &OwnedFd, comp_os: &OsStr) -> Result<OwnedFd, Errno> {
    match mkdirat(parent_fd, comp_os, to_mode(0o777)) {
        Ok(()) => {}
        Err(Errno::EXIST) => {
            let st = statat(parent_fd, comp_os, AtFlags::SYMLINK_NOFOLLOW)?;
            if RustixFileType::from_raw_mode(st.st_mode) != RustixFileType::Directory {
                return Err(Errno::NOTDIR);
            }
        }
        Err(e) => return Err(e),
    }
    openat(
        parent_fd,
        comp_os,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Resolve `rel_dest` step-by-step from `root_fd` into `(parent_fd, leaf)` with
/// TOCTOU-free dirfd-relative syscalls, enforcing `SECURE_SYMLINKS` and
/// `NO_AUTODIR` identically to `ArchiveWriteDisk::resolve_target`.
fn resolve_parent_in_dir(
    root_fd: &OwnedFd,
    rel_dest: &[u8],
    flags: ExtractFlags,
    dest_disp: &str,
) -> Result<(OwnedFd, Vec<u8>), (i32, String)> {
    if rel_dest.is_empty() {
        return Err((0, "Invalid empty pathname".to_owned()));
    }
    if rel_dest.contains(&0) {
        return Err((0, "Pathname contains NUL byte".to_owned()));
    }

    let mut components: Vec<&[u8]> = Vec::new();
    for comp in rel_dest.split(|&b| b == b'/') {
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." && flags.contains(ExtractFlags::SECURE_NODOTDOT) {
            return Err((0, "Path contains '..'".to_owned()));
        }
        if components.len() >= MAX_PATH_COMPONENTS {
            return Err((
                Errno::NAMETOOLONG.raw_os_error(),
                "Pathname exceeds maximum component depth".to_owned(),
            ));
        }
        components.push(comp);
    }

    if components.is_empty() {
        return Err((
            Errno::ISDIR.raw_os_error(),
            format!("Can't replace directory '{dest_disp}' with non-directory"),
        ));
    }

    let mut cur_dir = openat(
        root_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        (
            e.raw_os_error(),
            format!("Could not open base directory for '{dest_disp}'"),
        )
    })?;

    let enforce_symlinks = flags.contains(ExtractFlags::SECURE_SYMLINKS);
    let auto_dir = !flags.contains(ExtractFlags::NO_AUTODIR);
    let parent_count = components.len() - 1;

    for &comp in &components[..parent_count] {
        let comp_cow = bytes_to_path(comp);
        let comp_os = comp_cow.as_os_str();

        if comp == b".." {
            cur_dir = openat(
                &cur_dir,
                comp_os,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| {
                (
                    e.raw_os_error(),
                    format!("Could not traverse '{dest_disp}'"),
                )
            })?;
            continue;
        }

        let step_flags = if enforce_symlinks {
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
        } else {
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC
        };

        match openat(&cur_dir, comp_os, step_flags, Mode::empty()) {
            Ok(next_fd) => {
                cur_dir = next_fd;
            }
            Err(err) => match statat(&cur_dir, comp_os, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    let ft = RustixFileType::from_raw_mode(st.st_mode);
                    if ft == RustixFileType::Symlink {
                        if enforce_symlinks {
                            if flags.contains(ExtractFlags::UNLINK) {
                                unlinkat(&cur_dir, comp_os, AtFlags::empty()).map_err(|ue| {
                                    (
                                        ue.raw_os_error(),
                                        format!("Cannot remove intervening symlink {dest_disp}"),
                                    )
                                })?;
                                if !auto_dir {
                                    return Err((
                                        Errno::NOENT.raw_os_error(),
                                        format!("Parent directory missing for '{dest_disp}'"),
                                    ));
                                }
                                cur_dir = create_dir_in_fd(&cur_dir, comp_os).map_err(|ce| {
                                    (
                                        ce.raw_os_error(),
                                        format!("Failed to create dir for '{dest_disp}'"),
                                    )
                                })?;
                                continue;
                            }
                            return Err((
                                Errno::LOOP.raw_os_error(),
                                format!("Cannot extract through symlink {dest_disp}"),
                            ));
                        }

                        // SECURE_SYMLINKS is unset: `openat` already tried following
                        // the symlink and failed (dangling or non-dir target).
                        if !auto_dir {
                            return Err((
                                err.raw_os_error(),
                                format!("Cannot extract through symlink {dest_disp}"),
                            ));
                        }
                        if flags.contains(ExtractFlags::NO_OVERWRITE) {
                            return Err((
                                Errno::EXIST.raw_os_error(),
                                format!("Can't create directory for '{dest_disp}'"),
                            ));
                        }
                        unlinkat(&cur_dir, comp_os, AtFlags::empty()).map_err(|ue| {
                            (
                                ue.raw_os_error(),
                                format!(
                                    "Can't create directory for '{dest_disp}': Conflicting file cannot be removed"
                                ),
                            )
                        })?;
                        cur_dir = create_dir_in_fd(&cur_dir, comp_os).map_err(|ce| {
                            (
                                ce.raw_os_error(),
                                format!("Failed to create dir for '{dest_disp}'"),
                            )
                        })?;
                    } else if ft == RustixFileType::Directory {
                        return Err((
                            err.raw_os_error(),
                            format!("Could not open directory for '{dest_disp}'"),
                        ));
                    } else {
                        if !auto_dir {
                            return Err((
                                Errno::NOTDIR.raw_os_error(),
                                format!("Parent path for '{dest_disp}' is not a directory"),
                            ));
                        }
                        if flags.contains(ExtractFlags::NO_OVERWRITE) {
                            return Err((
                                Errno::EXIST.raw_os_error(),
                                format!("Can't create directory for '{dest_disp}'"),
                            ));
                        }
                        unlinkat(&cur_dir, comp_os, AtFlags::empty()).map_err(|ue| {
                            (
                                ue.raw_os_error(),
                                format!(
                                    "Can't create directory for '{dest_disp}': Conflicting file cannot be removed"
                                ),
                            )
                        })?;
                        cur_dir = create_dir_in_fd(&cur_dir, comp_os).map_err(|ce| {
                            (
                                ce.raw_os_error(),
                                format!("Failed to create dir for '{dest_disp}'"),
                            )
                        })?;
                    }
                }
                Err(Errno::NOENT) => {
                    if !auto_dir {
                        return Err((
                            Errno::NOENT.raw_os_error(),
                            format!("Parent directory for '{dest_disp}' does not exist"),
                        ));
                    }
                    cur_dir = create_dir_in_fd(&cur_dir, comp_os).map_err(|ce| {
                        (
                            ce.raw_os_error(),
                            format!("Failed to create dir for '{dest_disp}'"),
                        )
                    })?;
                }
                Err(se) => {
                    return Err((
                        se.raw_os_error(),
                        format!("Can't test directory for '{dest_disp}'"),
                    ));
                }
            },
        }
    }

    let leaf = components[parent_count].to_vec();
    Ok((cur_dir, leaf))
}

/// Attempt to hardlink `srcpath` (CWD-relative or absolute) to `rel_dest`
/// inside the opened `root_fd` dirfd using TOCTOU-free `*at` syscalls.
/// Returns `true` if linked/skipped/failed cleanly, or `false` to fall back to
/// copying (`EXDEV`).
fn try_pass_hardlink_in_dir(
    cpio: &mut Cpio,
    entry: &ArchiveEntry,
    srcpath: &Path,
    root_fd: &OwnedFd,
    rel_dest: &[u8],
    dest_display: &[u8],
    hooks: &mut RunHooks<'_>,
) -> bool {
    let dest_disp = String::from_utf8_lossy(dest_display);
    let (parent_fd, leaf) =
        match resolve_parent_in_dir(root_fd, rel_dest, cpio.extract_flags, &dest_disp) {
            Ok(pair) => pair,
            Err((errno, msg)) => {
                hooks.warn(errno, msg);
                cpio.return_value = 1;
                return true;
            }
        };

    let leaf_cow = bytes_to_path(&leaf);
    let leaf_os = leaf_cow.as_os_str();

    if cpio.extract_flags.contains(ExtractFlags::UNLINK) {
        if let Ok(existing) = statat(&parent_fd, leaf_os, AtFlags::SYMLINK_NOFOLLOW) {
            let existing_is_dir =
                RustixFileType::from_raw_mode(existing.st_mode) == RustixFileType::Directory;
            #[allow(clippy::unnecessary_cast)]
            let existing_dev = existing.st_dev as u64;
            #[allow(clippy::unnecessary_cast)]
            let existing_ino = existing.st_ino as i64;
            if !existing_is_dir
                && entry.dev_is_set()
                && entry.ino_is_set()
                && existing_dev == entry.dev()
                && existing_ino == entry.ino64()
            {
                return true;
            }
            let unlink_flags = if existing_is_dir {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            };
            if let Err(err) = unlinkat(&parent_fd, leaf_os, unlink_flags) {
                let io_err = io::Error::from(err);
                hooks.warn_io(&io_err, format_args!("Could not unlink '{dest_disp}'"));
                cpio.return_value = 1;
                return true;
            }
        }
    }

    let first_err = match linkat(CWD, srcpath, &parent_fd, leaf_os, AtFlags::empty()) {
        Ok(()) => return true,
        Err(Errno::XDEV) => {
            let io_err = io::Error::from(Errno::XDEV);
            hooks.warn_io(&io_err, format_args!("Can't create '{dest_disp}'"));
            hooks.warn(0, "Copying file instead");
            return false;
        }
        Err(err) => err,
    };

    if matches!(first_err, Errno::EXIST | Errno::ISDIR) {
        let existing = match statat(&parent_fd, leaf_os, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(se) => {
                let io_err = io::Error::from(se);
                hooks.warn_io(
                    &io_err,
                    format_args!("Can't stat existing object '{dest_disp}'"),
                );
                cpio.return_value = 1;
                return true;
            }
        };

        let existing_ft = RustixFileType::from_raw_mode(existing.st_mode);
        let existing_is_dir = existing_ft == RustixFileType::Directory;

        // Already the exact same inode -> nothing to do (also avoids unlinking
        // `srcpath` if the destination resolves to the source file itself).
        #[allow(clippy::unnecessary_cast)]
        let existing_dev = existing.st_dev as u64;
        #[allow(clippy::unnecessary_cast)]
        let existing_ino = existing.st_ino as i64;
        if !existing_is_dir
            && entry.dev_is_set()
            && entry.ino_is_set()
            && existing_dev == entry.dev()
            && existing_ino == entry.ino64()
        {
            return true;
        }

        if cpio.extract_flags.contains(ExtractFlags::NO_OVERWRITE) {
            return true;
        }

        // NO_OVERWRITE_NEWER does not apply to existing directories.
        if !existing_is_dir
            && cpio
                .extract_flags
                .contains(ExtractFlags::NO_OVERWRITE_NEWER)
            && !is_disk_older(&existing, entry)
        {
            return true;
        }

        if existing_is_dir {
            if let Err(err) = unlinkat(&parent_fd, leaf_os, AtFlags::REMOVEDIR) {
                let io_err = io::Error::from(err);
                hooks.warn_io(
                    &io_err,
                    format_args!(
                        "Can't replace existing directory '{dest_disp}' with non-directory"
                    ),
                );
                cpio.return_value = 1;
                return true;
            }
        } else if let Err(err) = unlinkat(&parent_fd, leaf_os, AtFlags::empty()) {
            let io_err = io::Error::from(err);
            hooks.warn_io(
                &io_err,
                format_args!("Can't unlink already-existing object '{dest_disp}'"),
            );
            cpio.return_value = 1;
            return true;
        }

        match linkat(CWD, srcpath, &parent_fd, leaf_os, AtFlags::empty()) {
            Ok(()) => return true,
            Err(Errno::XDEV) => {
                let io_err = io::Error::from(Errno::XDEV);
                hooks.warn_io(&io_err, format_args!("Can't create '{dest_disp}'"));
                hooks.warn(0, "Copying file instead");
                return false;
            }
            Err(err) => {
                let io_err = io::Error::from(err);
                hooks.warn_io(&io_err, format_args!("Can't create '{dest_disp}'"));
                cpio.return_value = 1;
                return true;
            }
        }
    }

    let io_err = io::Error::from(first_err);
    hooks.warn_io(&io_err, format_args!("Can't create '{dest_disp}'"));
    cpio.return_value = 1;
    true
}

/// Attempt to hardlink `srcpath_bytes` to `entry`'s pathname via an
/// `ArchiveWriteDisk` (used when the destination is outside `destdir/` or when
/// `destdir` cannot be opened as a rooted dirfd). Returns `Ok(true)` if
/// handled, or `Ok(false)` to fall back to copying (`EXDEV`).
fn try_pass_hardlink_via_writer(
    cpio: &mut Cpio,
    writer: &mut ArchiveWriteDisk,
    entry: &ArchiveEntry,
    srcpath_bytes: &[u8],
    hooks: &mut RunHooks<'_>,
) -> Result<bool, FatalError> {
    let mut link_entry = entry.clone_entry();
    link_entry.set_hardlink_bytes(srcpath_bytes);
    link_entry.set_size(0);
    match writer.write_header_entry(&mut link_entry) {
        Ok(()) => Ok(true),
        Err(err) => {
            hooks.warn(0, &err);
            if err.is_fatal() {
                if cpio.verbose > 0 {
                    let _ = hooks.stderr.write_all(b"\n");
                }
                return Err(FatalError::already_reported());
            }
            if err.errno() == Errno::XDEV.raw_os_error() {
                hooks.warn(0, "Copying file instead");
                Ok(false)
            } else {
                cpio.return_value = 1;
                Ok(true)
            }
        }
    }
}

fn write_entry_to_target<T: OutputTarget>(
    cpio: &mut Cpio,
    target: &mut T,
    entry: &mut ArchiveEntry,
    file: &mut Option<File>,
    srcpath_disp: &str,
    hooks: &mut RunHooks<'_>,
) -> Result<(), FatalError> {
    let can_write_data = match target.write_header_entry(entry) {
        Ok(ArchiveStatus::Ok) => true,
        Ok(status) => {
            if let Some(msg) = target.error_string() {
                hooks.warn(0, format_args!("{srcpath_disp}: {msg}"));
            }
            status >= ArchiveStatus::Warn
        }
        Err(err) => {
            hooks.warn(0, format_args!("{srcpath_disp}: {err}"));
            if err.is_fatal() {
                if cpio.verbose > 0 {
                    let _ = hooks.stderr.write_all(b"\n");
                }
                return Err(FatalError::already_reported());
            }
            if err.status() == ArchiveStatus::Failed {
                cpio.return_value = 1;
            }
            false
        }
    };

    if can_write_data && entry.size() > 0 {
        if let Some(ref mut f) = file {
            let mut buf = [0u8; COPY_BUF_SIZE];
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(bytes_read) => match target.write_data(&buf[..bytes_read]) {
                        Ok(bytes_written) => {
                            if bytes_written < bytes_read {
                                hooks.warn(
                                    0,
                                    "Truncated write; file may have grown while being archived",
                                );
                            }
                        }
                        Err(err) => {
                            if cpio.verbose > 0 {
                                let _ = hooks.stderr.write_all(b"\n");
                            }
                            return Err(FatalError::new(0, err.to_string()));
                        }
                    },
                    Err(io_err) if io_err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(io_err) => {
                        hooks.warn_io(&io_err, format_args!("{srcpath_disp}: read error"));
                        cpio.return_value = 1;
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

fn file_to_archive(
    cpio: &mut Cpio,
    read_disk: &mut ArchiveReadDisk,
    linkresolver: &mut LinkResolver,
    target: &mut WriteTarget<'_, '_, '_>,
    srcpath: &[u8],
    hooks: &mut RunHooks<'_>,
) -> Result<(), FatalError> {
    let mut entry = ArchiveEntry::new();
    entry.set_sourcepath_bytes(srcpath);

    match read_disk.entry_from_file(&mut entry, None, None) {
        Ok(outcome) => {
            if let Some(warn) = outcome.last_warning() {
                hooks.warn(0, warn);
            }
        }
        Err(err) => {
            if err.status() < ArchiveStatus::Failed {
                return Err(FatalError::new(0, err.to_string()));
            }
            hooks.warn(0, &err);
            cpio.return_value = 1;
            return Ok(());
        }
    }

    if let Some(uid) = cpio.uid_override {
        entry.set_uid(uid);
        entry.unset_uname();
    }
    if let Some(ref uname) = cpio.uname_override {
        entry.set_uname(uname);
    }
    if let Some(gid) = cpio.gid_override {
        entry.set_gid(gid);
        entry.unset_gname();
    }
    if let Some(ref gname) = cpio.gname_override {
        entry.set_gname(gname);
    }

    if let WriteTarget::Pass(pass) = target {
        let rel = remove_leading_slash(srcpath);
        let mut full_dest = Vec::with_capacity(pass.destdir_prefix.len().saturating_add(rel.len()));
        full_dest.extend_from_slice(pass.destdir_prefix);
        full_dest.extend_from_slice(rel);
        entry.set_pathname_bytes(&full_dest);
    } else {
        entry.set_pathname_bytes(srcpath);
    }

    if cpio.option_rename {
        (hooks.rename_entry)(&mut entry);
    }

    if entry.pathname_bytes().is_none() {
        return Ok(());
    }

    let (first, second) = if entry.filetype() != AE_IFDIR {
        linkresolver.linkify(Some(entry))
    } else {
        (Some(entry), None)
    };

    if let Some(e1) = first {
        entry_to_archive(cpio, target, e1, hooks)?;
        if let Some(e2) = second {
            entry_to_archive(cpio, target, e2, hooks)?;
        }
    }
    Ok(())
}

fn entry_to_archive(
    cpio: &mut Cpio,
    target: &mut WriteTarget<'_, '_, '_>,
    mut entry: ArchiveEntry,
    hooks: &mut RunHooks<'_>,
) -> Result<(), FatalError> {
    let destpath = entry.pathname_bytes().unwrap_or(b"").to_vec();
    let srcpath_bytes = entry
        .sourcepath_bytes()
        .or_else(|| entry.pathname_bytes())
        .unwrap_or(b"")
        .to_vec();
    let srcpath_cow = bytes_to_path(&srcpath_bytes);
    let srcpath_disp = String::from_utf8_lossy(&srcpath_bytes);

    if cpio.verbose > 0 {
        let _ = hooks.stderr.write_all(&destpath);
    }
    if cpio.dot > 0 {
        let _ = hooks.stderr.write_all(b".");
    }

    // `-l` in pass mode: link regular files directly to source, falling back to
    // copying on EXDEV.
    if cpio.option_link && entry.filetype() == AE_IFREG {
        if let WriteTarget::Pass(pass) = target {
            if let Some(rel) = pass.rel_inside_destdir(&destpath).map(<[u8]>::to_vec) {
                match pass.ensure_rooted() {
                    Ok(Some(rooted)) => {
                        if try_pass_hardlink_in_dir(
                            cpio,
                            &entry,
                            srcpath_cow.as_ref(),
                            &rooted.dir_fd,
                            &rel,
                            &destpath,
                            hooks,
                        ) {
                            if cpio.verbose > 0 {
                                let _ = hooks.stderr.write_all(b"\n");
                            }
                            return Ok(());
                        }
                    }
                    Ok(None) => {
                        let cwd_wd = pass.ensure_cwd_writer()?;
                        if try_pass_hardlink_via_writer(
                            cpio,
                            cwd_wd,
                            &entry,
                            &srcpath_bytes,
                            hooks,
                        )? {
                            if cpio.verbose > 0 {
                                let _ = hooks.stderr.write_all(b"\n");
                            }
                            return Ok(());
                        }
                    }
                    Err(io_err) => {
                        hooks.warn_io(
                            &io_err,
                            format_args!(
                                "Can't create directory '{}'",
                                pass.destdir_path.display()
                            ),
                        );
                        cpio.return_value = 1;
                        if cpio.verbose > 0 {
                            let _ = hooks.stderr.write_all(b"\n");
                        }
                        return Ok(());
                    }
                }
            } else if pass.extract_root.is_none() && destpath.starts_with(b"/") {
                match open_abs_anchor(&destpath, cpio.extract_flags) {
                    Ok(Some(anchor)) => {
                        if try_pass_hardlink_in_dir(
                            cpio,
                            &entry,
                            srcpath_cow.as_ref(),
                            &anchor.dir_fd,
                            &anchor.rel_path,
                            &destpath,
                            hooks,
                        ) {
                            if cpio.verbose > 0 {
                                let _ = hooks.stderr.write_all(b"\n");
                            }
                            return Ok(());
                        }
                    }
                    Ok(None) => {
                        let cwd_wd = pass.ensure_cwd_writer()?;
                        if try_pass_hardlink_via_writer(
                            cpio,
                            cwd_wd,
                            &entry,
                            &srcpath_bytes,
                            hooks,
                        )? {
                            if cpio.verbose > 0 {
                                let _ = hooks.stderr.write_all(b"\n");
                            }
                            return Ok(());
                        }
                    }
                    Err((errno, msg)) => {
                        hooks.warn(errno, msg);
                        cpio.return_value = 1;
                        if cpio.verbose > 0 {
                            let _ = hooks.stderr.write_all(b"\n");
                        }
                        return Ok(());
                    }
                }
            } else {
                let cwd_wd = pass.ensure_cwd_writer()?;
                if try_pass_hardlink_via_writer(cpio, cwd_wd, &entry, &srcpath_bytes, hooks)? {
                    if cpio.verbose > 0 {
                        let _ = hooks.stderr.write_all(b"\n");
                    }
                    return Ok(());
                }
            }
        }
    }

    // Open source file (if regular and non-empty) before writing the header.
    let mut file: Option<File> = None;
    if entry.filetype() == AE_IFREG {
        if entry.size() > 0 {
            match File::open(srcpath_cow.as_ref()) {
                Ok(f) => file = Some(f),
                Err(io_err) => {
                    hooks.warn_io(&io_err, format_args!("{srcpath_disp}: could not open file"));
                    cpio.return_value = 1;
                    if cpio.verbose > 0 {
                        let _ = hooks.stderr.write_all(b"\n");
                    }
                    return Ok(());
                }
            }
        }
    } else {
        entry.set_size(0);
    }

    match target {
        WriteTarget::Out(writer) => {
            write_entry_to_target(cpio, *writer, &mut entry, &mut file, &srcpath_disp, hooks)?;
        }
        WriteTarget::Pass(pass) => {
            let destdir_prefix = pass.destdir_prefix;
            if let Some(rel) = pass.rel_inside_destdir(&destpath).map(<[u8]>::to_vec) {
                match pass.ensure_rooted() {
                    Ok(Some(rooted)) => {
                        if let Some(hl) = entry.hardlink_bytes().map(<[u8]>::to_vec) {
                            if let Some(rel_hl) =
                                strip_destdir_prefix(&hl, destdir_prefix).map(<[u8]>::to_vec)
                            {
                                entry.set_pathname_bytes(&rel);
                                entry.set_hardlink_bytes(&rel_hl);
                                write_entry_to_target(
                                    cpio,
                                    &mut rooted.writer,
                                    &mut entry,
                                    &mut file,
                                    &srcpath_disp,
                                    hooks,
                                )?;
                            } else {
                                // First hardlink was renamed outside destdir while this
                                // entry targets inside destdir: link dirfd-safely from CWD.
                                let hl_cow = bytes_to_path(&hl);
                                if !try_pass_hardlink_in_dir(
                                    cpio,
                                    &entry,
                                    hl_cow.as_ref(),
                                    &rooted.dir_fd,
                                    &rel,
                                    &destpath,
                                    hooks,
                                ) {
                                    // EXDEV fallback: copy content from source.
                                    entry.unset_hardlink();
                                    entry.set_pathname_bytes(&rel);
                                    if entry.filetype() == AE_IFREG {
                                        match File::open(srcpath_cow.as_ref()) {
                                            Ok(f) => {
                                                let sz = f
                                                    .metadata()
                                                    .ok()
                                                    .and_then(|m| i64::try_from(m.len()).ok())
                                                    .unwrap_or(0);
                                                entry.set_size(sz);
                                                if sz > 0 {
                                                    file = Some(f);
                                                }
                                            }
                                            Err(io_err) => {
                                                hooks.warn_io(
                                                    &io_err,
                                                    format_args!(
                                                        "{srcpath_disp}: could not open file"
                                                    ),
                                                );
                                                cpio.return_value = 1;
                                                if cpio.verbose > 0 {
                                                    let _ = hooks.stderr.write_all(b"\n");
                                                }
                                                return Ok(());
                                            }
                                        }
                                    }
                                    write_entry_to_target(
                                        cpio,
                                        &mut rooted.writer,
                                        &mut entry,
                                        &mut file,
                                        &srcpath_disp,
                                        hooks,
                                    )?;
                                }
                            }
                        } else {
                            entry.set_pathname_bytes(&rel);
                            write_entry_to_target(
                                cpio,
                                &mut rooted.writer,
                                &mut entry,
                                &mut file,
                                &srcpath_disp,
                                hooks,
                            )?;
                        }
                    }
                    Ok(None) => {
                        let cwd_wd = pass.ensure_cwd_writer()?;
                        write_entry_to_target(
                            cpio,
                            cwd_wd,
                            &mut entry,
                            &mut file,
                            &srcpath_disp,
                            hooks,
                        )?;
                    }
                    Err(io_err) => {
                        hooks.warn_io(
                            &io_err,
                            format_args!(
                                "Can't create directory '{}'",
                                pass.destdir_path.display()
                            ),
                        );
                        cpio.return_value = 1;
                    }
                }
            } else if pass.extract_root.is_none() && destpath.starts_with(b"/") {
                match open_abs_anchor(&destpath, cpio.extract_flags) {
                    Ok(Some(anchor)) => {
                        if let Some(hl) = entry.hardlink_bytes().map(<[u8]>::to_vec) {
                            let hl_cow = bytes_to_path(&hl);
                            if !try_pass_hardlink_in_dir(
                                cpio,
                                &entry,
                                hl_cow.as_ref(),
                                &anchor.dir_fd,
                                &anchor.rel_path,
                                &destpath,
                                hooks,
                            ) {
                                entry.unset_hardlink();
                                entry.set_pathname_bytes(&anchor.rel_path);
                                if entry.filetype() == AE_IFREG {
                                    match File::open(srcpath_cow.as_ref()) {
                                        Ok(f) => {
                                            let sz = f
                                                .metadata()
                                                .ok()
                                                .and_then(|m| i64::try_from(m.len()).ok())
                                                .unwrap_or(0);
                                            entry.set_size(sz);
                                            if sz > 0 {
                                                file = Some(f);
                                            }
                                        }
                                        Err(io_err) => {
                                            hooks.warn_io(
                                                &io_err,
                                                format_args!("{srcpath_disp}: could not open file"),
                                            );
                                            cpio.return_value = 1;
                                            if cpio.verbose > 0 {
                                                let _ = hooks.stderr.write_all(b"\n");
                                            }
                                            return Ok(());
                                        }
                                    }
                                }
                                let abs_wd = pass.ensure_abs_writer(&anchor.dir_path)?;
                                write_entry_to_target(
                                    cpio,
                                    abs_wd,
                                    &mut entry,
                                    &mut file,
                                    &srcpath_disp,
                                    hooks,
                                )?;
                            }
                        } else {
                            entry.set_pathname_bytes(&anchor.rel_path);
                            let abs_wd = pass.ensure_abs_writer(&anchor.dir_path)?;
                            write_entry_to_target(
                                cpio,
                                abs_wd,
                                &mut entry,
                                &mut file,
                                &srcpath_disp,
                                hooks,
                            )?;
                        }
                    }
                    Ok(None) => {
                        let cwd_wd = pass.ensure_cwd_writer()?;
                        write_entry_to_target(
                            cpio,
                            cwd_wd,
                            &mut entry,
                            &mut file,
                            &srcpath_disp,
                            hooks,
                        )?;
                    }
                    Err((errno, msg)) => {
                        hooks.warn(errno, format_args!("{srcpath_disp}: {msg}"));
                        cpio.return_value = 1;
                    }
                }
            } else {
                let cwd_wd = pass.ensure_cwd_writer()?;
                write_entry_to_target(cpio, cwd_wd, &mut entry, &mut file, &srcpath_disp, hooks)?;
            }
        }
    }

    restore_time(cpio, &entry, srcpath_cow.as_ref(), file, hooks);

    if cpio.verbose > 0 {
        let _ = hooks.stderr.write_all(b"\n");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Copy-out mode (-o)
// ---------------------------------------------------------------------------

fn configure_writer_filters(cpio: &Cpio, writer: &mut ArchiveWriter<'_>) -> Result<(), FatalError> {
    let comp_res = match cpio.compress {
        Some(CpioCompress::Grzip) => writer.add_filter_grzip(),
        Some(CpioCompress::Xz) => writer.add_filter_xz(),
        Some(CpioCompress::Lrzip) => writer.add_filter_lrzip(),
        Some(CpioCompress::Lz4) => writer.add_filter_lz4(),
        Some(CpioCompress::Lzma) => writer.add_filter_lzma(),
        Some(CpioCompress::Lzop) => writer.add_filter_lzop(),
        Some(CpioCompress::Zstd) => writer.add_filter_zstd(),
        Some(CpioCompress::Bzip2) => writer.add_filter_bzip2(),
        Some(CpioCompress::Gzip) => writer.add_filter_gzip(),
        Some(CpioCompress::Compress) => writer.add_filter_compress(),
        None => writer.add_filter_none(),
    };
    if let Err(err) = comp_res {
        if err.status() < ArchiveStatus::Warn {
            return Err(FatalError::new(0, "Requested compression not available"));
        }
    }

    let add_res = match cpio.add_filter {
        None => Ok(ArchiveStatus::Ok),
        Some(CpioAddFilter::B64Encode) => writer.add_filter_b64encode(),
        Some(CpioAddFilter::Uuencode) => writer.add_filter_uuencode(),
    };
    if let Err(err) = add_res {
        if err.status() < ArchiveStatus::Warn {
            return Err(FatalError::new(0, "Requested filter not available"));
        }
    }

    Ok(())
}

fn configure_read_disk(cpio: &Cpio) -> Result<ArchiveReadDisk, FatalError> {
    let mut read_disk = ArchiveReadDisk::new();
    let sym_res = if cpio.option_follow_links {
        read_disk.set_symlink_logical()
    } else {
        read_disk.set_symlink_physical()
    };
    if let Err(err) = sym_res {
        return Err(FatalError::new(0, err.to_string()));
    }
    let _ = read_disk.set_standard_lookup();
    Ok(read_disk)
}

fn mode_out<R: Read>(
    cpio: &mut Cpio,
    name_input: R,
    hooks: &mut RunHooks<'_>,
) -> Result<i32, FatalError> {
    if cpio.option_append {
        return Err(FatalError::new(0, "Append mode not yet supported"));
    }

    let mut read_disk = configure_read_disk(cpio)?;
    let mut writer = ArchiveWriter::new();

    configure_writer_filters(cpio, &mut writer)?;

    let format_name = cpio.format.as_deref().unwrap_or("cpio");
    if let Err(err) = writer.set_format_by_name(format_name) {
        return Err(FatalError::new(0, err.to_string()));
    }

    let bpb = i32::try_from(cpio.bytes_per_block)
        .map_err(|_| FatalError::new(0, format!("Invalid blocksize: {}", cpio.bytes_per_block)))?;
    if let Err(err) = writer.set_bytes_per_block(bpb) {
        return Err(FatalError::new(0, err.to_string()));
    }

    let mut linkresolver = LinkResolver::new();
    linkresolver.set_strategy(writer.format());

    if let Some(ref pp) = cpio.passphrase {
        if let Err(err) = writer.set_passphrase(pp.as_str()) {
            return Err(FatalError::new(0, err.to_string()));
        }
    } else if let Some(prompt_fn) = hooks.passphrase_prompt.take() {
        if let Err(err) = writer.set_passphrase_callback(prompt_fn) {
            return Err(FatalError::new(0, err.to_string()));
        }
    } else if let Err(err) = writer.set_passphrase_callback(read_passphrase_interactive) {
        return Err(FatalError::new(0, err.to_string()));
    }

    let out_path = cpio.filename.as_deref().map(Path::new);
    if let Err(err) = writer.open_filename(out_path) {
        return Err(FatalError::new(0, err.to_string()));
    }

    let mut lr = LineReader::from_reader(name_input, cpio.option_null);
    {
        let mut target = WriteTarget::Out(&mut writer);
        loop {
            match lr.next_line_owned() {
                Ok(Some(path_bytes)) => {
                    file_to_archive(
                        cpio,
                        &mut read_disk,
                        &mut linkresolver,
                        &mut target,
                        &path_bytes,
                        hooks,
                    )?;
                }
                Ok(None) => break,
                Err(io_err) => {
                    return Err(FatalError::new(
                        io_err.raw_os_error().unwrap_or(0),
                        format!("Can't read -: {io_err}"),
                    ));
                }
            }
        }

        // Flush any deferred hardlink entries (e.g. for `newc` format).
        while let Some(entry) = linkresolver.flush() {
            entry_to_archive(cpio, &mut target, entry, hooks)?;
        }
    }

    let close_res = writer.close();
    if cpio.dot > 0 {
        let _ = hooks.stderr.write_all(b"\n");
    }
    if let Err(err) = close_res {
        return Err(FatalError::new(0, err.to_string()));
    }

    if !cpio.quiet {
        let bytes = writer.filter_bytes(0).unwrap_or(0);
        hooks.write_block_count(bytes);
    }

    Ok(cpio.return_value)
}

// ---------------------------------------------------------------------------
// Copy-in mode (-i) and list mode (-t / -it)
// ---------------------------------------------------------------------------

fn open_input_reader<'a>(
    cpio: &Cpio,
    hooks: &mut RunHooks<'a>,
) -> Result<ArchiveReader<'a>, FatalError> {
    let mut reader = ArchiveReader::new();
    if let Err(err) = reader.support_filter_all() {
        return Err(FatalError::new(0, err.to_string()));
    }
    if let Err(err) = reader.support_format_all() {
        return Err(FatalError::new(0, err.to_string()));
    }
    if cpio.option_pwb {
        let _ = reader.set_options(Some("pwb"));
    }

    if let Some(ref pp) = cpio.passphrase {
        if let Err(err) = reader.add_passphrase(pp.as_str()) {
            return Err(FatalError::new(0, err.to_string()));
        }
    } else if let Some(prompt_fn) = hooks.passphrase_prompt.take() {
        if let Err(err) = reader.set_passphrase_callback(prompt_fn) {
            return Err(FatalError::new(0, err.to_string()));
        }
    } else if let Err(err) = reader.set_passphrase_callback(read_passphrase_interactive) {
        return Err(FatalError::new(0, err.to_string()));
    }

    let in_path = cpio.filename.as_deref().map(Path::new);
    if let Err(err) = reader.open_filename(in_path, cpio.bytes_per_block) {
        return Err(FatalError::new(0, err.to_string()));
    }

    Ok(reader)
}

fn next_header_strict(
    reader: &mut ArchiveReader<'_>,
    entry: &mut ArchiveEntry,
) -> Result<bool, FatalError> {
    match reader.next_header_into(entry) {
        Ok(ArchiveStatus::Eof) => Ok(false),
        Ok(ArchiveStatus::Ok) => Ok(true),
        Ok(_) => {
            let msg = reader
                .error_string()
                .unwrap_or("Error reading archive header")
                .to_owned();
            Err(FatalError::new(0, msg))
        }
        Err(err) => Err(FatalError::new(0, err.to_string())),
    }
}

/// Stream payload blocks from `reader` into `ext`, returning `Ok(true)` on
/// clean EOF, `Ok(false)` on non-fatal write error, or `Err(FatalError)` on
/// archive read error (matching `extract_data()` in `cpio/cpio.c`).
fn extract_data(
    reader: &mut ArchiveReader<'_>,
    ext: &mut ArchiveWriteDisk,
    hooks: &mut RunHooks<'_>,
) -> Result<bool, FatalError> {
    loop {
        match reader.read_data_block() {
            Ok(None) => return Ok(true),
            Ok(Some((block, offset))) => {
                if let Err(err) = ext.write_data_block(block, offset) {
                    hooks.warn(0, &err);
                    return Ok(false);
                }
            }
            Err(err) => {
                hooks.warn(0, &err);
                return Err(FatalError::already_reported());
            }
        }
    }
}

fn mode_in(cpio: &mut Cpio, hooks: &mut RunHooks<'_>) -> Result<i32, FatalError> {
    let mut ext = match hooks.extract_root {
        Some(dir) => {
            ArchiveWriteDisk::in_dir(dir).map_err(|err| FatalError::new(0, err.to_string()))?
        }
        None => ArchiveWriteDisk::new(),
    };
    if let Err(err) = ext.set_options(cpio.extract_flags) {
        return Err(FatalError::new(0, err.to_string()));
    }

    let mut reader = open_input_reader(cpio, hooks)?;
    let mut entry = ArchiveEntry::new();

    while next_header_strict(&mut reader, &mut entry)? {
        match cpio.matching.path_excluded(&entry) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(err) => return Err(FatalError::new(0, err.to_string())),
        }

        if cpio.option_rename {
            (hooks.rename_entry)(&mut entry);
        }

        let Some(destpath) = entry.pathname_bytes().map(|b| b.to_vec()) else {
            continue;
        };

        if cpio.verbose > 0 {
            let _ = hooks.stderr.write_all(&destpath);
            let _ = hooks.stderr.write_all(b"\n");
        }
        if cpio.dot > 0 {
            let _ = hooks.stderr.write_all(b".");
        }

        if let Some(uid) = cpio.uid_override {
            entry.set_uid(uid);
        }
        if let Some(ref uname) = cpio.uname_override {
            entry.set_uname(uname);
        }
        if let Some(gid) = cpio.gid_override {
            entry.set_gid(gid);
        }
        if let Some(ref gname) = cpio.gname_override {
            entry.set_gname(gname);
        }

        match ext.write_header_entry(&mut entry) {
            Err(err) => {
                let name = String::from_utf8_lossy(&destpath);
                let _ = writeln!(hooks.stderr, "{name}: {err}");
                cpio.return_value = 1;
            }
            Ok(()) => {
                if (!entry.size_is_set() || entry.size() > 0)
                    && !extract_data(&mut reader, &mut ext, hooks)?
                {
                    cpio.return_value = 1;
                }
            }
        }
    }

    let close_reader = reader.close();
    if cpio.dot > 0 {
        let _ = hooks.stderr.write_all(b"\n");
    }
    if let Err(err) = close_reader {
        return Err(FatalError::new(0, err.to_string()));
    }
    if let Err(err) = ext.close() {
        return Err(FatalError::new(0, err.to_string()));
    }

    if !cpio.quiet {
        let bytes = u64::try_from(reader.filter_bytes(0)).unwrap_or(0);
        hooks.write_block_count(bytes);
    }

    Ok(cpio.return_value)
}

fn current_unix_secs() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(0),
    }
}

/// Format an entry's modification time using `ls -l` conventions matching
/// `list_item_verbose()` in `cpio/cpio.c`.
fn format_verbose_date(mtime: i64, now: i64, day_first: bool, tz: &LocalTimeZone) -> String {
    let Some(dt) = unix_to_local_with_tz(mtime, tz) else {
        return "invalid mtime".to_owned();
    };
    let month_idx = usize::from(dt.month.saturating_sub(1));
    let Some(&mon) = MONTH_NAMES.get(month_idx) else {
        return "invalid mtime".to_owned();
    };

    let age = mtime.saturating_sub(now);
    let show_year = !(-HALF_YEAR_SECS..=HALF_YEAR_SECS).contains(&age);

    if show_year {
        if day_first {
            format!("{:>2} {mon}  {:04}", dt.day, dt.year)
        } else {
            format!("{mon} {:>2}  {:04}", dt.day, dt.year)
        }
    } else if day_first {
        format!("{:>2} {mon} {:02}:{:02}", dt.day, dt.hour, dt.minute)
    } else {
        format!("{mon} {:>2} {:02}:{:02}", dt.day, dt.hour, dt.minute)
    }
}

/// Format and write a single verbose (`-tv`) listing line matching
/// `list_item_verbose()` in `cpio/cpio.c`.
fn list_item_verbose(
    cpio: &Cpio,
    entry: &ArchiveEntry,
    caches: &mut NameCaches,
    tz: &LocalTimeZone,
    now: i64,
    out: &mut dyn Write,
) -> io::Result<()> {
    let uid_str: String;
    let gid_str: String;
    let uname: &str;
    let gname: &str;

    if cpio.option_numeric_uid_gid {
        uid_str = entry.uid().to_string();
        gid_str = entry.gid().to_string();
        uname = &uid_str;
        gname = &gid_str;
    } else {
        uname = match entry.uname() {
            Some(name) => name,
            None => caches.uname.lookup_or_insert(entry.uid(), system_uname),
        };
        gname = match entry.gname() {
            Some(name) => name,
            None => caches.gname.lookup_or_insert(entry.gid(), system_gname),
        };
    }

    let size = if entry.filetype() == AE_IFCHR || entry.filetype() == AE_IFBLK {
        format!("{},{}", entry.rdevmajor(), entry.rdevminor())
    } else {
        entry.size().to_string()
    };

    let date = format_verbose_date(entry.mtime(), now, cpio.day_first, tz);
    let strmode = entry.format_strmode();

    write!(
        out,
        "{strmode}{:>3} {uname:<8} {gname:<8} {size:>8} {date:>12} ",
        entry.nlink(),
    )?;
    out.write_all(entry.pathname_bytes().unwrap_or(b""))?;

    if let Some(hardlink) = entry.hardlink_bytes() {
        out.write_all(b" link to ")?;
        out.write_all(hardlink)?;
    } else if let Some(symlink) = entry.symlink_bytes() {
        out.write_all(b" -> ")?;
        out.write_all(symlink)?;
    }
    out.write_all(b"\n")
}

fn mode_list(cpio: &mut Cpio, hooks: &mut RunHooks<'_>) -> Result<i32, FatalError> {
    let mut reader = open_input_reader(cpio, hooks)?;
    let mut entry = ArchiveEntry::new();
    let mut caches = NameCaches::new();
    let tz = LocalTimeZone::local();
    let now = current_unix_secs();

    while next_header_strict(&mut reader, &mut entry)? {
        match cpio.matching.path_excluded(&entry) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(err) => return Err(FatalError::new(0, err.to_string())),
        }

        if cpio.verbose > 0 {
            let _ = list_item_verbose(cpio, &entry, &mut caches, &tz, now, hooks.stdout);
        } else {
            let _ = hooks
                .stdout
                .write_all(entry.pathname_bytes().unwrap_or(b""));
            let _ = hooks.stdout.write_all(b"\n");
        }
    }

    if let Err(err) = reader.close() {
        return Err(FatalError::new(0, err.to_string()));
    }

    if !cpio.quiet {
        let bytes = u64::try_from(reader.filter_bytes(0)).unwrap_or(0);
        hooks.write_block_count(bytes);
    }

    Ok(0)
}

// ---------------------------------------------------------------------------
// Copy-pass mode (-p)
// ---------------------------------------------------------------------------

fn mode_pass<R: Read>(
    cpio: &mut Cpio,
    name_input: R,
    hooks: &mut RunHooks<'_>,
) -> Result<i32, FatalError> {
    let raw_destdir = cpio
        .destdir
        .as_deref()
        .ok_or_else(|| FatalError::new(0, "-p mode requires a target directory"))?
        .to_os_string();
    let destdir_path = Path::new(&raw_destdir);
    let mut destdir_bytes = os_str_to_bytes(&raw_destdir).into_owned();
    if destdir_bytes.last() != Some(&b'/') {
        destdir_bytes.push(b'/');
    }

    let mut linkresolver = LinkResolver::new();
    let mut read_disk = configure_read_disk(cpio)?;

    let mut pass_writer = PassWriter::new(
        destdir_path,
        &destdir_bytes,
        hooks.extract_root,
        cpio.extract_flags,
    );

    let mut lr = LineReader::from_reader(name_input, cpio.option_null);
    {
        let mut target = WriteTarget::Pass(&mut pass_writer);
        loop {
            match lr.next_line_owned() {
                Ok(Some(path_bytes)) => {
                    file_to_archive(
                        cpio,
                        &mut read_disk,
                        &mut linkresolver,
                        &mut target,
                        &path_bytes,
                        hooks,
                    )?;
                }
                Ok(None) => break,
                Err(io_err) => {
                    return Err(FatalError::new(
                        io_err.raw_os_error().unwrap_or(0),
                        format!("Can't read -: {io_err}"),
                    ));
                }
            }
        }
    }

    let close_res = pass_writer.close();
    if cpio.dot > 0 {
        let _ = hooks.stderr.write_all(b"\n");
    }
    let total_written = close_res?;

    if !cpio.quiet {
        hooks.write_block_count(total_written);
    }

    Ok(cpio.return_value)
}

// ---------------------------------------------------------------------------
// Mode dispatch, usage/help/version, and entry point
// ---------------------------------------------------------------------------

fn execute_mode<R: Read>(
    cpio: &mut Cpio,
    name_input: R,
    hooks: &mut RunHooks<'_>,
) -> Result<i32, FatalError> {
    match cpio.mode {
        Some(CpioMode::Out) => mode_out(cpio, name_input, hooks),
        Some(CpioMode::In) => {
            if cpio.option_list {
                mode_list(cpio, hooks)
            } else {
                mode_in(cpio, hooks)
            }
        }
        Some(CpioMode::Pass) => mode_pass(cpio, name_input, hooks),
        None => Err(FatalError::new(0, "Must specify one of -i, -o, or -p")),
    }
}

fn format_usage(prog: &str) -> String {
    format!(
        "Brief Usage:\n  List:    {prog} -it < archive\n  Extract: {prog} -i < archive\n  Create:  {prog} -o < filenames > archive\n  Help:    {prog} --help\n"
    )
}

fn format_version() -> String {
    format!(
        "bsdcpio {} - {} \n",
        ARCHIVE_VERSION_ONLY_STRING,
        archive_version_details()
    )
}

fn format_long_help(prog: &str) -> String {
    let suffix = if prog != "bsdcpio" { "(bsdcpio)" } else { "" };
    let mut out = format!("{prog}{suffix}: manipulate archive files\n");
    out.push_str(&LONG_HELP_MSG.replace("%p", prog));
    out.push_str(&format_version());
    out
}

fn usage() -> ! {
    let prog = lafe_getprogname();
    let _ = io::stderr().write_all(format_usage(&prog).as_bytes());
    std::process::exit(1);
}

fn version() -> ! {
    let _ = io::stdout().write_all(format_version().as_bytes());
    std::process::exit(0);
}

fn long_help() -> ! {
    let prog = lafe_getprogname();
    let _ = io::stderr().flush();
    let _ = io::stdout().write_all(format_long_help(&prog).as_bytes());
    std::process::exit(0);
}

fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let prog_cow = args.first().map(|s| s.to_string_lossy());
    lafe_setprogname(prog_cow.as_deref(), "bsdcpio");

    let mut cpio = Cpio::new(args);
    match parse_options(&mut cpio) {
        ParseAction::Help => long_help(),
        ParseAction::Version => version(),
        ParseAction::Usage => usage(),
        ParseAction::Error(msg) => lafe_errc(1, 0, msg),
        ParseAction::Execute => {
            let stdin = io::stdin();
            let mut stdout = io::stdout();
            let mut stderr = io::stderr();
            let mut rename_fn = cpio_rename;
            let mut hooks = RunHooks {
                stdout: &mut stdout,
                stderr: &mut stderr,
                rename_entry: &mut rename_fn,
                passphrase_prompt: None,
                extract_root: None,
            };
            match execute_mode(&mut cpio, stdin, &mut hooks) {
                Ok(0) => {}
                Ok(code) => std::process::exit(code),
                Err(err) => {
                    if err.already_reported {
                        std::process::exit(1);
                    }
                    lafe_errc(1, err.errno, err.message);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    use libarchive_pure::compat::AE_IFLNK;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);
    static CWD_LOCK: Mutex<()> = Mutex::new(());

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("bsdcpio_test_{prefix}_{pid}_{id}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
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

    struct CwdGuard {
        prev: PathBuf,
    }

    impl CwdGuard {
        fn enter(dir: &Path) -> Self {
            let prev = std::env::current_dir().expect("current_dir");
            std::env::set_current_dir(dir).expect("set_current_dir");
            Self { prev }
        }
    }

    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.prev);
        }
    }

    fn parse(args: &[&str]) -> (Cpio, ParseAction) {
        let mut cpio = Cpio::with_root_flag(args.iter().copied(), false);
        let action = parse_options(&mut cpio);
        (cpio, action)
    }

    struct RunResult {
        exit_code: Result<i32, FatalError>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    }

    fn run_cli(args: &[&str], stdin_data: &[u8], extract_root: Option<&Path>) -> RunResult {
        lafe_setprogname(Some("bsdcpio"), "bsdcpio");
        let mut cpio = Cpio::with_root_flag(args.iter().copied(), false);
        let action = parse_options(&mut cpio);
        assert_eq!(
            action,
            ParseAction::Execute,
            "unexpected parse action for {args:?}"
        );

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut rename_fn = |_: &mut ArchiveEntry| {};
        let mut hooks = RunHooks {
            stdout: &mut stdout,
            stderr: &mut stderr,
            rename_entry: &mut rename_fn,
            passphrase_prompt: None,
            extract_root,
        };
        let exit_code = execute_mode(&mut cpio, Cursor::new(stdin_data), &mut hooks);
        RunResult {
            exit_code,
            stdout,
            stderr,
        }
    }

    fn read_archive_entries(path: &Path) -> Vec<(ArchiveEntry, Vec<u8>)> {
        let mut reader = ArchiveReader::new();
        reader.support_filter_all().unwrap();
        reader.support_format_all().unwrap();
        reader.open_filename(Some(path), 512).unwrap();

        let mut out = Vec::new();
        let mut entry = ArchiveEntry::new();
        while reader.next_header_into(&mut entry).unwrap() != ArchiveStatus::Eof {
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read_data(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
            out.push((entry.clone_entry(), data));
        }
        reader.close().unwrap();
        out
    }

    // -----------------------------------------------------------------------
    // Option parsing tests (preserved from bsdcpio-cmdline)
    // -----------------------------------------------------------------------

    #[test]
    fn mode_conflicts_and_required_mode() {
        let (_, action) = parse(&["bsdcpio"]);
        assert_eq!(
            action,
            ParseAction::Error("Must specify one of -i, -o, or -p".to_owned())
        );

        let (_, action) = parse(&["bsdcpio", "-i", "-o"]);
        assert_eq!(
            action,
            ParseAction::Error("Cannot use both -o and -i".to_owned())
        );

        let (_, action) = parse(&["bsdcpio", "-o", "-p", "dest"]);
        assert_eq!(
            action,
            ParseAction::Error("Cannot use both -p and -o".to_owned())
        );

        let (_, action) = parse(&["bsdcpio", "-p", "-i"]);
        assert_eq!(
            action,
            ParseAction::Error("Cannot use both -i and -p".to_owned())
        );
    }

    #[test]
    fn option_combination_sanity_checks() {
        // -t implies -i
        let (cpio, action) = parse(&["bsdcpio", "-t"]);
        assert_eq!(action, ParseAction::Execute);
        assert_eq!(cpio.mode, Some(CpioMode::In));
        assert!(cpio.option_list);

        // -t with -o fails
        let (_, action) = parse(&["bsdcpio", "-ot"]);
        assert_eq!(
            action,
            ParseAction::Error("Option -t requires -i".to_owned())
        );

        // -n requires -it
        let (_, action) = parse(&["bsdcpio", "-in"]);
        assert_eq!(
            action,
            ParseAction::Error("Option -n requires -it".to_owned())
        );
        let (cpio, action) = parse(&["bsdcpio", "-itn"]);
        assert_eq!(action, ParseAction::Execute);
        assert!(cpio.option_numeric_uid_gid);

        // --format requires -o
        let (_, action) = parse(&["bsdcpio", "-i", "-H", "newc"]);
        assert_eq!(
            action,
            ParseAction::Error("Option --format requires -o".to_owned())
        );

        // -l requires -p
        let (_, action) = parse(&["bsdcpio", "-ol"]);
        assert_eq!(
            action,
            ParseAction::Error("Option -l requires -p".to_owned())
        );

        // -v overrides -V
        let (cpio, action) = parse(&["bsdcpio", "-oVv"]);
        assert_eq!(action, ParseAction::Execute);
        assert_eq!(cpio.verbose, 1);
        assert_eq!(cpio.dot, 0);
    }

    #[test]
    fn mode_specific_defaults_and_positional_validation() {
        // -o defaults to "cpio", or "pwb" with -6, rejects positional args
        let (cpio, action) = parse(&["bsdcpio", "-o"]);
        assert_eq!(action, ParseAction::Execute);
        assert_eq!(cpio.format.as_deref(), Some("cpio"));

        let (cpio, action) = parse(&["bsdcpio", "-o6"]);
        assert_eq!(action, ParseAction::Execute);
        assert_eq!(cpio.format.as_deref(), Some("pwb"));

        let (_, action) = parse(&["bsdcpio", "-o", "extra"]);
        assert_eq!(
            action,
            ParseAction::Error("Too many arguments for -o mode (got 1, expected 0)".to_owned())
        );

        // -p requires exactly one non-empty target directory and relaxes path security
        let (_, action) = parse(&["bsdcpio", "-p"]);
        assert_eq!(
            action,
            ParseAction::Error("-p mode requires a target directory".to_owned())
        );
        let (_, action) = parse(&["bsdcpio", "-p", ""]);
        assert_eq!(
            action,
            ParseAction::Error("-p mode requires a target directory".to_owned())
        );
        let (_, action) = parse(&["bsdcpio", "-p", "a", "b"]);
        assert_eq!(
            action,
            ParseAction::Error("Too many arguments for -p mode (got 2, expected 1)".to_owned())
        );
        let (cpio, action) = parse(&["bsdcpio", "-pdlmu", "dest"]);
        assert_eq!(action, ParseAction::Execute);
        assert_eq!(cpio.destdir.as_deref(), Some(std::ffi::OsStr::new("dest")));
        assert!(cpio.option_link);
        assert!(!cpio.extract_flags.contains(ExtractFlags::NO_AUTODIR));
        assert!(cpio.extract_flags.contains(ExtractFlags::TIME));
        assert!(!cpio
            .extract_flags
            .contains(ExtractFlags::NO_OVERWRITE_NEWER));
        assert!(!cpio.extract_flags.contains(ExtractFlags::SECURE_NODOTDOT));
        assert!(!cpio
            .extract_flags
            .contains(ExtractFlags::SECURE_NOABSOLUTEPATHS));
        assert!(cpio.extract_flags.contains(ExtractFlags::SECURE_SYMLINKS));
    }

    #[test]
    fn extract_flags_compression_owner_and_help_version() {
        let (cpio, action) = parse(&[
            "bsdcpio",
            "-i",
            "--insecure",
            "--preserve-owner",
            "-R",
            "1000",
            "--owner=:2000",
            "-f",
            "*.tmp",
            "src/*",
        ]);
        assert_eq!(action, ParseAction::Execute);
        assert!(!cpio.extract_flags.contains(ExtractFlags::SECURE_SYMLINKS));
        assert!(!cpio.extract_flags.contains(ExtractFlags::SECURE_NODOTDOT));
        assert!(!cpio
            .extract_flags
            .contains(ExtractFlags::SECURE_NOABSOLUTEPATHS));
        assert!(cpio.extract_flags.contains(ExtractFlags::OWNER));
        assert_eq!(cpio.uid_override, Some(1000));
        assert_eq!(cpio.gid_override, Some(2000));

        let (cpio, action) = parse(&[
            "bsdcpio",
            "-oB",
            "--zstd",
            "--b64encode",
            "--quiet",
            "--passphrase=pw",
            "-H",
            "newc",
        ]);
        assert_eq!(action, ParseAction::Execute);
        assert_eq!(cpio.bytes_per_block, 5120);
        assert_eq!(cpio.compress, Some(CpioCompress::Zstd));
        assert_eq!(cpio.add_filter, Some(CpioAddFilter::B64Encode));
        assert!(cpio.quiet);
        assert_eq!(cpio.passphrase.as_deref().map(String::as_str), Some("pw"));
        assert_eq!(cpio.format.as_deref(), Some("newc"));

        let (_, action) = parse(&["bsdcpio", "--version"]);
        assert_eq!(action, ParseAction::Version);
        let ver = format_version();
        assert!(ver.starts_with("bsdcpio 3.8.12 - libarchive 3.8.12"));

        let (_, action) = parse(&["bsdcpio", "--help"]);
        assert_eq!(action, ParseAction::Help);
        let help = format_long_help("cpio");
        assert!(help.starts_with("cpio(bsdcpio): manipulate archive files\n"));
        assert!(help.contains("List: cpio -it < [archive]"));
        let help_bsd = format_long_help("bsdcpio");
        assert!(help_bsd.starts_with("bsdcpio: manipulate archive files\n"));
    }

    // -----------------------------------------------------------------------
    // Helper unit tests (remove_leading_slash, cpio_rename, verbose date/line)
    // -----------------------------------------------------------------------

    #[test]
    fn remove_leading_slash_matches_cpio_c() {
        assert_eq!(remove_leading_slash(b"/foo/bar"), b"foo/bar");
        assert_eq!(remove_leading_slash(b"///foo"), b"foo");
        assert_eq!(remove_leading_slash(b"/../foo"), b"foo");
        assert_eq!(remove_leading_slash(b"/../../a/b"), b"a/b");
        assert_eq!(remove_leading_slash(b"C:/foo"), b"foo");
        assert_eq!(remove_leading_slash(b"//./C:/foo"), b"foo");
        assert_eq!(remove_leading_slash(b"//?/UNC/srv/share/f"), b"srv/share/f");
        assert_eq!(remove_leading_slash(b"../rel/path"), b"../rel/path");
        assert_eq!(remove_leading_slash(b"/"), b"");
        assert_eq!(remove_leading_slash(b""), b"");
    }

    #[test]
    fn cpio_rename_with_io_handles_skip_preserve_and_rename() {
        // 1. New name (with leading whitespace trimmed).
        let mut entry = ArchiveEntry::new();
        entry.set_pathname("old.txt");
        let mut out = Vec::new();
        cpio_rename_with_io(&mut entry, &mut Cursor::new(b"  new/name.txt\n"), &mut out);
        assert_eq!(out, b"old.txt (Enter/./(new name))? ");
        assert_eq!(entry.pathname(), Some("new/name.txt"));

        // 2. Single period preserves original name.
        let mut entry = ArchiveEntry::new();
        entry.set_pathname("keep.txt");
        let mut out = Vec::new();
        cpio_rename_with_io(&mut entry, &mut Cursor::new(b" \t.\n"), &mut out);
        assert_eq!(entry.pathname(), Some("keep.txt"));

        // 3. Blank line skips entry (unsets pathname).
        let mut entry = ArchiveEntry::new();
        entry.set_pathname("skip.txt");
        let mut out = Vec::new();
        cpio_rename_with_io(&mut entry, &mut Cursor::new(b"   \n"), &mut out);
        assert_eq!(entry.pathname(), None);

        // 4. EOF skips entry.
        let mut entry = ArchiveEntry::new();
        entry.set_pathname("eof.txt");
        let mut out = Vec::new();
        cpio_rename_with_io(&mut entry, &mut Cursor::new(b""), &mut out);
        assert_eq!(entry.pathname(), None);
    }

    #[test]
    fn verbose_listing_formats_regular_symlink_hardlink_device_and_numeric_ids() {
        let tz = LocalTimeZone::utc();
        let now = 1_700_000_000i64;

        let mut cpio = Cpio::with_root_flag(["bsdcpio", "-itvn"], false);
        assert_eq!(parse_options(&mut cpio), ParseAction::Execute);

        let mut caches = NameCaches::new();

        // Recent regular file
        let mut reg = ArchiveEntry::new();
        reg.set_pathname("dir/file.txt");
        reg.set_filetype(AE_IFREG);
        reg.set_perm(0o644);
        reg.set_nlink(1);
        reg.set_uid(1000);
        reg.set_gid(2000);
        reg.set_size(42);
        reg.set_mtime(now - 3600, 0);
        let mut out = Vec::new();
        list_item_verbose(&cpio, &reg, &mut caches, &tz, now, &mut out).unwrap();
        let line = String::from_utf8(out).unwrap();
        assert!(line.starts_with("-rw-r--r--   1 1000     2000           42 "));
        assert!(line.ends_with(" dir/file.txt\n"));
        assert!(line.contains(':')); // recent -> HH:MM

        // Old character device (> 6 months old -> shows YYYY)
        let mut chr = ArchiveEntry::new();
        chr.set_pathname("dev/null");
        chr.set_filetype(AE_IFCHR);
        chr.set_perm(0o666);
        chr.set_nlink(1);
        chr.set_uid(0);
        chr.set_gid(0);
        chr.set_rdevmajor(1);
        chr.set_rdevminor(3);
        chr.set_mtime(1_000_000_000, 0); // 2001-09-09 UTC
        let mut out = Vec::new();
        list_item_verbose(&cpio, &chr, &mut caches, &tz, now, &mut out).unwrap();
        let line = String::from_utf8(out).unwrap();
        assert!(line.starts_with("crw-rw-rw-   1 0        0             1,3 "));
        assert!(line.contains("2001"));
        assert!(line.ends_with(" dev/null\n"));

        // Symlink and hardlink suffixes
        let mut sym = ArchiveEntry::new();
        sym.set_pathname("link_a");
        sym.set_filetype(AE_IFLNK);
        sym.set_perm(0o777);
        sym.set_nlink(1);
        sym.set_symlink("target.txt");
        sym.set_mtime(now, 0);
        let mut out = Vec::new();
        list_item_verbose(&cpio, &sym, &mut caches, &tz, now, &mut out).unwrap();
        assert!(String::from_utf8(out)
            .unwrap()
            .ends_with(" link_a -> target.txt\n"));

        let mut hl = ArchiveEntry::new();
        hl.set_pathname("hard_b");
        hl.set_filetype(AE_IFREG);
        hl.set_perm(0o644);
        hl.set_nlink(2);
        hl.set_hardlink("hard_a");
        hl.set_mtime(now, 0);
        let mut out = Vec::new();
        list_item_verbose(&cpio, &hl, &mut caches, &tz, now, &mut out).unwrap();
        assert!(String::from_utf8(out)
            .unwrap()
            .ends_with(" hard_b link to hard_a\n"));
    }

    // -----------------------------------------------------------------------
    // End-to-end CLI mode integration tests (-o, -i, -t/-tv, -p)
    // -----------------------------------------------------------------------

    #[test]
    fn copy_out_list_and_copy_in_roundtrip_all_formats_and_filters() {
        let _cwd_guard = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let work = TempDir::new("roundtrip");
        let src = work.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("alpha.txt"), b"hello alpha\n").unwrap();
        fs::write(src.join("sub/beta.bin"), b"\x00\x01\x02beta\xff").unwrap();
        symlink("alpha.txt", src.join("sym.txt")).unwrap();

        let _entered = CwdGuard::enter(&src);

        for (fmt, comp_flag) in [
            ("odc", None),
            ("newc", Some("-z")),
            ("bin", None),
            ("ustar", Some("-J")),
            ("pax", Some("--zstd")),
        ] {
            let archive_path = work.join(format!("out_{fmt}.cpio"));
            let archive_str = archive_path.to_str().unwrap();

            let mut create_args = vec!["bsdcpio", "-o", "-H", fmt, "-O", archive_str, "-V"];
            if let Some(flag) = comp_flag {
                create_args.push(flag);
            }
            let file_list = b"alpha.txt\nsub\nsub/beta.bin\nsym.txt\n";
            let res = run_cli(&create_args, file_list, None);
            assert_eq!(
                res.exit_code,
                Ok(0),
                "create failed for {fmt}: {:?}",
                String::from_utf8_lossy(&res.stderr)
            );
            let stderr_str = String::from_utf8_lossy(&res.stderr);
            assert!(
                stderr_str.starts_with("....\n"),
                "expected 4 dots: {stderr_str:?}"
            );
            assert!(
                stderr_str.contains("block"),
                "expected block count: {stderr_str:?}"
            );

            // List (-it) with pattern exclusion (-f) and positional inclusion
            let list_res = run_cli(
                &[
                    "bsdcpio",
                    "-it",
                    "-I",
                    archive_str,
                    "--quiet",
                    "-f",
                    "*.bin",
                ],
                b"",
                None,
            );
            assert_eq!(list_res.exit_code, Ok(0));
            assert!(
                list_res.stderr.is_empty(),
                "--quiet should suppress block count"
            );
            let listed = String::from_utf8(list_res.stdout).unwrap();
            let expected_list = if matches!(fmt, "ustar" | "pax") {
                "alpha.txt\nsub/\nsym.txt\n"
            } else {
                "alpha.txt\nsub\nsym.txt\n"
            };
            assert_eq!(listed, expected_list);

            // Verbose list (-itv)
            let vlist_res = run_cli(&["bsdcpio", "-itvn", "-F", archive_str], b"", None);
            assert_eq!(vlist_res.exit_code, Ok(0));
            let vlisted = String::from_utf8(vlist_res.stdout).unwrap();
            assert!(vlisted.contains("alpha.txt"));
            assert!(vlisted.contains("sym.txt -> alpha.txt"));

            // Extract (-idmv) into isolated extract directory
            let extract_dir = work.join(format!("ext_{fmt}"));
            fs::create_dir_all(&extract_dir).unwrap();
            let ext_res = run_cli(
                &["bsdcpio", "-idmv", "-I", archive_str],
                b"",
                Some(&extract_dir),
            );
            assert_eq!(ext_res.exit_code, Ok(0));
            assert_eq!(
                fs::read(extract_dir.join("alpha.txt")).unwrap(),
                b"hello alpha\n"
            );
            assert_eq!(
                fs::read(extract_dir.join("sub/beta.bin")).unwrap(),
                b"\x00\x01\x02beta\xff"
            );
            assert_eq!(
                fs::read_link(extract_dir.join("sym.txt")).unwrap(),
                Path::new("alpha.txt")
            );
            let ext_err = String::from_utf8_lossy(&ext_res.stderr);
            assert!(ext_err.contains("alpha.txt\n"));
            assert!(ext_err.contains("sub/beta.bin\n"));
        }
    }

    #[test]
    fn copy_out_newc_hardlinks_owner_override_null_and_dereference() {
        let _cwd_guard = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let work = TempDir::new("newc_opts");
        let src = work.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("hard_a"), b"shared-payload").unwrap();
        fs::hard_link(src.join("hard_a"), src.join("hard_b")).unwrap();
        fs::write(src.join("with\nnewline"), b"nul-separated").unwrap();
        symlink("hard_a", src.join("sym_to_a")).unwrap();

        let _entered = CwdGuard::enter(&src);

        // 1. newc with -0 (NUL-separated) and -R 1234:5678
        let archive_path = work.join("newc.cpio");
        let archive_str = archive_path.to_str().unwrap();
        let list = b"hard_a\0hard_b\0with\nnewline\0";
        let res = run_cli(
            &[
                "bsdcpio",
                "-o0",
                "-H",
                "newc",
                "-R",
                "1234:5678",
                "-F",
                archive_str,
                "--quiet",
            ],
            list,
            None,
        );
        assert_eq!(res.exit_code, Ok(0));

        let entries = read_archive_entries(&archive_path);
        assert_eq!(entries.len(), 3);
        for (e, _) in &entries {
            assert_eq!(e.uid(), 1234);
            assert_eq!(e.gid(), 5678);
        }
        // Extract newc archive and verify hardlink preservation and newline filename.
        let ext_dir = work.join("ext_newc");
        fs::create_dir_all(&ext_dir).unwrap();
        let ext_res = run_cli(&["bsdcpio", "-id", "-I", archive_str], b"", Some(&ext_dir));
        assert_eq!(ext_res.exit_code, Ok(0));
        assert_eq!(fs::read(ext_dir.join("hard_a")).unwrap(), b"shared-payload");
        assert_eq!(fs::read(ext_dir.join("hard_b")).unwrap(), b"shared-payload");
        assert_eq!(
            fs::metadata(ext_dir.join("hard_a")).unwrap().ino(),
            fs::metadata(ext_dir.join("hard_b")).unwrap().ino()
        );
        assert_eq!(
            fs::read(ext_dir.join("with\nnewline")).unwrap(),
            b"nul-separated"
        );

        // 2. -L dereferences symlink so archive contains a regular file copy.
        let deref_archive = work.join("deref.cpio");
        let deref_str = deref_archive.to_str().unwrap();
        let res = run_cli(
            &["bsdcpio", "-oL", "-H", "odc", "-F", deref_str, "--quiet"],
            b"sym_to_a\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(0));
        let deref_entries = read_archive_entries(&deref_archive);
        assert_eq!(deref_entries.len(), 1);
        assert_eq!(deref_entries[0].0.filetype(), AE_IFREG);
        assert_eq!(deref_entries[0].1, b"shared-payload");
    }

    #[test]
    fn copy_out_atime_restore_preserves_original_timestamps() {
        let _cwd_guard = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let work = TempDir::new("atime");
        let src = work.join("src");
        fs::create_dir_all(&src).unwrap();
        let file_path = src.join("dated.txt");
        fs::write(&file_path, b"check atime restoration").unwrap();

        let target_atime = 1_500_000_000i64;
        let target_mtime = 1_600_000_000i64;
        let ts = Timestamps {
            last_access: make_timespec(target_atime, 0),
            last_modification: make_timespec(target_mtime, 0),
        };
        utimensat(CWD, &file_path, &ts, AtFlags::empty()).unwrap();

        let _entered = CwdGuard::enter(&src);
        let archive_path = work.join("atime.cpio");
        let res = run_cli(
            &[
                "bsdcpio",
                "-oa",
                "-F",
                archive_path.to_str().unwrap(),
                "--quiet",
            ],
            b"dated.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(0));

        let meta = fs::metadata(&file_path).unwrap();
        assert_eq!(meta.atime(), target_atime);
        assert_eq!(meta.mtime(), target_mtime);
    }

    #[test]
    fn copy_in_enforces_no_autodir_overwrite_newer_and_insecure_checks() {
        let work = TempDir::new("extract_policies");
        let archive_path = work.join("policy.cpio");
        {
            let mut writer = ArchiveWriter::new();
            writer.set_format_by_name("odc").unwrap();
            writer.open_filename(Some(&archive_path)).unwrap();

            let mut nested = ArchiveEntry::new();
            nested.set_pathname("missing_parent/child.txt");
            nested.set_filetype(AE_IFREG);
            nested.set_perm(0o644);
            nested.set_nlink(1);
            nested.set_mtime(1_600_000_000, 0);
            nested.set_size(3);
            writer.write_header(&nested).unwrap();
            writer.write_data(b"old").unwrap();

            let mut dotdot = ArchiveEntry::new();
            dotdot.set_pathname("../escape.txt");
            dotdot.set_filetype(AE_IFREG);
            dotdot.set_perm(0o644);
            dotdot.set_nlink(1);
            dotdot.set_mtime(1_600_000_000, 0);
            dotdot.set_size(3);
            writer.write_header(&dotdot).unwrap();
            writer.write_data(b"esc").unwrap();

            writer.close().unwrap();
        }
        let archive_str = archive_path.to_str().unwrap();

        // Without -d or --insecure: both missing parent and `..` fail (exit 1).
        let ext1 = work.join("ext1");
        fs::create_dir_all(&ext1).unwrap();
        let res = run_cli(&["bsdcpio", "-i", "-I", archive_str], b"", Some(&ext1));
        assert_eq!(res.exit_code, Ok(1));
        assert!(!ext1.join("missing_parent/child.txt").exists());
        assert!(!work.join("escape.txt").exists());

        // With -d and excluding `..`: child extracts; newer existing file is not overwritten unless -u.
        let ext2 = work.join("ext2");
        fs::create_dir_all(ext2.join("missing_parent")).unwrap();
        let target = ext2.join("missing_parent/child.txt");
        fs::write(&target, b"newer-on-disk").unwrap();
        let newer_ts = Timestamps {
            last_access: make_timespec(1_700_000_000, 0),
            last_modification: make_timespec(1_700_000_000, 0),
        };
        utimensat(CWD, &target, &newer_ts, AtFlags::empty()).unwrap();

        // Without -u: newer file on disk survives.
        let res = run_cli(
            &["bsdcpio", "-id", "-I", archive_str, "-f", "../escape.txt"],
            b"",
            Some(&ext2),
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(fs::read(&target).unwrap(), b"newer-on-disk");

        // With -u: unconditional overwrite replaces newer file.
        let res = run_cli(
            &["bsdcpio", "-idu", "-I", archive_str, "-f", "../escape.txt"],
            b"",
            Some(&ext2),
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(fs::read(&target).unwrap(), b"old");

        // With --insecure and -d: `../escape.txt` is allowed.
        let ext3 = work.join("sub").join("ext3");
        fs::create_dir_all(&ext3).unwrap();
        let res = run_cli(
            &["bsdcpio", "-id", "--insecure", "-I", archive_str],
            b"",
            Some(&ext3),
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(fs::read(work.join("sub/escape.txt")).unwrap(), b"esc");
    }

    #[test]
    fn copy_pass_mode_copies_links_and_preserves_internal_hardlinks() {
        let _cwd_guard = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let work = TempDir::new("pass");
        let src = work.join("src");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("nested/one.txt"), b"pass-data").unwrap();
        fs::hard_link(src.join("nested/one.txt"), src.join("nested/two.txt")).unwrap();
        symlink("one.txt", src.join("nested/sym.txt")).unwrap();

        let _entered = CwdGuard::enter(&src);

        // 1. Regular copy-pass (-pdmv): copies files and preserves internal hardlinks.
        let dest_copy = work.join("dest_copy");
        fs::create_dir_all(&dest_copy).unwrap();
        let res = run_cli(
            &["bsdcpio", "-pdmv", dest_copy.to_str().unwrap()],
            b"nested/one.txt\nnested/two.txt\nnested/sym.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(
            fs::read(dest_copy.join("nested/one.txt")).unwrap(),
            b"pass-data"
        );
        assert_eq!(
            fs::read(dest_copy.join("nested/two.txt")).unwrap(),
            b"pass-data"
        );
        assert_eq!(
            fs::metadata(dest_copy.join("nested/one.txt"))
                .unwrap()
                .ino(),
            fs::metadata(dest_copy.join("nested/two.txt"))
                .unwrap()
                .ino()
        );
        assert_ne!(
            fs::metadata(src.join("nested/one.txt")).unwrap().ino(),
            fs::metadata(dest_copy.join("nested/one.txt"))
                .unwrap()
                .ino()
        );
        assert_eq!(
            fs::read_link(dest_copy.join("nested/sym.txt")).unwrap(),
            Path::new("one.txt")
        );

        // 2. Link copy-pass (-pdl): hardlinks directly to source inode.
        let dest_link = work.join("dest_link");
        fs::create_dir_all(&dest_link).unwrap();
        let res = run_cli(
            &["bsdcpio", "-pdl", "--quiet", dest_link.to_str().unwrap()],
            b"nested/one.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(
            fs::metadata(src.join("nested/one.txt")).unwrap().ino(),
            fs::metadata(dest_link.join("nested/one.txt"))
                .unwrap()
                .ino()
        );

        // 3. -pd with nonexistent target directory creates it on demand;
        //    -p without -d does not create it and reports error exit 1.
        let auto_dest = work.join("auto_created_dest");
        let res = run_cli(
            &["bsdcpio", "-p", "--quiet", auto_dest.to_str().unwrap()],
            b"nested/one.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(1));
        assert!(!auto_dest.exists());

        let res = run_cli(
            &["bsdcpio", "-pd", "--quiet", auto_dest.to_str().unwrap()],
            b"nested/one.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(
            fs::read(auto_dest.join("nested/one.txt")).unwrap(),
            b"pass-data"
        );
    }

    #[test]
    fn copy_in_interactive_rename_and_pattern_file_and_error_paths() {
        let work = TempDir::new("rename_and_errors");
        let archive_path = work.join("items.cpio");
        {
            let mut writer = ArchiveWriter::new();
            writer.set_format_by_name("odc").unwrap();
            writer.open_filename(Some(&archive_path)).unwrap();
            for (name, data) in [
                ("a.txt", b"AAA".as_slice()),
                ("b.txt", b"BBB"),
                ("c.txt", b"CCC"),
            ] {
                let mut e = ArchiveEntry::new();
                e.set_pathname(name);
                e.set_filetype(AE_IFREG);
                e.set_perm(0o644);
                e.set_nlink(1);
                e.set_size(data.len() as i64);
                writer.write_header(&e).unwrap();
                writer.write_data(data).unwrap();
            }
            writer.close().unwrap();
        }
        let archive_str = archive_path.to_str().unwrap();

        // Pattern file (-E) includes only a.txt and b.txt, and interactive rename
        // renames a.txt -> renamed_a.txt and skips b.txt.
        let pat_file = work.join("patterns.txt");
        fs::write(&pat_file, b"a.txt\nb.txt\n").unwrap();

        let ext_dir = work.join("ext");
        fs::create_dir_all(&ext_dir).unwrap();

        let mut cpio = Cpio::with_root_flag(
            [
                "bsdcpio",
                "-ir",
                "-I",
                archive_str,
                "-E",
                pat_file.to_str().unwrap(),
                "--quiet",
            ],
            false,
        );
        assert_eq!(parse_options(&mut cpio), ParseAction::Execute);

        let mut responses = Cursor::new(b"renamed_a.txt\n\n".as_slice());
        let mut prompts = Vec::new();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut rename_fn = |entry: &mut ArchiveEntry| {
            cpio_rename_with_io(entry, &mut responses, &mut prompts);
        };
        let mut hooks = RunHooks {
            stdout: &mut stdout,
            stderr: &mut stderr,
            rename_entry: &mut rename_fn,
            passphrase_prompt: None,
            extract_root: Some(&ext_dir),
        };
        let rc = execute_mode(&mut cpio, Cursor::new(b""), &mut hooks);
        assert_eq!(rc, Ok(0));
        assert_eq!(fs::read(ext_dir.join("renamed_a.txt")).unwrap(), b"AAA");
        assert!(!ext_dir.join("a.txt").exists());
        assert!(!ext_dir.join("b.txt").exists());
        assert!(!ext_dir.join("c.txt").exists());

        // Error paths: append unsupported, invalid format, missing file on -o,
        // missing input archive on -i, unsupported external filter (--grzip).
        let res = run_cli(&["bsdcpio", "-oA"], b"", None);
        assert_eq!(
            res.exit_code,
            Err(FatalError::new(0, "Append mode not yet supported"))
        );

        let res = run_cli(&["bsdcpio", "-o", "-H", "no_such_format"], b"", None);
        assert!(res.exit_code.is_err());

        let missing_out = work.join("missing_src.cpio");
        let res = run_cli(
            &[
                "bsdcpio",
                "-o",
                "-F",
                missing_out.to_str().unwrap(),
                "--quiet",
            ],
            b"/definitely/does/not/exist/bsdcpio_file\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(1));

        let res = run_cli(
            &[
                "bsdcpio",
                "-it",
                "-I",
                work.join("nope.cpio").to_str().unwrap(),
            ],
            b"",
            None,
        );
        assert!(res.exit_code.is_err());

        let grzip_out = work.join("out.grz");
        let res = run_cli(
            &[
                "bsdcpio",
                "-o",
                "--grzip",
                "-F",
                grzip_out.to_str().unwrap(),
            ],
            b"",
            None,
        );
        assert!(res.exit_code.is_err());
    }

    #[test]
    fn passphrase_flag_and_callback_decrypt_encrypted_zip() {
        let work = TempDir::new("passphrase");
        let zip_path = work.join("secret.zip");
        {
            let mut writer = ArchiveWriter::new();
            writer.set_format_by_name("zip").unwrap();
            writer.set_options(Some("encryption=aes256")).unwrap();
            writer.set_passphrase("top-secret-42").unwrap();
            writer.open_filename(Some(&zip_path)).unwrap();

            let mut entry = ArchiveEntry::new();
            entry.set_pathname("vault.txt");
            entry.set_filetype(AE_IFREG);
            entry.set_perm(0o644);
            entry.set_nlink(1);
            entry.set_size(11);
            writer.write_header(&entry).unwrap();
            writer.write_data(b"classified!").unwrap();
            writer.close().unwrap();
        }
        let zip_str = zip_path.to_str().unwrap();

        // 1. Extract using explicit --passphrase option.
        let ext1 = work.join("ext1");
        fs::create_dir_all(&ext1).unwrap();
        let res = run_cli(
            &[
                "bsdcpio",
                "-i",
                "-I",
                zip_str,
                "--passphrase",
                "top-secret-42",
                "--quiet",
            ],
            b"",
            Some(&ext1),
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(fs::read(ext1.join("vault.txt")).unwrap(), b"classified!");

        // 2. Extract using interactive passphrase callback.
        let ext2 = work.join("ext2");
        fs::create_dir_all(&ext2).unwrap();
        let mut cpio = Cpio::with_root_flag(["bsdcpio", "-i", "-I", zip_str, "--quiet"], false);
        assert_eq!(parse_options(&mut cpio), ParseAction::Execute);

        let mut called = 0usize;
        let mut prompt_fn = || {
            called += 1;
            Some("top-secret-42".to_owned())
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut rename_fn = |_: &mut ArchiveEntry| {};
        let mut hooks = RunHooks {
            stdout: &mut stdout,
            stderr: &mut stderr,
            rename_entry: &mut rename_fn,
            passphrase_prompt: Some(&mut prompt_fn),
            extract_root: Some(&ext2),
        };
        let rc = execute_mode(&mut cpio, Cursor::new(b""), &mut hooks);
        assert_eq!(rc, Ok(0));
        assert!(called >= 1);
        assert_eq!(fs::read(ext2.join("vault.txt")).unwrap(), b"classified!");

        // 3. Wrong passphrase fails cleanly with non-zero status.
        let ext3 = work.join("ext3");
        fs::create_dir_all(&ext3).unwrap();
        let res = run_cli(
            &[
                "bsdcpio",
                "-i",
                "-I",
                zip_str,
                "--passphrase",
                "wrong-password",
                "--quiet",
            ],
            b"",
            Some(&ext3),
        );
        assert!(res.exit_code.is_err() || res.exit_code == Ok(1));

        // Ensure unused permissions import warning never triggers on non-root.
        let _mode = fs::metadata(ext1.join("vault.txt"))
            .unwrap()
            .permissions()
            .mode();
    }

    fn run_cli_with_rename(args: &[&str], stdin_data: &[u8], rename_input: &[u8]) -> RunResult {
        lafe_setprogname(Some("bsdcpio"), "bsdcpio");
        let mut cpio = Cpio::with_root_flag(args.iter().copied(), false);
        let action = parse_options(&mut cpio);
        assert_eq!(
            action,
            ParseAction::Execute,
            "unexpected parse action for {args:?}"
        );

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut responses = Cursor::new(rename_input);
        let mut prompts = Vec::new();
        let mut rename_fn = |entry: &mut ArchiveEntry| {
            cpio_rename_with_io(entry, &mut responses, &mut prompts);
        };
        let mut hooks = RunHooks {
            stdout: &mut stdout,
            stderr: &mut stderr,
            rename_entry: &mut rename_fn,
            passphrase_prompt: None,
            extract_root: None,
        };
        let exit_code = execute_mode(&mut cpio, Cursor::new(stdin_data), &mut hooks);
        RunResult {
            exit_code,
            stdout,
            stderr,
        }
    }

    #[test]
    fn copy_pass_link_enforces_secure_symlinks_and_directory_replacement() {
        let _cwd_guard = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let work = TempDir::new("pass_link_sec");
        let src = work.join("src");
        fs::create_dir_all(src.join("nested")).unwrap();
        let src_file = src.join("nested/target.txt");
        fs::write(&src_file, b"source-payload").unwrap();
        let src_ts = Timestamps {
            last_access: make_timespec(1_600_000_000, 0),
            last_modification: make_timespec(1_600_000_000, 0),
        };
        utimensat(CWD, &src_file, &src_ts, AtFlags::empty()).unwrap();
        let src_ino = fs::metadata(&src_file).unwrap().ino();

        let _entered = CwdGuard::enter(&src);

        // 1. Intermediate symlink inside destdir must be rejected by default
        //    (SECURE_SYMLINKS) and must not unlink or overwrite outside files.
        let outside_dir = work.join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        let victim = outside_dir.join("target.txt");
        fs::write(&victim, b"precious-outside").unwrap();
        let victim_ino = fs::metadata(&victim).unwrap().ino();

        let dest_sym = work.join("dest_sym");
        fs::create_dir_all(&dest_sym).unwrap();
        symlink(&outside_dir, dest_sym.join("nested")).unwrap();

        let res = run_cli(
            &["bsdcpio", "-pdlu", "--quiet", dest_sym.to_str().unwrap()],
            b"nested/target.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(1));
        assert_eq!(fs::read(&victim).unwrap(), b"precious-outside");
        assert_eq!(fs::metadata(&victim).unwrap().ino(), victim_ino);

        // 2. With --insecure, following the intermediate symlink is permitted.
        let res = run_cli(
            &[
                "bsdcpio",
                "-pdlu",
                "--insecure",
                "--quiet",
                dest_sym.to_str().unwrap(),
            ],
            b"nested/target.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(fs::metadata(&victim).unwrap().ino(), src_ino);

        // 3. Leaf symlink inside destdir is never followed; only the symlink
        //    itself is replaced while its external target stays untouched.
        let outside_file = work.join("outside_file.txt");
        fs::write(&outside_file, b"keep-outside-file").unwrap();
        let outside_file_ino = fs::metadata(&outside_file).unwrap().ino();

        let dest_leaf_sym = work.join("dest_leaf_sym");
        fs::create_dir_all(dest_leaf_sym.join("nested")).unwrap();
        symlink(&outside_file, dest_leaf_sym.join("nested/target.txt")).unwrap();

        let res = run_cli(
            &[
                "bsdcpio",
                "-pdlu",
                "--quiet",
                dest_leaf_sym.to_str().unwrap(),
            ],
            b"nested/target.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(fs::read(&outside_file).unwrap(), b"keep-outside-file");
        assert_eq!(fs::metadata(&outside_file).unwrap().ino(), outside_file_ino);
        let dest_meta = fs::symlink_metadata(dest_leaf_sym.join("nested/target.txt")).unwrap();
        assert!(dest_meta.file_type().is_file());
        assert_eq!(dest_meta.ino(), src_ino);

        // 4. Existing empty directory is replaced via REMOVEDIR even WITHOUT -u
        //    and even when the directory's mtime is newer than the source file.
        let dest_dir_collision = work.join("dest_dir_collision");
        let empty_dir = dest_dir_collision.join("nested/target.txt");
        fs::create_dir_all(&empty_dir).unwrap();
        let newer_ts = Timestamps {
            last_access: make_timespec(1_750_000_000, 0),
            last_modification: make_timespec(1_750_000_000, 0),
        };
        utimensat(CWD, &empty_dir, &newer_ts, AtFlags::empty()).unwrap();

        let res = run_cli(
            &[
                "bsdcpio",
                "-pdl",
                "--quiet",
                dest_dir_collision.to_str().unwrap(),
            ],
            b"nested/target.txt\n",
            None,
        );
        assert_eq!(
            res.exit_code,
            Ok(0),
            "empty dir replacement failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let replaced_meta = fs::symlink_metadata(&empty_dir).unwrap();
        assert!(replaced_meta.file_type().is_file());
        assert_eq!(replaced_meta.ino(), src_ino);

        // 5. Existing non-empty directory fails cleanly without removing contents.
        let dest_nonempty = work.join("dest_nonempty");
        let nonempty_dir = dest_nonempty.join("nested/target.txt");
        fs::create_dir_all(&nonempty_dir).unwrap();
        fs::write(nonempty_dir.join("child.txt"), b"stay").unwrap();

        let res = run_cli(
            &[
                "bsdcpio",
                "-pdlu",
                "--quiet",
                dest_nonempty.to_str().unwrap(),
            ],
            b"nested/target.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(1));
        assert_eq!(fs::read(nonempty_dir.join("child.txt")).unwrap(), b"stay");

        // 6. Existing newer regular file is preserved without -u, replaced with -u.
        let dest_newer = work.join("dest_newer");
        fs::create_dir_all(dest_newer.join("nested")).unwrap();
        let newer_file = dest_newer.join("nested/target.txt");
        fs::write(&newer_file, b"newer-content").unwrap();
        utimensat(CWD, &newer_file, &newer_ts, AtFlags::empty()).unwrap();

        let res = run_cli(
            &["bsdcpio", "-pdl", "--quiet", dest_newer.to_str().unwrap()],
            b"nested/target.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(fs::read(&newer_file).unwrap(), b"newer-content");
        assert_ne!(fs::metadata(&newer_file).unwrap().ino(), src_ino);

        let res = run_cli(
            &["bsdcpio", "-pdlu", "--quiet", dest_newer.to_str().unwrap()],
            b"nested/target.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(fs::metadata(&newer_file).unwrap().ino(), src_ino);

        // 7. Without -d, missing intermediate directory inside existing destdir fails.
        let dest_nod = work.join("dest_nod");
        fs::create_dir_all(&dest_nod).unwrap();
        let res = run_cli(
            &["bsdcpio", "-pl", "--quiet", dest_nod.to_str().unwrap()],
            b"nested/target.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(1));
        assert!(!dest_nod.join("nested").exists());
    }

    #[test]
    fn copy_pass_rename_outside_destdir_and_lazy_destdir_creation() {
        let _cwd_guard = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let work = TempDir::new("pass_rename");
        let work_canon = fs::canonicalize(&work.path).unwrap();
        let src = work_canon.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("one.txt"), b"hello-rename").unwrap();
        fs::write(src.join("hard1.txt"), b"shared-hl").unwrap();
        fs::hard_link(src.join("hard1.txt"), src.join("hard2.txt")).unwrap();
        let one_ino = fs::metadata(src.join("one.txt")).unwrap().ino();

        let _entered = CwdGuard::enter(&src);

        // 1. Nonexistent destdir with -pd is NOT created when source is missing,
        //    skipped via -r, or renamed outside destdir.
        let lazy_dest = work_canon.join("lazy_dest");

        let res = run_cli(
            &["bsdcpio", "-pd", "--quiet", lazy_dest.to_str().unwrap()],
            b"does_not_exist.txt\n",
            None,
        );
        assert_eq!(res.exit_code, Ok(1));
        assert!(
            !lazy_dest.exists(),
            "missing source must not create destdir"
        );

        let res = run_cli_with_rename(
            &["bsdcpio", "-pdr", "--quiet", lazy_dest.to_str().unwrap()],
            b"one.txt\n",
            b"\n",
        );
        assert_eq!(res.exit_code, Ok(0));
        assert!(!lazy_dest.exists(), "skipped entry must not create destdir");

        let res = run_cli_with_rename(
            &["bsdcpio", "-pdvr", "--quiet", lazy_dest.to_str().unwrap()],
            b"one.txt\n",
            b"rel_out/bar.txt\n",
        );
        assert_eq!(res.exit_code, Ok(0));
        assert!(
            !lazy_dest.exists(),
            "entry renamed outside destdir must not create destdir"
        );
        assert_eq!(
            fs::read(src.join("rel_out/bar.txt")).unwrap(),
            b"hello-rename"
        );
        assert_eq!(String::from_utf8_lossy(&res.stderr), "rel_out/bar.txt\n");

        // 2. When destdir already exists, relative rename outside destdir writes
        //    relative to CWD (NOT destdir/<renamed>), and -v prints the renamed path.
        let existing_dest = work_canon.join("existing_dest");
        fs::create_dir_all(&existing_dest).unwrap();

        let res = run_cli_with_rename(
            &[
                "bsdcpio",
                "-pdvr",
                "--quiet",
                existing_dest.to_str().unwrap(),
            ],
            b"one.txt\n",
            b"other_rel/copied.txt\n",
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(
            fs::read(src.join("other_rel/copied.txt")).unwrap(),
            b"hello-rename"
        );
        assert!(!existing_dest.join("other_rel/copied.txt").exists());
        assert_eq!(
            String::from_utf8_lossy(&res.stderr),
            "other_rel/copied.txt\n"
        );

        // 3. Absolute rename outside destdir in -pdvr and -pdlvr does not prepend
        //    destdir/ in -v output or file creation.
        let abs_copy = work_canon.join("abs_outside/copied.txt");
        let abs_copy_input = format!("{}\n", abs_copy.display());
        let res = run_cli_with_rename(
            &[
                "bsdcpio",
                "-pdvr",
                "--quiet",
                existing_dest.to_str().unwrap(),
            ],
            b"one.txt\n",
            abs_copy_input.as_bytes(),
        );
        assert_eq!(
            res.exit_code,
            Ok(0),
            "abs copy rename failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert_eq!(fs::read(&abs_copy).unwrap(), b"hello-rename");
        assert_eq!(String::from_utf8_lossy(&res.stderr), abs_copy_input);

        let abs_link = work_canon.join("abs_outside_link/linked.txt");
        let abs_link_input = format!("{}\n", abs_link.display());
        let res = run_cli_with_rename(
            &[
                "bsdcpio",
                "-pdlvr",
                "--quiet",
                existing_dest.to_str().unwrap(),
            ],
            b"one.txt\n",
            abs_link_input.as_bytes(),
        );
        assert_eq!(
            res.exit_code,
            Ok(0),
            "abs link rename failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert_eq!(fs::metadata(&abs_link).unwrap().ino(), one_ino);
        assert_eq!(String::from_utf8_lossy(&res.stderr), abs_link_input);

        // 4. Relative rename outside destdir in -pdlvr hardlinks at CWD-relative path.
        let res = run_cli_with_rename(
            &[
                "bsdcpio",
                "-pdlvr",
                "--quiet",
                existing_dest.to_str().unwrap(),
            ],
            b"one.txt\n",
            b"rel_link_out/linked.txt\n",
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(
            fs::metadata(src.join("rel_link_out/linked.txt"))
                .unwrap()
                .ino(),
            one_ino
        );
        assert!(!existing_dest.join("rel_link_out/linked.txt").exists());
        assert_eq!(
            String::from_utf8_lossy(&res.stderr),
            "rel_link_out/linked.txt\n"
        );

        // 5. Rename with redundant slash inside destdir (`destdir//sub/ok.txt`)
        //    stays anchored inside destdir rather than writing to `/sub/ok.txt`.
        let double_slash_input = format!("{}//sub/ok.txt\n", existing_dest.display());
        let res = run_cli_with_rename(
            &[
                "bsdcpio",
                "-pdr",
                "--quiet",
                existing_dest.to_str().unwrap(),
            ],
            b"one.txt\n",
            double_slash_input.as_bytes(),
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(
            fs::read(existing_dest.join("sub/ok.txt")).unwrap(),
            b"hello-rename"
        );

        // 6. Cross-boundary internal hardlinks: first link renamed outside destdir,
        //    second link preserved inside destdir -> both share the new copied inode.
        let hl_dest = work_canon.join("hl_dest");
        let res = run_cli_with_rename(
            &["bsdcpio", "-pdr", "--quiet", hl_dest.to_str().unwrap()],
            b"hard1.txt\nhard2.txt\n",
            b"hl_outside/first.txt\n.\n",
        );
        assert_eq!(
            res.exit_code,
            Ok(0),
            "cross-boundary hardlink failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert_eq!(
            fs::read(src.join("hl_outside/first.txt")).unwrap(),
            b"shared-hl"
        );
        assert_eq!(fs::read(hl_dest.join("hard2.txt")).unwrap(), b"shared-hl");
        assert_eq!(
            fs::metadata(src.join("hl_outside/first.txt"))
                .unwrap()
                .ino(),
            fs::metadata(hl_dest.join("hard2.txt")).unwrap().ino()
        );
        assert_ne!(
            fs::metadata(src.join("hard1.txt")).unwrap().ino(),
            fs::metadata(hl_dest.join("hard2.txt")).unwrap().ino()
        );

        // 7. Absolute rename through a symlink directory (including through an
        //    existing subdirectory behind that symlink) is blocked by default
        //    (SECURE_SYMLINKS) and permitted with --insecure.
        let abs_sym_target = work_canon.join("abs_sym_target");
        fs::create_dir_all(abs_sym_target.join("deep")).unwrap();
        let abs_sym = work_canon.join("abs_sym_dir");
        symlink(&abs_sym_target, &abs_sym).unwrap();
        let abs_through_sym = format!("{}\n", abs_sym.join("escaped.txt").display());
        let abs_through_sym_deep = format!("{}\n", abs_sym.join("deep/escaped.txt").display());

        let res = run_cli_with_rename(
            &[
                "bsdcpio",
                "-pdlr",
                "--quiet",
                existing_dest.to_str().unwrap(),
            ],
            b"one.txt\n",
            abs_through_sym.as_bytes(),
        );
        assert_eq!(res.exit_code, Ok(1));
        assert!(!abs_sym_target.join("escaped.txt").exists());

        let res = run_cli_with_rename(
            &[
                "bsdcpio",
                "-pdlr",
                "--quiet",
                existing_dest.to_str().unwrap(),
            ],
            b"one.txt\n",
            abs_through_sym_deep.as_bytes(),
        );
        assert_eq!(res.exit_code, Ok(1));
        assert!(!abs_sym_target.join("deep/escaped.txt").exists());

        let res = run_cli_with_rename(
            &[
                "bsdcpio",
                "-pdlr",
                "--insecure",
                "--quiet",
                existing_dest.to_str().unwrap(),
            ],
            b"one.txt\n",
            abs_through_sym.as_bytes(),
        );
        assert_eq!(res.exit_code, Ok(0));
        assert_eq!(
            fs::metadata(abs_sym_target.join("escaped.txt"))
                .unwrap()
                .ino(),
            one_ino
        );
    }
}
