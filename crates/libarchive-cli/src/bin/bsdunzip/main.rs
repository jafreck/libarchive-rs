//! `bsdunzip` CLI entry point routed through `libarchive` and `libarchive-fe`.
//!
//! Mirrors `unzip/bsdunzip.c` from libarchive 3.8.12 in 100% safe Rust
//! (`#![forbid(unsafe_code)]`) using `libarchive`, `libarchive-fe`, and
//! dirfd-relative `rustix::fs` operations for TOCTOU-free extraction.

#![forbid(unsafe_code)]

mod cmdline;

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::process::ExitCode;
use std::sync::Mutex;

use cmdline::{BsdUnzipOptions, ParseError, ParseResult, USAGE_TEXT};
use libarchive_cli::fe::err::errno_message;
use libarchive_cli::fe::{
    fnmatch_bytes, lafe_getline, lafe_readpassphrase, lafe_setprogname, Zeroizing, FNM_CASEFOLD,
};
use libarchive_pure::compat::{
    support_format_zip, ArchiveEntry, ArchiveError, ArchiveReader, ArchiveResult, ArchiveStatus,
    LocalTimeZone, AE_IFDIR, AE_IFLNK, AE_IFREG,
};
use rustix::fs::{
    futimens, mkdirat, openat, statat, symlinkat, unlinkat, utimensat, AtFlags,
    FileType as RustixFileType, Mode, Nsecs, OFlags, RawMode, Secs, Timespec, Timestamps,
    UTIME_NOW,
};
use rustix::io::Errno;

/// Read buffer size matching `static unsigned char buffer[8192]` in
/// `unzip/bsdunzip.c`.
const IO_BUFFER_SIZE: usize = 8192;

/// Block size passed to `archive_read_open_fd` matching `64 * 1024` in
/// `unzip/bsdunzip.c`.
const ARCHIVE_READ_BLOCK_SIZE: usize = 64 * 1024;

/// Passphrase prompt buffer limit matching `PPBUFF_SIZE` in `unzip/bsdunzip.c`.
const PPBUFF_SIZE: usize = 1024;

/// Maximum directory depth permitted when walking path components to guard
/// against hostile deeply nested paths.
const MAX_PATH_COMPONENTS: usize = 4096;

/// Interactive progress spinner characters matching `unzip/bsdunzip.c`.
const SPINNER: [char; 4] = ['|', '/', '-', '\\'];

/// Fatal error marker indicating that a diagnostic has already been printed
/// to stderr and execution should terminate with `ExitCode::FAILURE`.
#[derive(Debug)]
struct FatalError;

type UnzipResult<T> = Result<T, FatalError>;

/// Outcome of the interactive existing-file replacement prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExistingAction {
    /// Proceed with replacing the existing file (already unlinked).
    Overwrite,
    /// Skip this entry without overwriting.
    Skip,
    /// User provided a new filename; re-check the new path.
    Rename,
}

/// Optional injectable test hooks for `run_with_io`.
#[cfg(test)]
struct TestHooks<'a> {
    cwd: BorrowedFd<'a>,
    stdin_archive: Option<Box<dyn Read + Send + 'a>>,
    passphrase_prompt: Option<Box<dyn FnMut() -> io::Result<Zeroizing<String>> + Send + 'a>>,
    tz: LocalTimeZone,
}

struct UnzipRunner<'a, WOut: Write, WErr: Write, RIn: BufRead> {
    opts: BsdUnzipOptions,
    stdout: &'a mut WOut,
    stderr: &'a mut WErr,
    prompt_in: &'a mut RIn,
    cwd: BorrowedFd<'a>,
    stdin_archive: Option<Box<dyn Read + Send + 'a>>,
    passphrase_prompt: Option<Box<dyn FnMut() -> io::Result<Zeroizing<String>> + Send + 'a>>,
    tz: LocalTimeZone,
    noeol: bool,
    buffer: Vec<u8>,
}

impl<'a, WOut: Write, WErr: Write, RIn: BufRead> UnzipRunner<'a, WOut, WErr, RIn> {
    fn new(
        opts: BsdUnzipOptions,
        stdout: &'a mut WOut,
        stderr: &'a mut WErr,
        prompt_in: &'a mut RIn,
        cwd: BorrowedFd<'a>,
        tz: LocalTimeZone,
    ) -> Self {
        Self {
            opts,
            stdout,
            stderr,
            prompt_in,
            cwd,
            stdin_archive: None,
            passphrase_prompt: None,
            tz,
            noeol: false,
            buffer: vec![0u8; IO_BUFFER_SIZE],
        }
    }

    // -----------------------------------------------------------------------
    // Output & diagnostics (`info`, `warning`, `warningx`, `error`, `errorx`)
    // -----------------------------------------------------------------------

    fn flush_before_stderr(&mut self) {
        if self.noeol {
            let _ = self.stdout.write_all(b"\n");
            self.noeol = false;
        }
        let _ = self.stdout.flush();
    }

    fn error_errno(&mut self, msg: &str, errno: Errno) -> FatalError {
        self.flush_before_stderr();
        let _ = writeln!(
            self.stderr,
            "unzip: {msg}: {}",
            errno_message(errno.raw_os_error())
        );
        let _ = self.stderr.flush();
        FatalError
    }

    fn error_io(&mut self, msg: &str, err: &io::Error) -> FatalError {
        self.flush_before_stderr();
        if let Some(code) = err.raw_os_error() {
            let _ = writeln!(self.stderr, "unzip: {msg}: {}", errno_message(code));
        } else {
            let _ = writeln!(self.stderr, "unzip: {msg}: {err}");
        }
        let _ = self.stderr.flush();
        FatalError
    }

    fn errorx(&mut self, msg: &str) -> FatalError {
        self.flush_before_stderr();
        let _ = writeln!(self.stderr, "unzip: {msg}");
        let _ = self.stderr.flush();
        FatalError
    }

    fn warning_errno(&mut self, msg: &str, errno: Errno) {
        self.flush_before_stderr();
        let _ = writeln!(
            self.stderr,
            "unzip: {msg}: {}",
            errno_message(errno.raw_os_error())
        );
        let _ = self.stderr.flush();
    }

    fn warningx(&mut self, msg: &str) {
        self.flush_before_stderr();
        let _ = writeln!(self.stderr, "unzip: {msg}");
        let _ = self.stderr.flush();
    }

    fn info_bytes(&mut self, data: &[u8]) {
        if self.opts.q_opt && !self.opts.unzip_debug {
            return;
        }
        let _ = self.stdout.write_all(data);
        let _ = self.stdout.flush();
        self.noeol = match data.last() {
            None => true,
            Some(&b'\n') => false,
            Some(_) => true,
        };
    }

    fn info_str(&mut self, s: &str) {
        self.info_bytes(s.as_bytes());
    }

    /// Equivalent to the `ac(call)` macro in `unzip/bsdunzip.c`.
    fn ac_status(
        &mut self,
        reader: &ArchiveReader<'_>,
        res: ArchiveResult<ArchiveStatus>,
    ) -> UnzipResult<()> {
        match res {
            Ok(ArchiveStatus::Ok) => Ok(()),
            Ok(_) => {
                let msg = reader
                    .error_string()
                    .unwrap_or("archive operation returned non-OK status")
                    .to_owned();
                Err(self.errorx(&msg))
            }
            Err(err) => {
                let msg = reader
                    .error_string()
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| err.message().to_owned());
                Err(self.errorx(&msg))
            }
        }
    }

    fn ac_unit(&mut self, reader: &ArchiveReader<'_>, res: ArchiveResult<()>) -> UnzipResult<()> {
        match res {
            Ok(()) => Ok(()),
            Err(err) => {
                let msg = reader
                    .error_string()
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| err.message().to_owned());
                Err(self.errorx(&msg))
            }
        }
    }

    // -----------------------------------------------------------------------
    // Path manipulation & pattern matching
    // -----------------------------------------------------------------------

    /// Duplicate a pathname, stripping trailing slashes and applying `-L`
    /// lowercase conversion when enabled. Mirrors `pathdup()` in `bsdunzip.c`.
    fn pathdup(&self, path: Option<&[u8]>) -> Option<Vec<u8>> {
        let raw = path?;
        if raw.is_empty() {
            return None;
        }
        let mut len = raw.len();
        while len > 0 && raw[len - 1] == b'/' {
            len -= 1;
        }
        let slice = &raw[..len];
        if self.opts.l_upper_opt {
            Some(slice.iter().map(|&b| b.to_ascii_lowercase()).collect())
        } else {
            Some(slice.to_vec())
        }
    }

    /// Check whether `pathname` is accepted by the include/exclude pattern
    /// lists. Mirrors `accept_pathname()` in `unzip/bsdunzip.c`.
    fn accept_pathname(&self, pathname: &[u8]) -> bool {
        let flags = if self.opts.c_upper_opt {
            FNM_CASEFOLD
        } else {
            0
        };
        if !self.opts.include.is_empty()
            && !self
                .opts
                .include
                .iter()
                .any(|pat| fnmatch_bytes(pat.as_bytes(), pathname, flags))
        {
            return false;
        }
        if !self.opts.exclude.is_empty()
            && self
                .opts
                .exclude
                .iter()
                .any(|pat| fnmatch_bytes(pat.as_bytes(), pathname, flags))
        {
            return false;
        }
        true
    }

    // -----------------------------------------------------------------------
    // Dirfd-relative filesystem helpers
    // -----------------------------------------------------------------------

    /// Ensure the user-supplied `-d` base directory exists (following symlinks
    /// along the user's `-d` path, e.g. `/tmp` -> `/private/tmp` on macOS) and
    /// return an `OwnedFd` referring to it, or `None` when `-d` was not given.
    fn open_or_create_dest_base(&mut self) -> UnzipResult<Option<OwnedFd>> {
        let Some(d_arg) = self.opts.d_arg.clone() else {
            return Ok(None);
        };
        let raw = d_arg.as_bytes();
        if raw.contains(&0) {
            return Err(self.errorx("invalid destination directory"));
        }
        let is_abs = raw.starts_with(b"/");
        let comps: Vec<&[u8]> = raw
            .split(|&b| b == b'/')
            .filter(|c| !c.is_empty() && *c != b".")
            .collect();
        if comps.len() > MAX_PATH_COMPONENTS {
            return Err(self.errorx("destination directory path too deep"));
        }

        // Open the deepest existing directory ancestor directly instead of
        // walking down from `/`, so sandboxed environments that forbid opening
        // restricted ancestor directories (such as `/` or `/Users/...`) still
        // succeed when the destination directory or its parent is accessible.
        let mut start_idx = comps.len();
        let mut cur_fd = loop {
            let prefix: Vec<u8> = if start_idx == 0 {
                if is_abs {
                    b"/".to_vec()
                } else {
                    b".".to_vec()
                }
            } else {
                let mut buf = Vec::new();
                if is_abs {
                    buf.push(b'/');
                }
                for (i, comp) in comps[..start_idx].iter().enumerate() {
                    if i > 0 {
                        buf.push(b'/');
                    }
                    buf.extend_from_slice(comp);
                }
                buf
            };
            match openat(
                self.cwd,
                OsStr::from_bytes(&prefix),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => break fd,
                Err(Errno::NOENT | Errno::NOTDIR) if start_idx > 0 => {
                    start_idx -= 1;
                }
                Err(e) => {
                    return Err(
                        self.error_errno(&format!("open('{}')", d_arg.to_string_lossy()), e)
                    );
                }
            }
        };

        for &comp in &comps[start_idx..] {
            let comp_os = OsStr::from_bytes(comp);
            let next_fd = match openat(
                &cur_fd,
                comp_os,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => {
                    let _ = mkdirat(&cur_fd, comp_os, Mode::from_bits_truncate(0o755));
                    openat(
                        &cur_fd,
                        comp_os,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        self.error_errno(&format!("mkdir('{}')", d_arg.to_string_lossy()), e)
                    })?
                }
                Err(Errno::NOTDIR) => {
                    let _ = unlinkat(&cur_fd, comp_os, AtFlags::empty());
                    let _ = mkdirat(&cur_fd, comp_os, Mode::from_bits_truncate(0o755));
                    openat(
                        &cur_fd,
                        comp_os,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        self.error_errno(&format!("mkdir('{}')", d_arg.to_string_lossy()), e)
                    })?
                }
                Err(e) => {
                    return Err(
                        self.error_errno(&format!("open('{}')", d_arg.to_string_lossy()), e)
                    );
                }
            };
            cur_fd = next_fd;
        }

        Ok(Some(cur_fd))
    }

    /// Resolve and create parent directories for an archive-controlled relative
    /// path `rel_path` strictly inside `base_fd` using `O_DIRECTORY | O_NOFOLLOW`
    /// at every component so symlinks cannot redirect extraction outside the
    /// destination tree.
    ///
    /// Returns `(parent_dir_fd, leaf_name)`.
    fn ensure_archive_parent(
        &mut self,
        base_fd: Option<OwnedFd>,
        rel_path: &[u8],
    ) -> UnzipResult<(OwnedFd, Vec<u8>)> {
        let mut cur_fd = match base_fd {
            Some(fd) => fd,
            None => openat(
                self.cwd,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| self.error_errno("open('.')", e))?,
        };

        let mut parts: Vec<&[u8]> = rel_path
            .split(|&b| b == b'/')
            .filter(|c| !c.is_empty() && *c != b".")
            .collect();

        let Some(leaf) = parts.pop() else {
            return Ok((cur_fd, Vec::new()));
        };

        if parts.len() >= MAX_PATH_COMPONENTS {
            return Err(self.errorx("archive entry path exceeds maximum depth"));
        }

        for comp in parts {
            let comp_os = OsStr::from_bytes(comp);
            let next_fd = match openat(
                &cur_fd,
                comp_os,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => {
                    let _ = mkdirat(&cur_fd, comp_os, Mode::from_bits_truncate(0o755));
                    openat(
                        &cur_fd,
                        comp_os,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        self.error_errno(&format!("mkdir('{}')", display_bytes(comp)), e)
                    })?
                }
                Err(Errno::NOTDIR | Errno::LOOP) => {
                    // Non-directory or symlink occupying an ancestor path:
                    // unlink and replace with a real directory, matching
                    // `make_parent()` in `unzip/bsdunzip.c`.
                    let _ = unlinkat(&cur_fd, comp_os, AtFlags::empty());
                    let _ = mkdirat(&cur_fd, comp_os, Mode::from_bits_truncate(0o755));
                    openat(
                        &cur_fd,
                        comp_os,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|e| {
                        self.error_errno(&format!("mkdir('{}')", display_bytes(comp)), e)
                    })?
                }
                Err(e) => {
                    return Err(self.error_errno(&format!("open('{}')", display_bytes(comp)), e));
                }
            };
            cur_fd = next_fd;
        }

        Ok((cur_fd, leaf.to_vec()))
    }

    /// Resolve a user-entered rename path into `(parent_dir_fd, leaf)`.
    fn resolve_renamed_path(&mut self, new_path: &[u8]) -> UnzipResult<(OwnedFd, Vec<u8>)> {
        if new_path.is_empty() || new_path.contains(&0) {
            return Err(self.error_errno(
                &format!("open('{}')", display_bytes(new_path)),
                Errno::NOENT,
            ));
        }

        match new_path.iter().rposition(|&b| b == b'/') {
            Some(sep) => {
                let parent_slice = if sep == 0 {
                    b"/".as_slice()
                } else {
                    &new_path[..sep]
                };
                let leaf = &new_path[sep + 1..];
                if leaf.is_empty() {
                    return Err(self.error_errno(
                        &format!("open('{}')", display_bytes(new_path)),
                        Errno::ISDIR,
                    ));
                }
                let parent_fd = openat(
                    self.cwd,
                    OsStr::from_bytes(parent_slice),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| {
                    self.error_errno(&format!("open('{}')", display_bytes(new_path)), e)
                })?;
                Ok((parent_fd, leaf.to_vec()))
            }
            None => {
                let parent_fd = openat(
                    self.cwd,
                    ".",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| self.error_errno("open('.')", e))?;
                Ok((parent_fd, new_path.to_vec()))
            }
        }
    }

    // -----------------------------------------------------------------------
    // Extraction (`extract_dir`, `extract_file`, `extract2fd`, `extract`,
    // `extract_stdout`)
    // -----------------------------------------------------------------------

    fn make_dir_at(
        &mut self,
        parent_fd: BorrowedFd<'_>,
        leaf: &[u8],
        mode: u32,
        display_path: &[u8],
    ) -> UnzipResult<()> {
        if leaf.is_empty() {
            return Ok(());
        }
        let leaf_os = OsStr::from_bytes(leaf);
        if let Ok(sb) = statat(parent_fd, leaf_os, AtFlags::SYMLINK_NOFOLLOW) {
            if RustixFileType::from_raw_mode(sb.st_mode) == RustixFileType::Directory {
                return Ok(());
            }
            // Remove non-directory (including symlinks) occupying directory slot.
            let _ = unlinkat(parent_fd, leaf_os, AtFlags::empty());
        }
        #[allow(clippy::unnecessary_cast)]
        let rustix_mode = Mode::from_bits_truncate(mode as RawMode);
        match mkdirat(parent_fd, leaf_os, rustix_mode) {
            Ok(()) | Err(Errno::EXIST) => Ok(()),
            Err(err) => {
                Err(self.error_errno(&format!("mkdir('{}')", display_bytes(display_path)), err))
            }
        }
    }

    fn extract_dir(
        &mut self,
        reader: &mut ArchiveReader<'_>,
        entry: &ArchiveEntry,
        parent_fd: BorrowedFd<'_>,
        leaf: &[u8],
        display_path: &[u8],
    ) -> UnzipResult<()> {
        // Dropbox likes to create '/' directory entries, just ignore such junk.
        if display_path.is_empty() {
            return Ok(());
        }

        let mut mode = entry.mode() & 0o777;
        if mode == 0 {
            mode = 0o755;
        }
        // Ensure owner rwx and add execute whenever read is granted.
        mode |= 0o700;
        if (mode & 0o040) != 0 {
            mode |= 0o010;
        }
        if (mode & 0o004) != 0 {
            mode |= 0o001;
        }

        let mut line = Vec::with_capacity(display_path.len() + 16);
        line.extend_from_slice(b"   creating: ");
        line.extend_from_slice(display_path);
        line.extend_from_slice(b"/\n");
        self.info_bytes(&line);

        self.make_dir_at(parent_fd, leaf, mode, display_path)?;
        let res = reader.read_data_skip();
        self.ac_status(reader, res)
    }

    fn handle_existing_file(
        &mut self,
        parent_fd: BorrowedFd<'_>,
        leaf: &[u8],
        display_path: &mut Vec<u8>,
    ) -> ExistingAction {
        let mut answer = Vec::new();
        loop {
            let _ = write!(
                self.stderr,
                "replace {}? [y]es, [n]o, [A]ll, [N]one, [r]ename: ",
                display_bytes(display_path)
            );
            let _ = self.stderr.flush();

            match lafe_getline(self.prompt_in, &mut answer) {
                Ok(n) if n >= 1 => {}
                _ => {
                    let _ = write!(
                        self.stdout,
                        "NULL\n(EOF or read error, treating as \"[N]one\"...)\n"
                    );
                    let _ = self.stdout.flush();
                    self.opts.n_opt = true;
                    return ExistingAction::Skip;
                }
            }

            match answer[0] {
                b'A' => {
                    self.opts.o_opt = true;
                    let _ = unlinkat(parent_fd, OsStr::from_bytes(leaf), AtFlags::empty());
                    return ExistingAction::Overwrite;
                }
                b'y' | b'Y' => {
                    let _ = unlinkat(parent_fd, OsStr::from_bytes(leaf), AtFlags::empty());
                    return ExistingAction::Overwrite;
                }
                b'N' => {
                    self.opts.n_opt = true;
                    return ExistingAction::Skip;
                }
                b'n' => {
                    return ExistingAction::Skip;
                }
                b'r' | b'R' => {
                    let _ = write!(self.stdout, "New name: ");
                    let _ = self.stdout.flush();
                    let mut new_name = Vec::new();
                    match lafe_getline(self.prompt_in, &mut new_name) {
                        Ok(n) if n >= 1 => {
                            if new_name.last() == Some(&b'\n') {
                                new_name.pop();
                            }
                            *display_path = new_name;
                            return ExistingAction::Rename;
                        }
                        _ => {
                            let _ = write!(
                                self.stdout,
                                "NULL\n(EOF or read error, treating as \"[N]one\"...)\n"
                            );
                            let _ = self.stdout.flush();
                            self.opts.n_opt = true;
                            return ExistingAction::Skip;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn extract_to_writer<W: Write>(
        &mut self,
        reader: &mut ArchiveReader<'_>,
        pathname: &[u8],
        writer: &mut W,
        is_stdout: bool,
    ) -> UnzipResult<bool> {
        let mut text = self.opts.a_opt;
        let mut warn = false;
        let mut cr = false;
        let mut n: usize = 0;

        loop {
            if !is_stdout && self.opts.tty && n.is_multiple_of(4) {
                let ch = SPINNER[(n / 4) % SPINNER.len()];
                self.info_str(&format!(" {ch}\x08\x08"));
            }

            let len = match reader.read_data(&mut self.buffer) {
                Ok(len) => len,
                Err(err) => {
                    let msg = reader
                        .error_string()
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| err.message().to_owned());
                    return Err(self.errorx(&msg));
                }
            };

            // Flush left-over CR from previous buffer when not followed by LF.
            if self.opts.a_opt && cr {
                if len == 0 || self.buffer[0] != b'\n' {
                    if let Err(err) = writer.write_all(b"\r") {
                        return Err(
                            self.error_io(&format!("write('{}')", display_bytes(pathname)), &err)
                        );
                    }
                }
                cr = false;
            }

            if len == 0 {
                break;
            }

            if self.opts.a_opt && n == 0 && check_binary(&self.buffer[..len]) {
                text = false;
            }

            if !self.opts.a_opt || !text {
                if let Err(err) = writer.write_all(&self.buffer[..len]) {
                    return Err(
                        self.error_io(&format!("write('{}')", display_bytes(pathname)), &err)
                    );
                }
                n = n.wrapping_add(1);
                continue;
            }

            // Text mode: convert \r\n to \n across chunk boundaries.
            let mut p = 0usize;
            while p < len {
                let mut q = p;
                while q < len {
                    let b = self.buffer[q];
                    if !warn && byte_is_binary(b) {
                        self.warningx(&format!(
                            "{} may be corrupted due to weak text file detection heuristic",
                            display_bytes(pathname)
                        ));
                        warn = true;
                    }
                    if b != b'\r' {
                        q += 1;
                        continue;
                    }
                    if q + 1 == len {
                        cr = true;
                        break;
                    }
                    if self.buffer[q + 1] == b'\n' {
                        break;
                    }
                    q += 1;
                }
                if q > p {
                    if let Err(err) = writer.write_all(&self.buffer[p..q]) {
                        return Err(
                            self.error_io(&format!("write('{}')", display_bytes(pathname)), &err)
                        );
                    }
                }
                p = q + 1;
            }

            n = n.wrapping_add(1);
        }

        Ok(text)
    }

    fn extract_file(
        &mut self,
        reader: &mut ArchiveReader<'_>,
        entry: &ArchiveEntry,
        mut parent_fd: OwnedFd,
        mut leaf: Vec<u8>,
        display_path: &mut Vec<u8>,
    ) -> UnzipResult<()> {
        let mut mode = entry.mode() & 0o777;
        if mode == 0 {
            mode = 0o644;
        }
        let mtime_sec = entry.mtime();
        let mtime_nsec = entry.mtime_nsec();

        loop {
            if leaf.is_empty() {
                return Err(self.error_errno(
                    &format!("open('{}')", display_bytes(display_path)),
                    Errno::NOENT,
                ));
            }
            let leaf_os = OsStr::from_bytes(&leaf);
            match statat(&parent_fd, leaf_os, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(sb) => {
                    if self.opts.u_opt || self.opts.f_opt {
                        #[allow(clippy::unnecessary_cast)]
                        let sb_sec = sb.st_mtime as i64;
                        #[allow(clippy::unnecessary_cast)]
                        let sb_nsec = sb.st_mtime_nsec as i64;
                        let is_reg = RustixFileType::from_raw_mode(sb.st_mode)
                            == RustixFileType::RegularFile;
                        let up_to_date = is_reg
                            && (sb_sec > mtime_sec
                                || (sb_sec == mtime_sec && sb_nsec >= i64::from(mtime_nsec)));
                        if up_to_date {
                            return Ok(());
                        }
                        let _ = unlinkat(&parent_fd, leaf_os, AtFlags::empty());
                        break;
                    } else if self.opts.o_opt {
                        let _ = unlinkat(&parent_fd, leaf_os, AtFlags::empty());
                        break;
                    } else if self.opts.n_opt {
                        return Ok(());
                    } else {
                        match self.handle_existing_file(parent_fd.as_fd(), &leaf, display_path) {
                            ExistingAction::Overwrite => break,
                            ExistingAction::Skip => return Ok(()),
                            ExistingAction::Rename => {
                                let (new_parent, new_leaf) =
                                    self.resolve_renamed_path(display_path)?;
                                parent_fd = new_parent;
                                leaf = new_leaf;
                            }
                        }
                    }
                }
                Err(_) => {
                    if self.opts.f_opt {
                        return Ok(());
                    }
                    break;
                }
            }
        }

        let timestamps = make_mtime_timestamps(mtime_sec, mtime_nsec);
        let leaf_os = OsStr::from_bytes(&leaf);

        // Process symlinks.
        if let Some(linkname) = entry.symlink_bytes() {
            symlinkat(OsStr::from_bytes(linkname), &parent_fd, leaf_os).map_err(|e| {
                self.error_errno(&format!("symlink('{}')", display_bytes(display_path)), e)
            })?;

            let mut line = Vec::with_capacity(display_path.len() + linkname.len() + 20);
            line.extend_from_slice(b" extracting: ");
            line.extend_from_slice(display_path);
            line.extend_from_slice(b" -> ");
            line.extend_from_slice(linkname);
            line.push(b'\n');
            self.info_bytes(&line);

            #[cfg(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "dragonfly",
            ))]
            {
                #[allow(clippy::unnecessary_cast)]
                let rustix_mode = Mode::from_bits_truncate(mode as RawMode);
                if let Err(err) =
                    rustix::fs::chmodat(&parent_fd, leaf_os, rustix_mode, AtFlags::SYMLINK_NOFOLLOW)
                {
                    self.warning_errno(
                        &format!("Cannot set mode for '{}'", display_bytes(display_path)),
                        err,
                    );
                }
            }

            if let Err(err) = utimensat(&parent_fd, leaf_os, &timestamps, AtFlags::SYMLINK_NOFOLLOW)
            {
                self.warning_errno(
                    &format!("utimensat('{}')", display_bytes(display_path)),
                    err,
                );
            }
            return Ok(());
        }

        #[allow(clippy::unnecessary_cast)]
        let rustix_mode = Mode::from_bits_truncate(mode as RawMode);
        let owned_fd = openat(
            &parent_fd,
            leaf_os,
            OFlags::RDWR | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            rustix_mode,
        )
        .map_err(|e| self.error_errno(&format!("open('{}')", display_bytes(display_path)), e))?;

        let mut line = Vec::with_capacity(display_path.len() + 14);
        line.extend_from_slice(b" extracting: ");
        line.extend_from_slice(display_path);
        self.info_bytes(&line);

        let mut file = File::from(owned_fd);
        let text = self.extract_to_writer(reader, display_path, &mut file, false)?;

        if self.opts.tty {
            self.info_str("  \x08\x08");
        }
        if text {
            self.info_str(" (text)");
        }
        self.info_str("\n");

        futimens(&file, &timestamps).map_err(|e| {
            self.error_errno(&format!("futimens('{}')", display_bytes(display_path)), e)
        })?;
        drop(file);

        Ok(())
    }

    fn extract(&mut self, reader: &mut ArchiveReader<'_>, entry: &ArchiveEntry) -> UnzipResult<()> {
        let Some(pathname) = self.pathdup(entry.pathname_bytes()) else {
            self.warningx("skipping empty or unreadable filename entry");
            let res = reader.read_data_skip();
            return self.ac_status(reader, res);
        };
        let filetype = entry.filetype();

        // Sanity checks intentionally happen before -j and pattern filtering.
        if pathname_is_insecure(&pathname) {
            self.warningx(&format!(
                "skipping insecure entry '{}'",
                display_bytes(&pathname)
            ));
            let res = reader.read_data_skip();
            return self.ac_status(reader, res);
        }

        if filetype == AE_IFLNK {
            if let Some(linktarget) = entry.symlink_bytes() {
                if pathname_is_insecure(linktarget) {
                    self.warningx(&format!(
                        "skipping insecure symlink '{}' to '{}'",
                        display_bytes(&pathname),
                        display_bytes(linktarget)
                    ));
                    let res = reader.read_data_skip();
                    return self.ac_status(reader, res);
                }
            }
        }

        if filetype != AE_IFDIR && filetype != AE_IFREG && filetype != AE_IFLNK {
            self.warningx(&format!(
                "skipping non-regular entry '{}'",
                display_bytes(&pathname)
            ));
            let res = reader.read_data_skip();
            return self.ac_status(reader, res);
        }

        // Skip directories in -j case.
        if filetype == AE_IFDIR && self.opts.j_opt {
            let res = reader.read_data_skip();
            return self.ac_status(reader, res);
        }

        // Apply include / exclude patterns against the full (lowercased if -L) pathname.
        if !self.accept_pathname(&pathname) {
            let res = reader.read_data_skip();
            return self.ac_status(reader, res);
        }

        // Apply -j and -d.
        let rel_part: &[u8] = if self.opts.j_opt {
            match pathname.iter().rposition(|&b| b == b'/') {
                Some(idx) => &pathname[idx + 1..],
                None => &pathname,
            }
        } else {
            &pathname
        };

        let mut display_path = pathcat(self.opts.d_arg.as_deref().map(OsStr::as_bytes), rel_part);

        let base_fd = self.open_or_create_dest_base()?;
        let (parent_fd, leaf) = self.ensure_archive_parent(base_fd, rel_part)?;

        if filetype == AE_IFDIR {
            self.extract_dir(reader, entry, parent_fd.as_fd(), &leaf, &display_path)
        } else {
            self.extract_file(reader, entry, parent_fd, leaf, &mut display_path)
        }
    }

    fn extract_stdout(
        &mut self,
        reader: &mut ArchiveReader<'_>,
        entry: &ArchiveEntry,
    ) -> UnzipResult<()> {
        let Some(pathname) = self.pathdup(entry.pathname_bytes()) else {
            self.warningx("skipping empty or unreadable filename entry");
            let res = reader.read_data_skip();
            return self.ac_status(reader, res);
        };
        let filetype = entry.filetype();

        if filetype != AE_IFDIR && filetype != AE_IFREG && filetype != AE_IFLNK {
            self.warningx(&format!(
                "skipping non-regular entry '{}'",
                display_bytes(&pathname)
            ));
            let res = reader.read_data_skip();
            return self.ac_status(reader, res);
        }

        if filetype == AE_IFDIR {
            let res = reader.read_data_skip();
            return self.ac_status(reader, res);
        }

        if !self.accept_pathname(&pathname) {
            let res = reader.read_data_skip();
            return self.ac_status(reader, res);
        }

        if self.opts.c_opt {
            let mut line = Vec::with_capacity(pathname.len() + 4);
            line.extend_from_slice(b"x ");
            line.extend_from_slice(&pathname);
            line.push(b'\n');
            self.info_bytes(&line);
        }

        // Write entry payload directly to stdout while keeping `self` available
        // for any `-a` heuristic warning diagnostics.
        self.extract_to_stdout(reader, &pathname)?;
        Ok(())
    }

    fn extract_to_stdout(
        &mut self,
        reader: &mut ArchiveReader<'_>,
        pathname: &[u8],
    ) -> UnzipResult<bool> {
        let mut text = self.opts.a_opt;
        let mut warn = false;
        let mut cr = false;
        let mut n: usize = 0;

        loop {
            let len = match reader.read_data(&mut self.buffer) {
                Ok(len) => len,
                Err(err) => {
                    let msg = reader
                        .error_string()
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| err.message().to_owned());
                    return Err(self.errorx(&msg));
                }
            };

            if self.opts.a_opt && cr {
                if len == 0 || self.buffer[0] != b'\n' {
                    if let Err(err) = self.stdout.write_all(b"\r") {
                        return Err(
                            self.error_io(&format!("write('{}')", display_bytes(pathname)), &err)
                        );
                    }
                }
                cr = false;
            }

            if len == 0 {
                break;
            }

            if self.opts.a_opt && n == 0 && check_binary(&self.buffer[..len]) {
                text = false;
            }

            if !self.opts.a_opt || !text {
                if let Err(err) = self.stdout.write_all(&self.buffer[..len]) {
                    return Err(
                        self.error_io(&format!("write('{}')", display_bytes(pathname)), &err)
                    );
                }
                n = n.wrapping_add(1);
                continue;
            }

            let mut p = 0usize;
            while p < len {
                let mut q = p;
                while q < len {
                    let b = self.buffer[q];
                    if !warn && byte_is_binary(b) {
                        self.warningx(&format!(
                            "{} may be corrupted due to weak text file detection heuristic",
                            display_bytes(pathname)
                        ));
                        warn = true;
                    }
                    if b != b'\r' {
                        q += 1;
                        continue;
                    }
                    if q + 1 == len {
                        cr = true;
                        break;
                    }
                    if self.buffer[q + 1] == b'\n' {
                        break;
                    }
                    q += 1;
                }
                if q > p {
                    if let Err(err) = self.stdout.write_all(&self.buffer[p..q]) {
                        return Err(
                            self.error_io(&format!("write('{}')", display_bytes(pathname)), &err)
                        );
                    }
                }
                p = q + 1;
            }

            n = n.wrapping_add(1);
        }

        let _ = self.stdout.flush();
        Ok(text)
    }

    // -----------------------------------------------------------------------
    // Listing (`list`) & Integrity Testing (`test`)
    // -----------------------------------------------------------------------

    fn list(&mut self, reader: &mut ArchiveReader<'_>, entry: &ArchiveEntry) -> UnzipResult<()> {
        let date_buf = format_listing_timestamp(entry.mtime(), self.opts.y_opt, &self.tz);
        let pathname = entry.pathname_bytes().unwrap_or(b"");
        let size = u64::try_from(entry.size()).unwrap_or(0);

        if !self.opts.zipinfo_mode {
            if self.opts.v_opt == 1 {
                let _ = write!(self.stdout, " {size:8}  {date_buf}   ");
                let _ = self.stdout.write_all(pathname);
                let _ = self.stdout.write_all(b"\n");
            } else if self.opts.v_opt == 2 {
                let _ = write!(
                    self.stdout,
                    "{size:8}  Stored  {size:7}   0%  {date_buf}  {:08x}  ",
                    0u32
                );
                let _ = self.stdout.write_all(pathname);
                let _ = self.stdout.write_all(b"\n");
            }
        } else if self.opts.z1_opt {
            let _ = self.stdout.write_all(pathname);
            let _ = self.stdout.write_all(b"\n");
        }

        let res = reader.read_data_skip();
        self.ac_status(reader, res)
    }

    fn test(&mut self, reader: &mut ArchiveReader<'_>, entry: &ArchiveEntry) -> UnzipResult<u64> {
        let mut error_count: u64 = 0;
        if entry.filetype() == AE_IFDIR {
            return Ok(0);
        }

        let pathname = entry.pathname_bytes().unwrap_or(b"");
        let mut prefix = Vec::with_capacity(pathname.len() + 16);
        prefix.extend_from_slice(b"    testing: ");
        prefix.extend_from_slice(pathname);
        prefix.push(b'\t');
        self.info_bytes(&prefix);

        let mut read_err: Option<ArchiveError> = None;
        loop {
            match reader.read_data(&mut self.buffer) {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) => {
                    read_err = Some(err);
                    break;
                }
            }
        }

        if let Some(err) = read_err {
            let msg = reader
                .error_string()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| err.message().to_owned());
            self.info_str(&format!(" {msg}\n"));
            error_count = error_count.saturating_add(1);
        } else {
            self.info_str(" OK\n");
        }

        let res = reader.read_data_skip();
        self.ac_status(reader, res)?;
        Ok(error_count)
    }

    // -----------------------------------------------------------------------
    // Main archive driver (`unzip`)
    // -----------------------------------------------------------------------

    fn open_archive_fd(&self, orig_fn: &OsStr) -> Option<(OwnedFd, OsString)> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC;
        if let Ok(fd) = openat(self.cwd, orig_fn, flags, Mode::empty()) {
            return Some((fd, orig_fn.to_os_string()));
        }

        for suffix in [b".zip".as_slice(), b".ZIP".as_slice()] {
            let mut candidate = orig_fn.as_bytes().to_vec();
            candidate.extend_from_slice(suffix);
            let cand_os = OsString::from_vec(candidate);
            if let Ok(fd) = openat(self.cwd, &cand_os, flags, Mode::empty()) {
                return Some((fd, cand_os));
            }
        }

        None
    }

    fn unzip(&mut self) -> UnzipResult<()> {
        let passphrase_error: Mutex<Option<io::Error>> = Mutex::new(None);
        let custom_prompt = self.passphrase_prompt.take();
        let stdin_archive = self.stdin_archive.take();

        let mut reader = ArchiveReader::new();
        let res = support_format_zip(&mut reader);
        self.ac_status(&reader, res)?;

        if let Some(encoding) = self.opts.o_encoding_arg.clone() {
            let res = reader.set_format_option(Some("zip"), Some("hdrcharset"), Some(&encoding));
            self.ac_status(&reader, res)?;
        }

        if let Some(passphrase) = self.opts.passphrase() {
            let _ = reader.add_passphrase(passphrase);
        } else {
            let err_cell = &passphrase_error;
            let mut prompt_fn: Box<dyn FnMut() -> io::Result<Zeroizing<String>> + Send + '_> =
                match custom_prompt {
                    Some(cb) => cb,
                    None => Box::new(|| lafe_readpassphrase("\nEnter password: ", PPBUFF_SIZE)),
                };
            let _ = reader.set_passphrase_callback(move || match prompt_fn() {
                Ok(pass) => {
                    if pass.is_empty() {
                        None
                    } else {
                        Some(pass.as_str().to_owned())
                    }
                }
                Err(err) => {
                    if err.kind() != io::ErrorKind::Interrupted {
                        *err_cell.lock().unwrap_or_else(|e| e.into_inner()) = Some(err);
                    }
                    None
                }
            });
        }

        let orig_fn = self.opts.zipfile.clone();
        let use_stdin = self.opts.is_stdin();
        let display_fn: OsString;

        if use_stdin {
            display_fn = orig_fn;
            let open_res = match stdin_archive {
                Some(src) => reader.open_reader(src),
                None => reader.open_fd(rustix::stdio::stdin(), ARCHIVE_READ_BLOCK_SIZE),
            };
            self.ac_status(&reader, open_res)?;
        } else {
            let Some((fd, resolved_fn)) = self.open_archive_fd(&orig_fn) else {
                return Err(self.errorx(&format!("Failed to open '{}'", orig_fn.to_string_lossy())));
            };
            display_fn = resolved_fn;
            let open_res = reader.open_owned_fd(fd, ARCHIVE_READ_BLOCK_SIZE);
            self.ac_status(&reader, open_res)?;
        }

        let y_str = self.opts.y_str();
        if !self.opts.zipinfo_mode {
            if !self.opts.p_opt && !self.opts.q_opt {
                let _ = write!(self.stdout, "Archive:  ");
                let _ = self.stdout.write_all(display_fn.as_bytes());
                let _ = self.stdout.write_all(b"\n");
            }
            if self.opts.v_opt == 1 {
                let _ = writeln!(self.stdout, "  Length     {y_str}Date   Time    Name");
                let _ = writeln!(self.stdout, " --------    {y_str}----   ----    ----");
            } else if self.opts.v_opt == 2 {
                let _ = writeln!(
                    self.stdout,
                    " Length   Method    Size  Ratio   {y_str}Date   Time   CRC-32    Name"
                );
                let _ = writeln!(
                    self.stdout,
                    "--------  ------  ------- -----   {y_str}----   ----   ------    ----"
                );
            }
        }

        let mut total_size: u64 = 0;
        let mut file_count: u64 = 0;
        let mut error_count: u64 = 0;
        let mut entry = ArchiveEntry::new();

        loop {
            let next_res = reader.next_header_into(&mut entry);
            if let Some(err) = passphrase_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                return Err(self.error_io("Error reading password", &err));
            }
            match next_res {
                Ok(ArchiveStatus::Eof) => break,
                other => self.ac_status(&reader, other)?,
            }

            let step_res = if !self.opts.zipinfo_mode {
                if self.opts.t_opt {
                    self.test(&mut reader, &entry).map(|errs| {
                        error_count = error_count.saturating_add(errs);
                    })
                } else if self.opts.v_opt != 0 {
                    self.list(&mut reader, &entry)
                } else if self.opts.p_opt || self.opts.c_opt {
                    self.extract_stdout(&mut reader, &entry)
                } else {
                    self.extract(&mut reader, &entry)
                }
            } else if self.opts.z1_opt {
                self.list(&mut reader, &entry)
            } else {
                let res = reader.read_data_skip();
                self.ac_status(&reader, res)
            };

            if let Some(err) = passphrase_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                return Err(self.error_io("Error reading password", &err));
            }
            step_res?;

            let entry_size = u64::try_from(entry.size()).unwrap_or(0);
            total_size = total_size.saturating_add(entry_size);
            file_count = file_count.saturating_add(1);
        }

        if !self.opts.zipinfo_mode {
            let plural = if file_count != 1 { "s" } else { "" };
            if self.opts.v_opt == 1 {
                let _ = writeln!(self.stdout, " --------                   {y_str}-------");
                let _ = writeln!(
                    self.stdout,
                    " {total_size:8}                   {y_str}{file_count} file{plural}"
                );
            } else if self.opts.v_opt == 2 {
                let _ = writeln!(
                    self.stdout,
                    "--------          -------  ---                            {y_str}-------"
                );
                let _ = writeln!(
                    self.stdout,
                    "{total_size:8}          {total_size:7}   0%                            {y_str}{file_count} file{plural}"
                );
            }
        }

        let close_res = reader.close();
        self.ac_unit(&reader, close_res)?;
        drop(reader);

        if self.opts.t_opt {
            if error_count > 0 {
                return Err(self.errorx(&format!("{error_count} checksum error(s) found.")));
            }
            let _ = write!(self.stdout, "No errors detected in compressed data of ");
            let _ = self.stdout.write_all(display_fn.as_bytes());
            let _ = self.stdout.write_all(b".\n");
        }

        let _ = self.stdout.flush();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Pure helper functions
// ---------------------------------------------------------------------------

#[inline]
fn display_bytes(bytes: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

/// Concatenate an optional prefix directory and relative path with `'/'`,
/// matching `pathcat()` in `unzip/bsdunzip.c`.
fn pathcat(prefix: Option<&[u8]>, path: &[u8]) -> Vec<u8> {
    match prefix {
        Some(pre) => {
            let mut out = Vec::with_capacity(pre.len() + 1 + path.len());
            out.extend_from_slice(pre);
            out.push(b'/');
            out.extend_from_slice(path);
            out
        }
        None => path.to_vec(),
    }
}

/// Return `true` if `pathname` is absolute, contains a NUL byte, or contains
/// any `..` traversal component, matching `pathname_is_insecure()` in
/// `unzip/bsdunzip.c`.
fn pathname_is_insecure(pathname: &[u8]) -> bool {
    if pathname.contains(&0) {
        return true;
    }
    if pathname.first() == Some(&b'/') {
        return true;
    }
    if pathname == b".." || pathname.starts_with(b"../") || pathname.ends_with(b"/..") {
        return true;
    }
    pathname.windows(4).any(|w| w == b"/../")
}

/// Binary byte blacklist from Info-ZIP's `txtvsbin.txt` (`BYTE_IS_BINARY`):
/// bytes 0..=6, 14..=25, 28..=31 (`0xf3ffc07f`).
#[inline]
const fn byte_is_binary(x: u8) -> bool {
    x < 32 && (0xf3ff_c07f_u32 & (1u32 << x)) != 0
}

/// Text byte whitelist from Info-ZIP's `txtvsbin.txt` (`BYTE_IS_TEXT`):
/// bytes 9 (`\t`), 10 (`\n`), 13 (`\r`), or `>= 32` (`0x00002600`).
#[inline]
const fn byte_is_text(x: u8) -> bool {
    x >= 32 || (0x0000_2600_u32 & (1u32 << x)) != 0
}

/// Heuristic text-vs-binary classifier matching `check_binary()` in
/// `unzip/bsdunzip.c`.
fn check_binary(buf: &[u8]) -> bool {
    let mut rv = true;
    for &b in buf {
        if byte_is_binary(b) {
            return true;
        }
        if byte_is_text(b) {
            rv = false;
        }
    }
    rv
}

/// Build POSIX `Timestamps` setting `atime` to `UTIME_NOW` and `mtime` to
/// `(mtime_sec, mtime_nsec)`.
fn make_mtime_timestamps(mtime_sec: i64, mtime_nsec: u32) -> Timestamps {
    let clamped_nsec = mtime_nsec.min(999_999_999);
    #[allow(clippy::unnecessary_cast)]
    Timestamps {
        last_access: Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_NOW,
        },
        last_modification: Timespec {
            tv_sec: mtime_sec as Secs,
            tv_nsec: clamped_nsec as Nsecs,
        },
    }
}

/// Format a Unix timestamp in `tz` as `%m-%d-%Y %H:%M` (`four_digit_year`) or
/// `%m-%d-%y %H:%M` (`!four_digit_year`), matching `list()` in `unzip/bsdunzip.c`.
fn format_listing_timestamp(unix_secs: i64, four_digit_year: bool, tz: &LocalTimeZone) -> String {
    let (offset_east, _) = tz.offset_at(unix_secs);
    let local_secs = unix_secs.saturating_add(i64::from(offset_east));
    let days = local_secs.div_euclid(86_400);
    let secs_of_day = local_secs.rem_euclid(86_400);
    let hour = (secs_of_day / 3_600) as u32;
    let minute = ((secs_of_day % 3_600) / 60) as u32;

    // Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64).saturating_add(era.saturating_mul(400));
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = y.saturating_add(i64::from(month <= 2));

    if four_digit_year {
        format!("{month:02}-{day:02}-{year:04} {hour:02}:{minute:02}")
    } else {
        let yy = year.rem_euclid(100);
        format!("{month:02}-{day:02}-{yy:02} {hour:02}:{minute:02}")
    }
}

// ---------------------------------------------------------------------------
// Top-level entry points
// ---------------------------------------------------------------------------

fn dispatch_parse_result<'a, WOut: Write, WErr: Write, RIn: BufRead>(
    parsed: Result<ParseResult, ParseError>,
    stdout: &'a mut WOut,
    stderr: &'a mut WErr,
    prompt_in: &'a mut RIn,
    cwd: BorrowedFd<'a>,
    tz: LocalTimeZone,
    configure: impl FnOnce(&mut UnzipRunner<'a, WOut, WErr, RIn>),
) -> ExitCode {
    match parsed {
        Ok(ParseResult::Version) => {
            let _ = writeln!(stdout, "{}", cmdline::format_version());
            let _ = stdout.flush();
            ExitCode::SUCCESS
        }
        Ok(ParseResult::Run(opts)) => {
            let mut runner = UnzipRunner::new(opts, stdout, stderr, prompt_in, cwd, tz);
            configure(&mut runner);
            match runner.unzip() {
                Ok(()) => ExitCode::SUCCESS,
                Err(FatalError) => ExitCode::FAILURE,
            }
        }
        Err(ParseError::Usage) => {
            let _ = write!(stderr, "{USAGE_TEXT}");
            let _ = stderr.flush();
            ExitCode::FAILURE
        }
        Err(ParseError::ZipinfoNeedsOptions) => {
            let _ = writeln!(stdout, "Zipinfo mode needs additional options");
            let _ = stdout.flush();
            ExitCode::FAILURE
        }
        Err(ParseError::ContradictoryOverwriteFlags) => {
            let _ = writeln!(stderr, "unzip: -n, -o and -u are contradictory");
            let _ = stderr.flush();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
fn run_with_hooks<'a, WOut: Write, WErr: Write, RIn: BufRead>(
    args: &[OsString],
    tty: bool,
    unzip_debug: bool,
    stdout: &'a mut WOut,
    stderr: &'a mut WErr,
    prompt_in: &'a mut RIn,
    hooks: TestHooks<'a>,
) -> ExitCode {
    let prog = args.first().map(|s| s.to_string_lossy());
    lafe_setprogname(prog.as_deref(), "bsdunzip");

    let parsed = BsdUnzipOptions::parse_args_with_writer(args, tty, unzip_debug, stderr);
    let TestHooks {
        cwd,
        stdin_archive,
        passphrase_prompt,
        tz,
    } = hooks;
    dispatch_parse_result(parsed, stdout, stderr, prompt_in, cwd, tz, |runner| {
        runner.stdin_archive = stdin_archive;
        runner.passphrase_prompt = passphrase_prompt;
    })
}

/// Copy at most one line (up to and including `\n`) from `src`'s buffer into
/// `dst`, consuming only those bytes from `src` so any subsequent input
/// remains buffered in `src` for other readers (such as `lafe_readpassphrase`).
fn take_line_chunk<R: BufRead>(src: &mut R, dst: &mut Vec<u8>) -> io::Result<()> {
    let avail = src.fill_buf()?;
    if !avail.is_empty() {
        let take = avail
            .iter()
            .position(|&b| b == b'\n')
            .map_or(avail.len(), |idx| idx + 1);
        dst.extend_from_slice(&avail[..take]);
        src.consume(take);
    }
    Ok(())
}

/// `BufRead` adapter over `std::io::stdin()` that locks `io::stdin()` only
/// during `fill_buf` while reading an overwrite prompt response instead of
/// holding `StdinLock` across `UnzipRunner::unzip()`.
///
/// This prevents a same-thread deadlock when `lafe_readpassphrase()` falls back
/// to `io::stdin().lock()` without `/dev/tty`, and avoids wrapping `StdinLock`
/// in a redundant outer `BufReader`.
#[derive(Default)]
struct StdinPrompt {
    buf: Vec<u8>,
    pos: usize,
}

impl StdinPrompt {
    fn new() -> Self {
        Self::default()
    }
}

impl Read for StdinPrompt {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let avail = self.fill_buf()?;
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for StdinPrompt {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            let mut stdin = io::stdin().lock();
            take_line_chunk(&mut stdin, &mut self.buf)?;
        }
        Ok(&self.buf[self.pos..])
    }

    fn consume(&mut self, amt: usize) {
        self.pos = self.pos.saturating_add(amt).min(self.buf.len());
    }
}

fn run_with_config(
    args: &[OsString],
    tty: bool,
    unzip_debug: bool,
    configure: impl FnOnce(&mut UnzipRunner<'_, io::Stdout, io::Stderr, StdinPrompt>),
) -> ExitCode {
    let prog = args.first().map(|s| s.to_string_lossy());
    lafe_setprogname(prog.as_deref(), "bsdunzip");

    let parsed = BsdUnzipOptions::parse_args(args, tty, unzip_debug);

    // Do not hold `StdinLock` (or stdio locks) across `dispatch_parse_result`:
    // `lafe_readpassphrase()` falls back to `io::stdin().lock()` and
    // `io::stderr().lock()` when `/dev/tty` is unavailable, and `Stdin` uses a
    // non-reentrant mutex.
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let mut stdin = StdinPrompt::new();
    dispatch_parse_result(
        parsed,
        &mut stdout,
        &mut stderr,
        &mut stdin,
        rustix::fs::CWD,
        LocalTimeZone::local(),
        configure,
    )
}

fn run(args: &[OsString], tty: bool, unzip_debug: bool) -> ExitCode {
    run_with_config(args, tty, unzip_debug, |_| {})
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let tty = rustix::termios::isatty(rustix::stdio::stdout());
    let unzip_debug = std::env::var_os("UNZIP_DEBUG").is_some();
    run(&args, tty, unzip_debug)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use libarchive_pure::compat::{set_format_zip, ArchiveWriter};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("bsdunzip_test_{pid}_{id}_{label}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn open_fd(&self) -> OwnedFd {
            openat(
                rustix::fs::CWD,
                &self.path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .expect("open temp dir fd")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    enum ZipItem<'a> {
        File {
            path: &'a str,
            data: &'a [u8],
            mode: u32,
            mtime: i64,
        },
        Dir {
            path: &'a str,
            mode: u32,
            mtime: i64,
        },
        Symlink {
            path: &'a str,
            target: &'a str,
            mode: u32,
            mtime: i64,
        },
    }

    fn build_zip(
        items: &[ZipItem<'_>],
        options: Option<&str>,
        passphrase: Option<&str>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            set_format_zip(&mut writer).expect("set_format_zip");
            if let Some(opt) = options {
                writer.set_options(Some(opt)).expect("set_options");
            }
            if let Some(pw) = passphrase {
                writer.set_passphrase(pw).expect("set_passphrase");
            }
            writer.open_vec(&mut out).expect("open_vec");
            for item in items {
                let mut e = ArchiveEntry::new();
                match item {
                    ZipItem::File {
                        path,
                        data,
                        mode,
                        mtime,
                    } => {
                        e.set_pathname(path);
                        e.set_filetype(AE_IFREG);
                        e.set_perm(*mode);
                        e.set_mtime(*mtime, 0);
                        e.set_size(data.len() as i64);
                        writer.write_header(&e).expect("write_header");
                        if !data.is_empty() {
                            writer.write_data(data).expect("write_data");
                        }
                        writer.finish_entry().expect("finish_entry");
                    }
                    ZipItem::Dir { path, mode, mtime } => {
                        e.set_pathname(path);
                        e.set_filetype(AE_IFDIR);
                        e.set_perm(*mode);
                        e.set_mtime(*mtime, 0);
                        e.set_size(0);
                        writer.write_header(&e).expect("write_header");
                        writer.finish_entry().expect("finish_entry");
                    }
                    ZipItem::Symlink {
                        path,
                        target,
                        mode,
                        mtime,
                    } => {
                        e.set_pathname(path);
                        e.set_filetype(AE_IFLNK);
                        e.set_symlink(target);
                        e.set_perm(*mode);
                        e.set_mtime(*mtime, 0);
                        e.set_size(0);
                        writer.write_header(&e).expect("write_header");
                        writer.finish_entry().expect("finish_entry");
                    }
                }
            }
            writer.close().expect("close");
        }
        out
    }

    fn argv(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    struct RunOutput {
        code: ExitCode,
        stdout: Vec<u8>,
        stderr: String,
    }

    impl RunOutput {
        fn stdout_str(&self) -> String {
            String::from_utf8_lossy(&self.stdout).into_owned()
        }
    }

    fn exec_in_dir(dir: &TempDir, args: &[&str], prompt_input: &[u8]) -> RunOutput {
        let dir_fd = dir.open_fd();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut prompt = Cursor::new(prompt_input);
        let code = run_with_hooks(
            &argv(args),
            false,
            false,
            &mut stdout,
            &mut stderr,
            &mut prompt,
            TestHooks {
                cwd: dir_fd.as_fd(),
                stdin_archive: None,
                passphrase_prompt: None,
                tz: LocalTimeZone::utc(),
            },
        );
        RunOutput {
            code,
            stdout,
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        }
    }

    // -----------------------------------------------------------------------
    // Unit tests for pure helpers
    // -----------------------------------------------------------------------

    #[test]
    fn format_version_matches_upstream_prefix_and_libarchive_version() {
        let ver = cmdline::format_version();
        assert!(ver.starts_with("bsdunzip 3.8.12 - libarchive 3.8.12 "));
        assert!(ver.ends_with(' '));
    }

    #[test]
    fn run_version_flag_succeeds() {
        let args = argv(&["bsdunzip", "--version"]);
        assert_eq!(run(&args, false, false), ExitCode::SUCCESS);
    }

    #[test]
    fn run_invalid_invocations_return_failure() {
        let dir = TempDir::new("invalid");
        for raw in [
            &["bsdunzip"][..],
            &["bsdunzip", "-Z"][..],
            &["bsdunzip", "-n", "-o", "archive.zip"][..],
        ] {
            let out = exec_in_dir(&dir, raw, b"");
            assert_eq!(out.code, ExitCode::FAILURE, "args: {raw:?}");
        }
    }

    #[test]
    fn pathname_is_insecure_checks_absolute_dotdot_and_nul() {
        assert!(pathname_is_insecure(b"/etc/passwd"));
        assert!(pathname_is_insecure(b"/"));
        assert!(pathname_is_insecure(b".."));
        assert!(pathname_is_insecure(b"../escape"));
        assert!(pathname_is_insecure(b"a/../b"));
        assert!(pathname_is_insecure(b"a/b/.."));
        assert!(pathname_is_insecure(b"foo\0bar"));

        assert!(!pathname_is_insecure(b""));
        assert!(!pathname_is_insecure(b"foo.txt"));
        assert!(!pathname_is_insecure(b"a/b/c.txt"));
        assert!(!pathname_is_insecure(b"..hidden"));
        assert!(!pathname_is_insecure(b"file.."));
        assert!(!pathname_is_insecure(b"a/..b/c"));
    }

    #[test]
    fn check_binary_matches_infozip_heuristic() {
        assert!(!check_binary(b"hello world\r\n\t"));
        assert!(check_binary(b"hello\x00world"));
        assert!(check_binary(b"\x01\x02"));
        assert!(check_binary(b"\x0e"));
        assert!(check_binary(b""));
        // Byte 7 (BEL) alone is neither blacklisted nor whitelisted -> treated as binary.
        assert!(check_binary(b"\x07"));
        // BEL alongside printable text -> treated as text.
        assert!(!check_binary(b"hi\x07"));
    }

    #[test]
    fn format_listing_timestamp_handles_utc_leap_day_and_years() {
        let utc = LocalTimeZone::utc();
        assert_eq!(format_listing_timestamp(0, false, &utc), "01-01-70 00:00");
        assert_eq!(format_listing_timestamp(0, true, &utc), "01-01-1970 00:00");
        // 2024-02-29 23:45:00 UTC = 1709250300
        assert_eq!(
            format_listing_timestamp(1_709_250_300, false, &utc),
            "02-29-24 23:45"
        );
        assert_eq!(
            format_listing_timestamp(1_709_250_300, true, &utc),
            "02-29-2024 23:45"
        );
        // Fixed UTC+02:00 offset shifts 23:45 -> next day 01:45.
        let plus2 = LocalTimeZone::fixed(7200);
        assert_eq!(
            format_listing_timestamp(1_709_250_300, true, &plus2),
            "03-01-2024 01:45"
        );
    }

    // -----------------------------------------------------------------------
    // CLI integration tests: listing (-l, -v, -y, -Z1)
    // -----------------------------------------------------------------------

    #[test]
    fn listing_short_verbose_four_digit_year_and_zipinfo() {
        let dir = TempDir::new("listing");
        let ts = 1_709_250_300; // 2024-02-29 23:45 UTC
        let zip_bytes = build_zip(
            &[
                ZipItem::Dir {
                    path: "docs/",
                    mode: 0o755,
                    mtime: ts,
                },
                ZipItem::File {
                    path: "docs/readme.txt",
                    data: b"hello world\n",
                    mode: 0o644,
                    mtime: ts,
                },
            ],
            None,
            None,
        );
        fs::write(dir.path().join("sample.zip"), &zip_bytes).unwrap();

        // Short listing `-l` (also tests `.zip` extension fallback).
        let short = exec_in_dir(&dir, &["bsdunzip", "-l", "sample"], b"");
        assert_eq!(short.code, ExitCode::SUCCESS);
        assert!(short.stderr.is_empty());
        assert_eq!(
            short.stdout_str(),
            concat!(
                "Archive:  sample.zip\n",
                "  Length     Date   Time    Name\n",
                " --------    ----   ----    ----\n",
                "        0  02-29-24 23:45   docs/\n",
                "       12  02-29-24 23:45   docs/readme.txt\n",
                " --------                   -------\n",
                "       12                   2 files\n",
            )
        );

        // Short listing with `-ly` (4-digit year) and `-q` (suppresses `Archive:`).
        let short_y = exec_in_dir(&dir, &["bsdunzip", "-lqy", "sample.zip"], b"");
        assert_eq!(short_y.code, ExitCode::SUCCESS);
        assert_eq!(
            short_y.stdout_str(),
            concat!(
                "  Length       Date   Time    Name\n",
                " --------      ----   ----    ----\n",
                "        0  02-29-2024 23:45   docs/\n",
                "       12  02-29-2024 23:45   docs/readme.txt\n",
                " --------                     -------\n",
                "       12                     2 files\n",
            )
        );

        // Verbose listing `-v`.
        let verbose = exec_in_dir(&dir, &["bsdunzip", "-v", "sample.zip"], b"");
        assert_eq!(verbose.code, ExitCode::SUCCESS);
        assert_eq!(
            verbose.stdout_str(),
            concat!(
                "Archive:  sample.zip\n",
                " Length   Method    Size  Ratio   Date   Time   CRC-32    Name\n",
                "--------  ------  ------- -----   ----   ----   ------    ----\n",
                "       0  Stored        0   0%  02-29-24 23:45  00000000  docs/\n",
                "      12  Stored       12   0%  02-29-24 23:45  00000000  docs/readme.txt\n",
                "--------          -------  ---                            -------\n",
                "      12               12   0%                            2 files\n",
            )
        );

        // Zipinfo `-Z1`.
        let z1 = exec_in_dir(&dir, &["bsdunzip", "-Z1", "sample.zip"], b"");
        assert_eq!(z1.code, ExitCode::SUCCESS);
        assert_eq!(z1.stdout_str(), "docs/\ndocs/readme.txt\n");
    }

    #[test]
    fn uppercase_zip_fallback_and_missing_archive_error() {
        let dir = TempDir::new("upper_zip");
        let zip_bytes = build_zip(
            &[ZipItem::File {
                path: "one.txt",
                data: b"1",
                mode: 0o644,
                mtime: 1_700_000_000,
            }],
            None,
            None,
        );
        fs::write(dir.path().join("upper.ZIP"), &zip_bytes).unwrap();

        let ok = exec_in_dir(&dir, &["bsdunzip", "-Z1", "upper"], b"");
        assert_eq!(ok.code, ExitCode::SUCCESS);
        assert_eq!(ok.stdout_str(), "one.txt\n");

        let missing = exec_in_dir(&dir, &["bsdunzip", "-l", "does_not_exist"], b"");
        assert_eq!(missing.code, ExitCode::FAILURE);
        assert_eq!(missing.stderr, "unzip: Failed to open 'does_not_exist'\n");
    }

    // -----------------------------------------------------------------------
    // CLI integration tests: testing (-t) and CRC error detection
    // -----------------------------------------------------------------------

    #[test]
    fn test_mode_succeeds_on_valid_archive_and_detects_corrupt_crc() {
        let dir = TempDir::new("test_mode");
        let payload = b"integrity check payload 0123456789";
        let zip_bytes = build_zip(
            &[
                ZipItem::Dir {
                    path: "sub/",
                    mode: 0o755,
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "sub/data.txt",
                    data: payload,
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
            ],
            Some("compression=store"),
            None,
        );
        fs::write(dir.path().join("good.zip"), &zip_bytes).unwrap();

        let ok = exec_in_dir(&dir, &["bsdunzip", "-t", "good.zip"], b"");
        assert_eq!(ok.code, ExitCode::SUCCESS);
        assert!(ok.stderr.is_empty());
        assert_eq!(
            ok.stdout_str(),
            concat!(
                "Archive:  good.zip\n",
                "    testing: sub/data.txt\t OK\n",
                "No errors detected in compressed data of good.zip.\n",
            )
        );

        // Corrupt a payload byte inside the stored zip entry to trigger a CRC mismatch.
        let mut bad_zip = zip_bytes;
        let pos = bad_zip
            .windows(payload.len())
            .position(|w| w == payload)
            .expect("find stored payload");
        bad_zip[pos] ^= 0xff;
        fs::write(dir.path().join("bad.zip"), &bad_zip).unwrap();

        let bad = exec_in_dir(&dir, &["bsdunzip", "-t", "bad.zip"], b"");
        assert_eq!(bad.code, ExitCode::FAILURE);
        assert!(
            bad.stderr.contains("1 checksum error(s) found."),
            "stderr: {}",
            bad.stderr
        );
    }

    // -----------------------------------------------------------------------
    // CLI integration tests: pipe (-p / -c) and text conversion (-a)
    // -----------------------------------------------------------------------

    #[test]
    fn pipe_stdout_p_c_and_crlf_conversion_a() {
        let dir = TempDir::new("pipe");
        let zip_bytes = build_zip(
            &[
                ZipItem::Dir {
                    path: "dir/",
                    mode: 0o755,
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "dir/text.txt",
                    data: b"line1\r\nline2\r\n",
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "dir/bin.dat",
                    data: b"\x00\r\n\x01",
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
            ],
            None,
            None,
        );
        fs::write(dir.path().join("pipe.zip"), &zip_bytes).unwrap();

        // `-p` extracts quietly to stdout without headers.
        let p_out = exec_in_dir(&dir, &["bsdunzip", "-p", "pipe.zip", "dir/text.txt"], b"");
        assert_eq!(p_out.code, ExitCode::SUCCESS);
        assert_eq!(p_out.stdout, b"line1\r\nline2\r\n");

        // `-pa` converts CRLF -> LF for text files, preserves binary files untouched.
        let pa_text = exec_in_dir(&dir, &["bsdunzip", "-pa", "pipe.zip", "dir/text.txt"], b"");
        assert_eq!(pa_text.code, ExitCode::SUCCESS);
        assert_eq!(pa_text.stdout, b"line1\nline2\n");

        let pa_bin = exec_in_dir(&dir, &["bsdunzip", "-pa", "pipe.zip", "dir/bin.dat"], b"");
        assert_eq!(pa_bin.code, ExitCode::SUCCESS);
        assert_eq!(pa_bin.stdout, b"\x00\r\n\x01");

        // `-c` prints `Archive:` and `x <name>` along with file contents.
        let c_out = exec_in_dir(&dir, &["bsdunzip", "-c", "pipe.zip", "dir/text.txt"], b"");
        assert_eq!(c_out.code, ExitCode::SUCCESS);
        assert_eq!(
            c_out.stdout_str(),
            "Archive:  pipe.zip\nx dir/text.txt\nline1\r\nline2\r\n"
        );
    }

    #[test]
    fn text_conversion_handles_cr_across_buffer_boundary_and_late_binary_warning() {
        let dir = TempDir::new("crlf_boundary");
        // Place `\r` at exact byte 8191 and `\n` at byte 8192, followed by a NUL byte
        // in the second chunk to exercise both cross-buffer CRLF and the heuristic warning.
        let mut data = vec![b'A'; IO_BUFFER_SIZE - 1];
        data.push(b'\r');
        data.push(b'\n');
        data.push(0x00);
        data.extend_from_slice(b"tail\r\n");

        let zip_bytes = build_zip(
            &[ZipItem::File {
                path: "split.txt",
                data: &data,
                mode: 0o644,
                mtime: 1_700_000_000,
            }],
            None,
            None,
        );
        fs::write(dir.path().join("split.zip"), &zip_bytes).unwrap();

        let out = exec_in_dir(&dir, &["bsdunzip", "-a", "split.zip"], b"");
        assert_eq!(out.code, ExitCode::SUCCESS);
        assert!(
            out.stderr
                .contains("split.txt may be corrupted due to weak text file detection heuristic"),
            "stderr: {}",
            out.stderr
        );
        assert!(out.stdout_str().contains(" (text)\n"));

        let extracted = fs::read(dir.path().join("split.txt")).unwrap();
        let mut expected = vec![b'A'; IO_BUFFER_SIZE - 1];
        expected.push(b'\n');
        expected.push(0x00);
        expected.extend_from_slice(b"tail\n");
        assert_eq!(extracted, expected);
    }

    // -----------------------------------------------------------------------
    // CLI integration tests: extraction, -d, -j, -L, -C, -x, symlinks, security
    // -----------------------------------------------------------------------

    #[test]
    fn extract_with_dest_junk_lowercase_case_insensitive_and_exclude() {
        let dir = TempDir::new("extract_opts");
        let zip_bytes = build_zip(
            &[
                ZipItem::Dir {
                    path: "SubDir/",
                    mode: 0o444, // weird read-only mode should be fixed up to 0o755
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "SubDir/Keep.TXT",
                    data: b"kept",
                    mode: 0o640,
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "SubDir/Skip.LOG",
                    data: b"skipped",
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "SubDir/Other.TXT",
                    data: b"other",
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
            ],
            None,
            None,
        );
        fs::write(dir.path().join("pack.zip"), &zip_bytes).unwrap();

        // Extract with -d out, -L (lowercase), -C (case-insensitive match),
        // include `SUBDIR/*.txt`, exclude `*.log` and `subdir/other.txt`.
        let out = exec_in_dir(
            &dir,
            &[
                "bsdunzip",
                "-L",
                "-C",
                "-d",
                "out/nested",
                "pack.zip",
                "SUBDIR/*.TXT",
                "-x",
                "subdir/other.txt",
            ],
            b"",
        );
        assert_eq!(out.code, ExitCode::SUCCESS, "stderr: {}", out.stderr);
        assert_eq!(
            fs::read(dir.path().join("out/nested/subdir/keep.txt")).unwrap(),
            b"kept"
        );
        assert!(!dir.path().join("out/nested/subdir/skip.log").exists());
        assert!(!dir.path().join("out/nested/subdir/other.txt").exists());

        // Extract with `-j` (junk paths) into `flat/`.
        let flat = exec_in_dir(
            &dir,
            &["bsdunzip", "-j", "-d", "flat", "pack.zip", "-x", "*.LOG"],
            b"",
        );
        assert_eq!(flat.code, ExitCode::SUCCESS, "stderr: {}", flat.stderr);
        assert_eq!(fs::read(dir.path().join("flat/Keep.TXT")).unwrap(), b"kept");
        assert_eq!(
            fs::read(dir.path().join("flat/Other.TXT")).unwrap(),
            b"other"
        );
        assert!(!dir.path().join("flat/Skip.LOG").exists());
        assert!(!dir.path().join("flat/SubDir").exists());

        // Verify directory permission fixup (0o444 -> at least owner rwx + rx).
        let dir_extract = exec_in_dir(&dir, &["bsdunzip", "-d", "perms", "pack.zip"], b"");
        assert_eq!(dir_extract.code, ExitCode::SUCCESS);
        let subdir_mode = fs::metadata(dir.path().join("perms/SubDir"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(subdir_mode & 0o700, 0o700);
    }

    #[test]
    fn extract_rejects_insecure_paths_symlinks_and_non_regular_entries() {
        let dir = TempDir::new("security");
        let mut zip_bytes = build_zip(
            &[
                ZipItem::File {
                    path: "/etc/evil",
                    data: b"abs",
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "../escape.txt",
                    data: b"dotdot",
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
                ZipItem::Symlink {
                    path: "badlink",
                    target: "/etc/passwd",
                    mode: 0o777,
                    mtime: 1_700_000_000,
                },
                ZipItem::Symlink {
                    path: "goodlink",
                    target: "safe.txt",
                    mode: 0o777,
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "mydev",
                    data: b"",
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "safe.txt",
                    data: b"ok",
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
            ],
            None,
            None,
        );

        // Patch the central directory header for `mydev` so its Unix external
        // file attributes mark it as a character device (S_IFCHR = 0o020000).
        let cd_sig = b"PK\x01\x02";
        let mut idx = 0usize;
        let mut patched = false;
        while let Some(rel) = zip_bytes[idx..].windows(4).position(|w| w == cd_sig) {
            let pos = idx + rel;
            let name_len = u16::from_le_bytes([zip_bytes[pos + 28], zip_bytes[pos + 29]]) as usize;
            let name_start = pos + 46;
            if name_start + name_len <= zip_bytes.len()
                && &zip_bytes[name_start..name_start + name_len] == b"mydev"
            {
                let chr_ext_attr: u32 = (0o020000u32 | 0o644u32) << 16;
                zip_bytes[pos + 38..pos + 42].copy_from_slice(&chr_ext_attr.to_le_bytes());
                patched = true;
                break;
            }
            idx = pos + 4;
        }
        assert!(
            patched,
            "failed to locate central directory entry for mydev"
        );

        fs::write(dir.path().join("sec.zip"), &zip_bytes).unwrap();

        let out = exec_in_dir(&dir, &["bsdunzip", "-d", "target", "sec.zip"], b"");
        assert_eq!(out.code, ExitCode::SUCCESS);
        assert!(out.stderr.contains("skipping insecure entry '/etc/evil'"));
        assert!(out
            .stderr
            .contains("skipping insecure entry '../escape.txt'"));
        assert!(out
            .stderr
            .contains("skipping insecure symlink 'badlink' to '/etc/passwd'"));
        assert!(out.stderr.contains("skipping non-regular entry 'mydev'"));

        assert_eq!(fs::read(dir.path().join("target/safe.txt")).unwrap(), b"ok");
        assert_eq!(
            fs::read_link(dir.path().join("target/goodlink")).unwrap(),
            PathBuf::from("safe.txt")
        );
        assert!(!dir.path().join("target/badlink").exists());
        assert!(!dir.path().join("target/mydev").exists());
        assert!(!dir.path().join("escape.txt").exists());
    }

    #[test]
    fn dropbox_root_dir_entry_and_interactive_yes_all_and_debug_mode() {
        let dir = TempDir::new("dropbox_and_all");
        let zip_bytes = build_zip(
            &[
                ZipItem::Dir {
                    path: "/",
                    mode: 0o755,
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "one.txt",
                    data: b"new-1",
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "two.txt",
                    data: b"new-2",
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
            ],
            None,
            None,
        );
        fs::write(dir.path().join("db.zip"), &zip_bytes).unwrap();
        fs::write(dir.path().join("one.txt"), b"old-1").unwrap();
        fs::write(dir.path().join("two.txt"), b"old-2").unwrap();

        // Invalid input `?`, then `A` (All) overwrites both without prompting for two.txt.
        let out = exec_in_dir(&dir, &["bsdunzip", "db.zip"], b"?\nA\n");
        assert_eq!(out.code, ExitCode::SUCCESS, "stderr: {}", out.stderr);
        assert_eq!(out.stderr.matches("replace one.txt?").count(), 2);
        assert!(!out.stderr.contains("replace two.txt?"));
        assert_eq!(fs::read(dir.path().join("one.txt")).unwrap(), b"new-1");
        assert_eq!(fs::read(dir.path().join("two.txt")).unwrap(), b"new-2");

        // UNZIP_DEBUG overrides `-q` for informational messages.
        let dir_fd = dir.open_fd();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut prompt = Cursor::new(&b""[..]);
        let code = run_with_hooks(
            &argv(&["bsdunzip", "-q", "-o", "db.zip"]),
            false,
            true,
            &mut stdout,
            &mut stderr,
            &mut prompt,
            TestHooks {
                cwd: dir_fd.as_fd(),
                stdin_archive: None,
                passphrase_prompt: None,
                tz: LocalTimeZone::utc(),
            },
        );
        assert_eq!(code, ExitCode::SUCCESS);
        let stdout_s = String::from_utf8_lossy(&stdout);
        assert!(stdout_s.contains(" extracting: one.txt\n"));
        assert!(stdout_s.contains(" extracting: two.txt\n"));
    }

    #[test]
    fn extract_replaces_intermediate_symlink_with_directory_without_traversal() {
        let dir = TempDir::new("symlink_escape");
        fs::create_dir_all(dir.path().join("outside")).unwrap();

        // A relative symlink `sub -> outside` is allowed on its own, but a
        // subsequent entry `sub/pwn.txt` must NOT follow `sub` into `outside/`.
        let zip_bytes = build_zip(
            &[
                ZipItem::Symlink {
                    path: "sub",
                    target: "outside",
                    mode: 0o777,
                    mtime: 1_700_000_000,
                },
                ZipItem::File {
                    path: "sub/pwn.txt",
                    data: b"safe-inside",
                    mode: 0o644,
                    mtime: 1_700_000_000,
                },
            ],
            None,
            None,
        );
        fs::write(dir.path().join("tricky.zip"), &zip_bytes).unwrap();

        let out = exec_in_dir(&dir, &["bsdunzip", "tricky.zip"], b"");
        assert_eq!(out.code, ExitCode::SUCCESS, "stderr: {}", out.stderr);
        assert!(!dir.path().join("outside/pwn.txt").exists());
        assert!(dir.path().join("sub").is_dir());
        assert_eq!(
            fs::read(dir.path().join("sub/pwn.txt")).unwrap(),
            b"safe-inside"
        );
    }

    // -----------------------------------------------------------------------
    // CLI integration tests: overwrite policies (-n, -o, -u, -f, interactive)
    // -----------------------------------------------------------------------

    #[test]
    fn overwrite_policies_n_o_u_f_and_interactive_prompt() {
        let dir = TempDir::new("overwrite");
        let old_ts = 1_600_000_000;
        let new_ts = 1_700_000_000;

        let zip_bytes = build_zip(
            &[
                ZipItem::File {
                    path: "a.txt",
                    data: b"from-zip-a",
                    mode: 0o644,
                    mtime: new_ts,
                },
                ZipItem::File {
                    path: "b.txt",
                    data: b"from-zip-b",
                    mode: 0o644,
                    mtime: old_ts,
                },
                ZipItem::File {
                    path: "c.txt",
                    data: b"from-zip-c",
                    mode: 0o644,
                    mtime: new_ts,
                },
            ],
            None,
            None,
        );
        fs::write(dir.path().join("ow.zip"), &zip_bytes).unwrap();

        // Seed existing files: a.txt (older), b.txt (newer), c.txt missing.
        fs::write(dir.path().join("a.txt"), b"existing-a").unwrap();
        fs::write(dir.path().join("b.txt"), b"existing-b").unwrap();
        let set_mtime = |name: &str, secs: i64| {
            let f = fs::File::options()
                .write(true)
                .open(dir.path().join(name))
                .unwrap();
            futimens(&f, &make_mtime_timestamps(secs, 0)).unwrap();
        };
        set_mtime("a.txt", old_ts);
        set_mtime("b.txt", new_ts);

        // `-n`: never overwrite existing, extract missing `c.txt`.
        let res_n = exec_in_dir(&dir, &["bsdunzip", "-n", "ow.zip"], b"");
        assert_eq!(res_n.code, ExitCode::SUCCESS);
        assert_eq!(fs::read(dir.path().join("a.txt")).unwrap(), b"existing-a");
        assert_eq!(fs::read(dir.path().join("b.txt")).unwrap(), b"existing-b");
        assert_eq!(fs::read(dir.path().join("c.txt")).unwrap(), b"from-zip-c");

        // `-f`: freshen existing older (`a.txt`), keep newer (`b.txt`), do NOT create missing (`c.txt`).
        fs::remove_file(dir.path().join("c.txt")).unwrap();
        let res_f = exec_in_dir(&dir, &["bsdunzip", "-f", "ow.zip"], b"");
        assert_eq!(res_f.code, ExitCode::SUCCESS);
        assert_eq!(fs::read(dir.path().join("a.txt")).unwrap(), b"from-zip-a");
        assert_eq!(fs::read(dir.path().join("b.txt")).unwrap(), b"existing-b");
        assert!(!dir.path().join("c.txt").exists());

        // `-u`: update older (`a.txt`), skip newer (`b.txt`), AND create missing (`c.txt`).
        fs::write(dir.path().join("a.txt"), b"existing-a").unwrap();
        set_mtime("a.txt", old_ts);
        let res_u = exec_in_dir(&dir, &["bsdunzip", "-u", "ow.zip"], b"");
        assert_eq!(res_u.code, ExitCode::SUCCESS);
        assert_eq!(fs::read(dir.path().join("a.txt")).unwrap(), b"from-zip-a");
        assert_eq!(fs::read(dir.path().join("b.txt")).unwrap(), b"existing-b");
        assert_eq!(fs::read(dir.path().join("c.txt")).unwrap(), b"from-zip-c");

        // `-o`: always overwrite (and quiet).
        let res_o = exec_in_dir(&dir, &["bsdunzip", "-o", "ow.zip"], b"");
        assert_eq!(res_o.code, ExitCode::SUCCESS);
        assert!(res_o.stdout.is_empty());
        assert_eq!(fs::read(dir.path().join("b.txt")).unwrap(), b"from-zip-b");

        // Interactive prompt: rename `a.txt` -> `a_renamed.txt`, skip `b.txt` with `N` (None).
        fs::write(dir.path().join("a.txt"), b"keep-orig-a").unwrap();
        fs::write(dir.path().join("b.txt"), b"keep-orig-b").unwrap();
        fs::write(dir.path().join("c.txt"), b"keep-orig-c").unwrap();
        let res_i = exec_in_dir(&dir, &["bsdunzip", "ow.zip"], b"r\na_renamed.txt\nN\n");
        assert_eq!(res_i.code, ExitCode::SUCCESS);
        assert!(res_i.stderr.contains("replace a.txt?"));
        assert!(res_i.stderr.contains("replace b.txt?"));
        assert!(!res_i.stderr.contains("replace c.txt?"));
        assert_eq!(fs::read(dir.path().join("a.txt")).unwrap(), b"keep-orig-a");
        assert_eq!(
            fs::read(dir.path().join("a_renamed.txt")).unwrap(),
            b"from-zip-a"
        );
        assert_eq!(fs::read(dir.path().join("b.txt")).unwrap(), b"keep-orig-b");
        assert_eq!(fs::read(dir.path().join("c.txt")).unwrap(), b"keep-orig-c");

        // Interactive prompt EOF -> treated as `[N]one`.
        let res_eof = exec_in_dir(&dir, &["bsdunzip", "ow.zip"], b"");
        assert_eq!(res_eof.code, ExitCode::SUCCESS);
        assert!(res_eof
            .stdout_str()
            .contains("(EOF or read error, treating as \"[N]one\"...)"));
        assert_eq!(fs::read(dir.path().join("a.txt")).unwrap(), b"keep-orig-a");
    }

    // -----------------------------------------------------------------------
    // CLI integration tests: encrypted ZIP (-P and passphrase callback) & stdin (-)
    // -----------------------------------------------------------------------

    #[test]
    fn encrypted_zip_with_p_flag_and_interactive_passphrase_callback() {
        let dir = TempDir::new("encrypted");
        let zip_bytes = build_zip(
            &[ZipItem::File {
                path: "secret.txt",
                data: b"top secret data\n",
                mode: 0o600,
                mtime: 1_700_000_000,
            }],
            Some("encryption=aes256"),
            Some("s3cr3t!"),
        );
        fs::write(dir.path().join("enc.zip"), &zip_bytes).unwrap();

        // Correct `-P` extracts cleanly.
        let ok_p = exec_in_dir(&dir, &["bsdunzip", "-p", "-P", "s3cr3t!", "enc.zip"], b"");
        assert_eq!(ok_p.code, ExitCode::SUCCESS, "stderr: {}", ok_p.stderr);
        assert_eq!(ok_p.stdout, b"top secret data\n");

        // Wrong `-P` fails with non-zero exit code.
        let bad_p = exec_in_dir(&dir, &["bsdunzip", "-p", "-P", "wrong", "enc.zip"], b"");
        assert_eq!(bad_p.code, ExitCode::FAILURE);
        assert!(!bad_p.stderr.is_empty());

        // Interactive passphrase callback succeeds when prompted.
        let dir_fd = dir.open_fd();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut prompt = Cursor::new(&b""[..]);
        let mut called = 0usize;
        let code = run_with_hooks(
            &argv(&["bsdunzip", "-p", "enc.zip"]),
            false,
            false,
            &mut stdout,
            &mut stderr,
            &mut prompt,
            TestHooks {
                cwd: dir_fd.as_fd(),
                stdin_archive: None,
                passphrase_prompt: Some(Box::new(move || {
                    called += 1;
                    if called == 1 {
                        Ok(Zeroizing::new("s3cr3t!".to_owned()))
                    } else {
                        Ok(Zeroizing::new(String::new()))
                    }
                })),
                tz: LocalTimeZone::utc(),
            },
        );
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(stdout, b"top secret data\n");

        // Empty passphrase from callback (EOF) terminates cleanly without hanging.
        let mut stdout2 = Vec::new();
        let mut stderr2 = Vec::new();
        let mut prompt2 = Cursor::new(&b""[..]);
        let code2 = run_with_hooks(
            &argv(&["bsdunzip", "-p", "enc.zip"]),
            false,
            false,
            &mut stdout2,
            &mut stderr2,
            &mut prompt2,
            TestHooks {
                cwd: dir_fd.as_fd(),
                stdin_archive: None,
                passphrase_prompt: Some(Box::new(|| Ok(Zeroizing::new(String::new())))),
                tz: LocalTimeZone::utc(),
            },
        );
        assert_eq!(code2, ExitCode::FAILURE);
        assert!(!stderr2.is_empty());
    }

    #[test]
    fn reading_zip_from_stdin_dash_and_hdrcharset_option() {
        let dir = TempDir::new("stdin_charset");
        let zip_bytes = build_zip(
            &[ZipItem::File {
                path: "café.txt",
                data: b"streamed from stdin",
                mode: 0o644,
                mtime: 1_700_000_000,
            }],
            Some("hdrcharset=CP437"),
            None,
        );

        let dir_fd = dir.open_fd();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut prompt = Cursor::new(&b""[..]);
        let code = run_with_hooks(
            &argv(&["bsdunzip", "-p", "-O", "CP437", "-"]),
            false,
            false,
            &mut stdout,
            &mut stderr,
            &mut prompt,
            TestHooks {
                cwd: dir_fd.as_fd(),
                stdin_archive: Some(Box::new(Cursor::new(zip_bytes.clone()))),
                passphrase_prompt: None,
                tz: LocalTimeZone::utc(),
            },
        );
        assert_eq!(
            code,
            ExitCode::SUCCESS,
            "stderr: {}",
            String::from_utf8_lossy(&stderr)
        );
        assert_eq!(stdout, b"streamed from stdin");

        // Also verify `-Z1` with `-O CP437` decodes the filename properly.
        let mut stdout_z = Vec::new();
        let mut stderr_z = Vec::new();
        let mut prompt_z = Cursor::new(&b""[..]);
        let code_z = run_with_hooks(
            &argv(&["bsdunzip", "-Z1", "-"]),
            false,
            false,
            &mut stdout_z,
            &mut stderr_z,
            &mut prompt_z,
            TestHooks {
                cwd: dir_fd.as_fd(),
                stdin_archive: Some(Box::new(Cursor::new(zip_bytes))),
                passphrase_prompt: None,
                tz: LocalTimeZone::utc(),
            },
        );
        assert_eq!(code_z, ExitCode::SUCCESS);
        assert!(!stdout_z.is_empty());
    }

    #[test]
    fn run_does_not_deadlock_when_passphrase_callback_locks_stdin_and_stderr() {
        let dir = TempDir::new("run_stdin_lock");
        let zip_bytes = build_zip(
            &[ZipItem::File {
                path: "secret.txt",
                data: b"unlocked stdin payload\n",
                mode: 0o600,
                mtime: 1_700_000_000,
            }],
            Some("encryption=aes256"),
            Some("s3cr3t!"),
        );
        let zip_path = dir.path().join("enc.zip");
        fs::write(&zip_path, &zip_bytes).unwrap();
        let zip_path_str = zip_path.to_str().expect("utf-8 temp path").to_owned();

        // Run on a worker thread with a bounded timeout so any re-introduced
        // `StdinLock` same-thread deadlock fails promptly instead of hanging.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let args = argv(&["bsdunzip", "-t", "-q", &zip_path_str]);
            let code = run_with_config(&args, false, false, |runner| {
                runner.passphrase_prompt = Some(Box::new(|| {
                    // Simulate `lafe_readpassphrase()`'s no-`/dev/tty` fallback,
                    // which locks both `io::stdin()` and `io::stderr()`.
                    let _stdin = io::stdin().lock();
                    let _stderr = io::stderr().lock();
                    Ok(Zeroizing::new("s3cr3t!".to_owned()))
                }));
            });
            let _ = tx.send(code);
        });

        let code = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("run_with_config deadlocked acquiring io::stdin().lock()");
        assert_eq!(code, ExitCode::SUCCESS);
    }

    #[test]
    fn take_line_chunk_consumes_only_one_line_and_leaves_following_passphrase() {
        let mut src = io::BufReader::new(Cursor::new(b"y\ns3cr3t!\nrest".as_slice()));
        let mut line = Vec::new();
        take_line_chunk(&mut src, &mut line).unwrap();
        assert_eq!(line, b"y\n");

        // Subsequent bytes remain in `src` for `readpassphrase_from_io`.
        let mut out = Vec::new();
        let pass = libarchive_cli::fe::readpassphrase_from_io(
            &mut src,
            &mut out,
            "\nEnter password: ",
            PPBUFF_SIZE,
            libarchive_cli::fe::RPP_ECHO_OFF,
            false,
        )
        .unwrap();
        assert_eq!(pass.as_str(), "s3cr3t!");
        assert_eq!(out, b"\nEnter password: ");

        // Remaining input after passphrase is still untouched.
        let mut tail = Vec::new();
        take_line_chunk(&mut src, &mut tail).unwrap();
        assert_eq!(tail, b"rest");

        // EOF leaves destination empty.
        let mut eof_buf = Vec::new();
        take_line_chunk(&mut src, &mut eof_buf).unwrap();
        assert!(eof_buf.is_empty());
    }
}
