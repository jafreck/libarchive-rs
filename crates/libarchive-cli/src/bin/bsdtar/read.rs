//! Archive listing (`-t` / `-tv`), extraction (`-x`), and stdout (`-O`)
//! streaming modes for `bsdtar`.
//!
//! Mirrors `tar/read.c` in 100% safe Rust (`#![forbid(unsafe_code)]`), routed
//! through `libarchive` and `libarchive-fe`.

use std::cell::RefCell;
use std::env;
use std::io::{self, Write};
use std::path::Path;
use std::rc::Rc;

use libarchive_cli::fe::err::errno_message;
use libarchive_cli::fe::{lafe_errc, lafe_getmode, lafe_readpassphrase, lafe_warnc_to};
use libarchive_pure::compat::{
    support_filter_all, support_format_all, ArchiveEntry, ArchiveMatch, ArchiveMetadata,
    ArchiveReader, ArchiveStatus, ArchiveWriteDisk,
};

use crate::config::{
    need_report, Bsdtar, ENV_READER_OPTIONS, IGNORE_WRONG_MODULE_NAME, OPTFLAG_CHROOT,
    OPTFLAG_FAST_READ, OPTFLAG_IGNORE_ZEROS, OPTFLAG_INTERACTIVE, OPTFLAG_NULL,
    OPTFLAG_NUMERIC_OWNER, OPTFLAG_STDOUT,
};
use crate::util;

/// Operating mode handled by [`read_archive_impl`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadMode {
    /// `-t`: list archive entries.
    List,
    /// `-x`: extract archive entries to disk or stdout (`-O`).
    Extract,
}

/// Fatal error surfaced during archive setup or read execution, mirroring
/// `lafe_errc(1, code, ...)` calls in `tar/read.c`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReadFatalError {
    errno: i32,
    message: String,
}

impl ReadFatalError {
    fn message(msg: impl Into<String>) -> Self {
        Self {
            errno: 0,
            message: msg.into(),
        }
    }

    fn with_errno(errno: i32, msg: impl Into<String>) -> Self {
        Self {
            errno,
            message: msg.into(),
        }
    }

    fn exit(self) -> ! {
        lafe_errc(1, self.errno, self.message)
    }
}

/// Snapshot of current reader & entry state formatted by
/// [`write_progress_report`], mirroring `progress_func()` in `tar/read.c`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProgressSnapshot {
    /// Current `bsdtar.verbose` level.
    pub verbose: i32,
    /// Compressed bytes read from the raw input (`filter_bytes(-1)`).
    pub compressed_bytes: Option<u64>,
    /// Uncompressed bytes produced by the top filter (`filter_bytes(0)`).
    pub uncompressed_bytes: Option<u64>,
    /// Number of entries read so far (`file_count()`).
    pub file_count: i32,
    /// Raw pathname bytes of the active entry, if any.
    pub entry_pathname: Option<Vec<u8>>,
    /// Declared byte size of the active entry.
    pub entry_size: i64,
}

/// Format a progress report matching `progress_func()` in `tar/read.c`.
///
/// Uses checked `u128` arithmetic so zero uncompressed size or very large byte
/// counts never divide by zero or overflow.
pub fn write_progress_report<W: Write + ?Sized>(
    snapshot: &ProgressSnapshot,
    out: &mut W,
) -> io::Result<()> {
    if snapshot.verbose != 0 {
        out.write_all(b"\n")?;
    }
    if let (Some(comp), Some(uncomp)) = (snapshot.compressed_bytes, snapshot.uncompressed_bytes) {
        let compression: u64 = if uncomp == 0 || comp > uncomp {
            0
        } else {
            ((u128::from(uncomp - comp) * 100) / u128::from(uncomp)) as u64
        };
        write!(out, "In: {comp} bytes, compression {compression}%;")?;
        writeln!(out, "  Out: {} files, {uncomp} bytes", snapshot.file_count)?;
    }
    if let Some(ref pathname) = snapshot.entry_pathname {
        out.write_all(b"Current: ")?;
        util::safe_fputs(pathname, out)?;
        writeln!(out, " ({} bytes)", snapshot.entry_size)?;
    }
    Ok(())
}

/// Write a formatted warning diagnostic to a trait-object writer.
#[inline]
fn warn_to(stderr: &mut dyn Write, code: i32, msg: impl std::fmt::Display) {
    let mut writer = stderr;
    let _ = lafe_warnc_to(&mut writer, code, msg);
}

/// I/O sinks and hooks for [`read_archive_impl`] so both production CLI
/// execution and unit tests share the exact same streaming code paths.
struct ReadIo<'io, 'env, 'cb> {
    stdout: &'io mut dyn Write,
    stderr: &'io mut dyn Write,
    /// When `true` on Unix, `-xO` streams directly into fd 1 via
    /// `ArchiveReader::read_data_into_fd` (preserving sparse `lseek` support
    /// when stdout is redirected to a regular file).
    use_stdout_fd: bool,
    /// Value of `TAR_READER_OPTIONS`, captured once to avoid process-env races
    /// in tests.
    reader_options_env: Option<&'env str>,
    /// Optional interactive confirmation callback override for unit tests.
    prompt_yes: Option<&'cb mut dyn FnMut(&str) -> bool>,
}

/// List archive contents (`tar -t`), matching `tar_mode_t()` in `tar/read.c`.
pub fn tar_mode_t(bsdtar: &mut Bsdtar) {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let env_opts = env::var(ENV_READER_OPTIONS).ok();

    let io_ctx = ReadIo {
        stdout: &mut stdout,
        stderr: &mut stderr,
        use_stdout_fd: false,
        reader_options_env: env_opts.as_deref(),
        prompt_yes: None,
    };

    if let Err(err) = read_archive_impl(bsdtar, ReadMode::List, None, io_ctx) {
        err.exit();
    }

    match unmatched_inclusions_warn(&mut bsdtar.matching, "Not found in archive", &mut stderr) {
        Ok(unmatched) if unmatched != 0 => bsdtar.return_value = 1,
        Ok(_) => {}
        Err(err) => err.exit(),
    }
}

/// Extract archive contents (`tar -x`), matching `tar_mode_x()` in `tar/read.c`.
pub fn tar_mode_x(bsdtar: &mut Bsdtar) {
    let mut writer = ArchiveWriteDisk::new();
    if !bsdtar.has_flag(OPTFLAG_NUMERIC_OWNER) {
        let _ = writer.set_standard_lookup();
    }
    let _ = writer.set_options(bsdtar.extract_flags);

    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let env_opts = env::var(ENV_READER_OPTIONS).ok();

    let io_ctx = ReadIo {
        stdout: &mut stdout,
        stderr: &mut stderr,
        use_stdout_fd: cfg!(unix),
        reader_options_env: env_opts.as_deref(),
        prompt_yes: None,
    };

    if let Err(err) = read_archive_impl(bsdtar, ReadMode::Extract, Some(&mut writer), io_ctx) {
        let _ = writer.close();
        err.exit();
    }

    match unmatched_inclusions_warn(&mut bsdtar.matching, "Not found in archive", &mut stderr) {
        Ok(unmatched) if unmatched != 0 => bsdtar.return_value = 1,
        Ok(_) => {}
        Err(err) => {
            let _ = writer.close();
            err.exit();
        }
    }

    let _ = writer.close();
}

/// Register positional patterns and `-T` inclusion file on `bsdtar.matching`.
fn register_inclusions(bsdtar: &mut Bsdtar) -> Result<(), ReadFatalError> {
    while bsdtar.arg_index < bsdtar.args.len() {
        let pattern = bsdtar.args[bsdtar.arg_index].clone();
        bsdtar.arg_index += 1;
        if let Err(err) = bsdtar.matching.include_pattern(&pattern) {
            let msg = bsdtar
                .matching
                .error_string()
                .unwrap_or(err.message())
                .to_owned();
            return Err(ReadFatalError::message(format!(
                "Error inclusion pattern: {msg}"
            )));
        }
    }

    if let Some(names_file) = bsdtar.names_from_file.clone() {
        let null_sep = bsdtar.has_flag(OPTFLAG_NULL);
        if let Err(err) = bsdtar
            .matching
            .include_pattern_from_file(Path::new(&names_file), null_sep)
        {
            let msg = bsdtar
                .matching
                .error_string()
                .unwrap_or(err.message())
                .to_owned();
            return Err(ReadFatalError::message(format!(
                "Error inclusion pattern: {msg}"
            )));
        }
    }

    Ok(())
}

/// Configure filters, formats, options, and passphrase handling on `reader`
/// prior to opening an archive source.
fn configure_reader<'a>(
    bsdtar: &Bsdtar,
    reader: &mut ArchiveReader<'a>,
    reader_options_env: Option<&str>,
) -> Result<(), ReadFatalError> {
    if bsdtar.cset.read_support_filter_program(reader) == 0 {
        let _ = support_filter_all(reader);
    }
    let _ = support_format_all(reader);

    if let Some(env_opts) = reader_options_env {
        let mut combined = String::with_capacity(IGNORE_WRONG_MODULE_NAME.len() + env_opts.len());
        combined.push_str(IGNORE_WRONG_MODULE_NAME);
        combined.push_str(env_opts);
        match reader.set_options(Some(&combined)) {
            Err(err) if err.is_fatal() => {
                let msg = reader.error_string().unwrap_or(err.message()).to_owned();
                return Err(ReadFatalError::message(msg));
            }
            _ => {
                reader.clear_error();
            }
        }
    }

    match reader.set_options(bsdtar.option_options.as_deref()) {
        Ok(ArchiveStatus::Ok) => {}
        Ok(_) => {
            let msg = reader
                .error_string()
                .unwrap_or("Failed to apply archive options")
                .to_owned();
            return Err(ReadFatalError::message(msg));
        }
        Err(err) => {
            let msg = reader.error_string().unwrap_or(err.message()).to_owned();
            return Err(ReadFatalError::message(msg));
        }
    }

    if bsdtar.has_flag(OPTFLAG_IGNORE_ZEROS) {
        match reader.set_options(Some("read_concatenated_archives")) {
            Ok(ArchiveStatus::Ok) => {}
            Ok(_) => {
                let msg = reader
                    .error_string()
                    .unwrap_or("Failed to set read_concatenated_archives")
                    .to_owned();
                return Err(ReadFatalError::message(msg));
            }
            Err(err) => {
                let msg = reader.error_string().unwrap_or(err.message()).to_owned();
                return Err(ReadFatalError::message(msg));
            }
        }
    }

    let pp_res = if let Some(ref passphrase) = bsdtar.passphrase {
        reader.add_passphrase(passphrase.as_str())
    } else {
        reader.set_passphrase_callback(|| {
            lafe_readpassphrase("Enter passphrase:", util::PPBUFF_SIZE)
                .ok()
                .map(|pw| pw.as_str().to_owned())
        })
    };
    match pp_res {
        Ok(ArchiveStatus::Ok) => Ok(()),
        Ok(_) => {
            let msg = reader
                .error_string()
                .unwrap_or("Failed to configure passphrase")
                .to_owned();
            Err(ReadFatalError::message(msg))
        }
        Err(err) => {
            let msg = reader.error_string().unwrap_or(err.message()).to_owned();
            Err(ReadFatalError::message(msg))
        }
    }
}

/// Open the configured archive file (or stdin), apply `-C`/`--chroot`, and run
/// the streaming read loop (`read_archive()` in `tar/read.c`).
fn read_archive_impl(
    bsdtar: &mut Bsdtar,
    mode: ReadMode,
    writer: Option<&mut ArchiveWriteDisk>,
    io_ctx: ReadIo<'_, '_, '_>,
) -> Result<(), ReadFatalError> {
    register_inclusions(bsdtar)?;

    let mut reader = ArchiveReader::new();
    configure_reader(bsdtar, &mut reader, io_ctx.reader_options_env)?;

    let filename_path = bsdtar.filename.as_deref().map(Path::new);
    match reader.open_filename(filename_path, bsdtar.bytes_per_block) {
        Ok(ArchiveStatus::Ok) => {}
        Ok(_) => {
            let msg = reader.error_string().unwrap_or("Unknown error").to_owned();
            return Err(ReadFatalError::message(format!(
                "Error opening archive: {msg}"
            )));
        }
        Err(err) => {
            let msg = reader.error_string().unwrap_or(err.message()).to_owned();
            return Err(ReadFatalError::message(format!(
                "Error opening archive: {msg}"
            )));
        }
    }

    if let Err(msg) = util::try_do_chdir(bsdtar) {
        return Err(ReadFatalError::message(msg));
    }

    let progress_state = Rc::new(RefCell::new(ProgressSnapshot::default()));
    if mode == ReadMode::Extract {
        let state_ref = Rc::clone(&progress_state);
        reader.extract_set_progress_callback(move || {
            if !need_report() {
                return;
            }
            let snap = state_ref.borrow();
            let mut stderr = io::stderr().lock();
            let _ = write_progress_report(&snap, &mut stderr);
        });
    }

    if mode == ReadMode::Extract && bsdtar.has_flag(OPTFLAG_CHROOT) {
        #[cfg(unix)]
        {
            if let Err(errno) = rustix::process::chroot(".") {
                return Err(ReadFatalError::with_errno(
                    errno.raw_os_error(),
                    "Can't chroot to \".\"",
                ));
            }
        }
        #[cfg(not(unix))]
        {
            return Err(ReadFatalError::message(
                "chroot isn't supported on this platform",
            ));
        }
    }

    read_archive_loop(bsdtar, mode, &mut reader, writer, &progress_state, io_ctx)
}

/// Core streaming entry loop shared by file-backed execution and in-memory /
/// custom-format unit tests.
fn read_archive_loop(
    bsdtar: &mut Bsdtar,
    mode: ReadMode,
    reader: &mut ArchiveReader<'_>,
    mut writer: Option<&mut ArchiveWriteDisk>,
    progress_state: &Rc<RefCell<ProgressSnapshot>>,
    mut io_ctx: ReadIo<'_, '_, '_>,
) -> Result<(), ReadFatalError> {
    let mut entry = ArchiveEntry::new();

    loop {
        if bsdtar.has_flag(OPTFLAG_FAST_READ) {
            match bsdtar.matching.path_unmatched_inclusions() {
                Ok(0) => break,
                Ok(_) => {}
                Err(err) => {
                    let msg = reader
                        .error_string()
                        .or_else(|| bsdtar.matching.error_string())
                        .unwrap_or(err.message())
                        .to_owned();
                    return Err(ReadFatalError::message(msg));
                }
            }
        }

        match reader.next_header_into(&mut entry) {
            Ok(ArchiveStatus::Eof) => break,
            Ok(ArchiveStatus::Ok) => {}
            Ok(ArchiveStatus::Warn) => {
                let msg = reader
                    .error_string()
                    .unwrap_or("Warning reading archive header")
                    .to_owned();
                warn_to(io_ctx.stderr, 0, msg);
                bsdtar.return_value = 1;
            }
            Ok(ArchiveStatus::Retry) => {
                let msg = reader
                    .error_string()
                    .unwrap_or("Error reading archive header")
                    .to_owned();
                warn_to(io_ctx.stderr, 0, msg);
                bsdtar.return_value = 1;
                warn_to(io_ctx.stderr, 0, "Retrying...");
                continue;
            }
            Ok(ArchiveStatus::Failed) => {
                let msg = reader
                    .error_string()
                    .unwrap_or("Failed reading archive header")
                    .to_owned();
                warn_to(io_ctx.stderr, 0, msg);
                bsdtar.return_value = 1;
                continue;
            }
            Ok(ArchiveStatus::Fatal) => {
                let msg = reader
                    .error_string()
                    .unwrap_or("Fatal error reading archive header")
                    .to_owned();
                warn_to(io_ctx.stderr, 0, msg);
                bsdtar.return_value = 1;
                break;
            }
            Err(err) => {
                let msg = reader.error_string().unwrap_or(err.message()).to_owned();
                warn_to(io_ctx.stderr, 0, msg);
                bsdtar.return_value = 1;
                match err.status() {
                    ArchiveStatus::Retry => {
                        warn_to(io_ctx.stderr, 0, "Retrying...");
                        continue;
                    }
                    ArchiveStatus::Warn => {}
                    ArchiveStatus::Failed => continue,
                    ArchiveStatus::Fatal | ArchiveStatus::Ok | ArchiveStatus::Eof => break,
                }
            }
        }

        if entry.pathname_bytes().is_none_or(|b| b.is_empty()) {
            warn_to(
                io_ctx.stderr,
                0,
                "Archive entry has empty or unreadable filename ... skipping",
            );
            bsdtar.return_value = 1;
            continue;
        }

        apply_entry_overrides(bsdtar, &mut entry);

        // Pattern exclusions are checked before pathname rewrites so exclusions
        // see the original archive paths before `-s` or `--strip-components`.
        match bsdtar.matching.excluded(&entry) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(err) => {
                if err.is_fatal() {
                    let msg = bsdtar
                        .matching
                        .error_string()
                        .unwrap_or(err.message())
                        .to_owned();
                    return Err(ReadFatalError::message(msg));
                }
                continue;
            }
        }

        match mode {
            ReadMode::List => {
                let fatal = handle_list_entry(bsdtar, reader, &mut entry, &mut io_ctx);
                if fatal {
                    break;
                }
            }
            ReadMode::Extract => {
                let fatal = handle_extract_entry(
                    bsdtar,
                    reader,
                    &mut entry,
                    writer.as_deref_mut(),
                    progress_state,
                    &mut io_ctx,
                );
                if fatal {
                    break;
                }
            }
        }
    }

    if let Err(err) = reader.close() {
        let msg = reader.error_string().unwrap_or(err.message()).to_owned();
        warn_to(io_ctx.stderr, 0, msg);
        if err.status() <= ArchiveStatus::Warn {
            bsdtar.return_value = 1;
        }
    }

    if bsdtar.verbose > 2 {
        let fmt = reader.format_name().unwrap_or("none");
        let comp = reader.filter_name(0);
        let _ = writeln!(io_ctx.stdout, "Archive Format: {fmt},  Compression: {comp}");
    }

    Ok(())
}

/// Apply `--uid`, `--gid`, `--uname`, `--gname`, `--numeric-owner`, and
/// `--mode` overrides to an entry before exclusion/output/extraction.
fn apply_entry_overrides(bsdtar: &Bsdtar, entry: &mut ArchiveEntry) {
    if let Some(uid) = bsdtar.uid {
        if uid >= 0 {
            entry.set_uid(uid);
            entry.unset_uname();
        }
    }
    if let Some(gid) = bsdtar.gid {
        if gid >= 0 {
            entry.set_gid(gid);
            entry.unset_gname();
        }
    }
    if let Some(ref uname) = bsdtar.uname {
        entry.set_uname(uname);
    }
    if let Some(ref gname) = bsdtar.gname {
        entry.set_gname(gname);
    }
    if let Some(ref file_mode) = bsdtar.file_mode {
        let m = lafe_getmode(file_mode, entry.mode());
        entry.set_mode(m);
    }
}

/// Handle a single entry in `-t` (list) mode. Returns `true` if a fatal error
/// should abort the archive loop.
fn handle_list_entry(
    bsdtar: &mut Bsdtar,
    reader: &mut ArchiveReader<'_>,
    entry: &mut ArchiveEntry,
    io_ctx: &mut ReadIo<'_, '_, '_>,
) -> bool {
    // Perversely, GNU tar / bsdtar uses -O with -t to send listing output to stderr.
    let use_stderr = bsdtar.has_flag(OPTFLAG_STDOUT);
    {
        let out: &mut dyn Write = if use_stderr {
            &mut *io_ctx.stderr
        } else {
            &mut *io_ctx.stdout
        };
        if bsdtar.verbose < 2 {
            if let Some(pathname) = entry.pathname_bytes() {
                let _ = util::safe_fputs(pathname, out);
            }
        } else {
            let _ = util::list_item_verbose(bsdtar, out, entry);
        }
        let _ = out.flush();
    }

    let skip_res = reader.read_data_skip();
    let emit_newline = |io_ctx: &mut ReadIo<'_, '_, '_>| {
        let out: &mut dyn Write = if use_stderr {
            &mut *io_ctx.stderr
        } else {
            &mut *io_ctx.stdout
        };
        let _ = out.write_all(b"\n");
    };

    match skip_res {
        Ok(ArchiveStatus::Ok) | Ok(ArchiveStatus::Eof) => {
            emit_newline(io_ctx);
            false
        }
        Ok(ArchiveStatus::Warn) | Ok(ArchiveStatus::Retry) => {
            emit_newline(io_ctx);
            let msg = reader
                .error_string()
                .unwrap_or("Error skipping entry data")
                .to_owned();
            warn_to(io_ctx.stderr, 0, msg);
            emit_newline(io_ctx);
            false
        }
        Ok(ArchiveStatus::Failed) => {
            emit_newline(io_ctx);
            let msg = reader
                .error_string()
                .unwrap_or("Failed skipping entry data")
                .to_owned();
            warn_to(io_ctx.stderr, 0, msg);
            bsdtar.return_value = 1;
            false
        }
        Ok(ArchiveStatus::Fatal) => {
            emit_newline(io_ctx);
            let msg = reader
                .error_string()
                .unwrap_or("Fatal error skipping entry data")
                .to_owned();
            warn_to(io_ctx.stderr, 0, msg);
            bsdtar.return_value = 1;
            true
        }
        Err(err) => {
            emit_newline(io_ctx);
            let msg = reader.error_string().unwrap_or(err.message()).to_owned();
            warn_to(io_ctx.stderr, 0, msg);
            match err.status() {
                ArchiveStatus::Warn | ArchiveStatus::Retry => {
                    emit_newline(io_ctx);
                    false
                }
                ArchiveStatus::Failed => {
                    bsdtar.return_value = 1;
                    false
                }
                ArchiveStatus::Fatal | ArchiveStatus::Ok | ArchiveStatus::Eof => {
                    bsdtar.return_value = 1;
                    true
                }
            }
        }
    }
}

/// Handle a single entry in `-x` (extract / `-O` stdout) mode. Returns `true`
/// if a fatal error should abort the archive loop.
fn handle_extract_entry(
    bsdtar: &mut Bsdtar,
    reader: &mut ArchiveReader<'_>,
    entry: &mut ArchiveEntry,
    writer: Option<&mut ArchiveWriteDisk>,
    progress_state: &Rc<RefCell<ProgressSnapshot>>,
    io_ctx: &mut ReadIo<'_, '_, '_>,
) -> bool {
    // Apply `-s`, `--strip-components`, and leading-slash stripping.
    if util::edit_pathname(bsdtar, entry) != 0 {
        return false;
    }

    let pathname_bytes = entry.pathname_bytes().unwrap_or_default().to_vec();

    if bsdtar.has_flag(OPTFLAG_INTERACTIVE) {
        let prompt = format!("extract '{}'", String::from_utf8_lossy(&pathname_bytes));
        let confirmed = match io_ctx.prompt_yes.as_mut() {
            Some(cb) => cb(&prompt),
            None => util::yes(&prompt),
        };
        if !confirmed {
            return false;
        }
    }

    if bsdtar.verbose > 1 {
        // GNU tar uses -tv format with -xvv.
        let _ = io_ctx.stderr.write_all(b"x ");
        let _ = util::list_item_verbose(bsdtar, io_ctx.stderr, entry);
        let _ = io_ctx.stderr.flush();
    } else if bsdtar.verbose > 0 {
        // SUSv2 format with deferred '\n'.
        let _ = io_ctx.stderr.write_all(b"x ");
        let _ = util::safe_fputs(&pathname_bytes, io_ctx.stderr);
        let _ = io_ctx.stderr.flush();
    }

    // Update progress snapshot for the extract progress callback.
    {
        let mut snap = progress_state.borrow_mut();
        snap.verbose = bsdtar.verbose;
        snap.compressed_bytes = u64::try_from(reader.filter_bytes(-1)).ok();
        snap.uncompressed_bytes = u64::try_from(reader.filter_bytes(0)).ok();
        snap.file_count = reader.file_count();
        snap.entry_pathname = Some(pathname_bytes.clone());
        snap.entry_size = entry.size();
    }

    let extract_status: Result<ArchiveStatus, (ArchiveStatus, String, i32)> =
        if bsdtar.has_flag(OPTFLAG_STDOUT) {
            let res = if io_ctx.use_stdout_fd {
                #[cfg(unix)]
                {
                    let _ = io_ctx.stdout.flush();
                    reader.read_data_into_fd(rustix::stdio::stdout())
                }
                #[cfg(not(unix))]
                {
                    reader.read_data_into_writer(&mut io_ctx.stdout).map(|_| ())
                }
            } else {
                reader.read_data_into_writer(&mut io_ctx.stdout).map(|_| ())
            };
            match res {
                Ok(()) => Ok(ArchiveStatus::Ok),
                Err(err) => {
                    let msg = reader.error_string().unwrap_or(err.message()).to_owned();
                    let code = if reader.errno() != 0 {
                        reader.errno()
                    } else {
                        err.errno()
                    };
                    Err((err.status(), msg, code))
                }
            }
        } else if let Some(disk_writer) = writer {
            match reader.extract2(entry, disk_writer) {
                Ok(ArchiveStatus::Ok) => Ok(ArchiveStatus::Ok),
                Ok(status) => {
                    let msg = reader
                        .error_string()
                        .unwrap_or("Error extracting entry")
                        .to_owned();
                    Err((status, msg, reader.errno()))
                }
                Err(err) => {
                    let msg = reader.error_string().unwrap_or(err.message()).to_owned();
                    let code = if reader.errno() != 0 {
                        reader.errno()
                    } else {
                        err.errno()
                    };
                    Err((err.status(), msg, code))
                }
            }
        } else {
            Err((
                ArchiveStatus::Fatal,
                "Disk writer is not initialized".to_owned(),
                0,
            ))
        };

    let mut is_fatal = false;
    if let Err((status, err_msg, err_no)) = extract_status {
        if bsdtar.verbose == 0 {
            let _ = util::safe_fputs(&pathname_bytes, io_ctx.stderr);
        }
        let _ = io_ctx.stderr.write_all(b": ");
        let _ = util::safe_fputs(err_msg.as_bytes(), io_ctx.stderr);
        if err_no > 0 {
            let _ = write!(io_ctx.stderr, ": {}", errno_message(err_no));
        }
        if bsdtar.verbose == 0 {
            let _ = io_ctx.stderr.write_all(b"\n");
        }
        bsdtar.return_value = 1;
        if status == ArchiveStatus::Fatal {
            is_fatal = true;
        }
    }

    if bsdtar.verbose != 0 {
        let _ = io_ctx.stderr.write_all(b"\n");
    }

    is_fatal
}

/// Emit a warning for each unmatched inclusion pattern and return the total
/// number of unmatched inclusions (`unmatched_inclusions_warn()` in `tar/read.c`).
fn unmatched_inclusions_warn<W: Write>(
    matching: &mut ArchiveMatch,
    msg: &str,
    stderr: &mut W,
) -> Result<usize, ReadFatalError> {
    loop {
        match matching.path_unmatched_inclusions_next() {
            Ok(Some(pattern)) => {
                let pattern_str = String::from_utf8_lossy(pattern);
                let _ = lafe_warnc_to(stderr, 0, format_args!("{pattern_str}: {msg}"));
            }
            Ok(None) => break,
            Err(err) => {
                let err_msg = matching.error_string().unwrap_or(err.message()).to_owned();
                return Err(ReadFatalError::message(err_msg));
            }
        }
    }

    matching.path_unmatched_inclusions().map_err(|err| {
        let err_msg = matching.error_string().unwrap_or(err.message()).to_owned();
        ReadFatalError::message(err_msg)
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use libarchive_cli::fe::lafe_setprogname;
    use libarchive_pure::compat::{
        write_add_filter, write_set_format, ArchiveError, ArchiveResult, ArchiveWriter,
        ExtractFlags, FilterCode, FormatCode, LocalTimeZone, ReadContext, ReadDataStatus,
        ReadFormat, AE_IFDIR, AE_IFLNK, AE_IFREG, ARCHIVE_ERRNO_FILE_FORMAT,
    };

    use super::*;
    use crate::cmdline::{parse_args, CmdlineOutcome};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "bsdtar-read-test-{label}-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Clone)]
    struct TestEntrySpec<'a> {
        path: &'a str,
        filetype: u32,
        perm: u32,
        uid: i64,
        gid: i64,
        uname: &'a str,
        gname: &'a str,
        mtime: i64,
        symlink: Option<&'a str>,
        hardlink: Option<&'a str>,
        data: &'a [u8],
    }

    impl<'a> TestEntrySpec<'a> {
        fn file(path: &'a str, data: &'a [u8]) -> Self {
            Self {
                path,
                filetype: AE_IFREG,
                perm: 0o644,
                uid: 1000,
                gid: 1000,
                uname: "alice",
                gname: "staff",
                mtime: 1_700_000_000,
                symlink: None,
                hardlink: None,
                data,
            }
        }

        fn dir(path: &'a str) -> Self {
            Self {
                path,
                filetype: AE_IFDIR,
                perm: 0o755,
                uid: 1000,
                gid: 1000,
                uname: "alice",
                gname: "staff",
                mtime: 1_700_000_000,
                symlink: None,
                hardlink: None,
                data: &[],
            }
        }
    }

    fn build_tar_archive(specs: &[TestEntrySpec<'_>], filter: Option<FilterCode>) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            write_set_format(&mut writer, FormatCode::TAR_PAX_INTERCHANGE).unwrap();
            if let Some(code) = filter {
                write_add_filter(&mut writer, code).unwrap();
            }
            writer.open_vec(&mut out).unwrap();
            for spec in specs {
                let mut entry = ArchiveEntry::new();
                entry.set_pathname(spec.path);
                entry.set_filetype(spec.filetype);
                entry.set_perm(spec.perm);
                entry.set_nlink(if spec.filetype == AE_IFDIR { 2 } else { 1 });
                entry.set_uid(spec.uid);
                entry.set_gid(spec.gid);
                if !spec.uname.is_empty() {
                    entry.set_uname(spec.uname);
                }
                if !spec.gname.is_empty() {
                    entry.set_gname(spec.gname);
                }
                entry.set_mtime(spec.mtime, 0);
                if let Some(sl) = spec.symlink {
                    entry.set_symlink(sl);
                }
                if let Some(hl) = spec.hardlink {
                    entry.set_hardlink(hl);
                }
                entry.set_size(spec.data.len() as i64);
                writer.write_header(&entry).unwrap();
                if !spec.data.is_empty() {
                    writer.write_data(spec.data).unwrap();
                }
                writer.finish_entry().unwrap();
            }
            writer.close().unwrap();
        }
        out
    }

    fn make_bsdtar(args: &[&str]) -> (Bsdtar, ReadMode) {
        let mut bsdtar = Bsdtar::with_env(1000, 1_700_000_000, LocalTimeZone::utc(), false);
        let vec_args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let outcome = parse_args(&mut bsdtar, vec_args).expect("parse_args should succeed");
        let mode = match outcome {
            CmdlineOutcome::Run('t') => ReadMode::List,
            CmdlineOutcome::Run('x') => ReadMode::Extract,
            other => panic!("unexpected cmdline outcome: {other:?}"),
        };
        (bsdtar, mode)
    }

    fn run_read_on_file(
        bsdtar: &mut Bsdtar,
        mode: ReadMode,
        extract_dir: Option<&Path>,
        reader_options_env: Option<&str>,
        prompt_yes: Option<&mut dyn FnMut(&str) -> bool>,
    ) -> (Result<(), ReadFatalError>, Vec<u8>, Vec<u8>) {
        lafe_setprogname(Some("bsdtar"), "bsdtar");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        let mut disk_writer = extract_dir.map(|dir| {
            let mut w = ArchiveWriteDisk::in_dir(dir).expect("open extract dir");
            if !bsdtar.has_flag(OPTFLAG_NUMERIC_OWNER) {
                let _ = w.set_standard_lookup();
            }
            let _ = w.set_options(bsdtar.extract_flags);
            w
        });

        let io_ctx = ReadIo {
            stdout: &mut stdout,
            stderr: &mut stderr,
            use_stdout_fd: false,
            reader_options_env,
            prompt_yes,
        };

        let res = read_archive_impl(bsdtar, mode, disk_writer.as_mut(), io_ctx);
        if res.is_ok() {
            match unmatched_inclusions_warn(
                &mut bsdtar.matching,
                "Not found in archive",
                &mut stderr,
            ) {
                Ok(n) if n != 0 => bsdtar.return_value = 1,
                Ok(_) => {}
                Err(err) => {
                    if let Some(mut w) = disk_writer {
                        let _ = w.close();
                    }
                    return (Err(err), stdout, stderr);
                }
            }
        }
        if let Some(mut w) = disk_writer {
            let _ = w.close();
        }
        (res, stdout, stderr)
    }

    #[test]
    fn list_mode_plain_verbose_very_verbose_and_dash_o() {
        let tmp = TempDir::new("list");
        let archive_path = tmp.path().join("sample.tar.gz");
        let bytes = build_tar_archive(
            &[
                TestEntrySpec::dir("pkg/"),
                TestEntrySpec::file("pkg/hello.txt", b"hello world\n"),
                TestEntrySpec {
                    path: "pkg/link",
                    filetype: AE_IFLNK,
                    perm: 0o777,
                    uid: 1000,
                    gid: 1000,
                    uname: "alice",
                    gname: "staff",
                    mtime: 1_700_000_000,
                    symlink: Some("hello.txt"),
                    hardlink: None,
                    data: &[],
                },
            ],
            Some(FilterCode::Gzip),
        );
        fs::write(&archive_path, &bytes).unwrap();
        let archive_str = archive_path.to_str().unwrap();

        // Plain -tf lists one pathname per line on stdout.
        let (mut b1, m1) = make_bsdtar(&["bsdtar", "-tf", archive_str]);
        let (res, out, err) = run_read_on_file(&mut b1, m1, None, None, None);
        res.unwrap();
        assert_eq!(b1.return_value, 0);
        assert!(err.is_empty());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "pkg/\npkg/hello.txt\npkg/link\n"
        );

        // -tvf prints ls -l style lines.
        let (mut b2, m2) = make_bsdtar(&["bsdtar", "-tvf", archive_str]);
        let (res, out, err) = run_read_on_file(&mut b2, m2, None, None, None);
        res.unwrap();
        assert_eq!(b2.return_value, 0);
        assert!(err.is_empty());
        let out_str = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("drwxr-xr-x") && lines[0].ends_with(" pkg/"));
        assert!(
            lines[1].starts_with("-rw-r--r--")
                && lines[1].contains("alice")
                && lines[1].contains("staff")
                && lines[1].contains("12")
                && lines[1].ends_with(" pkg/hello.txt")
        );
        assert!(lines[2].starts_with("lrwxrwxrwx") && lines[2].ends_with(" pkg/link -> hello.txt"));

        // -tvvf appends "Archive Format: ...,  Compression: gzip\n" to stdout.
        let (mut b3, m3) = make_bsdtar(&["bsdtar", "-tvvf", archive_str]);
        let (res, out, err) = run_read_on_file(&mut b3, m3, None, None, None);
        res.unwrap();
        assert_eq!(b3.return_value, 0);
        assert!(err.is_empty());
        let out3 = String::from_utf8(out).unwrap();
        let last_line = out3.lines().last().unwrap();
        assert!(
            last_line.starts_with("Archive Format: ")
                && last_line.ends_with(",  Compression: gzip"),
            "unexpected -tvv summary line: {last_line}"
        );

        // -tOf sends listing lines to stderr instead of stdout.
        let (mut b4, m4) = make_bsdtar(&["bsdtar", "-tOf", archive_str]);
        let (res, out, err) = run_read_on_file(&mut b4, m4, None, None, None);
        res.unwrap();
        assert_eq!(b4.return_value, 0);
        assert!(out.is_empty());
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "pkg/\npkg/hello.txt\npkg/link\n"
        );
    }

    #[test]
    fn list_mode_pattern_matching_exclude_fast_read_and_unmatched_warnings() {
        let tmp = TempDir::new("patterns");
        let archive_path = tmp.path().join("items.tar");
        let bytes = build_tar_archive(
            &[
                TestEntrySpec::file("a.txt", b"a"),
                TestEntrySpec::file("b.log", b"b"),
                TestEntrySpec::file("dir/c.txt", b"c"),
                TestEntrySpec::file("dir/d.txt", b"d"),
            ],
            None,
        );
        fs::write(&archive_path, &bytes).unwrap();
        let archive_str = archive_path.to_str().unwrap();

        // Positional inclusion + --exclude + unmatched inclusion warning.
        let (mut b, m) = make_bsdtar(&[
            "bsdtar",
            "-tf",
            archive_str,
            "--exclude",
            "*.log",
            "dir",
            "missing.txt",
        ]);
        let (res, out, err) = run_read_on_file(&mut b, m, None, None, None);
        res.unwrap();
        assert_eq!(b.return_value, 1);
        assert_eq!(String::from_utf8(out).unwrap(), "dir/c.txt\ndir/d.txt\n");
        let err_str = String::from_utf8(err).unwrap();
        assert!(
            err_str.contains("missing.txt: Not found in archive"),
            "expected unmatched warning, got: {err_str}"
        );

        // -q (--fast-read) stops once all inclusion patterns have matched.
        let (mut bq, mq) = make_bsdtar(&["bsdtar", "-tqf", archive_str, "a.txt"]);
        let (res, out, err) = run_read_on_file(&mut bq, mq, None, None, None);
        res.unwrap();
        assert_eq!(bq.return_value, 0);
        assert!(err.is_empty());
        assert_eq!(String::from_utf8(out).unwrap(), "a.txt\n");

        // -T with --null reads NUL-separated inclusion patterns.
        let list_path = tmp.path().join("names.nul");
        fs::write(&list_path, b"a.txt\0dir/d.txt\0").unwrap();
        let (mut bt, mt) = make_bsdtar(&[
            "bsdtar",
            "-tf",
            archive_str,
            "--null",
            "-T",
            list_path.to_str().unwrap(),
        ]);
        let (res, out, err) = run_read_on_file(&mut bt, mt, None, None, None);
        res.unwrap();
        assert_eq!(bt.return_value, 0);
        assert!(err.is_empty());
        assert_eq!(String::from_utf8(out).unwrap(), "a.txt\ndir/d.txt\n");
    }

    #[test]
    fn extract_mode_disk_strip_components_verbose_and_overrides() {
        let tmp = TempDir::new("extract");
        let archive_path = tmp.path().join("proj.tar");
        let out_dir = tmp.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();

        let bytes = build_tar_archive(
            &[
                TestEntrySpec::dir("top/"),
                TestEntrySpec::dir("top/sub/"),
                TestEntrySpec::file("top/sub/file.txt", b"payload-123"),
                TestEntrySpec::file("top/other.txt", b"ignored"),
            ],
            None,
        );
        fs::write(&archive_path, &bytes).unwrap();
        let archive_str = archive_path.to_str().unwrap();

        let (mut b, m) = make_bsdtar(&[
            "bsdtar",
            "-xvf",
            archive_str,
            "--strip-components",
            "1",
            "--mode",
            "u+rwx,go-w",
            "--exclude",
            "top/other.txt",
        ]);
        let (res, out, err) = run_read_on_file(&mut b, m, Some(&out_dir), None, None);
        res.unwrap();
        assert_eq!(b.return_value, 0);
        assert!(out.is_empty());

        // "top/" is stripped out by --strip-components 1; "sub/" and "sub/file.txt" remain.
        let extracted = fs::read(out_dir.join("sub/file.txt")).unwrap();
        assert_eq!(extracted, b"payload-123");
        assert!(!out_dir.join("other.txt").exists());
        assert!(!out_dir.join("top").exists());

        let err_str = String::from_utf8(err).unwrap();
        assert!(err_str.contains("x sub/\n"), "stderr: {err_str}");
        assert!(err_str.contains("x sub/file.txt\n"), "stderr: {err_str}");
    }

    #[test]
    fn extract_mode_stdout_dash_o_and_interactive_confirmation() {
        let tmp = TempDir::new("stdout");
        let archive_path = tmp.path().join("stream.tar");
        let bytes = build_tar_archive(
            &[
                TestEntrySpec::file("first.txt", b"AAA"),
                TestEntrySpec::file("second.txt", b"BBB"),
            ],
            None,
        );
        fs::write(&archive_path, &bytes).unwrap();
        let archive_str = archive_path.to_str().unwrap();

        // -xOf concatenates matched entries directly to stdout.
        let (mut b1, m1) = make_bsdtar(&["bsdtar", "-xOf", archive_str]);
        let (res, out, err) = run_read_on_file(&mut b1, m1, None, None, None);
        res.unwrap();
        assert_eq!(b1.return_value, 0);
        assert_eq!(out, b"AAABBB");
        assert!(err.is_empty());

        // -xwOf with interactive confirmation skips declined entries.
        let mut prompts = Vec::new();
        let mut prompt_cb = |p: &str| {
            prompts.push(p.to_owned());
            p.contains("second.txt")
        };
        let (mut b2, m2) = make_bsdtar(&["bsdtar", "-xwOf", archive_str]);
        let (res, out, err) = run_read_on_file(&mut b2, m2, None, None, Some(&mut prompt_cb));
        res.unwrap();
        assert_eq!(b2.return_value, 0);
        assert_eq!(out, b"BBB");
        assert!(err.is_empty());
        assert_eq!(prompts, vec!["extract 'first.txt'", "extract 'second.txt'"]);
    }

    #[test]
    fn overrides_uid_gid_uname_gname_numeric_owner_and_mode_in_tv() {
        let tmp = TempDir::new("overrides");
        let archive_path = tmp.path().join("meta.tar");
        let bytes = build_tar_archive(&[TestEntrySpec::file("f.txt", b"hi")], None);
        fs::write(&archive_path, &bytes).unwrap();
        let archive_str = archive_path.to_str().unwrap();

        // --numeric-owner clears uname/gname so numeric uid/gid are shown.
        let (mut b1, m1) = make_bsdtar(&["bsdtar", "-tvf", archive_str, "--numeric-owner"]);
        let (res, out, _) = run_read_on_file(&mut b1, m1, None, None, None);
        res.unwrap();
        let s1 = String::from_utf8(out).unwrap();
        assert!(!s1.contains("alice") && !s1.contains("staff"));
        assert!(s1.contains("1000"), "expected numeric uid/gid in: {s1}");

        // --uid/--gid/--uname/--gname/--mode override entry fields.
        let (mut b2, m2) = make_bsdtar(&[
            "bsdtar",
            "-tvf",
            archive_str,
            "--uid",
            "42",
            "--gid",
            "99",
            "--uname",
            "bob",
            "--gname",
            "wheel",
            "--mode",
            "0750",
        ]);
        let (res, out, _) = run_read_on_file(&mut b2, m2, None, None, None);
        res.unwrap();
        let s2 = String::from_utf8(out).unwrap();
        assert!(s2.starts_with("-rwxr-x---"), "mode override failed: {s2}");
        assert!(
            s2.contains("bob") && s2.contains("wheel"),
            "owner override failed: {s2}"
        );
    }

    #[test]
    fn extract_keep_old_and_disk_error_reports_warning_and_continues() {
        let tmp = TempDir::new("keep-old");
        let archive_path = tmp.path().join("dup.tar");
        let out_dir = tmp.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(out_dir.join("existing.txt"), b"keep-me").unwrap();

        let bytes = build_tar_archive(
            &[
                TestEntrySpec::file("existing.txt", b"overwrite-attempt"),
                TestEntrySpec::file("fresh.txt", b"new-content"),
            ],
            None,
        );
        fs::write(&archive_path, &bytes).unwrap();
        let archive_str = archive_path.to_str().unwrap();

        // -k (--keep-old-files): existing.txt is kept untouched, fresh.txt extracts cleanly.
        let (mut b, m) = make_bsdtar(&["bsdtar", "-xkf", archive_str]);
        let (res, _, err) = run_read_on_file(&mut b, m, Some(&out_dir), None, None);
        res.unwrap();
        assert_eq!(b.return_value, 0);
        assert!(
            err.is_empty(),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&err)
        );
        assert_eq!(fs::read(out_dir.join("existing.txt")).unwrap(), b"keep-me");
        assert_eq!(fs::read(out_dir.join("fresh.txt")).unwrap(), b"new-content");

        // Security error ("../escape.txt" blocked by default SECURE_NODOTDOT):
        // warns on stderr, sets return_value=1, and still extracts subsequent entries.
        let sec_archive = tmp.path().join("sec.tar");
        let sec_out = tmp.path().join("sec_out");
        fs::create_dir_all(&sec_out).unwrap();
        let sec_bytes = build_tar_archive(
            &[
                TestEntrySpec::file("../escape.txt", b"bad"),
                TestEntrySpec::file("safe.txt", b"good"),
            ],
            None,
        );
        fs::write(&sec_archive, &sec_bytes).unwrap();
        let sec_str = sec_archive.to_str().unwrap();

        // Non-verbose (-xf): prints "<pathname>: <error>\n".
        let (mut bs, ms) = make_bsdtar(&["bsdtar", "-xf", sec_str]);
        let (res, _, err) = run_read_on_file(&mut bs, ms, Some(&sec_out), None, None);
        res.unwrap();
        assert_eq!(bs.return_value, 1);
        assert_eq!(fs::read(sec_out.join("safe.txt")).unwrap(), b"good");
        let err_str = String::from_utf8(err).unwrap();
        assert!(
            err_str.contains("../escape.txt: ") && err_str.contains(".."),
            "expected path-traversal error on stderr, got: {err_str}"
        );

        // Verbose (-xvf): defers '\n' so error appends to "x <pathname>: <error>\n".
        let sec_out_v = tmp.path().join("sec_out_v");
        fs::create_dir_all(&sec_out_v).unwrap();
        let (mut bsv, msv) = make_bsdtar(&["bsdtar", "-xvf", sec_str]);
        let (res, _, err_v) = run_read_on_file(&mut bsv, msv, Some(&sec_out_v), None, None);
        res.unwrap();
        assert_eq!(bsv.return_value, 1);
        assert_eq!(fs::read(sec_out_v.join("safe.txt")).unwrap(), b"good");
        let err_v_str = String::from_utf8(err_v).unwrap();
        assert!(
            err_v_str.contains("x ../escape.txt: ") && err_v_str.contains("x safe.txt\n"),
            "expected SUSv2 verbose error formatting, got: {err_v_str}"
        );
    }

    #[test]
    fn ignore_zeros_reads_concatenated_tar_archives() {
        let tmp = TempDir::new("concat");
        let archive_path = tmp.path().join("concat.tar");
        let mut combined = build_tar_archive(&[TestEntrySpec::file("first.txt", b"1")], None);
        let second = build_tar_archive(&[TestEntrySpec::file("second.txt", b"2")], None);
        combined.extend_from_slice(&second);
        fs::write(&archive_path, &combined).unwrap();
        let archive_str = archive_path.to_str().unwrap();

        // Without --ignore-zeros, only the first archive is read.
        let (mut b1, m1) = make_bsdtar(&["bsdtar", "-tf", archive_str]);
        let (res, out1, _) = run_read_on_file(&mut b1, m1, None, None, None);
        res.unwrap();
        assert_eq!(String::from_utf8(out1).unwrap(), "first.txt\n");

        // With --ignore-zeros, both concatenated archives are listed.
        let (mut b2, m2) = make_bsdtar(&["bsdtar", "-tf", archive_str, "--ignore-zeros"]);
        let (res, out2, _) = run_read_on_file(&mut b2, m2, None, None, None);
        res.unwrap();
        assert_eq!(String::from_utf8(out2).unwrap(), "first.txt\nsecond.txt\n");
    }

    #[test]
    fn passphrase_decrypts_encrypted_zip_in_stdout_mode() {
        let tmp = TempDir::new("passphrase");
        let zip_path = tmp.path().join("secret.zip");

        let mut zip_bytes = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            write_set_format(&mut writer, FormatCode::ZIP).unwrap();
            writer.set_options(Some("zip:encryption=aes256")).unwrap();
            writer.set_passphrase("hunter2").unwrap();
            writer.open_vec(&mut zip_bytes).unwrap();
            let mut entry = ArchiveEntry::new();
            entry.set_pathname("secret.txt");
            entry.set_filetype(AE_IFREG);
            entry.set_perm(0o644);
            entry.set_size(12);
            writer.write_header(&entry).unwrap();
            writer.write_data(b"top-secret!!").unwrap();
            writer.finish_entry().unwrap();
            writer.close().unwrap();
        }
        fs::write(&zip_path, &zip_bytes).unwrap();

        let (mut b, m) = make_bsdtar(&[
            "bsdtar",
            "-xOf",
            zip_path.to_str().unwrap(),
            "--passphrase",
            "hunter2",
        ]);
        let (res, out, err) = run_read_on_file(&mut b, m, None, None, None);
        res.unwrap();
        assert_eq!(b.return_value, 0);
        assert!(
            err.is_empty(),
            "unexpected stderr: {}",
            String::from_utf8_lossy(&err)
        );
        assert_eq!(out, b"top-secret!!");
    }

    #[test]
    fn tar_reader_options_ignores_unknown_module_and_rejects_bad_cli_option() {
        let tmp = TempDir::new("opts");
        let archive_path = tmp.path().join("a.tar");
        fs::write(
            &archive_path,
            build_tar_archive(&[TestEntrySpec::file("x.txt", b"ok")], None),
        )
        .unwrap();
        let archive_str = archive_path.to_str().unwrap();

        // TAR_READER_OPTIONS with an unrelated module name is tolerated via
        // IGNORE_WRONG_MODULE_NAME.
        let (mut b1, m1) = make_bsdtar(&["bsdtar", "-tf", archive_str]);
        let (res, out, _) = run_read_on_file(
            &mut b1,
            m1,
            None,
            Some("nonexistent_module:foo=1,tar:hdrcharset=UTF-8"),
            None,
        );
        res.unwrap();
        assert_eq!(b1.return_value, 0);
        assert_eq!(String::from_utf8(out).unwrap(), "x.txt\n");

        // Explicit --options with unknown module fails fatally.
        let (mut b2, m2) =
            make_bsdtar(&["bsdtar", "-tf", archive_str, "--options", "bogusmod:foo=1"]);
        let (res, _, _) = run_read_on_file(&mut b2, m2, None, None, None);
        assert!(res.is_err());
    }

    /// Mock format emitting controlled status sequences (`Warn`, `Retry`, empty
    /// pathname, normal entry, `Warn` on skip, `Fatal`) to verify exact
    /// `tar/read.c` status-code handling.
    struct StatusMockFormat {
        step: usize,
        fatal_at_end: bool,
    }

    impl ReadFormat for StatusMockFormat {
        fn name(&self) -> &'static str {
            "mock"
        }

        fn bid(&mut self, _ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
            Ok(100)
        }

        fn read_header(
            &mut self,
            ctx: &mut ReadContext<'_>,
            entry: &mut ArchiveEntry,
        ) -> ArchiveResult<ArchiveStatus> {
            ctx.set_format(FormatCode::TAR_PAX_INTERCHANGE, "mock format");
            let cur = self.step;
            self.step += 1;
            match cur {
                0 => {
                    // Retryable header error: should warn + "Retrying..." + continue.
                    ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "transient header glitch");
                    Ok(ArchiveStatus::Retry)
                }
                1 => {
                    // ARCHIVE_WARN header: should warn, set return_value=1, AND emit entry!
                    entry.set_pathname("warned.txt");
                    entry.set_filetype(AE_IFREG);
                    entry.set_perm(0o644);
                    entry.set_size(4);
                    ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "truncated metadata");
                    Ok(ArchiveStatus::Warn)
                }
                2 => {
                    // Empty pathname: should warn and skip.
                    entry.set_pathname("");
                    entry.set_filetype(AE_IFREG);
                    entry.set_size(0);
                    Ok(ArchiveStatus::Ok)
                }
                3 => {
                    // Clean entry following warning/retry/empty.
                    entry.set_pathname("clean.txt");
                    entry.set_filetype(AE_IFREG);
                    entry.set_perm(0o644);
                    entry.set_size(2);
                    Ok(ArchiveStatus::Ok)
                }
                4 if self.fatal_at_end => Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "fatal stream corruption",
                )),
                _ => Ok(ArchiveStatus::Eof),
            }
        }

        fn read_data(
            &mut self,
            _ctx: &mut ReadContext<'_>,
            _buf: &mut Vec<u8>,
        ) -> ArchiveResult<ReadDataStatus> {
            Ok(ReadDataStatus::Eof { offset: 0 })
        }

        fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
            if self.step == 2 {
                // Emit ARCHIVE_WARN while skipping data of warned.txt.
                ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "skip warning");
                return Ok(ArchiveStatus::Warn);
            }
            Ok(ArchiveStatus::Ok)
        }
    }

    #[test]
    fn archive_warn_retry_empty_pathname_and_fatal_handling() {
        lafe_setprogname(Some("bsdtar"), "bsdtar");
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        reader
            .register_format(Box::new(StatusMockFormat {
                step: 0,
                fatal_at_end: true,
            }))
            .unwrap();
        reader.open_memory(b"mock").unwrap();

        let mut bsdtar = Bsdtar::with_env(1000, 1_700_000_000, LocalTimeZone::utc(), false);
        bsdtar.verbose = 1; // -t mode

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let progress = Rc::new(RefCell::new(ProgressSnapshot::default()));
        let io_ctx = ReadIo {
            stdout: &mut stdout,
            stderr: &mut stderr,
            use_stdout_fd: false,
            reader_options_env: None,
            prompt_yes: None,
        };

        read_archive_loop(
            &mut bsdtar,
            ReadMode::List,
            &mut reader,
            None,
            &progress,
            io_ctx,
        )
        .unwrap();

        assert_eq!(bsdtar.return_value, 1);
        let out_str = String::from_utf8(stdout).unwrap();
        assert!(out_str.contains("warned.txt\n"), "stdout: {out_str}");
        assert!(out_str.contains("clean.txt\n"), "stdout: {out_str}");

        let err_str = String::from_utf8(stderr).unwrap();
        assert!(
            err_str.contains("transient header glitch"),
            "stderr: {err_str}"
        );
        assert!(err_str.contains("Retrying..."), "stderr: {err_str}");
        assert!(err_str.contains("truncated metadata"), "stderr: {err_str}");
        assert!(err_str.contains("skip warning"), "stderr: {err_str}");
        assert!(
            err_str.contains("Archive entry has empty or unreadable filename ... skipping"),
            "stderr: {err_str}"
        );
        assert!(
            err_str.contains("fatal stream corruption"),
            "stderr: {err_str}"
        );
    }

    #[test]
    fn progress_report_formats_safely_including_zero_and_large_counts() {
        let mut out = Vec::new();
        let snap = ProgressSnapshot {
            verbose: 1,
            compressed_bytes: Some(250),
            uncompressed_bytes: Some(1000),
            file_count: 7,
            entry_pathname: Some(b"dir/file\nname".to_vec()),
            entry_size: 4096,
        };
        write_progress_report(&snap, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\nIn: 250 bytes, compression 75%;  Out: 7 files, 1000 bytes\nCurrent: dir/file\\nname (4096 bytes)\n"
        );

        // Zero uncompressed bytes and compressed > uncompressed must not panic or divide by zero.
        let mut out_zero = Vec::new();
        write_progress_report(
            &ProgressSnapshot {
                verbose: 0,
                compressed_bytes: Some(100),
                uncompressed_bytes: Some(0),
                file_count: 0,
                entry_pathname: None,
                entry_size: 0,
            },
            &mut out_zero,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out_zero).unwrap(),
            "In: 100 bytes, compression 0%;  Out: 0 files, 0 bytes\n"
        );

        // Very large byte counts do not overflow u64 multiplication.
        let mut out_large = Vec::new();
        write_progress_report(
            &ProgressSnapshot {
                verbose: 0,
                compressed_bytes: Some(u64::MAX / 2),
                uncompressed_bytes: Some(u64::MAX),
                file_count: 1,
                entry_pathname: None,
                entry_size: 0,
            },
            &mut out_large,
        )
        .unwrap();
        assert!(String::from_utf8(out_large)
            .unwrap()
            .contains("compression 50%"));
    }

    #[test]
    fn extract_mode_deferred_chdir_failure_and_open_error() {
        let tmp = TempDir::new("errors");
        let missing = tmp.path().join("does-not-exist.tar");
        let (mut b1, m1) = make_bsdtar(&["bsdtar", "-tf", missing.to_str().unwrap()]);
        let (res1, _, _) = run_read_on_file(&mut b1, m1, None, None, None);
        let err1 = res1.unwrap_err();
        assert!(
            err1.message.starts_with("Error opening archive: "),
            "unexpected error: {err1:?}"
        );

        // Valid archive, nonexistent -C directory.
        let archive_path = tmp.path().join("ok.tar");
        fs::write(
            &archive_path,
            build_tar_archive(&[TestEntrySpec::file("a.txt", b"1")], None),
        )
        .unwrap();
        let bad_dir = tmp.path().join("no-such-dir");
        let (mut b2, m2) = make_bsdtar(&[
            "bsdtar",
            "-tf",
            archive_path.to_str().unwrap(),
            "-C",
            bad_dir.to_str().unwrap(),
        ]);
        let (res2, _, _) = run_read_on_file(&mut b2, m2, None, None, None);
        let err2 = res2.unwrap_err();
        assert!(
            err2.message.contains("could not chdir to"),
            "unexpected chdir error: {err2:?}"
        );
    }

    #[test]
    fn extract_mode_respects_extract_flags_and_hardlinks() {
        let tmp = TempDir::new("hardlinks");
        let archive_path = tmp.path().join("hl.tar");
        let out_dir = tmp.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();

        let bytes = build_tar_archive(
            &[
                TestEntrySpec::file("orig.txt", b"shared-data"),
                TestEntrySpec {
                    path: "link.txt",
                    filetype: AE_IFREG,
                    perm: 0o644,
                    uid: 1000,
                    gid: 1000,
                    uname: "alice",
                    gname: "staff",
                    mtime: 1_700_000_000,
                    symlink: None,
                    hardlink: Some("orig.txt"),
                    data: &[],
                },
            ],
            None,
        );
        fs::write(&archive_path, &bytes).unwrap();

        let (mut b, m) = make_bsdtar(&["bsdtar", "-xvvf", archive_path.to_str().unwrap()]);
        assert!(b.extract_flags.contains(ExtractFlags::TIME));
        let (res, _, err) = run_read_on_file(&mut b, m, Some(&out_dir), None, None);
        res.unwrap();
        assert_eq!(b.return_value, 0);
        assert_eq!(fs::read(out_dir.join("orig.txt")).unwrap(), b"shared-data");
        assert_eq!(fs::read(out_dir.join("link.txt")).unwrap(), b"shared-data");
        let err_str = String::from_utf8(err).unwrap();
        assert!(
            err_str.contains("link.txt link to orig.txt"),
            "expected -xvv hardlink listing on stderr: {err_str}"
        );
    }
}
