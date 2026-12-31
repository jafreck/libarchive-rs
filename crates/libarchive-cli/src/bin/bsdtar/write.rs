//! Archive creation (`-c`), append (`-r`), update (`-u`), and `@archive` copy
//! modes for `bsdtar`.
//!
//! Mirrors `tar/write.c` in 100% safe Rust (`#![forbid(unsafe_code)]`), routed
//! through `libarchive` and `libarchive-fe`.

use std::borrow::Cow;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use libarchive_cli::fe::{
    lafe_errc, lafe_getmode, lafe_getprogname, lafe_readpassphrase, lafe_warnc,
};
use libarchive_pure::compat::{
    ArchiveEntry, ArchiveMatch, ArchiveMetadata, ArchiveReadDisk, ArchiveReader, ArchiveReaderExt,
    ArchiveResult, ArchiveStatus, ArchiveWriter, ArchiveWriterExt, DiskMatcher, FilterCode,
    FormatCode, LinkResolver, MatchFlags, AE_IFREG,
};
use rustix::fs::{openat, seek, Mode, OFlags, SeekFrom, CWD};

use crate::config::{
    need_report, Bsdtar, ENV_READER_OPTIONS, ENV_WRITER_OPTIONS, IGNORE_WRONG_MODULE_NAME,
    OPTFLAG_IGNORE_ZEROS, OPTFLAG_INTERACTIVE, OPTFLAG_NO_SUBDIRS, OPTFLAG_NULL, OPTFLAG_TOTALS,
};
use crate::creation_set::{CreationInputError, CreationItem, NamesFromFile};
use crate::util;

// ---------------------------------------------------------------------------
// Internal fatal-error representation (enables in-process unit testing)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum WriteFatal {
    /// Emit `lafe_errc(1, errno, msg)`.
    Message { errno: i32, msg: String },
    /// Emit `"Can't use format <format>: <err>\n"` followed by short usage, then exit 1.
    FormatUsage { format: String, err: String },
    /// Exit immediately with status 1 (diagnostic already printed).
    SilentExit,
}

fn handle_fatal(fatal: WriteFatal) -> ! {
    match fatal {
        WriteFatal::Message { errno, msg } => lafe_errc(1, errno, msg),
        WriteFatal::FormatUsage { format, err } => {
            let prog = lafe_getprogname();
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "Can't use format {format}: {err}");
            let _ = stderr.write_all(crate::format_usage(&prog).as_bytes());
            drop(stderr);
            std::process::exit(1);
        }
        WriteFatal::SilentExit => std::process::exit(1),
    }
}

// ---------------------------------------------------------------------------
// Shared ArchiveMatch adapter for ArchiveReadDisk
// ---------------------------------------------------------------------------

struct SharedDiskMatcher(Arc<Mutex<ArchiveMatch>>);

impl DiskMatcher for SharedDiskMatcher {
    fn path_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .path_excluded(entry)
    }

    fn time_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .time_excluded(entry)
    }

    fn owner_excluded(&mut self, entry: &ArchiveEntry) -> ArchiveResult<bool> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .owner_excluded(entry)
    }
}

// ---------------------------------------------------------------------------
// Unified block-reading abstraction for ArchiveReadDisk & ArchiveReader
// ---------------------------------------------------------------------------

trait BlockDataSource {
    fn read_next_block(&mut self) -> ArchiveResult<Option<(&[u8], i64)>>;
    fn source_errno(&self) -> i32;
    fn source_error_string(&self) -> Option<&str>;
}

impl BlockDataSource for ArchiveReadDisk {
    #[inline]
    fn read_next_block(&mut self) -> ArchiveResult<Option<(&[u8], i64)>> {
        self.read_data_block()
    }

    #[inline]
    fn source_errno(&self) -> i32 {
        self.errno()
    }

    #[inline]
    fn source_error_string(&self) -> Option<&str> {
        self.error_string()
    }
}

impl BlockDataSource for ArchiveReader<'_> {
    #[inline]
    fn read_next_block(&mut self) -> ArchiveResult<Option<(&[u8], i64)>> {
        self.read_data_block()
    }

    #[inline]
    fn source_errno(&self) -> i32 {
        self.errno()
    }

    #[inline]
    fn source_error_string(&self) -> Option<&str> {
        self.error_string()
    }
}

// ---------------------------------------------------------------------------
// Public entry points (`tar_mode_c`, `tar_mode_r`, `tar_mode_u`)
// ---------------------------------------------------------------------------

/// Create a new archive (`tar -c`).
pub fn tar_mode_c(bsdtar: &mut Bsdtar) {
    if let Err(fatal) = tar_mode_c_inner(bsdtar) {
        handle_fatal(fatal);
    }
}

/// Append files to an existing uncompressed archive (`tar -r`).
pub fn tar_mode_r(bsdtar: &mut Bsdtar) {
    if let Err(fatal) = tar_mode_r_inner(bsdtar) {
        handle_fatal(fatal);
    }
}

/// Update an existing uncompressed archive with newer files (`tar -u`).
pub fn tar_mode_u(bsdtar: &mut Bsdtar) {
    if let Err(fatal) = tar_mode_u_inner(bsdtar) {
        handle_fatal(fatal);
    }
}

// ---------------------------------------------------------------------------
// Reader / writer option configuration (`set_writer_options` / `set_reader_options`)
// ---------------------------------------------------------------------------

fn set_writer_options(bsdtar: &Bsdtar, writer: &mut ArchiveWriter<'_>) -> Result<(), WriteFatal> {
    if let Ok(writer_options) = env::var(ENV_WRITER_OPTIONS) {
        let mut combined =
            String::with_capacity(IGNORE_WRONG_MODULE_NAME.len() + writer_options.len());
        combined.push_str(IGNORE_WRONG_MODULE_NAME);
        combined.push_str(&writer_options);
        match writer.set_options(Some(&combined)) {
            Ok(_) => writer.clear_error(),
            Err(err) if err.status() >= ArchiveStatus::Warn => writer.clear_error(),
            Err(err) => {
                let msg = writer.error_string().unwrap_or(err.message()).to_owned();
                return Err(WriteFatal::Message { errno: 0, msg });
            }
        }
    }

    if let Some(opts) = bsdtar.option_options.as_deref() {
        match writer.set_options(Some(opts)) {
            Ok(ArchiveStatus::Ok) => {}
            Ok(_) => {
                let msg = writer
                    .error_string()
                    .unwrap_or("Failed to set write options")
                    .to_owned();
                return Err(WriteFatal::Message { errno: 0, msg });
            }
            Err(err) => {
                let msg = writer.error_string().unwrap_or(err.message()).to_owned();
                return Err(WriteFatal::Message { errno: 0, msg });
            }
        }
    }

    Ok(())
}

fn set_reader_options(bsdtar: &Bsdtar, reader: &mut ArchiveReader<'_>) -> Result<(), WriteFatal> {
    if let Ok(reader_options) = env::var(ENV_READER_OPTIONS) {
        let mut combined =
            String::with_capacity(IGNORE_WRONG_MODULE_NAME.len() + reader_options.len());
        combined.push_str(IGNORE_WRONG_MODULE_NAME);
        combined.push_str(&reader_options);
        match reader.set_options(Some(&combined)) {
            Ok(_) => reader.clear_error(),
            Err(err) if err.status() >= ArchiveStatus::Warn => reader.clear_error(),
            Err(err) => {
                let msg = reader.error_string().unwrap_or(err.message()).to_owned();
                return Err(WriteFatal::Message { errno: 0, msg });
            }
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
                return Err(WriteFatal::Message { errno: 0, msg });
            }
            Err(err) => {
                let msg = reader.error_string().unwrap_or(err.message()).to_owned();
                return Err(WriteFatal::Message { errno: 0, msg });
            }
        }
    }

    Ok(())
}

/// Interactive passphrase callback adapter matching `passphrase_callback()` in
/// `tar/util.c`.
fn interactive_passphrase_prompt() -> Option<String> {
    lafe_readpassphrase("Enter passphrase:", util::PPBUFF_SIZE)
        .ok()
        .map(|pw| pw.as_str().to_owned())
}

// ---------------------------------------------------------------------------
// Mode implementations (`tar_mode_c_inner`, `tar_mode_r_inner`, `tar_mode_u_inner`)
// ---------------------------------------------------------------------------

fn tar_mode_c_inner(bsdtar: &mut Bsdtar) -> Result<(), WriteFatal> {
    if bsdtar.remaining_args().is_empty() && bsdtar.names_from_file.is_none() {
        return Err(WriteFatal::Message {
            errno: 0,
            msg: "no files or directories specified".to_owned(),
        });
    }

    let mut writer = ArchiveWriter::new();

    // Support any format that libarchive supports.
    let fmt_res = if let Some(fmt_name) = bsdtar.cset.get_format() {
        let name = fmt_name.to_owned();
        let res = writer.set_format_by_name(&name);
        (name, res)
    } else {
        let res = writer.set_format_pax_restricted();
        bsdtar.cset.set_format("pax restricted");
        ("pax restricted".to_owned(), res)
    };
    match fmt_res.1 {
        Ok(ArchiveStatus::Ok) => {}
        Ok(_) => {
            let err = writer
                .error_string()
                .unwrap_or("Unsupported format")
                .to_owned();
            return Err(WriteFatal::FormatUsage {
                format: fmt_res.0,
                err,
            });
        }
        Err(err) => {
            let msg = writer.error_string().unwrap_or(err.message()).to_owned();
            return Err(WriteFatal::FormatUsage {
                format: fmt_res.0,
                err: msg,
            });
        }
    }

    let _ = writer.set_bytes_per_block(i32::try_from(bsdtar.bytes_per_block).unwrap_or(i32::MAX));
    if let Some(last_block) = bsdtar.bytes_in_last_block {
        let _ = writer.set_bytes_in_last_block(i32::try_from(last_block).unwrap_or(i32::MAX));
    }

    if let Err((filter_name, _err)) = bsdtar.cset.write_add_filters(&mut writer) {
        return Err(WriteFatal::Message {
            errno: 0,
            msg: format!("Unsupported compression option --{filter_name}"),
        });
    }

    set_writer_options(bsdtar, &mut writer)?;

    let pp_res = if let Some(ref pp) = bsdtar.passphrase {
        writer.set_passphrase(pp.as_str())
    } else {
        writer.set_passphrase_callback(interactive_passphrase_prompt)
    };
    match pp_res {
        Ok(ArchiveStatus::Ok) => {}
        Ok(_) => {
            let msg = writer
                .error_string()
                .unwrap_or("Failed to set passphrase")
                .to_owned();
            return Err(WriteFatal::Message { errno: 0, msg });
        }
        Err(err) => {
            let msg = writer.error_string().unwrap_or(err.message()).to_owned();
            return Err(WriteFatal::Message { errno: 0, msg });
        }
    }

    if let Err(err) = writer.open_filename_str(bsdtar.filename.as_deref()) {
        let msg = writer.error_string().unwrap_or(err.message()).to_owned();
        return Err(WriteFatal::Message { errno: 0, msg });
    }

    write_archive(&mut writer, bsdtar)
}

/// Append mode (`-r`): only supports tar or empty formats in uncompressed files
/// on disk.
fn tar_mode_r_inner(bsdtar: &mut Bsdtar) -> Result<(), WriteFatal> {
    test_for_append(bsdtar)?;

    let filename = bsdtar.filename.clone().ok_or_else(|| WriteFatal::Message {
        errno: 0,
        msg: "Cannot append to stdout".to_owned(),
    })?;

    let mut format = FormatCode::TAR_PAX_RESTRICTED;

    let fd = openat(
        CWD,
        &filename,
        OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o666),
    )
    .map_err(|err| WriteFatal::Message {
        errno: err.raw_os_error(),
        msg: format!("Cannot open {filename}"),
    })?;

    let end_offset = {
        let mut reader = ArchiveReader::new();
        let _ = reader.support_filter_all();
        let _ = reader.support_format_empty();
        let _ = reader.support_format_tar();
        let _ = reader.support_format_gnutar();
        set_reader_options(bsdtar, &mut reader)?;

        if let Err(err) = reader.open_fd(fd.as_fd(), 10_240) {
            let errno = if reader.errno() != 0 {
                reader.errno()
            } else {
                err.errno()
            };
            let err_str = reader.error_string().unwrap_or(err.message());
            return Err(WriteFatal::Message {
                errno,
                msg: format!("Can't read archive {filename}: {err_str}"),
            });
        }

        if reader.filter_code(0) != FilterCode::None {
            return Err(WriteFatal::Message {
                errno: 0,
                msg: "Cannot append to compressed archive".to_owned(),
            });
        }

        let mut entry = ArchiveEntry::new();
        let mut saw_entry = false;
        while let Ok(ArchiveStatus::Ok) = reader.next_header_into(&mut entry) {
            format = reader.format();
            saw_entry = true;
        }
        if !saw_entry && reader.format() == FormatCode::EMPTY {
            format = FormatCode::EMPTY;
        }

        reader.header_position().unwrap_or(0)
    };

    // Re-open archive for writing at `end_offset`.
    let mut writer = ArchiveWriter::new();
    if let Some(req_fmt) = bsdtar.cset.get_format() {
        let req_fmt = req_fmt.to_owned();
        if let Err(err) = writer.set_format_by_name(&req_fmt) {
            let msg = writer.error_string().unwrap_or(err.message()).to_owned();
            return Err(WriteFatal::FormatUsage {
                format: req_fmt,
                err: msg,
            });
        }
        if format != FormatCode::EMPTY
            && format != FormatCode::NONE
            && format.base() != writer.format().base()
        {
            return Err(WriteFatal::Message {
                errno: 0,
                msg: format!("Format {req_fmt} is incompatible with the archive {filename}"),
            });
        }
    } else {
        if format == FormatCode::EMPTY || format == FormatCode::NONE {
            format = FormatCode::TAR_PAX_RESTRICTED;
        }
        if let Err(err) = writer.set_format_by_code(format) {
            let msg = writer.error_string().unwrap_or(err.message()).to_owned();
            return Err(WriteFatal::Message { errno: 0, msg });
        }
    }

    let _ = writer.set_bytes_per_block(i32::try_from(bsdtar.bytes_per_block).unwrap_or(i32::MAX));
    if let Some(last_block) = bsdtar.bytes_in_last_block {
        let _ = writer.set_bytes_in_last_block(i32::try_from(last_block).unwrap_or(i32::MAX));
    }

    let end_u64 = u64::try_from(end_offset).map_err(|_| WriteFatal::Message {
        errno: 0,
        msg: "Could not seek to archive end".to_owned(),
    })?;
    seek(fd.as_fd(), SeekFrom::Start(end_u64)).map_err(|err| WriteFatal::Message {
        errno: err.raw_os_error(),
        msg: "Could not seek to archive end".to_owned(),
    })?;

    set_writer_options(bsdtar, &mut writer)?;

    if let Err(err) = writer.open_fd(fd.as_fd()) {
        let msg = writer.error_string().unwrap_or(err.message()).to_owned();
        return Err(WriteFatal::Message { errno: 0, msg });
    }

    write_archive(&mut writer, bsdtar)
}

/// Update mode (`-u`): only append files newer than existing archive entries.
fn tar_mode_u_inner(bsdtar: &mut Bsdtar) -> Result<(), WriteFatal> {
    test_for_append(bsdtar)?;

    let filename = bsdtar.filename.clone().ok_or_else(|| WriteFatal::Message {
        errno: 0,
        msg: "Cannot append to stdout".to_owned(),
    })?;

    let mut format = FormatCode::TAR_PAX_RESTRICTED;

    let fd = openat(
        CWD,
        &filename,
        OFlags::RDWR | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| WriteFatal::Message {
        errno: err.raw_os_error(),
        msg: format!("Cannot open {filename}"),
    })?;

    let end_offset = {
        let mut reader = ArchiveReader::new();
        let _ = reader.support_filter_all();
        let _ = reader.support_format_tar();
        let _ = reader.support_format_gnutar();
        set_reader_options(bsdtar, &mut reader)?;

        if let Err(err) = reader.open_fd(fd.as_fd(), bsdtar.bytes_per_block) {
            let err_str = reader.error_string().unwrap_or(err.message());
            return Err(WriteFatal::Message {
                errno: 0,
                msg: format!("Can't open {filename}: {err_str}"),
            });
        }

        if reader.filter_code(0) != FilterCode::None {
            return Err(WriteFatal::Message {
                errno: 0,
                msg: "Cannot append to compressed archive".to_owned(),
            });
        }

        // Build a list of all existing entries and their recorded mod times.
        let mut entry = ArchiveEntry::new();
        while let Ok(ArchiveStatus::Ok) = reader.next_header_into(&mut entry) {
            if reader.filter_code(0) != FilterCode::None {
                return Err(WriteFatal::Message {
                    errno: 0,
                    msg: "Cannot append to compressed archive".to_owned(),
                });
            }
            if let Err(err) = bsdtar.matching.exclude_entry(
                MatchFlags::MTIME | MatchFlags::OLDER | MatchFlags::EQUAL,
                &entry,
            ) {
                let msg = bsdtar
                    .matching
                    .error_string()
                    .unwrap_or(err.message())
                    .to_owned();
                return Err(WriteFatal::Message { errno: 0, msg });
            }
            format = reader.format();
        }

        reader.header_position().unwrap_or(0)
    };

    // Re-open archive for writing at `end_offset`.
    let mut writer = ArchiveWriter::new();
    if format == FormatCode::EMPTY || format == FormatCode::NONE {
        format = FormatCode::TAR_PAX_RESTRICTED;
    }
    if let Err(err) = writer.set_format_by_code(format) {
        let msg = writer.error_string().unwrap_or(err.message()).to_owned();
        return Err(WriteFatal::Message { errno: 0, msg });
    }
    let _ = writer.set_bytes_per_block(i32::try_from(bsdtar.bytes_per_block).unwrap_or(i32::MAX));
    if let Some(last_block) = bsdtar.bytes_in_last_block {
        let _ = writer.set_bytes_in_last_block(i32::try_from(last_block).unwrap_or(i32::MAX));
    }

    let end_u64 = u64::try_from(end_offset).map_err(|_| WriteFatal::Message {
        errno: 0,
        msg: "Could not seek to archive end".to_owned(),
    })?;
    seek(fd.as_fd(), SeekFrom::Start(end_u64)).map_err(|err| WriteFatal::Message {
        errno: err.raw_os_error(),
        msg: "Could not seek to archive end".to_owned(),
    })?;

    set_writer_options(bsdtar, &mut writer)?;

    if let Err(err) = writer.open_fd(fd.as_fd()) {
        let msg = writer.error_string().unwrap_or(err.message()).to_owned();
        return Err(WriteFatal::Message { errno: 0, msg });
    }

    write_archive(&mut writer, bsdtar)
}

// ---------------------------------------------------------------------------
// Core archive-writing driver (`write_archive`)
// ---------------------------------------------------------------------------

fn write_archive(writer: &mut ArchiveWriter<'_>, bsdtar: &mut Bsdtar) -> Result<(), WriteFatal> {
    // Choose a suitable copy buffer size (at least 64 KiB + 16 KiB alignment cushion).
    let mut buff_size: usize = 64 * 1024;
    while buff_size < bsdtar.bytes_per_block {
        buff_size = buff_size
            .checked_mul(2)
            .ok_or_else(|| WriteFatal::Message {
                errno: 0,
                msg: "cannot allocate memory".to_owned(),
            })?;
    }
    buff_size = buff_size
        .checked_add(16 * 1024)
        .ok_or_else(|| WriteFatal::Message {
            errno: 0,
            msg: "cannot allocate memory".to_owned(),
        })?;
    bsdtar.buff = vec![0u8; buff_size];

    let mut resolver = LinkResolver::new();
    resolver.set_strategy(writer.format());

    let mut disk = ArchiveReadDisk::new();
    match bsdtar.symlink_mode {
        Some('H') => {
            let _ = disk.set_symlink_hybrid();
        }
        Some('L') => {
            let _ = disk.set_symlink_logical();
        }
        _ => {
            let _ = disk.set_symlink_physical();
        }
    }

    let shared_matching = Arc::new(Mutex::new(std::mem::take(&mut bsdtar.matching)));
    let no_subdirs = bsdtar.has_flag(OPTFLAG_NO_SUBDIRS);
    let interactive = bsdtar.has_flag(OPTFLAG_INTERACTIVE);

    let _ = disk.set_matching(
        Some(Box::new(SharedDiskMatcher(Arc::clone(&shared_matching)))),
        Some(Box::new(move |disk_reader, entry| {
            if no_subdirs {
                return;
            }
            if !disk_reader.can_descend() {
                return;
            }
            if interactive {
                let name = entry.pathname_lossy().unwrap_or(Cow::Borrowed(""));
                if !util::yes(&format!("add '{name}'")) {
                    return;
                }
            }
            let _ = disk_reader.descend();
        })),
    );
    let _ = disk.set_metadata_filter_callback(move |disk_reader, entry| {
        if interactive {
            let name = entry.pathname_lossy().unwrap_or(Cow::Borrowed(""));
            if !util::yes(&format!("add '{name}'")) {
                return false;
            }
        }
        if !no_subdirs && disk_reader.can_descend() {
            let _ = disk_reader.descend();
        }
        true
    });
    let _ = disk.set_behavior(bsdtar.readdisk_flags);
    let _ = disk.set_standard_lookup();

    let run_result = write_archive_body(writer, bsdtar, &mut disk, &mut resolver, &shared_matching);

    // Always restore matching state and release temporary buffers/handles.
    let _ = disk.clear_matching();
    let _ = disk.clear_metadata_filter_callback();
    let _ = disk.close();
    drop(disk);
    drop(resolver);

    if let Ok(mutex) = Arc::try_unwrap(shared_matching) {
        bsdtar.matching = mutex.into_inner().unwrap_or_else(|e| e.into_inner());
    }
    bsdtar.buff.clear();
    bsdtar.buff.shrink_to_fit();
    bsdtar.resolver = None;
    bsdtar.diskreader = None;

    if bsdtar.has_flag(OPTFLAG_TOTALS) && run_result.is_ok() {
        let total = writer.filter_bytes(-1).unwrap_or(0);
        let _ = writeln!(io::stderr(), "Total bytes written: {total}");
    }

    run_result
}

fn write_archive_body(
    writer: &mut ArchiveWriter<'_>,
    bsdtar: &mut Bsdtar,
    disk: &mut ArchiveReadDisk,
    resolver: &mut LinkResolver,
    shared_matching: &Arc<Mutex<ArchiveMatch>>,
) -> Result<(), WriteFatal> {
    if bsdtar.names_from_file.is_some() {
        archive_names_from_file(bsdtar, writer, disk, resolver)?;
    }

    let positional: Vec<String> = bsdtar.remaining_args().to_vec();
    let mut idx = 0;
    let mut aborted_early = false;

    while idx < positional.len() {
        let arg = &positional[idx];
        if let Some(rest) = arg.strip_prefix("-C") {
            let dir = if rest.is_empty() {
                idx += 1;
                let Some(next) = positional.get(idx) else {
                    lafe_warnc(0, "Missing argument for -C");
                    bsdtar.return_value = 1;
                    aborted_early = true;
                    break;
                };
                if next.is_empty() {
                    lafe_warnc(0, "Meaningless argument for -C: ''");
                    bsdtar.return_value = 1;
                    aborted_early = true;
                    break;
                }
                next.as_str()
            } else {
                rest
            };
            util::set_chdir(bsdtar, dir);
        } else {
            if !arg.starts_with('/') {
                do_chdir_or_err(bsdtar)?;
            }
            if let Some(raw_archive) = arg.strip_prefix('@') {
                if append_archive_filename(bsdtar, writer, disk, shared_matching, raw_archive)? {
                    break;
                }
            } else {
                write_hierarchy(bsdtar, writer, disk, resolver, arg)?;
            }
        }
        idx += 1;
    }

    if aborted_early {
        return Ok(());
    }

    // Flush any deferred LinkResolver entries (e.g., cpio `newc` hardlinks).
    let _ = disk.clear_matching();
    let _ = disk.clear_metadata_filter_callback();

    while let Some(mut entry) = resolver.flush() {
        let sourcepath = entry.sourcepath_bytes().unwrap_or_default().to_vec();

        if let Err(err) = disk.open_bytes(&sourcepath) {
            let errno = if disk.errno() != 0 {
                disk.errno()
            } else {
                err.errno()
            };
            lafe_warnc(errno, disk.error_string().unwrap_or(err.message()));
            bsdtar.return_value = 1;
            continue;
        }

        // Advance `disk` so `read_data_block()` can stream this entry's contents.
        let mut entry2 = ArchiveEntry::new();
        match disk.next_header_into(&mut entry2) {
            Ok(ArchiveStatus::Ok) => {}
            Ok(_) => {
                lafe_warnc(disk.errno(), disk.error_string().unwrap_or(""));
                let _ = disk.close();
                continue;
            }
            Err(err) => {
                let errno = if disk.errno() != 0 {
                    disk.errno()
                } else {
                    err.errno()
                };
                lafe_warnc(errno, disk.error_string().unwrap_or(err.message()));
                if err.is_fatal() {
                    bsdtar.return_value = 1;
                }
                let _ = disk.close();
                continue;
            }
        }

        write_file(bsdtar, writer, disk, &mut entry)?;
        let _ = disk.close();
    }

    if let Err(err) = writer.close() {
        lafe_warnc(0, writer.error_string().unwrap_or(err.message()));
        bsdtar.return_value = 1;
    }

    Ok(())
}

fn do_chdir_or_err(bsdtar: &mut Bsdtar) -> Result<(), WriteFatal> {
    util::try_do_chdir(bsdtar).map_err(|msg| WriteFatal::Message { errno: 0, msg })
}

// ---------------------------------------------------------------------------
// File-list streaming (`-T` / `--files-from`)
// ---------------------------------------------------------------------------

fn archive_names_from_file(
    bsdtar: &mut Bsdtar,
    writer: &mut ArchiveWriter<'_>,
    disk: &mut ArchiveReadDisk,
    resolver: &mut LinkResolver,
) -> Result<(), WriteFatal> {
    let Some(list_path) = bsdtar.names_from_file.clone() else {
        return Ok(());
    };
    let null_sep = bsdtar.has_flag(OPTFLAG_NULL);
    bsdtar.next_line_is_dir = false;

    let mut reader =
        NamesFromFile::open(&list_path, null_sep).map_err(|err| WriteFatal::Message {
            errno: err.raw_os_error().unwrap_or(0),
            msg: format!("Can't open {list_path}"),
        })?;

    loop {
        match reader.next_item() {
            Ok(Some(CreationItem::Chdir(dir))) => {
                util::set_chdir(bsdtar, &dir);
            }
            Ok(Some(CreationItem::Path(line))) => {
                if !line.starts_with('/') {
                    do_chdir_or_err(bsdtar)?;
                }
                write_hierarchy(bsdtar, writer, disk, resolver, &line)?;
            }
            Ok(Some(CreationItem::Archive(_))) => {}
            Ok(None) => break,
            Err(CreationInputError::EmptyChdirArg) => {
                lafe_warnc(0, "Meaningless argument for -C: ''");
                bsdtar.return_value = 1;
            }
            Err(CreationInputError::UnexpectedEofAfterChdir) => {
                return Err(WriteFatal::Message {
                    errno: 0,
                    msg: "Unexpected end of filename list; directory expected after -C".to_owned(),
                });
            }
            Err(CreationInputError::Io(msg)) => {
                return Err(WriteFatal::Message { errno: 0, msg });
            }
            Err(CreationInputError::MissingChdirArg) => {
                lafe_warnc(0, "Missing argument for -C");
                bsdtar.return_value = 1;
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// `@archive` copy mode (`append_archive_filename`, `append_archive`)
// ---------------------------------------------------------------------------

/// Copy entries from `@raw_filename` into `writer`.
///
/// Returns `Ok(true)` if the caller should stop processing remaining arguments
/// (matching non-zero return in `tar/write.c`), or `Ok(false)` to continue.
fn append_archive_filename(
    bsdtar: &mut Bsdtar,
    writer: &mut ArchiveWriter<'_>,
    disk: &mut ArchiveReadDisk,
    shared_matching: &Arc<Mutex<ArchiveMatch>>,
    raw_filename: &str,
) -> Result<bool, WriteFatal> {
    let filename = if raw_filename == "-" {
        None
    } else {
        Some(Path::new(raw_filename))
    };

    let mut ina = ArchiveReader::new();
    let _ = ina.support_format_all();
    let _ = ina.support_filter_all();
    set_reader_options(bsdtar, &mut ina)?;
    let _ = ina.set_options(Some("mtree:checkfs"));

    let pp_res = if let Some(ref pp) = bsdtar.passphrase {
        ina.add_passphrase(pp.as_str())
    } else {
        ina.set_passphrase_callback(interactive_passphrase_prompt)
    };
    match pp_res {
        Ok(ArchiveStatus::Ok) => {}
        Ok(_) => {
            let msg = ina
                .error_string()
                .unwrap_or("Failed to set passphrase")
                .to_owned();
            return Err(WriteFatal::Message { errno: 0, msg });
        }
        Err(err) => {
            let msg = ina.error_string().unwrap_or(err.message()).to_owned();
            return Err(WriteFatal::Message { errno: 0, msg });
        }
    }

    if let Err(err) = ina.open_filename(filename, bsdtar.bytes_per_block) {
        lafe_warnc(0, ina.error_string().unwrap_or(err.message()));
        bsdtar.return_value = 1;
        return Ok(false);
    }

    let read_err = append_archive(bsdtar, writer, disk, &mut ina, shared_matching)?;
    if let Some(err_msg) = read_err {
        lafe_warnc(
            0,
            format_args!("Error reading archive {raw_filename}: {err_msg}"),
        );
        bsdtar.return_value = 1;
        return Ok(true);
    }

    Ok(false)
}

fn append_archive(
    bsdtar: &mut Bsdtar,
    writer: &mut ArchiveWriter<'_>,
    disk: &mut ArchiveReadDisk,
    ina: &mut ArchiveReader<'_>,
    shared_matching: &Arc<Mutex<ArchiveMatch>>,
) -> Result<Option<String>, WriteFatal> {
    let mut in_entry = ArchiveEntry::new();

    loop {
        match ina.next_header_into(&mut in_entry) {
            Ok(ArchiveStatus::Ok) => {}
            Ok(ArchiveStatus::Eof) => return Ok(None),
            Ok(_) => {
                let msg = ina
                    .error_string()
                    .unwrap_or("Error reading archive header")
                    .to_owned();
                return Ok(Some(msg));
            }
            Err(err) => {
                let msg = ina.error_string().unwrap_or(err.message()).to_owned();
                return Ok(Some(msg));
            }
        }

        let excluded = {
            let mut matcher = shared_matching.lock().unwrap_or_else(|e| e.into_inner());
            match matcher.excluded(&in_entry) {
                Ok(ex) => ex,
                Err(err) => {
                    let msg = matcher.error_string().unwrap_or(err.message()).to_owned();
                    if bsdtar.verbose == 0 {
                        return Err(WriteFatal::Message { errno: 0, msg });
                    }
                    let _ = write!(io::stderr(), ": {msg}");
                    return Err(WriteFatal::SilentExit);
                }
            }
        };
        if excluded {
            continue;
        }

        if util::edit_pathname(bsdtar, &mut in_entry) != 0 {
            continue;
        }

        if bsdtar.has_flag(OPTFLAG_INTERACTIVE) {
            let name = in_entry.pathname_lossy().unwrap_or(Cow::Borrowed(""));
            if !util::yes(&format!("copy '{name}'")) {
                continue;
            }
        }

        edit_owner(bsdtar, disk, &mut in_entry);
        util::edit_mtime(bsdtar, &mut in_entry);

        if bsdtar.verbose > 1 {
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(b"a ");
            let _ = util::list_item_verbose(bsdtar, &mut stderr, &mut in_entry);
        } else if bsdtar.verbose > 0 {
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(b"a ");
            if let Some(p) = in_entry.pathname_bytes() {
                let _ = util::safe_fputs(p, &mut stderr);
            }
        }

        if need_report() {
            report_write(bsdtar, writer, &in_entry, 0);
        }

        let write_status = match writer.write_header(&in_entry) {
            Ok(st) => st,
            Err(err) => err.status(),
        };
        if write_status != ArchiveStatus::Ok {
            let err_msg = writer.error_string().unwrap_or("");
            if bsdtar.verbose == 0 {
                let pname = in_entry.pathname_lossy().unwrap_or(Cow::Borrowed(""));
                lafe_warnc(0, format_args!("{pname}: {err_msg}"));
            } else {
                let _ = write!(io::stderr(), ": {err_msg}");
            }
        }
        if write_status == ArchiveStatus::Fatal {
            return Err(WriteFatal::SilentExit);
        }

        if write_status >= ArchiveStatus::Warn {
            let no_body_in_target = in_entry.size() <= 0
                || (in_entry.filetype() != 0 && in_entry.filetype() != AE_IFREG)
                || (in_entry.hardlink_bytes().is_some()
                    && writer.format().base() != FormatCode::MTREE);

            if no_body_in_target {
                let _ = ina.read_data_skip();
            } else if copy_file_data_block(bsdtar, writer, ina, &in_entry).is_err() {
                return Err(WriteFatal::SilentExit);
            }
        }

        if bsdtar.verbose > 0 {
            let _ = writeln!(io::stderr());
        }
    }
}

// ---------------------------------------------------------------------------
// Owner override (`edit_owner`)
// ---------------------------------------------------------------------------

/// Apply `--uid`, `--gid`, `--uname`, and `--gname` options.
fn edit_owner(bsdtar: &Bsdtar, disk: &mut ArchiveReadDisk, entry: &mut ArchiveEntry) {
    if let Some(uid) = bsdtar.uid {
        entry.set_uid(uid);
        if bsdtar.uname.is_none() {
            let looked_up = disk.uname(uid).map(Cow::into_owned);
            match looked_up {
                Some(name) => entry.set_uname(&name),
                None => entry.unset_uname(),
            }
        }
    }
    if let Some(gid) = bsdtar.gid {
        entry.set_gid(gid);
        if bsdtar.gname.is_none() {
            let looked_up = disk.gname(gid).map(Cow::into_owned);
            match looked_up {
                Some(name) => entry.set_gname(&name),
                None => entry.unset_gname(),
            }
        }
    }
    if let Some(ref uname) = bsdtar.uname {
        entry.set_uname(uname);
    }
    if let Some(ref gname) = bsdtar.gname {
        entry.set_gname(gname);
    }
}

// ---------------------------------------------------------------------------
// Disk hierarchy traversal & entry writing (`write_hierarchy`, `write_file`, `write_entry`)
// ---------------------------------------------------------------------------

/// Add the file or directory hierarchy rooted at `path` to `writer`.
fn write_hierarchy(
    bsdtar: &mut Bsdtar,
    writer: &mut ArchiveWriter<'_>,
    disk: &mut ArchiveReadDisk,
    resolver: &mut LinkResolver,
    path: &str,
) -> Result<(), WriteFatal> {
    if let Err(err) = disk.open(path) {
        let errno = if disk.errno() != 0 {
            disk.errno()
        } else {
            err.errno()
        };
        lafe_warnc(errno, disk.error_string().unwrap_or(err.message()));
        bsdtar.return_value = 1;
        return Ok(());
    }

    loop {
        let mut entry = ArchiveEntry::new();
        match disk.next_header_into(&mut entry) {
            Ok(ArchiveStatus::Eof) => break,
            Ok(ArchiveStatus::Ok) => {}
            Ok(status) => {
                lafe_warnc(disk.errno(), disk.error_string().unwrap_or(""));
                if status == ArchiveStatus::Fatal || status == ArchiveStatus::Failed {
                    bsdtar.return_value = 1;
                    let _ = disk.close();
                    return Ok(());
                } else if status < ArchiveStatus::Warn {
                    continue;
                }
            }
            Err(err) => {
                let errno = if disk.errno() != 0 {
                    disk.errno()
                } else {
                    err.errno()
                };
                lafe_warnc(errno, disk.error_string().unwrap_or(err.message()));
                if err.is_fatal() || err.status() == ArchiveStatus::Failed {
                    bsdtar.return_value = 1;
                    let _ = disk.close();
                    return Ok(());
                } else if err.status() < ArchiveStatus::Warn {
                    continue;
                }
            }
        }

        edit_owner(bsdtar, disk, &mut entry);

        if let Some(ref mode_spec) = bsdtar.file_mode {
            let m = entry.mode();
            let new_mode = lafe_getmode(mode_spec, m);
            entry.set_mode(new_mode);
        }

        // Rewrite the pathname to be archived. If rewrite fails or returns
        // empty, skip the entry.
        if util::edit_pathname(bsdtar, &mut entry) != 0 {
            continue;
        }

        // Rewrite the mtime if `--mtime` was given.
        util::edit_mtime(bsdtar, &mut entry);

        // Display entry as we process it.
        if bsdtar.verbose > 1 {
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(b"a ");
            let _ = util::list_item_verbose(bsdtar, &mut stderr, &mut entry);
        } else if bsdtar.verbose > 0 {
            // This format is required by SUSv2.
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(b"a ");
            if let Some(p) = entry.pathname_bytes() {
                let _ = util::safe_fputs(p, &mut stderr);
            }
        }

        // Non-regular files get archived with zero size.
        if entry.filetype() != AE_IFREG {
            entry.set_size(0);
        }

        let (first, second) = resolver.linkify(Some(entry));
        if let Some(mut e1) = first {
            write_file(bsdtar, writer, disk, &mut e1)?;
        }
        if let Some(mut e2) = second {
            write_file(bsdtar, writer, disk, &mut e2)?;
        }

        if bsdtar.verbose > 0 {
            let _ = writeln!(io::stderr());
        }
    }

    let _ = disk.close();
    Ok(())
}

/// Write a single filesystem object to the archive.
fn write_file(
    bsdtar: &mut Bsdtar,
    writer: &mut ArchiveWriter<'_>,
    disk: &mut ArchiveReadDisk,
    entry: &mut ArchiveEntry,
) -> Result<(), WriteFatal> {
    write_entry(bsdtar, writer, disk, entry)
}

/// Write a single entry header and stream its payload blocks into `writer`.
fn write_entry(
    bsdtar: &mut Bsdtar,
    writer: &mut ArchiveWriter<'_>,
    disk: &mut ArchiveReadDisk,
    entry: &mut ArchiveEntry,
) -> Result<(), WriteFatal> {
    let write_status = match writer.write_header(entry) {
        Ok(st) => st,
        Err(err) => err.status(),
    };

    if write_status != ArchiveStatus::Ok {
        let err_msg = writer.error_string().unwrap_or("");
        if bsdtar.verbose > 1 {
            {
                let mut stderr = io::stderr().lock();
                let _ = stderr.write_all(b"a ");
                let _ = util::list_item_verbose(bsdtar, &mut stderr, entry);
            }
            lafe_warnc(0, format_args!(": {err_msg}"));
        } else {
            let pname = entry.pathname_lossy().unwrap_or(Cow::Borrowed(""));
            lafe_warnc(0, format_args!("{pname}: {err_msg}"));
        }
    }

    if write_status == ArchiveStatus::Fatal {
        return Err(WriteFatal::SilentExit);
    }

    if write_status >= ArchiveStatus::Warn
        && entry.size() > 0
        && copy_file_data_block(bsdtar, writer, disk, entry).is_err()
    {
        return Err(WriteFatal::SilentExit);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Streaming data-block copier (`copy_file_data_block`)
// ---------------------------------------------------------------------------

/// Copy data blocks from `source` (`ArchiveReadDisk` or `ArchiveReader`) into
/// `writer`, zero-filling sparse holes sequentially so sparse-aware writers
/// (e.g. PAX GNU sparse 1.0) elide holes while non-sparse writers receive exact
/// logical bytes in O(1) memory.
fn copy_file_data_block<S: BlockDataSource>(
    bsdtar: &mut Bsdtar,
    writer: &mut ArchiveWriter<'_>,
    source: &mut S,
    entry: &ArchiveEntry,
) -> Result<(), ()> {
    let mut progress: i64 = 0;
    let mut zeroed = false;

    loop {
        match source.read_next_block() {
            Ok(Some((buff, offset))) => {
                if need_report() {
                    report_write(bsdtar, writer, entry, progress);
                }

                if offset > progress {
                    let mut sparse = offset.saturating_sub(progress);
                    if !zeroed {
                        if bsdtar.buff.is_empty() {
                            bsdtar.buff.resize(64 * 1024, 0);
                        } else {
                            bsdtar.buff.fill(0);
                        }
                        zeroed = true;
                    }
                    let buff_len = bsdtar.buff.len();
                    while sparse > 0 {
                        let ns = usize::try_from(sparse).unwrap_or(buff_len).min(buff_len);
                        let bytes_written = match writer.write_data(&bsdtar.buff[..ns]) {
                            Ok(n) => n,
                            Err(err) => {
                                lafe_warnc(0, writer.error_string().unwrap_or(err.message()));
                                return Err(());
                            }
                        };
                        if bytes_written < ns {
                            let pname = entry.pathname_lossy().unwrap_or(Cow::Borrowed(""));
                            lafe_warnc(
                                0,
                                format_args!(
                                    "{pname}: Truncated write; file may have grown while being archived"
                                ),
                            );
                            return Ok(());
                        }
                        let bw_i64 = i64::try_from(bytes_written).unwrap_or(i64::MAX);
                        progress = progress.saturating_add(bw_i64);
                        sparse = sparse.saturating_sub(bw_i64);
                    }
                }

                if !buff.is_empty() {
                    let bytes_written = match writer.write_data(buff) {
                        Ok(n) => n,
                        Err(err) => {
                            lafe_warnc(0, writer.error_string().unwrap_or(err.message()));
                            return Err(());
                        }
                    };
                    if bytes_written < buff.len() {
                        let pname = entry.pathname_lossy().unwrap_or(Cow::Borrowed(""));
                        lafe_warnc(
                            0,
                            format_args!(
                                "{pname}: Truncated write; file may have grown while being archived"
                            ),
                        );
                        return Ok(());
                    }
                    let bw_i64 = i64::try_from(bytes_written).unwrap_or(i64::MAX);
                    progress = progress.saturating_add(bw_i64);
                }
            }
            Ok(None) => return Ok(()),
            Err(err) => {
                let errno = if source.source_errno() != 0 {
                    source.source_errno()
                } else {
                    err.errno()
                };
                let msg = source.source_error_string().unwrap_or(err.message());
                if err.status() < ArchiveStatus::Warn {
                    lafe_warnc(errno, msg);
                    return Err(());
                }
                if err.status() == ArchiveStatus::Warn {
                    let pname = entry.pathname_lossy().unwrap_or(Cow::Borrowed(""));
                    lafe_warnc(errno, format_args!("{pname}: {msg}"));
                    bsdtar.return_value = 1;
                }
                return Ok(());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Progress reporting & append validation (`report_write`, `test_for_append`)
// ---------------------------------------------------------------------------

fn report_write(bsdtar: &Bsdtar, writer: &ArchiveWriter<'_>, entry: &ArchiveEntry, progress: i64) {
    let mut stderr = io::stderr().lock();
    if bsdtar.verbose > 0 {
        let _ = writeln!(stderr);
    }
    let comp = writer.filter_bytes(-1).unwrap_or(0);
    let uncomp = writer.filter_bytes(0).unwrap_or(0);
    let compression = if comp >= uncomp || uncomp == 0 {
        0i32
    } else {
        let saved = u128::from(uncomp - comp);
        ((saved * 100) / u128::from(uncomp)) as i32
    };
    let _ = write!(
        stderr,
        "In: {} files, {uncomp} bytes; Out: {comp} bytes, compression {compression}%\nCurrent: ",
        writer.file_count()
    );
    if let Some(p) = entry.pathname_bytes() {
        let _ = util::safe_fputs(p, &mut stderr);
    }
    let _ = writeln!(stderr, " ({progress}/{} bytes)", entry.size());
}

fn test_for_append(bsdtar: &Bsdtar) -> Result<(), WriteFatal> {
    if bsdtar.remaining_args().is_empty() && bsdtar.names_from_file.is_none() {
        return Err(WriteFatal::Message {
            errno: 0,
            msg: "no files or directories specified".to_owned(),
        });
    }
    let Some(filename) = bsdtar.filename.as_deref() else {
        return Err(WriteFatal::Message {
            errno: 0,
            msg: "Cannot append to stdout".to_owned(),
        });
    };

    let Ok(meta) = fs::metadata(filename) else {
        return Ok(());
    };

    #[cfg(unix)]
    let is_appendable = meta.is_file() || meta.file_type().is_block_device();
    #[cfg(not(unix))]
    let is_appendable = meta.is_file();

    if !is_appendable {
        return Err(WriteFatal::Message {
            errno: 0,
            msg: format!("Cannot append to {filename}: not a regular file"),
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{Seek, SeekFrom as IoSeekFrom};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rustix::fs::{utimensat, AtFlags, Timespec, Timestamps};

    use libarchive_pure::compat::{LocalTimeZone, AE_IFDIR, AE_IFLNK};

    use crate::cmdline::{parse_args, CmdlineOutcome};

    use super::*;

    fn set_file_mtime_secs(path: &Path, secs: i64) {
        let ts = Timespec {
            tv_sec: secs,
            tv_nsec: 0,
        };
        let times = Timestamps {
            last_access: ts,
            last_modification: ts,
        };
        utimensat(CWD, path, &times, AtFlags::empty()).expect("utimensat");
    }

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
    static CWD_LOCK: Mutex<()> = Mutex::new(());

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = env::temp_dir().join(format!("bsdtar_write_test_{prefix}_{pid}_{id}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn join(&self, rel: &str) -> PathBuf {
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
            let prev = env::current_dir().expect("get current dir");
            env::set_current_dir(dir).expect("set current dir");
            Self { prev }
        }
    }

    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = env::set_current_dir(&self.prev);
        }
    }

    fn run_parse(args: &[&str]) -> Bsdtar {
        let mut bsdtar = Bsdtar::with_env(1000, 1_700_000_000, LocalTimeZone::utc(), false);
        let owned: Vec<String> = args.iter().map(|&s| s.to_owned()).collect();
        let outcome = parse_args(&mut bsdtar, owned).expect("parse_args");
        assert!(matches!(outcome, CmdlineOutcome::Run(_)));
        bsdtar
    }

    #[derive(Debug)]
    struct ReadBackEntry {
        pathname: String,
        filetype: u32,
        mode: u32,
        size: i64,
        uid: i64,
        gid: i64,
        uname: Option<String>,
        gname: Option<String>,
        mtime: i64,
        symlink: Option<String>,
        hardlink: Option<String>,
        sparse_count: usize,
        data: Vec<u8>,
    }

    fn read_archive(
        path: &Path,
        passphrase: Option<&str>,
    ) -> (FormatCode, Vec<FilterCode>, Vec<ReadBackEntry>) {
        let mut reader = ArchiveReader::new();
        reader.support_filter_all().unwrap();
        reader.support_format_all().unwrap();
        if let Some(pp) = passphrase {
            reader.add_passphrase(pp).unwrap();
        }
        reader.open_filename(Some(path), 10_240).unwrap();

        let mut entries = Vec::new();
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
            entries.push(ReadBackEntry {
                pathname: entry
                    .pathname_lossy()
                    .map(Cow::into_owned)
                    .unwrap_or_default(),
                filetype: entry.filetype(),
                mode: entry.mode(),
                size: entry.size(),
                uid: entry.uid(),
                gid: entry.gid(),
                uname: entry.uname().map(str::to_owned),
                gname: entry.gname().map(str::to_owned),
                mtime: entry.mtime(),
                symlink: entry.symlink().map(str::to_owned),
                hardlink: entry.hardlink().map(str::to_owned),
                sparse_count: entry.sparse_count(),
                data,
            });
        }
        let fmt = reader.format();
        let filters = reader.active_filter_codes();
        reader.close().unwrap();
        (fmt, filters, entries)
    }

    #[test]
    fn create_mode_archives_hierarchy_symlinks_and_auto_compress() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("create_basic");
        let src = tmp.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("hello.txt"), b"hello world\n").unwrap();
        fs::write(src.join("sub/nested.bin"), b"\x00\x01\x02\x03").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("hello.txt", src.join("link.txt")).unwrap();

        let archive = tmp.join("out.tar.gz");
        let archive_str = archive.to_str().unwrap();
        let src_str = src.to_str().unwrap();

        let mut bsdtar = run_parse(&[
            "bsdtar",
            "-caf",
            archive_str,
            "-C",
            src_str,
            "hello.txt",
            "sub",
            "link.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar).unwrap();
        }
        assert_eq!(bsdtar.return_value, 0);

        let (fmt, filters, entries) = read_archive(&archive, None);
        assert_eq!(fmt.base(), FormatCode::TAR);
        assert_eq!(filters, vec![FilterCode::Gzip]);

        let hello = entries.iter().find(|e| e.pathname == "hello.txt").unwrap();
        assert_eq!(hello.filetype, AE_IFREG);
        assert_eq!(hello.data, b"hello world\n");

        let sub = entries
            .iter()
            .find(|e| e.pathname == "sub/" || e.pathname == "sub")
            .unwrap();
        assert_eq!(sub.filetype, AE_IFDIR);
        assert_eq!(sub.size, 0);

        let nested = entries
            .iter()
            .find(|e| e.pathname == "sub/nested.bin")
            .unwrap();
        assert_eq!(nested.data, b"\x00\x01\x02\x03");

        #[cfg(unix)]
        {
            let link = entries.iter().find(|e| e.pathname == "link.txt").unwrap();
            assert_eq!(link.filetype, AE_IFLNK);
            assert_eq!(link.symlink.as_deref(), Some("hello.txt"));
            assert_eq!(link.size, 0);
        }
    }

    #[test]
    fn create_mode_applies_mode_owner_and_mtime_overrides() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("overrides");
        let f1 = tmp.join("a.txt");
        let f2 = tmp.join("b.txt");
        fs::write(&f1, b"alpha").unwrap();
        fs::write(&f2, b"beta").unwrap();

        // Set explicit mtimes so we can test --clamp-mtime:
        // f1 is older (1_600_000_000), f2 is newer (1_800_000_000).
        set_file_mtime_secs(&f1, 1_600_000_000);
        set_file_mtime_secs(&f2, 1_800_000_000);

        let archive = tmp.join("overrides.tar");
        let mut bsdtar = run_parse(&[
            "bsdtar",
            "-cf",
            archive.to_str().unwrap(),
            "--mode",
            "0640",
            "--uid",
            "1234",
            "--gid",
            "5678",
            "--uname",
            "builder",
            "--gname",
            "wheel",
            "--mtime",
            "@1700000000",
            "--clamp-mtime",
            "-C",
            tmp.path().to_str().unwrap(),
            "a.txt",
            "b.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar).unwrap();
        }
        assert_eq!(bsdtar.return_value, 0);

        let (_, _, entries) = read_archive(&archive, None);
        assert_eq!(entries.len(), 2);
        for e in &entries {
            assert_eq!(e.mode & 0o7777, 0o640);
            assert_eq!(e.filetype, AE_IFREG);
            assert_eq!(e.uid, 1234);
            assert_eq!(e.gid, 5678);
            assert_eq!(e.uname.as_deref(), Some("builder"));
            assert_eq!(e.gname.as_deref(), Some("wheel"));
        }
        // a.txt was older than clamp mtime -> preserved; b.txt was newer -> clamped.
        assert_eq!(entries[0].mtime, 1_600_000_000);
        assert_eq!(entries[1].mtime, 1_700_000_000);

        // Also test --numeric-owner clears uname/gname.
        let num_archive = tmp.join("numeric.tar");
        let mut bsdtar2 = run_parse(&[
            "bsdtar",
            "-cf",
            num_archive.to_str().unwrap(),
            "--numeric-owner",
            "--mode",
            "u+rwx,go=r",
            "-C",
            tmp.path().to_str().unwrap(),
            "a.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar2).unwrap();
        }
        let (_, _, entries2) = read_archive(&num_archive, None);
        assert_eq!(entries2.len(), 1);
        assert_eq!(entries2[0].mode & 0o7777, 0o744);
        assert!(entries2[0].uname.as_deref().unwrap_or("").is_empty());
        assert!(entries2[0].gname.as_deref().unwrap_or("").is_empty());
    }

    #[test]
    fn create_mode_hardlinks_tar_and_newc_deferred_flush() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("hardlinks");
        let orig = tmp.join("orig.txt");
        let link = tmp.join("link.txt");
        fs::write(&orig, b"shared hardlink payload").unwrap();
        fs::hard_link(&orig, &link).unwrap();

        // 1. PAX/tar strategy: first link carries data, second is zero-size hardlink.
        let tar_arch = tmp.join("links.tar");
        let mut bsdtar = run_parse(&[
            "bsdtar",
            "-cf",
            tar_arch.to_str().unwrap(),
            "-C",
            tmp.path().to_str().unwrap(),
            "orig.txt",
            "link.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar).unwrap();
        }
        let (_, _, entries) = read_archive(&tar_arch, None);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].pathname, "orig.txt");
        assert_eq!(entries[0].data, b"shared hardlink payload");
        assert!(entries[0].hardlink.is_none());
        assert_eq!(entries[1].pathname, "link.txt");
        assert_eq!(entries[1].hardlink.as_deref(), Some("orig.txt"));
        assert_eq!(entries[1].size, 0);

        // 2. CPIO newc strategy with both links: first link is zero-size, second carries payload.
        let cpio_both = tmp.join("links_both.cpio");
        let mut bsdtar_cpio = run_parse(&[
            "bsdtar",
            "-cf",
            cpio_both.to_str().unwrap(),
            "--format",
            "newc",
            "-C",
            tmp.path().to_str().unwrap(),
            "orig.txt",
            "link.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar_cpio).unwrap();
        }
        let (fmt, _, cpio_entries) = read_archive(&cpio_both, None);
        assert_eq!(fmt.base(), FormatCode::CPIO);
        assert_eq!(cpio_entries.len(), 2);
        assert_eq!(cpio_entries[0].pathname, "orig.txt");
        assert_eq!(cpio_entries[0].size, 0);
        assert_eq!(cpio_entries[1].pathname, "link.txt");
        assert_eq!(cpio_entries[1].data, b"shared hardlink payload");

        // 3. CPIO newc strategy with only ONE of the two links: deferred in LinkResolver
        //    and flushed at EOF by re-opening sourcepath via ArchiveReadDisk.
        let cpio_one = tmp.join("links_one.cpio");
        let mut bsdtar_one = run_parse(&[
            "bsdtar",
            "-cf",
            cpio_one.to_str().unwrap(),
            "--format",
            "newc",
            "-C",
            tmp.path().to_str().unwrap(),
            "orig.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar_one).unwrap();
        }
        assert_eq!(bsdtar_one.return_value, 0);
        let (_, _, one_entries) = read_archive(&cpio_one, None);
        assert_eq!(one_entries.len(), 1);
        assert_eq!(one_entries[0].pathname, "orig.txt");
        assert_eq!(one_entries[0].data, b"shared hardlink payload");
    }

    #[test]
    fn create_mode_preserves_sparse_files_and_roundtrips_data() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("sparse");
        let sparse_path = tmp.join("sparse.bin");

        // Build a 1 MiB file with a large hole between two 4 KiB blocks.
        let hole_size = 512 * 1024u64;
        let head = vec![b'A'; 4096];
        let tail = vec![b'Z'; 4096];
        {
            let mut f = File::create(&sparse_path).unwrap();
            f.write_all(&head).unwrap();
            f.seek(IoSeekFrom::Start(4096 + hole_size)).unwrap();
            f.write_all(&tail).unwrap();
            f.set_len(4096 + hole_size + 4096).unwrap();
        }

        let pax_arch = tmp.join("sparse.tar");
        let mut bsdtar = run_parse(&[
            "bsdtar",
            "-cf",
            pax_arch.to_str().unwrap(),
            "--format",
            "pax",
            "-C",
            tmp.path().to_str().unwrap(),
            "sparse.bin",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar).unwrap();
        }
        assert_eq!(bsdtar.return_value, 0);

        let (_, _, entries) = read_archive(&pax_arch, None);
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        let expected_len = (4096 + hole_size + 4096) as usize;
        assert_eq!(e.data.len(), expected_len);
        assert_eq!(&e.data[..4096], head.as_slice());
        assert!(e.data[4096..4096 + hole_size as usize]
            .iter()
            .all(|&b| b == 0));
        assert_eq!(&e.data[4096 + hole_size as usize..], tail.as_slice());

        // On filesystems supporting SEEK_HOLE, verify --no-read-sparse disables sparse encoding.
        let no_sparse_arch = tmp.join("no_sparse.tar");
        let mut bsdtar_ns = run_parse(&[
            "bsdtar",
            "-cf",
            no_sparse_arch.to_str().unwrap(),
            "--format",
            "pax",
            "--no-read-sparse",
            "-C",
            tmp.path().to_str().unwrap(),
            "sparse.bin",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar_ns).unwrap();
        }
        let (_, _, ns_entries) = read_archive(&no_sparse_arch, None);
        assert_eq!(ns_entries.len(), 1);
        assert_eq!(ns_entries[0].sparse_count, 0);
        assert_eq!(ns_entries[0].data.len(), expected_len);
    }

    #[test]
    fn create_mode_names_from_file_inline_chdir_and_null_mode() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("files_from");
        let d1 = tmp.join("d1");
        let d2 = tmp.join("d2");
        fs::create_dir_all(&d1).unwrap();
        fs::create_dir_all(&d2).unwrap();
        fs::write(d1.join("one.txt"), b"111").unwrap();
        fs::write(d2.join("two.txt"), b"222").unwrap();
        fs::write(d2.join("three.txt"), b"333").unwrap();

        let list = tmp.join("list.txt");
        fs::write(
            &list,
            format!(
                "-C\n{}\none.txt\n-C\n{}\ntwo.txt\n",
                d1.display(),
                d2.display()
            ),
        )
        .unwrap();

        let archive = tmp.join("from_list.tar");
        let mut bsdtar = run_parse(&[
            "bsdtar",
            "-cf",
            archive.to_str().unwrap(),
            "-T",
            list.to_str().unwrap(),
            "-C",
            d2.to_str().unwrap(),
            "three.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar).unwrap();
        }
        assert_eq!(bsdtar.return_value, 0);

        let (_, _, entries) = read_archive(&archive, None);
        let names: Vec<&str> = entries.iter().map(|e| e.pathname.as_str()).collect();
        assert_eq!(names, vec!["one.txt", "two.txt", "three.txt"]);
        assert_eq!(entries[0].data, b"111");
        assert_eq!(entries[1].data, b"222");
        assert_eq!(entries[2].data, b"333");

        // Null-delimited list treats "-C" as a literal filename.
        fs::write(d1.join("-C"), b"dash-c-file").unwrap();
        let null_list = tmp.join("null_list.bin");
        fs::write(&null_list, b"-C\0one.txt\0").unwrap();
        let null_arch = tmp.join("null.tar");
        let mut bsdtar_null = run_parse(&[
            "bsdtar",
            "-cf",
            null_arch.to_str().unwrap(),
            "-C",
            d1.to_str().unwrap(),
            "--null",
            "-T",
            null_list.to_str().unwrap(),
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar_null).unwrap();
        }
        assert_eq!(bsdtar_null.return_value, 0);
        let (_, _, null_entries) = read_archive(&null_arch, None);
        let null_names: Vec<&str> = null_entries.iter().map(|e| e.pathname.as_str()).collect();
        assert_eq!(null_names, vec!["-C", "one.txt"]);
        assert_eq!(null_entries[0].data, b"dash-c-file");
    }

    #[test]
    fn append_mode_r_extends_existing_and_empty_and_rejects_invalid() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("append_r");
        fs::write(tmp.join("first.txt"), b"first").unwrap();
        fs::write(tmp.join("second.txt"), b"second").unwrap();

        let archive = tmp.join("arch.tar");
        let mut create = run_parse(&[
            "bsdtar",
            "-cf",
            archive.to_str().unwrap(),
            "--format",
            "ustar",
            "-C",
            tmp.path().to_str().unwrap(),
            "first.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut create).unwrap();
        }

        // Append second.txt using -r.
        let mut append = run_parse(&[
            "bsdtar",
            "-rf",
            archive.to_str().unwrap(),
            "-C",
            tmp.path().to_str().unwrap(),
            "second.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_r_inner(&mut append).unwrap();
        }
        assert_eq!(append.return_value, 0);

        let (fmt, _, entries) = read_archive(&archive, None);
        assert_eq!(fmt, FormatCode::TAR_USTAR);
        let names: Vec<&str> = entries.iter().map(|e| e.pathname.as_str()).collect();
        assert_eq!(names, vec!["first.txt", "second.txt"]);
        assert_eq!(entries[0].data, b"first");
        assert_eq!(entries[1].data, b"second");

        // Reject incompatible format when appending to existing tar archive.
        let mut bad_fmt = run_parse(&[
            "bsdtar",
            "-rf",
            archive.to_str().unwrap(),
            "--format",
            "cpio",
            "-C",
            tmp.path().to_str().unwrap(),
            "second.txt",
        ]);
        let err = {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_r_inner(&mut bad_fmt).unwrap_err()
        };
        assert!(matches!(err, WriteFatal::Message { ref msg, .. } if msg.contains("incompatible")));

        // Appending to a newly created / empty file succeeds.
        let empty_arch = tmp.join("new_by_r.tar");
        let mut append_new = run_parse(&[
            "bsdtar",
            "-rf",
            empty_arch.to_str().unwrap(),
            "-C",
            tmp.path().to_str().unwrap(),
            "first.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_r_inner(&mut append_new).unwrap();
        }
        let (_, _, new_entries) = read_archive(&empty_arch, None);
        assert_eq!(new_entries.len(), 1);
        assert_eq!(new_entries[0].pathname, "first.txt");

        // Reject appending to compressed archive.
        let gz_arch = tmp.join("comp.tar.gz");
        let mut create_gz = run_parse(&[
            "bsdtar",
            "-czf",
            gz_arch.to_str().unwrap(),
            "-C",
            tmp.path().to_str().unwrap(),
            "first.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut create_gz).unwrap();
        }
        let mut append_gz = run_parse(&[
            "bsdtar",
            "-rf",
            gz_arch.to_str().unwrap(),
            "-C",
            tmp.path().to_str().unwrap(),
            "second.txt",
        ]);
        let gz_err = {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_r_inner(&mut append_gz).unwrap_err()
        };
        assert!(
            matches!(gz_err, WriteFatal::Message { ref msg, .. } if msg == "Cannot append to compressed archive")
        );

        // Reject appending to stdout or directory.
        let mut stdout_r = run_parse(&["bsdtar", "-rf", "-", "first.txt"]);
        assert!(matches!(
            tar_mode_r_inner(&mut stdout_r).unwrap_err(),
            WriteFatal::Message { ref msg, .. } if msg == "Cannot append to stdout"
        ));

        let mut dir_r = run_parse(&["bsdtar", "-rf", tmp.path().to_str().unwrap(), "first.txt"]);
        assert!(matches!(
            tar_mode_r_inner(&mut dir_r).unwrap_err(),
            WriteFatal::Message { ref msg, .. } if msg.contains("not a regular file")
        ));
    }

    #[test]
    fn update_mode_u_appends_only_newer_and_unseen_files() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("update_u");
        let work = tmp.join("work");
        fs::create_dir_all(work.join("dir")).unwrap();
        let f_old = work.join("old.txt");
        let f_mod = work.join("dir/mod.txt");
        let f_new = work.join("new.txt");

        fs::write(&f_old, b"v1-old").unwrap();
        fs::write(&f_mod, b"v1-mod").unwrap();
        set_file_mtime_secs(&f_old, 1_700_000_000);
        set_file_mtime_secs(&f_mod, 1_700_000_000);
        set_file_mtime_secs(&work.join("dir"), 1_700_000_000);

        let archive = tmp.join("upd.tar");
        let mut create = run_parse(&[
            "bsdtar",
            "-cf",
            archive.to_str().unwrap(),
            "-C",
            work.to_str().unwrap(),
            "old.txt",
            "dir",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut create).unwrap();
        }

        // Modify dir/mod.txt with newer mtime, add new.txt, keep old.txt & dir mtime unchanged!
        fs::write(&f_mod, b"v2-mod").unwrap();
        fs::write(&f_new, b"v1-new").unwrap();
        set_file_mtime_secs(&f_mod, 1_700_000_500);
        set_file_mtime_secs(&f_new, 1_700_000_500);
        // Reset dir's own mtime back to initial so dir is excluded by mtime,
        // testing that excluded_callback still descends into dir to find dir/mod.txt.
        set_file_mtime_secs(&work.join("dir"), 1_700_000_000);

        let mut update = run_parse(&[
            "bsdtar",
            "-uf",
            archive.to_str().unwrap(),
            "-C",
            work.to_str().unwrap(),
            "old.txt",
            "dir",
            "new.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_u_inner(&mut update).unwrap();
        }
        assert_eq!(update.return_value, 0);

        let (_, _, entries) = read_archive(&archive, None);
        let summary: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|e| (e.pathname.as_str(), e.data.as_slice()))
            .collect();

        // Original entries: old.txt, dir/, dir/mod.txt (v1)
        // Appended by -u: dir/mod.txt (v2), new.txt (v1); old.txt was NOT duplicated!
        assert_eq!(summary.iter().filter(|(p, _)| *p == "old.txt").count(), 1);
        let mod_versions: Vec<&[u8]> = summary
            .iter()
            .filter(|(p, _)| *p == "dir/mod.txt")
            .map(|(_, d)| *d)
            .collect();
        assert_eq!(mod_versions, vec![&b"v1-mod"[..], &b"v2-mod"[..]]);
        assert!(summary.contains(&("new.txt", &b"v1-new"[..])));

        // -u fails when archive file does not exist (unlike -r).
        let missing = tmp.join("does_not_exist.tar");
        let mut upd_missing = run_parse(&[
            "bsdtar",
            "-uf",
            missing.to_str().unwrap(),
            "-C",
            work.to_str().unwrap(),
            "old.txt",
        ]);
        let err = {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_u_inner(&mut upd_missing).unwrap_err()
        };
        assert!(matches!(err, WriteFatal::Message { ref msg, .. } if msg.contains("Cannot open")));
    }

    #[test]
    fn at_archive_copy_mode_converts_filters_and_mixes_disk_files() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("at_archive");
        fs::write(tmp.join("keep.txt"), b"from-archive-keep").unwrap();
        fs::write(tmp.join("skip.log"), b"should-be-excluded").unwrap();
        fs::write(tmp.join("extra.txt"), b"from-disk-extra").unwrap();

        let src_tar = tmp.join("source.tar.gz");
        let mut mk_src = run_parse(&[
            "bsdtar",
            "-czf",
            src_tar.to_str().unwrap(),
            "-C",
            tmp.path().to_str().unwrap(),
            "keep.txt",
            "skip.log",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut mk_src).unwrap();
        }

        // Copy @source.tar.gz + extra.txt into a ZIP archive, excluding *.log and overriding mtime/uname.
        let out_zip = tmp.join("merged.zip");
        let at_arg = format!("@{}", src_tar.display());
        let mut copy = run_parse(&[
            "bsdtar",
            "-caf",
            out_zip.to_str().unwrap(),
            "--exclude",
            "*.log",
            "--mtime",
            "@1700001234",
            "--uname",
            "copier",
            &at_arg,
            "-C",
            tmp.path().to_str().unwrap(),
            "extra.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut copy).unwrap();
        }
        assert_eq!(copy.return_value, 0);

        let (fmt, _, entries) = read_archive(&out_zip, None);
        assert_eq!(fmt.base(), FormatCode::ZIP);
        let names: Vec<&str> = entries.iter().map(|e| e.pathname.as_str()).collect();
        assert_eq!(names, vec!["keep.txt", "extra.txt"]);
        assert_eq!(entries[0].data, b"from-archive-keep");
        assert_eq!(entries[1].data, b"from-disk-extra");
    }

    #[test]
    fn create_mode_handles_exclusions_passphrase_errors_and_self_skip() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("misc");
        fs::write(tmp.join("ok.txt"), b"secret-content").unwrap();

        // 1. No files specified -> fatal error.
        let mut empty_args = run_parse(&["bsdtar", "-cf", tmp.join("x.tar").to_str().unwrap()]);
        assert!(matches!(
            tar_mode_c_inner(&mut empty_args).unwrap_err(),
            WriteFatal::Message { ref msg, .. } if msg == "no files or directories specified"
        ));

        // 2. Invalid format -> FormatUsage error.
        let mut bad_fmt = run_parse(&[
            "bsdtar",
            "-cf",
            tmp.join("bad.tar").to_str().unwrap(),
            "--format",
            "no-such-format",
            "ok.txt",
        ]);
        assert!(matches!(
            tar_mode_c_inner(&mut bad_fmt).unwrap_err(),
            WriteFatal::FormatUsage { ref format, .. } if format == "no-such-format"
        ));

        // 3. Encrypted ZIP via --passphrase and --options zip:encryption=aes256.
        let enc_zip = tmp.join("enc.zip");
        let mut mk_enc = run_parse(&[
            "bsdtar",
            "-cf",
            enc_zip.to_str().unwrap(),
            "--format",
            "zip",
            "--options",
            "zip:encryption=aes256",
            "--passphrase",
            "s3cr3t!",
            "-C",
            tmp.path().to_str().unwrap(),
            "ok.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut mk_enc).unwrap();
        }
        assert_eq!(mk_enc.return_value, 0);
        let (fmt, _, entries) = read_archive(&enc_zip, Some("s3cr3t!"));
        assert_eq!(fmt.base(), FormatCode::ZIP);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data, b"secret-content");

        // 4. Nonexistent input path sets return_value = 1 but still archives valid sibling.
        let partial = tmp.join("partial.tar");
        let mut mk_partial = run_parse(&[
            "bsdtar",
            "-cf",
            partial.to_str().unwrap(),
            "-C",
            tmp.path().to_str().unwrap(),
            "does-not-exist.txt",
            "ok.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut mk_partial).unwrap();
        }
        assert_eq!(mk_partial.return_value, 1);
        let (_, _, part_entries) = read_archive(&partial, None);
        assert_eq!(part_entries.len(), 1);
        assert_eq!(part_entries[0].pathname, "ok.txt");

        // 5. Archiving a directory that contains the output archive skips itself cleanly.
        let self_dir = tmp.join("self_dir");
        fs::create_dir_all(&self_dir).unwrap();
        fs::write(self_dir.join("data.txt"), b"inside").unwrap();
        let self_arch = self_dir.join("self.tar");
        let mut mk_self = run_parse(&[
            "bsdtar",
            "-cf",
            self_arch.to_str().unwrap(),
            "--totals",
            "-C",
            self_dir.to_str().unwrap(),
            ".",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut mk_self).unwrap();
        }
        let (_, _, self_entries) = read_archive(&self_arch, None);
        assert!(self_entries
            .iter()
            .any(|e| e.pathname.ends_with("data.txt")));
        assert!(!self_entries
            .iter()
            .any(|e| e.pathname.ends_with("self.tar")));
    }

    #[test]
    fn create_mode_no_recursion_symlink_modes_and_strip_components() {
        let _lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = TempDir::new("symlinks_norec");
        let root = tmp.join("root");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/deep.txt"), b"deep-data").unwrap();
        fs::write(root.join("target.txt"), b"target-data").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("target.txt", root.join("sym.txt")).unwrap();

        // 1. -n (--no-recursion) archives directory without descending into sub/deep.txt.
        let norec_arch = tmp.join("norec.tar");
        let mut bsdtar_nr = run_parse(&[
            "bsdtar",
            "-cnf",
            norec_arch.to_str().unwrap(),
            "-C",
            root.to_str().unwrap(),
            "sub",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar_nr).unwrap();
        }
        let (_, _, nr_entries) = read_archive(&norec_arch, None);
        assert_eq!(nr_entries.len(), 1);
        assert_eq!(nr_entries[0].filetype, AE_IFDIR);

        // 2. -L (--dereference) follows symlinks and archives their target contents.
        #[cfg(unix)]
        {
            let deref_arch = tmp.join("deref.tar");
            let mut bsdtar_l = run_parse(&[
                "bsdtar",
                "-cLf",
                deref_arch.to_str().unwrap(),
                "-C",
                root.to_str().unwrap(),
                "sym.txt",
            ]);
            {
                let _cwd = CwdGuard::enter(tmp.path());
                tar_mode_c_inner(&mut bsdtar_l).unwrap();
            }
            let (_, _, l_entries) = read_archive(&deref_arch, None);
            assert_eq!(l_entries.len(), 1);
            assert_eq!(l_entries[0].pathname, "sym.txt");
            assert_eq!(l_entries[0].filetype, AE_IFREG);
            assert_eq!(l_entries[0].data, b"target-data");
        }

        // 3. --strip-components=1 strips leading "sub/" from "sub/deep.txt".
        let strip_arch = tmp.join("strip.tar");
        let mut bsdtar_s = run_parse(&[
            "bsdtar",
            "-cf",
            strip_arch.to_str().unwrap(),
            "--strip-components=1",
            "--uid",
            "999999",
            "-C",
            root.to_str().unwrap(),
            "sub/deep.txt",
        ]);
        {
            let _cwd = CwdGuard::enter(tmp.path());
            tar_mode_c_inner(&mut bsdtar_s).unwrap();
        }
        let (_, _, s_entries) = read_archive(&strip_arch, None);
        assert_eq!(s_entries.len(), 1);
        assert_eq!(s_entries[0].pathname, "deep.txt");
        assert_eq!(s_entries[0].data, b"deep-data");
        assert_eq!(s_entries[0].uid, 999999);
        // Unknown UID without --uname clears uname instead of keeping host user's name.
        assert!(s_entries[0].uname.as_deref().unwrap_or("").is_empty());
    }
}
