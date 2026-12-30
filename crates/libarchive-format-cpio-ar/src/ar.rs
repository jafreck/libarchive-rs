//! Streaming AR (BSD and SVR4/GNU) [`ReadFormat`] and [`WriteFormat`]
//! implementations matching `libarchive/archive_read_support_format_ar.c` and
//! `libarchive/archive_write_set_format_ar.c` (libarchive 3.8.12).
//!
//! Supports in 100% safe Rust (`#![forbid(unsafe_code)]`) with O(1) payload
//! streaming memory:
//! - Reading BSD (`#1/<len>` long names and space-containing names,
//!   `__.SYMDEF` / `__.SYMDEF SORTED`) and SVR4/GNU (`/` symbol table
//!   skipping, `/SYM64/`, `//` filename table with `\` normalization and
//!   `\n`/`` ` ``/`\0` padding, `/<offset>` lookups, trailing `/` stripping)
//! - Writing BSD (`arbsd`, `FormatCode::AR_BSD`, `"ar (BSD)"`) and
//!   SVR4/GNU (`argnu`, `FormatCode::AR_GNU`, `"ar (GNU/SVR4)"`) archives,
//!   including symbol tables and GNU `//` string tables

use std::borrow::Cow;

use libarchive_core::codes::FormatCode;
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC, ARCHIVE_ERRNO_PROGRAMMER,
};
use libarchive_engine::read::{
    ArchiveReader, ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory,
};
use libarchive_engine::write::{ArchiveWriter, WriteContext, WriteFormat, WriteFormatFactory};
use libarchive_engine::ReadStream;
use libarchive_entry::entry::{ArchiveEntry, AE_IFREG};

// ---------------------------------------------------------------------------
// AR wire-format constants
// ---------------------------------------------------------------------------

/// 8-byte global AR archive magic signature (`!<arch>\n`).
const AR_GLOBAL_HEADER: &[u8; 8] = b"!<arch>\n";

/// Fixed 60-byte member header length.
const AR_HEADER_SIZE: usize = 60;

const AR_NAME_OFFSET: usize = 0;
const AR_NAME_SIZE: usize = 16;
const AR_DATE_OFFSET: usize = 16;
const AR_DATE_SIZE: usize = 12;
const AR_UID_OFFSET: usize = 28;
const AR_UID_SIZE: usize = 6;
const AR_GID_OFFSET: usize = 34;
const AR_GID_SIZE: usize = 6;
const AR_MODE_OFFSET: usize = 40;
const AR_MODE_SIZE: usize = 8;
const AR_SIZE_OFFSET: usize = 48;
const AR_SIZE_SIZE: usize = 10;
const AR_FMAG_OFFSET: usize = 58;
const AR_FMAG_SIZE: usize = 2;

/// 2-byte member header trailer magic.
const AR_FMAG: &[u8; 2] = b"`\n";

// ---------------------------------------------------------------------------
// Errno constants & security bounds
// ---------------------------------------------------------------------------

/// POSIX `EINVAL` (matches `ARCHIVE_ERRNO_PROGRAMMER`).
const ERRNO_INVAL: i32 = ARCHIVE_ERRNO_PROGRAMMER;

/// POSIX `ERANGE` (34 on macOS/BSD/Linux).
const ERRNO_RANGE: i32 = 34;

/// Maximum BSD `#1/<len>` inline filename length (1 MiB, matching upstream).
const BSD_LONGNAME_MAX: usize = 1024 * 1024;

/// Hard security bound on GNU `//` string table size (64 MiB).
const MAX_GNU_STRTAB_SIZE: usize = 64 * 1024 * 1024;

/// Bounded streaming chunk size (64 KiB) for O(1) memory reading.
const STREAM_CHUNK_SIZE: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Streaming AR Reader (`archive_read_support_format_ar.c`)
// ---------------------------------------------------------------------------

/// Streaming AR archive reader supporting plain, BSD (`#1/<len>`), and
/// SVR4/GNU (`//` string table, `/` symbol table skipping, `/SYM64/`) variants.
#[derive(Debug, Default)]
pub struct ArReadFormat {
    entry_bytes_remaining: i64,
    entry_offset: i64,
    entry_padding: i64,
    strtab: Option<Vec<u8>>,
    read_global_header: bool,
}

impl ArReadFormat {
    /// Construct a new streaming AR reader.
    #[inline]
    pub const fn new() -> Self {
        Self {
            entry_bytes_remaining: 0,
            entry_offset: 0,
            entry_padding: 0,
            strtab: None,
            read_global_header: false,
        }
    }

    fn parse_common_header(&mut self, entry: &mut ArchiveEntry, h: &[u8; AR_HEADER_SIZE]) {
        let mtime = ar_atol10(&h[AR_DATE_OFFSET..AR_DATE_OFFSET + AR_DATE_SIZE]);
        let uid = ar_atol10(&h[AR_UID_OFFSET..AR_UID_OFFSET + AR_UID_SIZE]);
        let gid = ar_atol10(&h[AR_GID_OFFSET..AR_GID_OFFSET + AR_GID_SIZE]);
        let mode = ar_atol8(&h[AR_MODE_OFFSET..AR_MODE_OFFSET + AR_MODE_SIZE]);
        let size = ar_atol10(&h[AR_SIZE_OFFSET..AR_SIZE_OFFSET + AR_SIZE_SIZE]) as i64;

        entry.set_mtime(mtime as i64, 0);
        entry.set_uid(uid as i64);
        entry.set_gid(gid as i64);
        entry.set_mode(mode as u32);
        entry.set_filetype(AE_IFREG);

        self.entry_offset = 0;
        self.entry_padding = size % 2;
        entry.set_size(size);
        self.entry_bytes_remaining = size;
    }

    fn read_single_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        h: &[u8; AR_HEADER_SIZE],
    ) -> ArchiveResult<bool> {
        // Verify member header trailer signature.
        if &h[AR_FMAG_OFFSET..AR_FMAG_OFFSET + AR_FMAG_SIZE] != AR_FMAG {
            return Err(ArchiveError::fatal(
                ERRNO_INVAL,
                "Incorrect file header signature",
            ));
        }

        // Copy filename into a 16-byte work buffer matching C's `strncpy`
        // (zero-filling from the first NUL byte onward).
        let mut raw_name = [0u8; AR_NAME_SIZE];
        for (dst, &src) in raw_name
            .iter_mut()
            .zip(&h[AR_NAME_OFFSET..AR_NAME_OFFSET + AR_NAME_SIZE])
        {
            if src == 0 {
                break;
            }
            *dst = src;
        }

        // C-string prefix before the first NUL byte, used for variant detection.
        let cstr_len = raw_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(AR_NAME_SIZE);
        let cstr = &raw_name[..cstr_len];

        // Guess format variant if not yet determined.
        if ctx.format() == FormatCode::AR {
            if cstr.starts_with(b"#1/") {
                ctx.set_format_code(FormatCode::AR_BSD);
            } else if cstr.contains(&b'/') {
                ctx.set_format_code(FormatCode::AR_GNU);
            } else if cstr.starts_with(b"__.SYMDEF") {
                ctx.set_format_code(FormatCode::AR_BSD);
            }
        }

        // Update display format name from active code.
        match ctx.format() {
            FormatCode::AR_GNU => ctx.set_format_name(Some(Cow::Borrowed("ar (GNU/SVR4)"))),
            FormatCode::AR_BSD => ctx.set_format_name(Some(Cow::Borrowed("ar (BSD)"))),
            _ => ctx.set_format_name(Some(Cow::Borrowed("ar"))),
        }

        // Strip trailing spaces from the 16-byte filename buffer.
        let mut last = AR_NAME_SIZE as isize - 1;
        while last >= 0 && raw_name[last as usize] == b' ' {
            raw_name[last as usize] = 0;
            last -= 1;
        }

        // Strip trailing '/' unless the filename starts with '/'.
        if last > 0 && raw_name[0] != b'/' && raw_name[last as usize] == b'/' {
            raw_name[last as usize] = 0;
        }

        if last < 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Found entry with empty filename",
            ));
        }

        let trimmed_len = raw_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(AR_NAME_SIZE);
        let filename = &raw_name[..trimmed_len];

        // Parse common stat fields before reading any additional stream bytes.
        self.parse_common_header(entry, h);

        // "/" is the SVR4/GNU archive symbol table; ignore and skip it.
        if filename == b"/" {
            entry.clear();
            self.read_data_skip(ctx)?;
            return Ok(false);
        }

        // "//" is the SVR4/GNU long filename table; read, skip padding, and parse.
        if filename == b"//" {
            entry.clear();

            let entry_size = self.entry_bytes_remaining;
            if entry_size <= 0 || entry_size > MAX_GNU_STRTAB_SIZE as i64 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Invalid filename table size",
                ));
            }
            if self.strtab.is_some() {
                return Err(ArchiveError::fatal(
                    ERRNO_INVAL,
                    "More than one filename table exists",
                ));
            }

            let strtab_size = entry_size as usize;
            let mut st = read_exact_chunked(ctx, strtab_size)?;
            self.entry_bytes_remaining = 0;
            // Consume any trailing alignment byte after the string table.
            self.read_data_skip(ctx)?;

            parse_gnu_filename_table(&mut st)?;
            self.strtab = Some(st);
            return Ok(false);
        }

        // GNU long filename reference: "/<decimal-offset>".
        if filename.len() >= 2 && filename[0] == b'/' && filename[1].is_ascii_digit() {
            let offset_u64 = ar_atol10(&h[AR_NAME_OFFSET + 1..AR_NAME_OFFSET + AR_NAME_SIZE]);
            let Some(strtab) = self.strtab.as_deref() else {
                return Err(ArchiveError::fatal(
                    ERRNO_INVAL,
                    "Can't find long filename for GNU/SVR4 archive entry",
                ));
            };
            let Ok(offset) = usize::try_from(offset_u64) else {
                return Err(ArchiveError::fatal(
                    ERRNO_INVAL,
                    "Can't find long filename for GNU/SVR4 archive entry",
                ));
            };
            if offset >= strtab.len() {
                return Err(ArchiveError::fatal(
                    ERRNO_INVAL,
                    "Can't find long filename for GNU/SVR4 archive entry",
                ));
            }
            let tail = &strtab[offset..];
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            entry.set_pathname_bytes(&tail[..end]);
            return Ok(true);
        }

        // BSD long filename: "#1/<decimal-length>" followed by inline filename bytes.
        if filename.starts_with(b"#1/") {
            let number = ar_atol10(&h[AR_NAME_OFFSET + 3..AR_NAME_OFFSET + AR_NAME_SIZE]);
            if number > BSD_LONGNAME_MAX as u64 || number > self.entry_bytes_remaining as u64 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Bad input file size",
                ));
            }
            let bsd_name_length = number as usize;
            self.entry_bytes_remaining -= bsd_name_length as i64;
            entry.set_size(self.entry_bytes_remaining);

            let name_buf = read_exact_chunked(ctx, bsd_name_length)?;
            // BSD `ar` may NUL-pad inline names to a 4-byte boundary; match C's
            // `strncpy` + C-string termination by stopping at the first NUL byte.
            let end = name_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_buf.len());
            entry.set_pathname_bytes(&name_buf[..end]);
            return Ok(true);
        }

        // Standard member (including "/SYM64/" and "__.SYMDEF").
        entry.set_pathname_bytes(filename);
        Ok(true)
    }
}

impl ReadFormat for ArReadFormat {
    fn name(&self) -> &str {
        "ar"
    }

    fn supports_options(&self) -> bool {
        false
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
        let Some(h) = ctx.peek_exact(AR_GLOBAL_HEADER.len())? else {
            return Ok(-1);
        };
        if &h[..AR_GLOBAL_HEADER.len()] == AR_GLOBAL_HEADER {
            return Ok(64);
        }
        Ok(-1)
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        if !self.read_global_header {
            ctx.consume(AR_GLOBAL_HEADER.len() as u64)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
            self.read_global_header = true;
            ctx.set_format_code(FormatCode::AR);
        }

        loop {
            let Some(header_slice) = ctx.peek_exact(AR_HEADER_SIZE)? else {
                return Ok(ArchiveStatus::Eof);
            };
            let mut header = [0u8; AR_HEADER_SIZE];
            header.copy_from_slice(&header_slice[..AR_HEADER_SIZE]);
            ctx.consume(AR_HEADER_SIZE as u64)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;

            if self.read_single_header(ctx, entry, &header)? {
                return Ok(ArchiveStatus::Ok);
            }
        }
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.entry_bytes_remaining > 0 {
            let to_read = self.entry_bytes_remaining.min(STREAM_CHUNK_SIZE as i64) as usize;
            buf.resize(to_read, 0);
            let bytes_read = ctx.read_into(&mut buf[..to_read])?;
            if bytes_read == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated ar archive",
                ));
            }
            buf.truncate(bytes_read);
            let offset = self.entry_offset;
            let read_i64 = i64::try_from(bytes_read)
                .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "AR entry offset overflow"))?;
            self.entry_offset = self.entry_offset.checked_add(read_i64).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "AR entry offset overflow")
            })?;
            self.entry_bytes_remaining -= read_i64;
            Ok(ReadDataStatus::Data {
                offset,
                len: bytes_read,
            })
        } else {
            if self.entry_padding > 0 {
                ctx.consume(self.entry_padding as u64)
                    .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
                self.entry_padding = 0;
            }
            buf.clear();
            Ok(ReadDataStatus::Eof {
                offset: self.entry_offset,
            })
        }
    }

    fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let to_skip = self
            .entry_bytes_remaining
            .checked_add(self.entry_padding)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "AR skip length overflow"))?;
        if to_skip > 0 {
            ctx.consume(to_skip as u64)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
        }
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.strtab = None;
        self.entry_bytes_remaining = 0;
        self.entry_offset = 0;
        self.entry_padding = 0;
        Ok(())
    }
}

/// Factory for [`ArReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ArReadFormatFactory;

impl ReadFormatFactory for ArReadFormatFactory {
    fn name(&self) -> &'static str {
        "ar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::AR
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(ArReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<ArReadFormat>(), "ar"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        _best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        let Some(slice) = ctx.peek_exact(AR_GLOBAL_HEADER.len())? else {
            return Ok(Some(-1));
        };
        if &slice[..AR_GLOBAL_HEADER.len()] == AR_GLOBAL_HEADER {
            return Ok(Some(64));
        }
        Ok(Some(-1))
    }
}

/// Register the streaming AR reader on an [`ArchiveReader`]
/// (`archive_read_support_format_ar`).
pub fn support_format_ar(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format(Box::new(ArReadFormat::new()))
}

// ---------------------------------------------------------------------------
// Streaming AR Writers (`archive_write_set_format_ar.c`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArVariant {
    Bsd,
    Gnu,
}

#[derive(Debug)]
struct ArWriteCore {
    variant: ArVariant,
    entry_bytes_remaining: u64,
    entry_padding: u64,
    is_strtab: bool,
    strtab_started: bool,
    has_strtab: bool,
    wrote_global_header: bool,
    strtab: Vec<u8>,
}

impl ArWriteCore {
    const fn new(variant: ArVariant) -> Self {
        Self {
            variant,
            entry_bytes_remaining: 0,
            entry_padding: 0,
            is_strtab: false,
            strtab_started: false,
            has_strtab: false,
            wrote_global_header: false,
            strtab: Vec::new(),
        }
    }

    fn finalize_strtab_state(&mut self) {
        if self.is_strtab && self.strtab_started {
            self.has_strtab = true;
        }
        self.is_strtab = false;
        self.strtab_started = false;
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        self.finalize_strtab_state();
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;

        let mut append_fn = false;
        let mut size = entry.size();

        // Reject entries with missing or empty pathname before emitting anything.
        let Some(pathname) = entry.pathname_bytes().filter(|p| !p.is_empty()) else {
            ctx.set_error(ERRNO_INVAL, "Invalid filename");
            return Ok(ArchiveStatus::Warn);
        };

        // Emit the 8-byte global header on first valid entry.
        if !self.wrote_global_header {
            ctx.write_output(AR_GLOBAL_HEADER)?;
            self.wrote_global_header = true;
        }

        let mut buff = [b' '; AR_HEADER_SIZE];
        buff[AR_FMAG_OFFSET..AR_FMAG_OFFSET + AR_FMAG_SIZE].copy_from_slice(AR_FMAG);

        let mut write_stat_fields = true;
        let mut member_filename: Option<&[u8]> = None;

        if pathname == b"/" {
            // SVR4/GNU archive symbol table.
            buff[AR_NAME_OFFSET] = b'/';
        } else if pathname == b"/SYM64/" {
            // SVR4/GNU 64-bit archive symbol table.
            buff[AR_NAME_OFFSET..AR_NAME_OFFSET + 7].copy_from_slice(b"/SYM64/");
        } else if pathname == b"__.SYMDEF" {
            // BSD archive symbol table.
            buff[AR_NAME_OFFSET..AR_NAME_OFFSET + 9].copy_from_slice(b"__.SYMDEF");
        } else if pathname == b"//" {
            // SVR4/GNU filename table: collect contents during `write_data`.
            // Only `ar_size` is populated in the header (date/uid/gid/mode stay spaces).
            self.is_strtab = true;
            buff[AR_NAME_OFFSET] = b'/';
            buff[AR_NAME_OFFSET + 1] = b'/';
            write_stat_fields = false;
        } else {
            // Normal archive member: strip any leading directory path components.
            let filename = match pathname.iter().rposition(|&b| b == b'/') {
                None => pathname,
                Some(pos) => {
                    let rest = &pathname[pos + 1..];
                    if rest.is_empty() {
                        ctx.set_error(ERRNO_INVAL, "Invalid filename");
                        return Ok(ArchiveStatus::Warn);
                    }
                    rest
                }
            };
            member_filename = Some(filename);

            match self.variant {
                ArVariant::Gnu => {
                    if filename.len() <= 15 {
                        buff[AR_NAME_OFFSET..AR_NAME_OFFSET + filename.len()]
                            .copy_from_slice(filename);
                        buff[AR_NAME_OFFSET + filename.len()] = b'/';
                    } else {
                        if !self.has_strtab {
                            ctx.set_error(ERRNO_INVAL, "Can't find string table");
                            return Ok(ArchiveStatus::Warn);
                        }
                        let Some(offset) = find_gnu_strtab_offset(&self.strtab, filename) else {
                            ctx.set_error(ERRNO_INVAL, "Invalid string table");
                            return Ok(ArchiveStatus::Warn);
                        };
                        buff[AR_NAME_OFFSET] = b'/';
                        let offset_i64 = i64::try_from(offset).unwrap_or(-1);
                        if format_decimal(
                            offset_i64,
                            &mut buff[AR_NAME_OFFSET + 1..AR_NAME_OFFSET + AR_NAME_SIZE],
                        )
                        .is_err()
                        {
                            ctx.set_error(ERRNO_RANGE, "string table offset too large");
                            return Ok(ArchiveStatus::Warn);
                        }
                    }
                }
                ArVariant::Bsd => {
                    if filename.len() < AR_NAME_SIZE && !filename.contains(&b' ') {
                        buff[AR_NAME_OFFSET..AR_NAME_OFFSET + filename.len()]
                            .copy_from_slice(filename);
                        buff[AR_NAME_OFFSET + filename.len()] = b' ';
                    } else {
                        buff[AR_NAME_OFFSET..AR_NAME_OFFSET + 3].copy_from_slice(b"#1/");
                        let fn_len_i64 = i64::try_from(filename.len()).unwrap_or(-1);
                        if format_decimal(
                            fn_len_i64,
                            &mut buff[AR_NAME_OFFSET + 3..AR_NAME_OFFSET + AR_NAME_SIZE],
                        )
                        .is_err()
                        {
                            ctx.set_error(ERRNO_RANGE, "File name too long");
                            return Ok(ArchiveStatus::Warn);
                        }
                        append_fn = true;
                        size = match size.checked_add(fn_len_i64) {
                            Some(total) => total,
                            None => {
                                ctx.set_error(ERRNO_RANGE, "File size out of range");
                                return Ok(ArchiveStatus::Warn);
                            }
                        };
                    }
                }
            }
        }

        if write_stat_fields {
            if format_decimal(
                entry.mtime(),
                &mut buff[AR_DATE_OFFSET..AR_DATE_OFFSET + AR_DATE_SIZE],
            )
            .is_err()
            {
                ctx.set_error(ERRNO_RANGE, "File modification time too large");
                return Ok(ArchiveStatus::Warn);
            }
            if format_decimal(
                entry.uid(),
                &mut buff[AR_UID_OFFSET..AR_UID_OFFSET + AR_UID_SIZE],
            )
            .is_err()
            {
                ctx.set_error(ERRNO_RANGE, "Numeric user ID too large");
                return Ok(ArchiveStatus::Warn);
            }
            if format_decimal(
                entry.gid(),
                &mut buff[AR_GID_OFFSET..AR_GID_OFFSET + AR_GID_SIZE],
            )
            .is_err()
            {
                ctx.set_error(ERRNO_RANGE, "Numeric group ID too large");
                return Ok(ArchiveStatus::Warn);
            }
            if format_octal(
                i64::from(entry.mode()),
                &mut buff[AR_MODE_OFFSET..AR_MODE_OFFSET + AR_MODE_SIZE],
            )
            .is_err()
            {
                ctx.set_error(ERRNO_RANGE, "Numeric mode too large");
                return Ok(ArchiveStatus::Warn);
            }
            if member_filename.is_some() && entry.filetype() != AE_IFREG {
                ctx.set_error(ERRNO_INVAL, "Regular file required for non-pseudo member");
                return Ok(ArchiveStatus::Warn);
            }
        }

        if format_decimal(
            size,
            &mut buff[AR_SIZE_OFFSET..AR_SIZE_OFFSET + AR_SIZE_SIZE],
        )
        .is_err()
        {
            ctx.set_error(ERRNO_RANGE, "File size out of range");
            return Ok(ArchiveStatus::Warn);
        }

        ctx.write_output(&buff)?;

        let total_size = size as u64;
        self.entry_bytes_remaining = total_size;
        self.entry_padding = total_size % 2;

        if append_fn {
            if let Some(filename) = member_filename {
                ctx.write_output(filename)?;
                self.entry_bytes_remaining -= filename.len() as u64;
            }
        }

        Ok(ArchiveStatus::Ok)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        let to_write = usize::try_from(self.entry_bytes_remaining)
            .map_or(data.len(), |rem| data.len().min(rem));
        let slice = &data[..to_write];

        if self.is_strtab {
            if self.has_strtab {
                return Err(ArchiveError::warn(
                    ERRNO_INVAL,
                    "More than one string tables exist",
                ));
            }
            let new_len = self.strtab.len().checked_add(to_write).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "String table size overflow")
            })?;
            if new_len > MAX_GNU_STRTAB_SIZE {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "String table exceeds maximum allowed size",
                ));
            }
            self.strtab.extend_from_slice(slice);
            self.strtab_started = true;
        }

        ctx.write_output(slice)?;
        self.entry_bytes_remaining -= to_write as u64;
        Ok(to_write)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.finalize_strtab_state();

        if self.entry_bytes_remaining != 0 {
            ctx.set_error(ARCHIVE_ERRNO_MISC, "Entry remaining bytes larger than 0");
            return Ok(ArchiveStatus::Warn);
        }

        if self.entry_padding == 0 {
            return Ok(ArchiveStatus::Ok);
        }

        if self.entry_padding != 1 {
            ctx.set_error(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Padding wrong size: {} should be 1 or 0",
                    self.entry_padding
                ),
            );
            return Ok(ArchiveStatus::Warn);
        }

        ctx.write_output(b"\n")?;
        self.entry_padding = 0;
        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.finalize_strtab_state();

        // Even an empty AR archive must contain the 8-byte global header.
        if !self.wrote_global_header {
            self.wrote_global_header = true;
            ctx.write_output(AR_GLOBAL_HEADER)?;
        }

        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.strtab.clear();
        self.strtab.shrink_to_fit();
        self.has_strtab = false;
        self.is_strtab = false;
        self.strtab_started = false;
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        Ok(())
    }
}

/// BSD-variant AR archive writer (`ar` / `arbsd`).
#[derive(Debug)]
pub struct ArBsdWriteFormat {
    core: ArWriteCore,
}

impl Default for ArBsdWriteFormat {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl ArBsdWriteFormat {
    /// Construct a new BSD-variant AR writer.
    #[inline]
    pub const fn new() -> Self {
        Self {
            core: ArWriteCore::new(ArVariant::Bsd),
        }
    }
}

impl WriteFormat for ArBsdWriteFormat {
    fn name(&self) -> &str {
        "arbsd"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::AR_BSD
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("ar (BSD)")
    }

    fn supports_options(&self) -> bool {
        false
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        self.core.write_header(ctx, entry)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        self.core.write_data(ctx, data)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.core.finish_entry(ctx)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.core.close(ctx)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.core.cleanup()
    }
}

/// Factory for [`ArBsdWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ArBsdWriteFormatFactory;

impl WriteFormatFactory for ArBsdWriteFormatFactory {
    fn name(&self) -> &'static str {
        "arbsd"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::AR_BSD
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(ArBsdWriteFormat::new())
    }
}

/// Configure an [`ArchiveWriter`] to emit BSD-variant AR archives
/// (`archive_write_set_format_ar_bsd`).
pub fn set_format_ar_bsd(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format(Box::new(ArBsdWriteFormat::new()))
}

/// SVR4/GNU-variant AR archive writer (`argnu` / `arsvr4`).
#[derive(Debug)]
pub struct ArGnuWriteFormat {
    core: ArWriteCore,
}

impl Default for ArGnuWriteFormat {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl ArGnuWriteFormat {
    /// Construct a new GNU/SVR4-variant AR writer.
    #[inline]
    pub const fn new() -> Self {
        Self {
            core: ArWriteCore::new(ArVariant::Gnu),
        }
    }
}

impl WriteFormat for ArGnuWriteFormat {
    fn name(&self) -> &str {
        "argnu"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::AR_GNU
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("ar (GNU/SVR4)")
    }

    fn supports_options(&self) -> bool {
        false
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        self.core.write_header(ctx, entry)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        self.core.write_data(ctx, data)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.core.finish_entry(ctx)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.core.close(ctx)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.core.cleanup()
    }
}

/// Factory for [`ArGnuWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ArGnuWriteFormatFactory;

impl WriteFormatFactory for ArGnuWriteFormatFactory {
    fn name(&self) -> &'static str {
        "argnu"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::AR_GNU
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(ArGnuWriteFormat::new())
    }
}

/// Configure an [`ArchiveWriter`] to emit SVR4/GNU-variant AR archives
/// (`archive_write_set_format_ar_svr4`).
pub fn set_format_ar_svr4(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format(Box::new(ArGnuWriteFormat::new()))
}

// ---------------------------------------------------------------------------
// Parsing and formatting helpers
// ---------------------------------------------------------------------------

/// Read exactly `len` bytes from `ctx` incrementally in bounded chunks so a
/// truncated malicious header cannot trigger an upfront allocation bomb.
fn read_exact_chunked(ctx: &mut ReadContext<'_>, len: usize) -> ArchiveResult<Vec<u8>> {
    let mut out = Vec::with_capacity(len.min(STREAM_CHUNK_SIZE));
    let mut remaining = len;
    let mut chunk = [0u8; 4096];

    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let n = ctx.read_into(&mut chunk[..want])?;
        if n == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Truncated input file",
            ));
        }
        out.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }

    Ok(out)
}

/// Parse and NUL-delimit a GNU `//` filename table in place, matching
/// `ar_parse_gnu_filename_table` in `archive_read_support_format_ar.c`.
fn parse_gnu_filename_table(strtab: &mut [u8]) -> ArchiveResult<()> {
    let size = strtab.len();
    if size == 0 {
        return Err(ArchiveError::fatal(ERRNO_INVAL, "Invalid string table"));
    }

    let mut i = 0usize;
    while i + 1 < size {
        // Normalize Windows backslashes before checking the "/\n" delimiter.
        if strtab[i] == b'\\' {
            strtab[i] = b'/';
        }
        if strtab[i] == b'/' && strtab[i + 1] == b'\n' {
            strtab[i] = 0;
            i += 1;
            strtab[i] = 0;
        }
        i += 1;
    }

    // GNU ar pads even-aligned tables with '\n' or '`'; Windows libs may use '\0'.
    if i != size && !matches!(strtab[i], b'\n' | b'`' | 0) {
        return Err(ArchiveError::fatal(ERRNO_INVAL, "Invalid string table"));
    }

    // Enforce trailing NUL termination.
    strtab[size - 1] = 0;
    Ok(())
}

/// Locate `<filename>/\n` inside a GNU `//` string table, matching `strstr`.
fn find_gnu_strtab_offset(strtab: &[u8], filename: &[u8]) -> Option<usize> {
    let needle_len = filename.len().checked_add(2)?;
    if needle_len > strtab.len() {
        return None;
    }
    strtab.windows(needle_len).position(|window| {
        &window[..filename.len()] == filename
            && window[filename.len()] == b'/'
            && window[filename.len() + 1] == b'\n'
    })
}

/// Parse an ASCII octal integer field with leading whitespace, saturating to
/// `u64::MAX` on overflow (matching `ar_atol8`).
fn ar_atol8(field: &[u8]) -> u64 {
    ar_atol(field, 8)
}

/// Parse an ASCII decimal integer field with leading whitespace, saturating to
/// `u64::MAX` on overflow (matching `ar_atol10`).
fn ar_atol10(field: &[u8]) -> u64 {
    ar_atol(field, 10)
}

fn ar_atol(field: &[u8], base: u64) -> u64 {
    let mut idx = 0usize;
    while idx < field.len() && (field[idx] == b' ' || field[idx] == b'\t') {
        idx += 1;
    }

    let mut acc: u64 = 0;
    while idx < field.len() {
        let b = field[idx];
        if b < b'0' {
            break;
        }
        let digit = u64::from(b - b'0');
        if digit >= base {
            break;
        }
        match acc.checked_mul(base).and_then(|v| v.checked_add(digit)) {
            Some(next) => acc = next,
            None => return u64::MAX,
        }
        idx += 1;
    }
    acc
}

/// Format a non-negative integer as left-aligned, space-padded ASCII octal.
///
/// Mirrors `format_octal` in `archive_write_set_format_ar.c`.
fn format_octal(mut v: i64, dst: &mut [u8]) -> Result<(), ()> {
    let len = dst.len();
    if v < 0 {
        dst.fill(b'0');
        return Err(());
    }

    let mut pos = len;
    while pos > 0 {
        pos -= 1;
        dst[pos] = b'0' + (v & 7) as u8;
        v >>= 3;
        if v == 0 {
            break;
        }
    }

    if v == 0 {
        let digits = len - pos;
        dst.copy_within(pos..len, 0);
        dst[digits..].fill(b' ');
        Ok(())
    } else {
        dst.fill(b'7');
        Err(())
    }
}

/// Format a non-negative integer as left-aligned, space-padded ASCII decimal.
///
/// Mirrors `format_decimal` in `archive_write_set_format_ar.c`.
fn format_decimal(mut v: i64, dst: &mut [u8]) -> Result<(), ()> {
    let len = dst.len();
    if v < 0 {
        dst.fill(b'0');
        return Err(());
    }

    let mut pos = len;
    while pos > 0 {
        pos -= 1;
        dst[pos] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }

    if v == 0 {
        let digits = len - pos;
        dst.copy_within(pos..len, 0);
        dst[digits..].fill(b' ');
        Ok(())
    } else {
        dst.fill(b'9');
        Err(())
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_core::error::ArchiveStatus;
    use libarchive_entry::entry::{AE_IFDIR, AE_IFIFO, AE_IFLNK};

    /// Helper to build a raw 60-byte AR member header for wire-level tests.
    fn raw_ar_header(
        name: &str,
        mtime: &str,
        uid: &str,
        gid: &str,
        mode: &str,
        size: &str,
    ) -> [u8; 60] {
        let mut h = [b' '; 60];
        let copy_field = |dst: &mut [u8], s: &str| {
            let bytes = s.as_bytes();
            let n = bytes.len().min(dst.len());
            dst[..n].copy_from_slice(&bytes[..n]);
        };
        copy_field(&mut h[0..16], name);
        copy_field(&mut h[16..28], mtime);
        copy_field(&mut h[28..34], uid);
        copy_field(&mut h[34..40], gid);
        copy_field(&mut h[40..48], mode);
        copy_field(&mut h[48..58], size);
        h[58..60].copy_from_slice(b"`\n");
        h
    }

    fn make_reg_entry(
        name: &str,
        size: i64,
        mode: u32,
        uid: i64,
        gid: i64,
        mtime: i64,
    ) -> ArchiveEntry {
        let mut e = ArchiveEntry::new();
        e.set_pathname(name);
        e.set_filetype(AE_IFREG);
        e.set_perm(mode);
        e.set_size(size);
        e.set_uid(uid);
        e.set_gid(gid);
        e.set_mtime(mtime, 0);
        e
    }

    fn open_ar_reader<'a>(data: &'a [u8]) -> ArchiveReader<'a> {
        let mut r = ArchiveReader::new();
        support_format_ar(&mut r).unwrap();
        r.open_memory(data).unwrap();
        r
    }

    type ReadAllResult = (FormatCode, Option<String>, Vec<(ArchiveEntry, Vec<u8>)>);

    fn read_all_entries(data: &[u8]) -> ReadAllResult {
        let mut r = open_ar_reader(data);
        let mut entries = Vec::new();
        while let Some((entry, status)) = r.next_header().unwrap() {
            assert_eq!(status, ArchiveStatus::Ok);
            let mut payload = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = r.read_data(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                payload.extend_from_slice(&buf[..n]);
            }
            entries.push((entry, payload));
        }
        let code = r.format();
        let name = r.format_name().map(str::to_owned);
        r.close().unwrap();
        (code, name, entries)
    }

    #[test]
    fn factories_and_option_support() {
        let rf = ArReadFormatFactory;
        assert_eq!(rf.name(), "ar");
        assert_eq!(rf.format_code(), FormatCode::AR);
        let rfmt = rf.create();
        assert_eq!(rfmt.name(), "ar");
        assert!(!rfmt.supports_options());

        let bsd = ArBsdWriteFormatFactory;
        assert_eq!(bsd.name(), "arbsd");
        assert_eq!(bsd.format_code(), FormatCode::AR_BSD);
        let bfmt = bsd.create();
        assert_eq!(bfmt.name(), "arbsd");
        assert_eq!(bfmt.format_code(), FormatCode::AR_BSD);
        assert_eq!(bfmt.format_display_name(), "ar (BSD)");
        assert!(!bfmt.supports_options());

        let gnu = ArGnuWriteFormatFactory;
        assert_eq!(gnu.name(), "argnu");
        assert_eq!(gnu.format_code(), FormatCode::AR_GNU);
        let gfmt = gnu.create();
        assert_eq!(gfmt.name(), "argnu");
        assert_eq!(gfmt.format_code(), FormatCode::AR_GNU);
        assert_eq!(gfmt.format_display_name(), "ar (GNU/SVR4)");
        assert!(!gfmt.supports_options());
    }

    #[test]
    fn format_number_helpers_match_c_semantics() {
        let mut buf = [0u8; 10];
        assert_eq!(format_decimal(0, &mut buf), Ok(()));
        assert_eq!(&buf, b"0         ");
        assert_eq!(format_decimal(9_999_999_999, &mut buf), Ok(()));
        assert_eq!(&buf, b"9999999999");
        assert_eq!(format_decimal(10_000_000_000, &mut buf), Err(()));
        assert_eq!(&buf, b"9999999999");
        assert_eq!(format_decimal(-1, &mut buf), Err(()));
        assert_eq!(&buf, b"0000000000");

        let mut obuf = [0u8; 8];
        assert_eq!(format_octal(0, &mut obuf), Ok(()));
        assert_eq!(&obuf, b"0       ");
        assert_eq!(format_octal(0o100644, &mut obuf), Ok(()));
        assert_eq!(&obuf, b"100644  ");
        assert_eq!(format_octal(0o77_777_777, &mut obuf), Ok(()));
        assert_eq!(&obuf, b"77777777");
        assert_eq!(format_octal(0o100_000_000, &mut obuf), Err(()));
        assert_eq!(&obuf, b"77777777");
        assert_eq!(format_octal(-5, &mut obuf), Err(()));
        assert_eq!(&obuf, b"00000000");

        assert_eq!(ar_atol10(b"  \t12345  "), 12345);
        assert_eq!(ar_atol10(b"          "), 0);
        assert_eq!(ar_atol10(b"999999999999999999999999"), u64::MAX);
        assert_eq!(ar_atol8(b" 100644 "), 0o100644);
        assert_eq!(ar_atol8(b"777777777777777777777777"), u64::MAX);
    }

    #[test]
    fn bid_rejects_non_ar_and_short_input() {
        for bad in [&b""[..], b"!<arch>", b"!<arch>\r", b"07070100"] {
            let mut r = ArchiveReader::new();
            support_format_ar(&mut r).unwrap();
            assert!(r.open_memory(bad).is_err());
        }
    }

    #[test]
    fn empty_ar_archive_write_and_read() {
        for use_gnu in [false, true] {
            let mut out = Vec::new();
            {
                let mut w = ArchiveWriter::new();
                if use_gnu {
                    set_format_ar_svr4(&mut w).unwrap();
                } else {
                    set_format_ar_bsd(&mut w).unwrap();
                }
                w.open_vec(&mut out).unwrap();
                w.close().unwrap();
            }

            assert_eq!(out, b"!<arch>\n");
            let (code, name, entries) = read_all_entries(&out);
            assert_eq!(code, FormatCode::AR);
            assert_eq!(name, None);
            assert!(entries.is_empty());
        }
    }

    #[test]
    fn exact_wire_layout_bsd_and_gnu() {
        // Verify exact byte-for-byte AR header layout matching libarchive 3.8.12.
        let mut bsd = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            set_format_ar_bsd(&mut w).unwrap();
            w.open_vec(&mut bsd).unwrap();
            let e = make_reg_entry("foo.o", 3, 0o644, 1000, 1000, 1234567890);
            w.write_header(&e).unwrap();
            w.write_data(b"xyz").unwrap();
            w.close().unwrap();
        }
        let expected_bsd = concat!(
            "!<arch>\n",
            "foo.o           ", // 16-byte name
            "1234567890  ",     // 12-byte mtime
            "1000  ",           // 6-byte uid
            "1000  ",           // 6-byte gid
            "100644  ",         // 8-byte octal mode
            "3         ",       // 10-byte decimal size
            "`\n",              // 2-byte fmag
            "xyz\n",            // 3-byte payload + 1-byte pad
        );
        assert_eq!(bsd, expected_bsd.as_bytes());

        let mut gnu = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            set_format_ar_svr4(&mut w).unwrap();
            w.open_vec(&mut gnu).unwrap();
            let e = make_reg_entry("foo.o", 4, 0o755, 0, 0, 0);
            w.write_header(&e).unwrap();
            w.write_data(b"DATA").unwrap();
            w.close().unwrap();
        }
        let expected_gnu = concat!(
            "!<arch>\n",
            "foo.o/          ", // 16-byte GNU name with trailing '/'
            "0           ",     // 12-byte mtime
            "0     ",           // 6-byte uid
            "0     ",           // 6-byte gid
            "100755  ",         // 8-byte octal mode
            "4         ",       // 10-byte decimal size
            "`\n",              // 2-byte fmag
            "DATA",             // 4-byte even payload (no pad)
        );
        assert_eq!(gnu, expected_gnu.as_bytes());
    }

    #[test]
    fn trailing_short_bytes_at_eof_return_eof() {
        let mut raw = b"!<arch>\n".to_vec();
        raw.extend_from_slice(&raw_ar_header("a.o", "0", "0", "0", "100644", "2"));
        raw.extend_from_slice(b"hi");
        raw.extend_from_slice(b"short_trailing"); // < 60 bytes -> EOF matching C

        let (_, _, entries) = read_all_entries(&raw);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("a.o"));
        assert_eq!(entries[0].1, b"hi");
    }

    #[test]
    fn bsd_ar_roundtrip_short_long_spaces_and_symdef() {
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            set_format_ar_bsd(&mut w).unwrap();
            w.open_vec(&mut out).unwrap();

            // 1. BSD symbol table pseudo-entry (mode need not be AE_IFREG).
            let mut sym = ArchiveEntry::new();
            sym.set_pathname("__.SYMDEF");
            sym.set_size(4);
            sym.set_mode(0o644);
            sym.set_mtime(1000, 0);
            assert_eq!(w.write_header(&sym).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"SYMS").unwrap(), 4);

            // 2. Short filename with leading directory path stripped & odd payload (5 bytes).
            let e1 = make_reg_entry("a/b/short.txt", 5, 0o644, 100, 200, 1_700_000_001);
            assert_eq!(w.write_header(&e1).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"hello").unwrap(), 5);

            // 3. Exact 15-byte inline BSD name (fits inline: `< 16`).
            let e2 = make_reg_entry("123456789012345", 4, 0o755, 10, 20, 1_700_000_002);
            assert_eq!(w.write_header(&e2).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"even").unwrap(), 4);

            // 4. Exact 16-byte name -> BSD uses `#1/16`.
            let e3 = make_reg_entry("1234567890123456", 3, 0o600, 1, 2, 1_700_000_003);
            assert_eq!(w.write_header(&e3).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"abc").unwrap(), 3);

            // 5. Short filename containing a space -> BSD uses `#1/7` (odd name + odd data = even).
            let e4 = make_reg_entry("dir/a b.txt", 5, 0o640, 3, 4, 1_700_000_004);
            assert_eq!(w.write_header(&e4).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"world").unwrap(), 5);

            // 6. Long filename with odd name + even data -> total odd -> 1-byte pad.
            let long_name = "this_is_a_very_long_bsd_filename_1234.txt";
            assert_eq!(long_name.len() % 2, 1);
            let e5 = make_reg_entry(long_name, 6, 0o644, 5, 6, 1_700_000_005);
            assert_eq!(w.write_header(&e5).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"123456").unwrap(), 6);

            w.close().unwrap();
        }

        // Verify exact wire encoding for BSD `#1/` markers.
        assert!(out.starts_with(b"!<arch>\n__.SYMDEF       "));
        assert!(out.windows(6).any(|w| w == b"#1/16 "));
        assert!(out.windows(5).any(|w| w == b"#1/7 "));

        let (code, name, entries) = read_all_entries(&out);
        assert_eq!(code, FormatCode::AR_BSD);
        assert_eq!(name.as_deref(), Some("ar (BSD)"));
        assert_eq!(entries.len(), 6);

        assert_eq!(entries[0].0.pathname(), Some("__.SYMDEF"));
        assert_eq!(entries[0].1, b"SYMS");

        assert_eq!(entries[1].0.pathname(), Some("short.txt"));
        assert_eq!(entries[1].0.size(), 5);
        assert_eq!(entries[1].0.mode(), AE_IFREG | 0o644);
        assert_eq!(entries[1].0.uid(), 100);
        assert_eq!(entries[1].0.gid(), 200);
        assert_eq!(entries[1].0.mtime(), 1_700_000_001);
        assert_eq!(entries[1].1, b"hello");

        assert_eq!(entries[2].0.pathname(), Some("123456789012345"));
        assert_eq!(entries[2].1, b"even");

        assert_eq!(entries[3].0.pathname(), Some("1234567890123456"));
        assert_eq!(entries[3].0.size(), 3);
        assert_eq!(entries[3].1, b"abc");

        assert_eq!(entries[4].0.pathname(), Some("a b.txt"));
        assert_eq!(entries[4].0.size(), 5);
        assert_eq!(entries[4].1, b"world");

        assert_eq!(
            entries[5].0.pathname(),
            Some("this_is_a_very_long_bsd_filename_1234.txt")
        );
        assert_eq!(entries[5].0.size(), 6);
        assert_eq!(entries[5].1, b"123456");
    }

    #[test]
    fn bsd_nul_padded_longname_strips_trailing_nuls() {
        // macOS/BSD `ar` NUL-pads `#1/<len>` names to 4-byte boundaries.
        let mut raw = Vec::new();
        raw.extend_from_slice(b"!<arch>\n");
        let name_bytes = b"__.SYMDEF SORTED\0\0\0\0";
        let payload = b"DATA!";
        let total = (name_bytes.len() + payload.len()).to_string();
        raw.extend_from_slice(&raw_ar_header("#1/20", "100", "0", "0", "100644", &total));
        raw.extend_from_slice(name_bytes);
        raw.extend_from_slice(payload);
        raw.push(b'\n'); // 25 is odd -> 1-byte pad

        let (code, name, entries) = read_all_entries(&raw);
        assert_eq!(code, FormatCode::AR_BSD);
        assert_eq!(name.as_deref(), Some("ar (BSD)"));
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("__.SYMDEF SORTED"));
        assert_eq!(entries[0].0.size(), 5);
        assert_eq!(entries[0].1, b"DATA!");
    }

    #[test]
    fn gnu_ar_roundtrip_symtab_strtab_longnames_and_sym64() {
        let strtab_bytes =
            b"very_long_gnu_filename_alpha.txt/\nvery_long_gnu_filename_beta_odd.o/\n";
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            set_format_ar_svr4(&mut w).unwrap();
            w.open_vec(&mut out).unwrap();

            // 1. GNU "/" symbol table (odd size to test padding skip on read).
            let mut sym = ArchiveEntry::new();
            sym.set_pathname("/");
            sym.set_size(7);
            sym.set_mode(0);
            sym.set_mtime(1234, 0);
            assert_eq!(w.write_header(&sym).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"1234567").unwrap(), 7);

            // 2. GNU "/SYM64/" 64-bit symbol table (returned as entry on read).
            let mut sym64 = ArchiveEntry::new();
            sym64.set_pathname("/SYM64/");
            sym64.set_size(8);
            sym64.set_mode(0o644);
            sym64.set_mtime(1235, 0);
            assert_eq!(w.write_header(&sym64).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"SYM64DAT").unwrap(), 8);

            // 3. GNU "//" filename table written across two chunks.
            let mut st = ArchiveEntry::new();
            st.set_pathname("//");
            st.set_size(strtab_bytes.len() as i64);
            assert_eq!(w.write_header(&st).unwrap(), ArchiveStatus::Ok);
            let mid = 20;
            assert_eq!(w.write_data(&strtab_bytes[..mid]).unwrap(), mid);
            assert_eq!(
                w.write_data(&strtab_bytes[mid..]).unwrap(),
                strtab_bytes.len() - mid
            );

            // 4. Short name with embedded space (inline in GNU because '/' terminates).
            let e1 = make_reg_entry("prefix/a b.o", 5, 0o644, 10, 20, 1_700_000_010);
            assert_eq!(w.write_header(&e1).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"12345").unwrap(), 5);

            // 5. Exact 15-byte name (inline in GNU with trailing '/').
            let e2 = make_reg_entry("123456789012345", 2, 0o644, 10, 20, 1_700_000_011);
            assert_eq!(w.write_header(&e2).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"ok").unwrap(), 2);

            // 6. Long name #1 from string table (offset 0).
            let e3 = make_reg_entry(
                "nested/very_long_gnu_filename_alpha.txt",
                9,
                0o644,
                11,
                22,
                1_700_000_012,
            );
            assert_eq!(w.write_header(&e3).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"alpha-dat").unwrap(), 9);

            // 7. Long name #2 from string table (offset 34).
            let e4 = make_reg_entry(
                "very_long_gnu_filename_beta_odd.o",
                4,
                0o755,
                33,
                44,
                1_700_000_013,
            );
            assert_eq!(w.write_header(&e4).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"beta").unwrap(), 4);

            w.close().unwrap();
        }

        // Verify "//" header leaves date/uid/gid/mode blank (spaces), only setting size.
        let strtab_hdr_pos = out
            .windows(16)
            .position(|w| w == b"//              ")
            .unwrap();
        assert_eq!(&out[strtab_hdr_pos + 16..strtab_hdr_pos + 48], &[b' '; 32]);

        let (code, name, entries) = read_all_entries(&out);
        assert_eq!(code, FormatCode::AR_GNU);
        assert_eq!(name.as_deref(), Some("ar (GNU/SVR4)"));
        // "/" and "//" are skipped; "/SYM64/" + 4 regular members remain.
        assert_eq!(entries.len(), 5);

        assert_eq!(entries[0].0.pathname(), Some("/SYM64/"));
        assert_eq!(entries[0].1, b"SYM64DAT");

        assert_eq!(entries[1].0.pathname(), Some("a b.o"));
        assert_eq!(entries[1].1, b"12345");

        assert_eq!(entries[2].0.pathname(), Some("123456789012345"));
        assert_eq!(entries[2].1, b"ok");

        assert_eq!(
            entries[3].0.pathname(),
            Some("very_long_gnu_filename_alpha.txt")
        );
        assert_eq!(entries[3].0.uid(), 11);
        assert_eq!(entries[3].0.gid(), 22);
        assert_eq!(entries[3].1, b"alpha-dat");

        assert_eq!(
            entries[4].0.pathname(),
            Some("very_long_gnu_filename_beta_odd.o")
        );
        assert_eq!(entries[4].0.mode(), AE_IFREG | 0o755);
        assert_eq!(entries[4].1, b"beta");
    }

    #[test]
    fn gnu_strtab_pad_variants_and_windows_backslash_normalization() {
        for pad in [b'\n', b'`', 0u8] {
            let mut raw = Vec::new();
            raw.extend_from_slice(b"!<arch>\n");

            // Windows-style backslash separator `sub\name.obj\\n` + 1-byte pad -> even length.
            let mut table = b"sub\\long_win_file.obj\\\n".to_vec();
            table.push(pad);
            let tlen = table.len().to_string();
            raw.extend_from_slice(&raw_ar_header("//", "", "", "", "", &tlen));
            raw.extend_from_slice(&table);

            raw.extend_from_slice(&raw_ar_header("/0", "10", "0", "0", "100644", "3"));
            raw.extend_from_slice(b"win\n");

            let (code, name, entries) = read_all_entries(&raw);
            assert_eq!(code, FormatCode::AR_GNU);
            assert_eq!(name.as_deref(), Some("ar (GNU/SVR4)"));
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].0.pathname(), Some("sub/long_win_file.obj"));
            assert_eq!(entries[0].1, b"win");
        }
    }

    #[test]
    fn plain_ar_format_upgrades_on_later_variant_clue() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"!<arch>\n");
        raw.extend_from_slice(&raw_ar_header("plain.o", "1", "0", "0", "100644", "2"));
        raw.extend_from_slice(b"ab");
        raw.extend_from_slice(&raw_ar_header("gnu.o/", "2", "0", "0", "100644", "2"));
        raw.extend_from_slice(b"cd");

        let mut r = open_ar_reader(&raw);
        let (e1, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("plain.o"));
        assert_eq!(r.format(), FormatCode::AR);
        assert_eq!(r.format_name(), Some("ar"));

        // Skip entry 1 implicitly by moving directly to entry 2.
        let (e2, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("gnu.o"));
        assert_eq!(r.format(), FormatCode::AR_GNU);
        assert_eq!(r.format_name(), Some("ar (GNU/SVR4)"));

        let mut buf = [0u8; 8];
        let n = r.read_data(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"cd");
        assert!(r.next_header().unwrap().is_none());
    }

    #[test]
    fn streaming_large_payload_and_skip_behavior() {
        let large_size: usize = 150_000;
        let large_payload: Vec<u8> = (0..large_size).map(|i| (i % 251) as u8).collect();

        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            set_format_ar_bsd(&mut w).unwrap();
            w.open_vec(&mut out).unwrap();

            let e1 = make_reg_entry("skip_me_odd_entry_name.bin", 123, 0o644, 0, 0, 10);
            w.write_header(&e1).unwrap();
            w.write_data_all(&[0xAA; 123]).unwrap();

            let e2 = make_reg_entry("big.bin", large_size as i64, 0o644, 0, 0, 20);
            w.write_header(&e2).unwrap();
            // Attempting to write past declared size is clamped cleanly.
            let mut oversized = large_payload.clone();
            oversized.extend_from_slice(b"EXTRA_IGNORED");
            let written = w.write_data(&oversized).unwrap();
            assert_eq!(written, large_size);

            w.close().unwrap();
        }

        let mut r = open_ar_reader(&out);
        let (e1, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("skip_me_odd_entry_name.bin"));
        r.read_data_skip().unwrap();

        let (e2, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("big.bin"));
        assert_eq!(e2.size(), large_size as i64);

        // Verify read_data_block streams in bounded chunks <= STREAM_CHUNK_SIZE.
        let mut collected = Vec::new();
        let mut expected_off = 0i64;
        let mut chunks = 0usize;
        while let Some((chunk, off)) = r.read_data_block().unwrap() {
            assert_eq!(off, expected_off);
            assert!(chunk.len() <= STREAM_CHUNK_SIZE);
            expected_off += chunk.len() as i64;
            collected.extend_from_slice(chunk);
            chunks += 1;
        }
        assert!(chunks >= 3);
        assert_eq!(collected, large_payload);
        assert!(r.next_header().unwrap().is_none());
    }

    #[test]
    fn reader_error_cases() {
        // 1. Bad header trailer magic.
        let mut bad_fmag = b"!<arch>\n".to_vec();
        let mut h = raw_ar_header("a.o", "0", "0", "0", "100644", "0");
        h[58] = b'X';
        bad_fmag.extend_from_slice(&h);
        let mut r = open_ar_reader(&bad_fmag);
        let err = r.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Incorrect file header signature"));

        // 2. All-space empty filename.
        let mut empty_name = b"!<arch>\n".to_vec();
        empty_name.extend_from_slice(&raw_ar_header(
            "                ",
            "0",
            "0",
            "0",
            "100644",
            "0",
        ));
        let mut r = open_ar_reader(&empty_name);
        let err = r.next_header().unwrap_err();
        assert!(err.message().contains("empty filename"));

        // 3. Invalid "//" size (0).
        let mut zero_strtab = b"!<arch>\n".to_vec();
        zero_strtab.extend_from_slice(&raw_ar_header("//", "", "", "", "", "0"));
        let mut r = open_ar_reader(&zero_strtab);
        let err = r.next_header().unwrap_err();
        assert!(err.message().contains("Invalid filename table size"));

        // 4. Duplicate "//" filename table.
        let mut dup_strtab = b"!<arch>\n".to_vec();
        dup_strtab.extend_from_slice(&raw_ar_header("//", "", "", "", "", "4"));
        dup_strtab.extend_from_slice(b"ab/\n");
        dup_strtab.extend_from_slice(&raw_ar_header("//", "", "", "", "", "4"));
        dup_strtab.extend_from_slice(b"cd/\n");
        let mut r = open_ar_reader(&dup_strtab);
        let err = r.next_header().unwrap_err();
        assert!(err.message().contains("More than one filename table"));

        // 5. Malformed "//" string table (missing "/\n" terminator).
        let mut bad_strtab = b"!<arch>\n".to_vec();
        bad_strtab.extend_from_slice(&raw_ar_header("//", "", "", "", "", "6"));
        bad_strtab.extend_from_slice(b"abcdef");
        let mut r = open_ar_reader(&bad_strtab);
        let err = r.next_header().unwrap_err();
        assert!(err.message().contains("Invalid string table"));

        // 6. GNU "/0" without string table.
        let mut no_strtab = b"!<arch>\n".to_vec();
        no_strtab.extend_from_slice(&raw_ar_header("/0", "0", "0", "0", "100644", "0"));
        let mut r = open_ar_reader(&no_strtab);
        let err = r.next_header().unwrap_err();
        assert!(err.message().contains("Can't find long filename"));

        // 7. GNU "/99" out of range of string table.
        let mut oob_strtab = b"!<arch>\n".to_vec();
        oob_strtab.extend_from_slice(&raw_ar_header("//", "", "", "", "", "4"));
        oob_strtab.extend_from_slice(b"ab/\n");
        oob_strtab.extend_from_slice(&raw_ar_header("/99", "0", "0", "0", "100644", "0"));
        let mut r = open_ar_reader(&oob_strtab);
        let err = r.next_header().unwrap_err();
        assert!(err.message().contains("Can't find long filename"));

        // 8. BSD "#1/20" larger than entry size (10).
        let mut bad_bsd_len = b"!<arch>\n".to_vec();
        bad_bsd_len.extend_from_slice(&raw_ar_header("#1/20", "0", "0", "0", "100644", "10"));
        let mut r = open_ar_reader(&bad_bsd_len);
        let err = r.next_header().unwrap_err();
        assert!(err.message().contains("Bad input file size"));

        // 9. BSD "#1/" exceeding 1 MiB limit.
        let mut huge_bsd_len = b"!<arch>\n".to_vec();
        huge_bsd_len.extend_from_slice(&raw_ar_header(
            "#1/2000000",
            "0",
            "0",
            "0",
            "100644",
            "3000000",
        ));
        let mut r = open_ar_reader(&huge_bsd_len);
        let err = r.next_header().unwrap_err();
        assert!(err.message().contains("Bad input file size"));

        // 10. Truncated BSD long filename.
        let mut trunc_bsd_name = b"!<arch>\n".to_vec();
        trunc_bsd_name.extend_from_slice(&raw_ar_header("#1/16", "0", "0", "0", "100644", "20"));
        trunc_bsd_name.extend_from_slice(b"short");
        let mut r = open_ar_reader(&trunc_bsd_name);
        let err = r.next_header().unwrap_err();
        assert!(err.message().contains("Truncated input file"));

        // 11. Truncated member data.
        let mut trunc_data = b"!<arch>\n".to_vec();
        trunc_data.extend_from_slice(&raw_ar_header("a.o", "0", "0", "0", "100644", "10"));
        trunc_data.extend_from_slice(b"1234");
        let mut r = open_ar_reader(&trunc_data);
        let _ = r.next_header().unwrap().unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(r.read_data(&mut buf).unwrap(), 4);
        assert_eq!(&buf, b"1234");
        let err = r.read_data(&mut buf).unwrap_err();
        assert!(err.message().contains("Truncated ar archive"));

        // 12. Truncated member padding byte.
        let mut trunc_pad = b"!<arch>\n".to_vec();
        trunc_pad.extend_from_slice(&raw_ar_header("a.o", "0", "0", "0", "100644", "3"));
        trunc_pad.extend_from_slice(b"abc"); // missing trailing '\n'
        let mut r = open_ar_reader(&trunc_pad);
        let _ = r.next_header().unwrap().unwrap();
        let mut buf3 = [0u8; 3];
        assert_eq!(r.read_data(&mut buf3).unwrap(), 3);
        assert_eq!(&buf3, b"abc");
        let err = r.read_data(&mut buf3).unwrap_err();
        assert!(err.is_fatal());

        // 13. Truncated GNU "//" claiming large size on tiny buffer (no OOM).
        let mut bomb_strtab = b"!<arch>\n".to_vec();
        bomb_strtab.extend_from_slice(&raw_ar_header("//", "", "", "", "", "50000000"));
        bomb_strtab.extend_from_slice(b"tiny");
        let mut r = open_ar_reader(&bomb_strtab);
        let err = r.next_header().unwrap_err();
        assert!(err.message().contains("Truncated input file"));
    }

    #[test]
    fn writer_warnings_and_recovery() {
        // Test BSD writer validation warnings + recovery into a valid archive.
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            set_format_ar_bsd(&mut w).unwrap();
            w.open_vec(&mut out).unwrap();

            // Empty pathname.
            let empty = ArchiveEntry::new();
            assert_eq!(w.write_header(&empty).unwrap(), ArchiveStatus::Warn);
            assert_eq!(w.error_string(), Some("Invalid filename"));

            // Trailing slash pathname.
            let mut trailing = make_reg_entry("dir/", 0, 0o644, 0, 0, 0);
            assert_eq!(w.write_header(&trailing).unwrap(), ArchiveStatus::Warn);
            assert_eq!(w.error_string(), Some("Invalid filename"));

            // Non-regular filetypes rejected.
            for ft in [AE_IFDIR, AE_IFLNK, AE_IFIFO] {
                trailing.set_pathname("special");
                trailing.set_filetype(ft);
                assert_eq!(w.write_header(&trailing).unwrap(), ArchiveStatus::Warn);
                assert_eq!(
                    w.error_string(),
                    Some("Regular file required for non-pseudo member")
                );
            }

            // Overflowing mtime / uid / gid / mode / size.
            let bad_mtime = make_reg_entry("a.o", 0, 0o644, 0, 0, -1);
            assert_eq!(w.write_header(&bad_mtime).unwrap(), ArchiveStatus::Warn);
            assert_eq!(w.error_string(), Some("File modification time too large"));

            let bad_uid = make_reg_entry("a.o", 0, 0o644, 1_000_000, 0, 0);
            assert_eq!(w.write_header(&bad_uid).unwrap(), ArchiveStatus::Warn);
            assert_eq!(w.error_string(), Some("Numeric user ID too large"));

            let bad_gid = make_reg_entry("a.o", 0, 0o644, 0, 1_000_000, 0);
            assert_eq!(w.write_header(&bad_gid).unwrap(), ArchiveStatus::Warn);
            assert_eq!(w.error_string(), Some("Numeric group ID too large"));

            let mut bad_mode = make_reg_entry("a.o", 0, 0o644, 0, 0, 0);
            bad_mode.set_mode(0o200_000_000);
            assert_eq!(w.write_header(&bad_mode).unwrap(), ArchiveStatus::Warn);
            assert_eq!(w.error_string(), Some("Numeric mode too large"));

            let bad_size = make_reg_entry("a.o", 10_000_000_000, 0o644, 0, 0, 0);
            assert_eq!(w.write_header(&bad_size).unwrap(), ArchiveStatus::Warn);
            assert_eq!(w.error_string(), Some("File size out of range"));

            // Valid entry written cleanly after all warnings!
            let good = make_reg_entry("good.o", 4, 0o644, 1, 2, 100);
            assert_eq!(w.write_header(&good).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"GOOD").unwrap(), 4);
            assert_eq!(w.finish_entry().unwrap(), ArchiveStatus::Ok);

            // Entry with unwritten remaining bytes triggers Warn in finish_entry.
            let partial = make_reg_entry("partial.o", 4, 0o644, 1, 2, 101);
            assert_eq!(w.write_header(&partial).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"PA").unwrap(), 2);
            assert_eq!(w.finish_entry().unwrap(), ArchiveStatus::Warn);
            assert_eq!(
                w.error_string(),
                Some("Entry remaining bytes larger than 0")
            );

            w.close().unwrap();
        }

        // Verify GNU writer string table warnings.
        let mut gnu_out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            set_format_ar_svr4(&mut w).unwrap();
            w.open_vec(&mut gnu_out).unwrap();

            // Long name without prior "//" string table.
            let long_e = make_reg_entry("this_name_is_longer_than_15.txt", 2, 0o644, 0, 0, 0);
            assert_eq!(w.write_header(&long_e).unwrap(), ArchiveStatus::Warn);
            assert_eq!(w.error_string(), Some("Can't find string table"));

            // Write "//" string table.
            let mut st = ArchiveEntry::new();
            st.set_pathname("//");
            st.set_size(20);
            assert_eq!(w.write_header(&st).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"known_long_file.o/\n\n").unwrap(), 20);
            assert_eq!(w.finish_entry().unwrap(), ArchiveStatus::Ok);

            // Long name absent from string table.
            assert_eq!(w.write_header(&long_e).unwrap(), ArchiveStatus::Warn);
            assert_eq!(w.error_string(), Some("Invalid string table"));

            // Duplicate "//" string table rejected during write_data.
            let mut st2 = ArchiveEntry::new();
            st2.set_pathname("//");
            st2.set_size(4);
            assert_eq!(w.write_header(&st2).unwrap(), ArchiveStatus::Ok);
            let err = w.write_data(b"ab/\n").unwrap_err();
            assert!(err.is_warn());
            assert_eq!(err.message(), "More than one string tables exist");
        }
    }
}
