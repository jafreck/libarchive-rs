//! GNU TAR (`gnutar`) format writer (`archive_write_set_format_gnutar.c`).
//!
//! Implements GNU tar `'L'` longname and `'K'` longlink headers, base-256
//! encoding for large `uid`/`gid`/`size` fields, `hdrcharset` translation,
//! and O(1)-memory streaming data/padding output.

use std::borrow::Cow;

use libarchive_core::codes::FormatCode;
use libarchive_core::error::{
    err_combine, ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT,
    ARCHIVE_ERRNO_MISC,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::StringConv;
use libarchive_engine::{option_header_charset, WriteContext, WriteFormat, WriteFormatFactory};
use libarchive_entry::{ArchiveEntry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG};

use crate::write_ustar::{
    block_padding_512, convert_entry_field, copy_const, entry_has_pathname, format_256,
    normalize_tar_entry, sconv_charset_name, ERANGE, TAR_BLOCK_SIZE,
};

// ---------------------------------------------------------------------------
// Structure of GNU TAR 512-byte header
// ---------------------------------------------------------------------------

const GNUTAR_NAME_OFFSET: usize = 0;
const GNUTAR_NAME_SIZE: usize = 100;
const GNUTAR_MODE_OFFSET: usize = 100;
const GNUTAR_MODE_SIZE: usize = 7;
const GNUTAR_UID_OFFSET: usize = 108;
const GNUTAR_UID_SIZE: usize = 7;
const GNUTAR_UID_MAX_SIZE: usize = 8;
const GNUTAR_GID_OFFSET: usize = 116;
const GNUTAR_GID_SIZE: usize = 7;
const GNUTAR_GID_MAX_SIZE: usize = 8;
const GNUTAR_SIZE_OFFSET: usize = 124;
const GNUTAR_SIZE_SIZE: usize = 11;
const GNUTAR_SIZE_MAX_SIZE: usize = 12;
const GNUTAR_MTIME_OFFSET: usize = 136;
const GNUTAR_MTIME_SIZE: usize = 11;
const GNUTAR_CHECKSUM_OFFSET: usize = 148;
const GNUTAR_TYPEFLAG_OFFSET: usize = 156;
const GNUTAR_LINKNAME_OFFSET: usize = 157;
const GNUTAR_LINKNAME_SIZE: usize = 100;
const GNUTAR_MAGIC_OFFSET: usize = 257;
const GNUTAR_UNAME_OFFSET: usize = 265;
const GNUTAR_UNAME_SIZE: usize = 32;
const GNUTAR_GNAME_OFFSET: usize = 297;
const GNUTAR_GNAME_SIZE: usize = 32;
const GNUTAR_RDEVMAJOR_OFFSET: usize = 329;
const GNUTAR_RDEVMAJOR_SIZE: usize = 6;
const GNUTAR_RDEVMINOR_OFFSET: usize = 337;
const GNUTAR_RDEVMINOR_SIZE: usize = 6;

/// Pre-filled 512-byte GNU tar template header matching `archive_write_set_format_gnutar.c`.
const fn build_gnutar_template_header() -> [u8; TAR_BLOCK_SIZE] {
    let mut h = [0u8; TAR_BLOCK_SIZE];
    // Mode, null termination: 8 bytes
    copy_const(&mut h, GNUTAR_MODE_OFFSET, b"0000000\0");
    // UID, null termination: 8 bytes
    copy_const(&mut h, GNUTAR_UID_OFFSET, b"0000000\0");
    // GID, null termination: 8 bytes
    copy_const(&mut h, GNUTAR_GID_OFFSET, b"0000000\0");
    // Size, null termination: 12 bytes
    copy_const(&mut h, GNUTAR_SIZE_OFFSET, b"00000000000\0");
    // Mtime, null termination: 12 bytes
    copy_const(&mut h, GNUTAR_MTIME_OFFSET, b"00000000000\0");
    // Initial checksum value: 8 spaces
    copy_const(&mut h, GNUTAR_CHECKSUM_OFFSET, b"        ");
    // Typeflag: '0' = regular file
    h[GNUTAR_TYPEFLAG_OFFSET] = b'0';
    // Magic: 8 bytes ("ustar  \0")
    copy_const(&mut h, GNUTAR_MAGIC_OFFSET, b"ustar  \0");
    // rdevmajor & rdevminor are null-filled in GNU tar template
    h
}

const TEMPLATE_HEADER: [u8; TAR_BLOCK_SIZE] = build_gnutar_template_header();

// ---------------------------------------------------------------------------
// GNU tar numeric formatters
// ---------------------------------------------------------------------------

/// Format `v` as zero-padded octal into `field`, clamping negative values to 0
/// (matching `format_octal` in `archive_write_set_format_gnutar.c`).
fn format_octal_gnutar(v: i64, field: &mut [u8]) -> bool {
    let mut val = v.max(0) as u64;
    for byte in field.iter_mut().rev() {
        *byte = b'0' + (val & 7) as u8;
        val >>= 3;
    }
    if val == 0 {
        return true;
    }
    field.fill(b'7');
    false
}

/// Format `v` into `field[..maxsize]` using `size` octal digits when it fits,
/// otherwise falling back to base-256 across `maxsize` bytes (matching
/// `format_number` in `archive_write_set_format_gnutar.c`).
fn format_number_gnutar(v: i64, field: &mut [u8], size: usize, maxsize: usize) -> bool {
    let limit = 1i128 << (size * 3);
    if i128::from(v) < limit {
        return format_octal_gnutar(v, &mut field[..size]);
    }
    format_256(v, &mut field[..maxsize]);
    true
}

/// Format a 512-byte GNU tar header into `h`.
#[allow(clippy::too_many_arguments)]
fn format_gnutar_header(
    ctx: &mut WriteContext<'_>,
    h: &mut [u8; TAR_BLOCK_SIZE],
    entry: &ArchiveEntry,
    tartype: u8,
    pathname: &[u8],
    linkname: &[u8],
    uname: &[u8],
    gname: &[u8],
) -> ArchiveResult<()> {
    let mut failed: Option<ArchiveError> = None;
    h.copy_from_slice(&TEMPLATE_HEADER);

    let name_len = pathname.len().min(GNUTAR_NAME_SIZE);
    h[GNUTAR_NAME_OFFSET..GNUTAR_NAME_OFFSET + name_len].copy_from_slice(&pathname[..name_len]);

    if !linkname.is_empty() {
        let link_len = linkname.len().min(GNUTAR_LINKNAME_SIZE);
        h[GNUTAR_LINKNAME_OFFSET..GNUTAR_LINKNAME_OFFSET + link_len]
            .copy_from_slice(&linkname[..link_len]);
    }

    if !uname.is_empty() {
        let uname_len = uname.len().min(GNUTAR_UNAME_SIZE);
        h[GNUTAR_UNAME_OFFSET..GNUTAR_UNAME_OFFSET + uname_len]
            .copy_from_slice(&uname[..uname_len]);
    }

    if !gname.is_empty() {
        let gname_len = gname.len().min(GNUTAR_GNAME_SIZE);
        h[GNUTAR_GNAME_OFFSET..GNUTAR_GNAME_OFFSET + gname_len]
            .copy_from_slice(&gname[..gname_len]);
    }

    // Truncating mode to 0o7777 ensures it always fits in 7 octal digits.
    format_octal_gnutar(
        i64::from(entry.mode() & 0o7777),
        &mut h[GNUTAR_MODE_OFFSET..GNUTAR_MODE_OFFSET + GNUTAR_MODE_SIZE],
    );

    if !format_number_gnutar(
        entry.uid(),
        &mut h[GNUTAR_UID_OFFSET..GNUTAR_UID_OFFSET + GNUTAR_UID_MAX_SIZE],
        GNUTAR_UID_SIZE,
        GNUTAR_UID_MAX_SIZE,
    ) {
        let err = ArchiveError::failed(
            ERANGE,
            format!(
                "Numeric user ID {} too large for gnutar format",
                entry.uid()
            ),
        );
        ctx.set_error(err.errno(), err.message());
        failed = Some(err);
    }

    if !format_number_gnutar(
        entry.gid(),
        &mut h[GNUTAR_GID_OFFSET..GNUTAR_GID_OFFSET + GNUTAR_GID_MAX_SIZE],
        GNUTAR_GID_SIZE,
        GNUTAR_GID_MAX_SIZE,
    ) {
        let err = ArchiveError::failed(
            ERANGE,
            format!(
                "Numeric group ID {} too large for gnutar format",
                entry.gid()
            ),
        );
        ctx.set_error(err.errno(), err.message());
        failed = Some(err);
    }

    if !format_number_gnutar(
        entry.size(),
        &mut h[GNUTAR_SIZE_OFFSET..GNUTAR_SIZE_OFFSET + GNUTAR_SIZE_MAX_SIZE],
        GNUTAR_SIZE_SIZE,
        GNUTAR_SIZE_MAX_SIZE,
    ) {
        let err = ArchiveError::failed(ERANGE, "File size out of range");
        ctx.set_error(err.errno(), err.message());
        failed = Some(err);
    }

    // 33-bit octal mtime (does not overflow until 2106).
    format_octal_gnutar(
        entry.mtime(),
        &mut h[GNUTAR_MTIME_OFFSET..GNUTAR_MTIME_OFFSET + GNUTAR_MTIME_SIZE],
    );

    if entry.filetype() == AE_IFBLK || entry.filetype() == AE_IFCHR {
        if !format_octal_gnutar(
            i64::from(entry.rdevmajor()),
            &mut h[GNUTAR_RDEVMAJOR_OFFSET..GNUTAR_RDEVMAJOR_OFFSET + GNUTAR_RDEVMAJOR_SIZE],
        ) {
            let err =
                ArchiveError::failed(ERANGE, "Major device number too large for gnutar format");
            ctx.set_error(err.errno(), err.message());
            failed = Some(err);
        }

        if !format_octal_gnutar(
            i64::from(entry.rdevminor()),
            &mut h[GNUTAR_RDEVMINOR_OFFSET..GNUTAR_RDEVMINOR_OFFSET + GNUTAR_RDEVMINOR_SIZE],
        ) {
            let err =
                ArchiveError::failed(ERANGE, "Minor device number too large for gnutar format");
            ctx.set_error(err.errno(), err.message());
            failed = Some(err);
        }
    }

    h[GNUTAR_TYPEFLAG_OFFSET] = tartype;

    let checksum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[GNUTAR_CHECKSUM_OFFSET + 6] = 0; // byte +7 is already ' ' from template
    format_octal_gnutar(
        i64::from(checksum),
        &mut h[GNUTAR_CHECKSUM_OFFSET..GNUTAR_CHECKSUM_OFFSET + 6],
    );

    if let Some(err) = failed {
        return Err(err);
    }
    Ok(())
}

/// Write a GNU `'K'` (LongLink) or `'L'` (LongName) metadata header and its
/// NUL-terminated payload padded to a 512-byte boundary.
fn write_gnu_long_block(
    ctx: &mut WriteContext<'_>,
    tartype: u8,
    header_name: &[u8],
    payload: &[u8],
) -> ArchiveResult<()> {
    let total_len = payload
        .len()
        .checked_add(1)
        .ok_or_else(|| ArchiveError::failed(ERANGE, "Long name/link length overflow"))?;
    let total_len_i64 = i64::try_from(total_len)
        .map_err(|_| ArchiveError::failed(ERANGE, "Long name/link length overflow"))?;

    let mut temp = ArchiveEntry::new();
    temp.set_size(total_len_i64);

    let mut buff = [0u8; TAR_BLOCK_SIZE];
    format_gnutar_header(
        ctx,
        &mut buff,
        &temp,
        tartype,
        header_name,
        b"",
        b"root",
        b"wheel",
    )?;

    ctx.write_output(&buff)?;
    ctx.write_output(payload)?;
    ctx.write_output(&[0u8])?;
    let pad = block_padding_512(total_len as u64);
    if pad > 0 {
        ctx.write_nulls(pad)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GnutarWriteFormat
// ---------------------------------------------------------------------------

/// Streaming GNU TAR archive writer implementing [`WriteFormat`].
#[derive(Debug, Default)]
pub struct GnutarWriteFormat {
    entry_bytes_remaining: u64,
    entry_padding: u64,
    opt_sconv: Option<StringConv>,
}

impl GnutarWriteFormat {
    /// Construct a new GNU TAR writer.
    pub fn new() -> Self {
        Self::default()
    }
}

impl WriteFormat for GnutarWriteFormat {
    fn name(&self) -> &str {
        "gnutar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::TAR_GNUTAR
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("GNU tar")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        option_header_charset("gnutar", key, value, &mut self.opt_sconv)
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        if !entry_has_pathname(entry) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Can't record entry in tar file without pathname",
            ));
        }

        let effective = normalize_tar_entry(entry);
        let sconv = self.opt_sconv.as_ref();
        let mut status = ArchiveStatus::Ok;

        // Determine main entry typeflag before emitting any 'K'/'L' headers so
        // unsupported filetypes never leave orphan long-header blocks in the stream.
        let tartype = if effective.hardlink_is_set() {
            b'1'
        } else {
            match effective.filetype() {
                AE_IFREG => b'0',
                AE_IFLNK => b'2',
                AE_IFCHR => b'3',
                AE_IFBLK => b'4',
                AE_IFDIR => b'5',
                AE_IFIFO => b'6',
                _ => {
                    return Err(ctx.entry_filetype_unsupported(&effective, "gnutar"));
                }
            }
        };

        // Translate pathname, uname, gname, and linkname.
        let pathname: Cow<'_, [u8]> = match convert_entry_field(
            effective.pathname_bytes(),
            effective.pathname_lossy(),
            sconv,
        )? {
            Some(cf) => {
                if cf.had_errors {
                    if cf.has_mbs_fallback {
                        let display = effective.pathname_lossy().unwrap_or(Cow::Borrowed(""));
                        ctx.set_error(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!(
                                "Can't translate pathname '{}' to {}",
                                display,
                                sconv_charset_name(sconv)
                            ),
                        );
                        status = err_combine(status, ArchiveStatus::Warn);
                    } else {
                        let err = ArchiveError::failed(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!("Can't translate pathname to {}", sconv_charset_name(sconv)),
                        );
                        ctx.set_error(err.errno(), err.message());
                        return Err(err);
                    }
                }
                cf.bytes
            }
            None => Cow::Borrowed(&[]),
        };

        let uname: Cow<'_, [u8]> =
            match convert_entry_field(effective.uname_bytes(), effective.uname_lossy(), sconv)? {
                Some(cf) => {
                    if cf.had_errors {
                        let display = effective.uname_lossy().unwrap_or(Cow::Borrowed(""));
                        ctx.set_error(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!(
                                "Can't translate uname '{}' to {}",
                                display,
                                sconv_charset_name(sconv)
                            ),
                        );
                        status = err_combine(status, ArchiveStatus::Warn);
                    }
                    cf.bytes
                }
                None => Cow::Borrowed(&[]),
            };

        let gname: Cow<'_, [u8]> =
            match convert_entry_field(effective.gname_bytes(), effective.gname_lossy(), sconv)? {
                Some(cf) => {
                    if cf.had_errors {
                        let display = effective.gname_lossy().unwrap_or(Cow::Borrowed(""));
                        ctx.set_error(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!(
                                "Can't translate gname '{}' to {}",
                                display,
                                sconv_charset_name(sconv)
                            ),
                        );
                        status = err_combine(status, ArchiveStatus::Warn);
                    }
                    cf.bytes
                }
                None => Cow::Borrowed(&[]),
            };

        let mut linkname: Cow<'_, [u8]> = Cow::Borrowed(&[]);
        if let Some(cf) = convert_entry_field(
            effective.hardlink_bytes(),
            effective.hardlink_lossy(),
            sconv,
        )? {
            if cf.had_errors {
                let display = effective.hardlink_lossy().unwrap_or(Cow::Borrowed(""));
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Can't translate linkname '{}' to {}",
                        display,
                        sconv_charset_name(sconv)
                    ),
                );
                status = err_combine(status, ArchiveStatus::Warn);
            }
            linkname = cf.bytes;
        }
        if linkname.is_empty() {
            if let Some(cf) =
                convert_entry_field(effective.symlink_bytes(), effective.symlink_lossy(), sconv)?
            {
                if cf.had_errors {
                    let display = effective.symlink_lossy().unwrap_or(Cow::Borrowed(""));
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Can't translate linkname '{}' to {}",
                            display,
                            sconv_charset_name(sconv)
                        ),
                    );
                    status = err_combine(status, ArchiveStatus::Warn);
                }
                linkname = cf.bytes;
            }
        }

        // Format main header first so validation failures (e.g. device numbers)
        // never emit orphan 'K' or 'L' blocks into the archive stream.
        let mut main_buff = [0u8; TAR_BLOCK_SIZE];
        format_gnutar_header(
            ctx,
            &mut main_buff,
            &effective,
            tartype,
            &pathname,
            &linkname,
            &uname,
            &gname,
        )?;

        // Emit 'K' header if linkname exceeds 100 bytes.
        if linkname.len() > GNUTAR_LINKNAME_SIZE {
            write_gnu_long_block(ctx, b'K', b"././@LongLink", &linkname)?;
        }

        // Emit 'L' header if pathname exceeds 100 bytes.
        if pathname.len() > GNUTAR_NAME_SIZE {
            write_gnu_long_block(ctx, b'L', b"././@LongName", &pathname)?;
        }

        ctx.write_output(&main_buff)?;

        let remaining = u64::try_from(effective.size()).unwrap_or(0);
        self.entry_bytes_remaining = remaining;
        self.entry_padding = block_padding_512(remaining);
        Ok(status)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        let to_write = (data.len() as u64).min(self.entry_bytes_remaining) as usize;
        if to_write == 0 {
            return Ok(0);
        }
        self.entry_bytes_remaining -= to_write as u64;
        ctx.write_output(&data[..to_write])?;
        Ok(to_write)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let nulls = self
            .entry_bytes_remaining
            .saturating_add(self.entry_padding);
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        if nulls > 0 {
            ctx.write_nulls(nulls)?;
        }
        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        ctx.write_nulls((TAR_BLOCK_SIZE * 2) as u64)?;
        Ok(ArchiveStatus::Ok)
    }
}

/// Factory for [`GnutarWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct GnutarWriteFormatFactory;

impl WriteFormatFactory for GnutarWriteFormatFactory {
    fn name(&self) -> &'static str {
        "gnutar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::TAR_GNUTAR
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(GnutarWriteFormat::new())
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::TarReadFormat;
    use libarchive_engine::{ArchiveReader, ArchiveWriter, VecWriteSink};
    use libarchive_entry::AE_IFSOCK;

    fn read_back(archive_bytes: &[u8]) -> (FormatCode, Vec<(ArchiveEntry, Vec<u8>)>) {
        let mut reader = ArchiveReader::new();
        reader
            .register_format(Box::new(TarReadFormat::new()))
            .unwrap();
        reader.open_memory(archive_bytes).unwrap();
        let mut out = Vec::new();
        let mut fmt = FormatCode::NONE;
        while let Some((entry, _)) = reader.next_header().unwrap() {
            fmt = reader.format();
            let mut body = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read_data(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            out.push((entry, body));
        }
        (fmt, out)
    }

    #[test]
    fn gnutar_roundtrip_longname_longlink_base256_and_devices() {
        let long_path = format!("deep/{}/file.dat", "segment_".repeat(30));
        let long_link = format!("../target/{}/dest.dat", "sub_".repeat(35));
        assert!(long_path.len() > 200);
        assert!(long_link.len() > 150);

        let mut bytes = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            writer
                .set_format(Box::new(GnutarWriteFormat::new()))
                .unwrap();
            writer.open_vec(&mut bytes).unwrap();

            // 1. Long pathname + base-256 uid/gid (> 7 octal digits = 2_097_151)
            let mut e1 = ArchiveEntry::new();
            e1.set_pathname(&long_path);
            e1.set_filetype(AE_IFREG);
            e1.set_perm(0o750);
            e1.set_uid(5_000_000);
            e1.set_gid(9_000_000_000);
            e1.set_uname("developer");
            e1.set_gname("engineering");
            e1.set_mtime(1_710_000_000, 0);
            e1.set_size(12);
            assert_eq!(writer.write_header(&e1).unwrap(), ArchiveStatus::Ok);
            assert_eq!(writer.write_data(b"gnu payload!").unwrap(), 12);

            // 2. Long symlink (> 100 bytes -> 'K' header) + long pathname (> 100 bytes -> 'L' header)
            let mut e2 = ArchiveEntry::new();
            e2.set_pathname(&format!("links/{}", "l".repeat(120)));
            e2.set_filetype(AE_IFLNK);
            e2.set_perm(0o777);
            e2.set_symlink(&long_link);
            assert_eq!(writer.write_header(&e2).unwrap(), ArchiveStatus::Ok);

            // 3. Hardlink with long target
            let mut e3 = ArchiveEntry::new();
            e3.set_pathname("short_hardlink");
            e3.set_filetype(AE_IFREG);
            e3.set_perm(0o644);
            e3.set_hardlink(&long_path);
            e3.set_size(12); // must be forced to 0
            assert_eq!(writer.write_header(&e3).unwrap(), ArchiveStatus::Ok);

            // 4. Directory gaining trailing '/'
            let mut e4 = ArchiveEntry::new();
            e4.set_pathname("mydir");
            e4.set_filetype(AE_IFDIR);
            e4.set_perm(0o755);
            assert_eq!(writer.write_header(&e4).unwrap(), ArchiveStatus::Ok);

            // 5. Char device + FIFO
            let mut e5 = ArchiveEntry::new();
            e5.set_pathname("dev/zero");
            e5.set_filetype(AE_IFCHR);
            e5.set_perm(0o666);
            e5.set_rdevmajor(1);
            e5.set_rdevminor(5);
            assert_eq!(writer.write_header(&e5).unwrap(), ArchiveStatus::Ok);

            let mut e6 = ArchiveEntry::new();
            e6.set_pathname("fifo");
            e6.set_filetype(AE_IFIFO);
            e6.set_perm(0o600);
            assert_eq!(writer.write_header(&e6).unwrap(), ArchiveStatus::Ok);

            writer.close().unwrap();
        }

        // First header is the 'L' LongName block with GNU magic "ustar  \0"
        assert_eq!(&bytes[257..265], b"ustar  \0");
        assert_eq!(bytes[GNUTAR_TYPEFLAG_OFFSET], b'L');
        assert_eq!(&bytes[0..13], b"././@LongName");
        assert!(bytes[bytes.len() - 1024..].iter().all(|&b| b == 0));

        let (fmt, entries) = read_back(&bytes);
        assert_eq!(fmt, FormatCode::TAR_GNUTAR);
        assert_eq!(entries.len(), 6);

        assert_eq!(entries[0].0.pathname(), Some(long_path.as_str()));
        assert_eq!(entries[0].0.uid(), 5_000_000);
        assert_eq!(entries[0].0.gid(), 9_000_000_000);
        assert_eq!(entries[0].0.uname(), Some("developer"));
        assert_eq!(entries[0].0.gname(), Some("engineering"));
        assert_eq!(entries[0].1, b"gnu payload!");

        let expected_e2_path = format!("links/{}", "l".repeat(120));
        assert_eq!(entries[1].0.pathname(), Some(expected_e2_path.as_str()));
        assert_eq!(entries[1].0.filetype(), AE_IFLNK);
        assert_eq!(entries[1].0.symlink(), Some(long_link.as_str()));

        assert_eq!(entries[2].0.pathname(), Some("short_hardlink"));
        assert_eq!(entries[2].0.hardlink(), Some(long_path.as_str()));
        assert_eq!(entries[2].0.size(), 0);

        assert_eq!(entries[3].0.pathname(), Some("mydir/"));
        assert_eq!(entries[3].0.filetype(), AE_IFDIR);

        assert_eq!(entries[4].0.filetype(), AE_IFCHR);
        assert_eq!(entries[4].0.rdevmajor(), 1);
        assert_eq!(entries[4].0.rdevminor(), 5);

        assert_eq!(entries[5].0.filetype(), AE_IFIFO);
    }

    #[test]
    fn gnutar_base256_size_header_encoding() {
        // Verify >8 GiB file size encodes in 12-byte base-256 without buffering data.
        let mut base =
            libarchive_core::state::ArchiveBase::new(libarchive_core::state::ArchiveMagic::Write);
        let mut chain = libarchive_engine::WriteFilterChain::new(Box::new(VecWriteSink::new()));
        chain.open().unwrap();
        let mut pass = libarchive_engine::WritePassphraseStore::new();
        let mut ctx = WriteContext::new(&mut base, &mut chain, &mut pass);

        let mut e = ArchiveEntry::new();
        e.set_pathname("huge.img");
        e.set_filetype(AE_IFREG);
        e.set_perm(0o644);
        e.set_size(12_345_678_901_234);

        let mut hdr = [0u8; 512];
        format_gnutar_header(&mut ctx, &mut hdr, &e, b'0', b"huge.img", b"", b"", b"").unwrap();
        assert_eq!(hdr[GNUTAR_SIZE_OFFSET] & 0x80, 0x80);
        // Decode big-endian 12-byte base-256 back
        let mut decoded: u64 = 0;
        for (i, &b) in hdr[GNUTAR_SIZE_OFFSET..GNUTAR_SIZE_OFFSET + 12]
            .iter()
            .enumerate()
        {
            let v = if i == 0 { b & 0x7f } else { b };
            decoded = (decoded << 8) | u64::from(v);
        }
        assert_eq!(decoded, 12_345_678_901_234);
    }

    #[test]
    fn gnutar_rejects_unsupported_filetype_and_device_overflow_atomically() {
        let mut bytes = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            writer
                .set_format(Box::new(GnutarWriteFormat::new()))
                .unwrap();
            writer.open_vec(&mut bytes).unwrap();

            // Missing pathname
            assert_eq!(
                writer
                    .write_header(&ArchiveEntry::new())
                    .unwrap_err()
                    .status(),
                ArchiveStatus::Failed
            );

            // Socket with >100-byte pathname must fail cleanly with zero bytes emitted
            let mut sock = ArchiveEntry::new();
            sock.set_pathname(&format!("sockets/{}", "s".repeat(120)));
            sock.set_filetype(AE_IFSOCK);
            assert_eq!(
                writer.write_header(&sock).unwrap_err().status(),
                ArchiveStatus::Failed
            );

            // Device major overflow with >100-byte pathname must fail cleanly with zero bytes emitted
            let mut dev = ArchiveEntry::new();
            dev.set_pathname(&format!("devs/{}", "d".repeat(120)));
            dev.set_filetype(AE_IFBLK);
            dev.set_rdevmajor(1 << 18);
            assert_eq!(writer.write_header(&dev).unwrap_err().errno(), ERANGE);

            // Valid entry afterwards reads back cleanly without any orphan 'L' headers
            let mut ok = ArchiveEntry::new();
            ok.set_pathname("clean.txt");
            ok.set_filetype(AE_IFREG);
            ok.set_size(2);
            writer.write_header(&ok).unwrap();
            writer.write_data(b"ok").unwrap();
            writer.close().unwrap();
        }

        let (_, entries) = read_back(&bytes);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("clean.txt"));
        assert_eq!(entries[0].1, b"ok");
    }

    #[test]
    fn gnutar_hdrcharset_warning_on_lossy_translation() {
        let mut bytes = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            writer
                .set_format(Box::new(GnutarWriteFormat::new()))
                .unwrap();
            writer
                .set_format_option(Some("gnutar"), Some("hdrcharset"), Some("ASCII"))
                .unwrap();
            writer.open_vec(&mut bytes).unwrap();

            let mut e = ArchiveEntry::new();
            e.set_pathname("über.txt");
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            e.set_size(0);
            assert_eq!(writer.write_header(&e).unwrap(), ArchiveStatus::Warn);
            assert!(writer.error_string().unwrap().contains("ASCII"));

            writer.close().unwrap();
        }

        let (_, entries) = read_back(&bytes);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("?ber.txt"));
    }

    #[test]
    fn gnutar_factory_and_options() {
        let factory = GnutarWriteFormatFactory;
        assert_eq!(factory.name(), "gnutar");
        assert_eq!(factory.format_code(), FormatCode::TAR_GNUTAR);

        let mut fmt = factory.create();
        assert_eq!(fmt.name(), "gnutar");
        assert_eq!(fmt.format_code(), FormatCode::TAR_GNUTAR);
        assert_eq!(
            fmt.set_option("unknown", Some("1")).unwrap(),
            OptionOutcome::UnknownOption
        );
        assert!(fmt.set_option("hdrcharset", None).is_err());
        assert_eq!(
            fmt.set_option("hdrcharset", Some("UTF-8")).unwrap(),
            OptionOutcome::Ok
        );
    }
}
