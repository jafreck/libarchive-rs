//! Legacy V7 TAR (`v7tar`) format writer (`archive_write_set_format_v7tar.c`).
//!
//! Writes pre-POSIX 7th Edition Unix tar headers: NUL-terminated `name` and
//! `linkname` (strictly `< 100` bytes), strict octal `mode`/`uid`/`gid`/
//! `size`/`mtime`, no `ustar` magic/uname/gname/prefix/device fields, typeflag
//! `'\0'` for regular files and directories (directories identified by trailing
//! `'/'`), `'1'` for hardlinks, and `'2'` for symlinks.

use std::borrow::Cow;

use libarchive_core::codes::FormatCode;
use libarchive_core::error::{
    err_combine, ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT,
    ARCHIVE_ERRNO_MISC,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::StringConv;
use libarchive_engine::{option_header_charset, WriteContext, WriteFormat, WriteFormatFactory};
use libarchive_entry::{ArchiveEntry, AE_IFDIR, AE_IFLNK, AE_IFREG};

use crate::write_ustar::{
    block_padding_512, convert_entry_field, copy_const, entry_has_pathname, format_number,
    format_octal, normalize_tar_entry, record_header_fail, sconv_charset_name, ENAMETOOLONG,
    ERANGE, TAR_BLOCK_SIZE,
};

// ---------------------------------------------------------------------------
// Structure of legacy V7 TAR 512-byte header
// ---------------------------------------------------------------------------

const V7TAR_NAME_OFFSET: usize = 0;
const V7TAR_NAME_SIZE: usize = 100;
const V7TAR_MODE_OFFSET: usize = 100;
const V7TAR_MODE_SIZE: usize = 6;
const V7TAR_MODE_MAX_SIZE: usize = 8;
const V7TAR_UID_OFFSET: usize = 108;
const V7TAR_UID_SIZE: usize = 6;
const V7TAR_UID_MAX_SIZE: usize = 8;
const V7TAR_GID_OFFSET: usize = 116;
const V7TAR_GID_SIZE: usize = 6;
const V7TAR_GID_MAX_SIZE: usize = 8;
const V7TAR_SIZE_OFFSET: usize = 124;
const V7TAR_SIZE_SIZE: usize = 11;
const V7TAR_SIZE_MAX_SIZE: usize = 12;
const V7TAR_MTIME_OFFSET: usize = 136;
const V7TAR_MTIME_SIZE: usize = 11;
const V7TAR_MTIME_MAX_SIZE: usize = 12;
const V7TAR_CHECKSUM_OFFSET: usize = 148;
const V7TAR_TYPEFLAG_OFFSET: usize = 156;
const V7TAR_LINKNAME_OFFSET: usize = 157;
const V7TAR_LINKNAME_SIZE: usize = 100;

/// Pre-filled 512-byte V7 tar template header matching `archive_write_set_format_v7tar.c`.
const fn build_v7tar_template_header() -> [u8; TAR_BLOCK_SIZE] {
    let mut h = [0u8; TAR_BLOCK_SIZE];
    // Mode, space-null termination: 8 bytes
    copy_const(&mut h, V7TAR_MODE_OFFSET, b"000000 \0");
    // UID, space-null termination: 8 bytes
    copy_const(&mut h, V7TAR_UID_OFFSET, b"000000 \0");
    // GID, space-null termination: 8 bytes
    copy_const(&mut h, V7TAR_GID_OFFSET, b"000000 \0");
    // Size, space termination: 12 bytes
    copy_const(&mut h, V7TAR_SIZE_OFFSET, b"00000000000 ");
    // Mtime, space termination: 12 bytes
    copy_const(&mut h, V7TAR_MTIME_OFFSET, b"00000000000 ");
    // Initial checksum value: 8 spaces
    copy_const(&mut h, V7TAR_CHECKSUM_OFFSET, b"        ");
    // Typeflag is 0 (NUL), linkname and padding (255 bytes) are all 0.
    h
}

const TEMPLATE_HEADER: [u8; TAR_BLOCK_SIZE] = build_v7tar_template_header();

/// Format a 512-byte legacy V7 tar header into `h`, matching
/// `format_header_v7tar` in `archive_write_set_format_v7tar.c`.
fn format_header_v7tar(
    ctx: &mut WriteContext<'_>,
    h: &mut [u8; TAR_BLOCK_SIZE],
    entry: &ArchiveEntry,
    strict: bool,
    sconv: Option<&StringConv>,
) -> ArchiveResult<ArchiveStatus> {
    let mut status = ArchiveStatus::Ok;
    let mut last_failed: Option<ArchiveError> = None;
    let mut mytartype: Option<u8> = None;

    h.copy_from_slice(&TEMPLATE_HEADER);

    // -- Pathname (strictly < 100 bytes when strict, <= 100 otherwise) --
    let path_bytes: Cow<'_, [u8]> =
        match convert_entry_field(entry.pathname_bytes(), entry.pathname_lossy(), sconv)? {
            Some(cf) => {
                if cf.had_errors {
                    if cf.has_mbs_fallback {
                        let display = entry.pathname_lossy().unwrap_or(Cow::Borrowed(""));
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

    let copy_length = path_bytes.len();
    if (strict && copy_length < V7TAR_NAME_SIZE) || (!strict && copy_length <= V7TAR_NAME_SIZE) {
        h[V7TAR_NAME_OFFSET..V7TAR_NAME_OFFSET + copy_length].copy_from_slice(&path_bytes);
    } else {
        record_header_fail(
            ctx,
            &mut status,
            &mut last_failed,
            ArchiveError::failed(ENAMETOOLONG, "Pathname too long"),
        );
    }

    // -- Hardlink / Symlink (strictly < 100 bytes) --
    let mut link_bytes: Option<Cow<'_, [u8]>> = None;
    if let Some(cf) = convert_entry_field(entry.hardlink_bytes(), entry.hardlink_lossy(), sconv)? {
        if cf.had_errors {
            let display = String::from_utf8_lossy(&cf.bytes);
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
        if !cf.bytes.is_empty() {
            mytartype = Some(b'1');
            link_bytes = Some(cf.bytes);
        }
    }
    if link_bytes.is_none() {
        if let Some(cf) = convert_entry_field(entry.symlink_bytes(), entry.symlink_lossy(), sconv)?
        {
            if cf.had_errors {
                let display = String::from_utf8_lossy(&cf.bytes);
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
            if !cf.bytes.is_empty() {
                link_bytes = Some(cf.bytes);
            }
        }
    }
    if let Some(lb) = link_bytes {
        let copy_len = if lb.len() >= V7TAR_LINKNAME_SIZE {
            record_header_fail(
                ctx,
                &mut status,
                &mut last_failed,
                ArchiveError::failed(ENAMETOOLONG, "Link contents too long"),
            );
            V7TAR_LINKNAME_SIZE
        } else {
            lb.len()
        };
        h[V7TAR_LINKNAME_OFFSET..V7TAR_LINKNAME_OFFSET + copy_len].copy_from_slice(&lb[..copy_len]);
    }

    // -- Numeric fields --
    if !format_number(
        i64::from(entry.mode() & 0o7777),
        &mut h[V7TAR_MODE_OFFSET..V7TAR_MODE_OFFSET + V7TAR_MODE_MAX_SIZE],
        V7TAR_MODE_SIZE,
        V7TAR_MODE_MAX_SIZE,
        strict,
    ) {
        record_header_fail(
            ctx,
            &mut status,
            &mut last_failed,
            ArchiveError::failed(ERANGE, "Numeric mode too large"),
        );
    }

    if !format_number(
        entry.uid(),
        &mut h[V7TAR_UID_OFFSET..V7TAR_UID_OFFSET + V7TAR_UID_MAX_SIZE],
        V7TAR_UID_SIZE,
        V7TAR_UID_MAX_SIZE,
        strict,
    ) {
        record_header_fail(
            ctx,
            &mut status,
            &mut last_failed,
            ArchiveError::failed(ERANGE, "Numeric user ID too large"),
        );
    }

    if !format_number(
        entry.gid(),
        &mut h[V7TAR_GID_OFFSET..V7TAR_GID_OFFSET + V7TAR_GID_MAX_SIZE],
        V7TAR_GID_SIZE,
        V7TAR_GID_MAX_SIZE,
        strict,
    ) {
        record_header_fail(
            ctx,
            &mut status,
            &mut last_failed,
            ArchiveError::failed(ERANGE, "Numeric group ID too large"),
        );
    }

    if !format_number(
        entry.size(),
        &mut h[V7TAR_SIZE_OFFSET..V7TAR_SIZE_OFFSET + V7TAR_SIZE_MAX_SIZE],
        V7TAR_SIZE_SIZE,
        V7TAR_SIZE_MAX_SIZE,
        strict,
    ) {
        record_header_fail(
            ctx,
            &mut status,
            &mut last_failed,
            ArchiveError::failed(ERANGE, "File size out of range"),
        );
    }

    if !format_number(
        entry.mtime(),
        &mut h[V7TAR_MTIME_OFFSET..V7TAR_MTIME_OFFSET + V7TAR_MTIME_MAX_SIZE],
        V7TAR_MTIME_SIZE,
        V7TAR_MTIME_MAX_SIZE,
        strict,
    ) {
        record_header_fail(
            ctx,
            &mut status,
            &mut last_failed,
            ArchiveError::failed(ERANGE, "File modification time too large"),
        );
    }

    // -- Typeflag --
    if let Some(mtt) = mytartype {
        h[V7TAR_TYPEFLAG_OFFSET] = mtt;
    } else {
        match entry.filetype() {
            AE_IFREG | AE_IFDIR => {
                // Remains 0 (NUL) from template.
            }
            AE_IFLNK => {
                h[V7TAR_TYPEFLAG_OFFSET] = b'2';
            }
            _ => {
                // AE_IFBLK, AE_IFCHR, AE_IFIFO, AE_IFSOCK and unknown
                let err = ctx.entry_filetype_unsupported(entry, "v7tar");
                status = err_combine(status, ArchiveStatus::Failed);
                last_failed = Some(err);
            }
        }
    }

    // -- Checksum --
    let checksum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    format_octal(
        i64::from(checksum),
        &mut h[V7TAR_CHECKSUM_OFFSET..V7TAR_CHECKSUM_OFFSET + 6],
    );
    h[V7TAR_CHECKSUM_OFFSET + 6] = 0; // byte +7 is already ' ' from template

    if status == ArchiveStatus::Failed {
        return Err(last_failed.unwrap_or_else(|| {
            ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Failed to format v7tar header")
        }));
    }
    Ok(status)
}

// ---------------------------------------------------------------------------
// V7tarWriteFormat
// ---------------------------------------------------------------------------

/// Streaming V7 TAR archive writer implementing [`WriteFormat`].
#[derive(Debug, Default)]
pub struct V7tarWriteFormat {
    entry_bytes_remaining: u64,
    entry_padding: u64,
    opt_sconv: Option<StringConv>,
}

impl V7tarWriteFormat {
    /// Construct a new V7 TAR writer.
    pub fn new() -> Self {
        Self::default()
    }
}

impl WriteFormat for V7tarWriteFormat {
    fn name(&self) -> &str {
        "v7tar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::TAR
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("tar (non-POSIX)")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        option_header_charset("v7tar", key, value, &mut self.opt_sconv)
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
        let mut buff = [0u8; TAR_BLOCK_SIZE];
        let ret = format_header_v7tar(ctx, &mut buff, &effective, true, self.opt_sconv.as_ref())?;

        ctx.write_output(&buff)?;

        let remaining = u64::try_from(effective.size()).unwrap_or(0);
        self.entry_bytes_remaining = remaining;
        self.entry_padding = block_padding_512(remaining);
        Ok(ret)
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

/// Factory for [`V7tarWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct V7tarWriteFormatFactory;

impl WriteFormatFactory for V7tarWriteFormatFactory {
    fn name(&self) -> &'static str {
        "v7tar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::TAR
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(V7tarWriteFormat::new())
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::TarReadFormat;
    use libarchive_engine::{ArchiveReader, ArchiveWriter};
    use libarchive_entry::{AE_IFBLK, AE_IFCHR, AE_IFIFO, AE_IFSOCK};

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
    fn v7tar_roundtrip_regular_dir_symlink_hardlink_and_max_99_bytes() {
        let name_99 = "f".repeat(99);
        let link_99 = "t".repeat(99);
        let mut bytes = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            writer
                .set_format(Box::new(V7tarWriteFormat::new()))
                .unwrap();
            writer.open_vec(&mut bytes).unwrap();

            // 1. Regular file (99-byte pathname, max allowed in strict v7tar)
            let mut e1 = ArchiveEntry::new();
            e1.set_pathname(&name_99);
            e1.set_filetype(AE_IFREG);
            e1.set_perm(0o644);
            e1.set_uid(42);
            e1.set_gid(24);
            e1.set_mtime(1_600_000_000, 0);
            e1.set_size(7);
            assert_eq!(writer.write_header(&e1).unwrap(), ArchiveStatus::Ok);
            assert_eq!(writer.write_data(b"v7 data").unwrap(), 7);

            // 2. Directory without trailing slash (must get '/' and typeflag '\0')
            let mut e2 = ArchiveEntry::new();
            e2.set_pathname("olddir");
            e2.set_filetype(AE_IFDIR);
            e2.set_perm(0o755);
            assert_eq!(writer.write_header(&e2).unwrap(), ArchiveStatus::Ok);

            // 3. Symlink with 99-byte target
            let mut e3 = ArchiveEntry::new();
            e3.set_pathname("sym");
            e3.set_filetype(AE_IFLNK);
            e3.set_perm(0o777);
            e3.set_symlink(&link_99);
            assert_eq!(writer.write_header(&e3).unwrap(), ArchiveStatus::Ok);

            // 4. Hardlink
            let mut e4 = ArchiveEntry::new();
            e4.set_pathname("hl");
            e4.set_filetype(AE_IFREG);
            e4.set_perm(0o644);
            e4.set_hardlink(&name_99);
            e4.set_size(7); // forced to 0
            assert_eq!(writer.write_header(&e4).unwrap(), ArchiveStatus::Ok);

            writer.close().unwrap();
        }

        // Verify V7 header has NUL typeflag, NUL-terminated 99-byte name, and zeroed bytes 257..512
        assert_eq!(bytes[99], 0);
        assert_eq!(bytes[V7TAR_TYPEFLAG_OFFSET], 0);
        assert!(bytes[257..512].iter().all(|&b| b == 0));
        assert!(bytes[bytes.len() - 1024..].iter().all(|&b| b == 0));

        let (fmt, entries) = read_back(&bytes);
        assert_eq!(fmt, FormatCode::TAR);
        assert_eq!(entries.len(), 4);

        assert_eq!(entries[0].0.pathname(), Some(name_99.as_str()));
        assert_eq!(entries[0].0.filetype(), AE_IFREG);
        assert_eq!(entries[0].0.uid(), 42);
        assert_eq!(entries[0].0.gid(), 24);
        assert_eq!(entries[0].0.mtime(), 1_600_000_000);
        assert_eq!(entries[0].1, b"v7 data");

        assert_eq!(entries[1].0.pathname(), Some("olddir/"));
        assert_eq!(entries[1].0.filetype(), AE_IFDIR);
        assert_eq!(entries[1].0.size(), 0);

        assert_eq!(entries[2].0.pathname(), Some("sym"));
        assert_eq!(entries[2].0.filetype(), AE_IFLNK);
        assert_eq!(entries[2].0.symlink(), Some(link_99.as_str()));

        assert_eq!(entries[3].0.pathname(), Some("hl"));
        assert_eq!(entries[3].0.hardlink(), Some(name_99.as_str()));
        assert_eq!(entries[3].0.size(), 0);
    }

    #[test]
    fn v7tar_rejects_100_byte_names_special_files_and_numeric_overflows() {
        let mut bytes = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            writer
                .set_format(Box::new(V7tarWriteFormat::new()))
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

            // Exactly 100-byte pathname fails in strict V7 (must leave NUL terminator)
            let mut e = ArchiveEntry::new();
            e.set_pathname(&"a".repeat(100));
            e.set_filetype(AE_IFREG);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ENAMETOOLONG);

            // 99-byte dir pathname becomes 100 bytes with trailing '/' -> must fail
            let mut e = ArchiveEntry::new();
            e.set_pathname(&"d".repeat(99));
            e.set_filetype(AE_IFDIR);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ENAMETOOLONG);

            // Exactly 100-byte linkname fails in V7
            let mut e = ArchiveEntry::new();
            e.set_pathname("sym");
            e.set_filetype(AE_IFLNK);
            e.set_symlink(&"t".repeat(100));
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ENAMETOOLONG);

            // Special files (char, block, fifo, socket) are unsupported in V7
            for ft in [AE_IFCHR, AE_IFBLK, AE_IFIFO, AE_IFSOCK] {
                let mut e = ArchiveEntry::new();
                e.set_pathname("special");
                e.set_filetype(ft);
                assert_eq!(
                    writer.write_header(&e).unwrap_err().status(),
                    ArchiveStatus::Failed
                );
            }

            // Numeric overflows
            let mut e = ArchiveEntry::new();
            e.set_pathname("f");
            e.set_filetype(AE_IFREG);
            e.set_uid(1 << 18);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ERANGE);

            let mut e = ArchiveEntry::new();
            e.set_pathname("f");
            e.set_filetype(AE_IFREG);
            e.set_size(1i64 << 33);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ERANGE);

            let mut e = ArchiveEntry::new();
            e.set_pathname("f");
            e.set_filetype(AE_IFREG);
            e.set_mtime(-1, 0);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ERANGE);

            writer.close().unwrap();
        }
        // Only the 2 end-of-archive zero blocks should have been emitted
        assert_eq!(bytes.len(), 1024);
        assert!(bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn v7tar_hdrcharset_option_and_partial_data_padding() {
        let mut bytes = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            writer
                .set_format(Box::new(V7tarWriteFormat::new()))
                .unwrap();
            writer
                .set_format_option(Some("v7tar"), Some("hdrcharset"), Some("CP437"))
                .unwrap();
            writer.open_vec(&mut bytes).unwrap();

            let mut e = ArchiveEntry::new();
            e.set_pathname("café");
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            e.set_size(6);
            assert_eq!(writer.write_header(&e).unwrap(), ArchiveStatus::Ok);
            assert_eq!(writer.write_data(b"ab").unwrap(), 2);
            writer.close().unwrap();
        }

        // 'é' in CP437 is 0x82
        assert_eq!(&bytes[0..5], b"caf\x82\0");
        assert_eq!(&bytes[512..518], b"ab\0\0\0\0");
    }

    #[test]
    fn v7tar_factory_and_options() {
        let factory = V7tarWriteFormatFactory;
        assert_eq!(factory.name(), "v7tar");
        assert_eq!(factory.format_code(), FormatCode::TAR);

        let mut fmt = factory.create();
        assert_eq!(fmt.name(), "v7tar");
        assert_eq!(fmt.format_code(), FormatCode::TAR);
        assert_eq!(
            fmt.set_option("unknown", Some("1")).unwrap(),
            OptionOutcome::UnknownOption
        );
        assert!(fmt.set_option("hdrcharset", Some("")).is_err());
        assert_eq!(
            fmt.set_option("hdrcharset", Some("UTF-8")).unwrap(),
            OptionOutcome::Ok
        );
    }
}
