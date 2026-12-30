//! Streaming CPIO [`ReadFormat`] implementation matching
//! `libarchive/archive_read_support_format_cpio.c` (libarchive 3.8.12).
//!
//! Supports all CPIO archive variants in O(1) streaming memory:
//! - POSIX octet-oriented ASCII (`odc`, magic `"070707"`)
//! - afio large ASCII (`070727`, including mixed `070707`/`070727` streams)
//! - SVR4 portable ASCII without CRC (`newc`, magic `"070701"`)
//! - SVR4 portable ASCII with CRC (`crc`, magic `"070702"`)
//! - Little-endian and big-endian binary (`0o070707` 16-bit magic), including
//!   PWB V6 mode cleanup via the `pwb` format option
//! - Header resynchronization across inter-entry garbage/padding with
//!   `ARCHIVE_WARN` diagnostics
//! - Hardlink reconciliation across `(dev, ino)` pairs with `nlink > 1`

use std::collections::HashMap;

use libarchive_core::codes::FormatCode;
use libarchive_core::endian::{be16dec, le16dec};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
    ARCHIVE_WARN,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::StringConv;
use libarchive_engine::read::{
    ArchiveReader, ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory,
};
use libarchive_engine::ReadStream;
use libarchive_entry::entry::{ArchiveEntry, AE_IFLNK, AE_IFMT, AE_IFREG};

// ---------------------------------------------------------------------------
// Binary CPIO header layout (26 bytes)
// ---------------------------------------------------------------------------

const BIN_MAGIC: u16 = 0o070707;
const BIN_DEV_OFFSET: usize = 2;
const BIN_INO_OFFSET: usize = 4;
const BIN_MODE_OFFSET: usize = 6;
const BIN_UID_OFFSET: usize = 8;
const BIN_GID_OFFSET: usize = 10;
const BIN_NLINK_OFFSET: usize = 12;
const BIN_RDEV_OFFSET: usize = 14;
const BIN_MTIME_OFFSET: usize = 16;
const BIN_NAMESIZE_OFFSET: usize = 20;
const BIN_FILESIZE_OFFSET: usize = 22;
const BIN_HEADER_SIZE: usize = 26;

// ---------------------------------------------------------------------------
// ODC (POSIX.1 ASCII octal) header layout (76 bytes)
// ---------------------------------------------------------------------------

const ODC_DEV_OFFSET: usize = 6;
const ODC_DEV_SIZE: usize = 6;
const ODC_INO_OFFSET: usize = 12;
const ODC_INO_SIZE: usize = 6;
const ODC_MODE_OFFSET: usize = 18;
const ODC_MODE_SIZE: usize = 6;
const ODC_UID_OFFSET: usize = 24;
const ODC_UID_SIZE: usize = 6;
const ODC_GID_OFFSET: usize = 30;
const ODC_GID_SIZE: usize = 6;
const ODC_NLINK_OFFSET: usize = 36;
const ODC_NLINK_SIZE: usize = 6;
const ODC_RDEV_OFFSET: usize = 42;
const ODC_RDEV_SIZE: usize = 6;
const ODC_MTIME_OFFSET: usize = 48;
const ODC_MTIME_SIZE: usize = 11;
const ODC_NAMESIZE_OFFSET: usize = 59;
const ODC_NAMESIZE_SIZE: usize = 6;
const ODC_FILESIZE_OFFSET: usize = 65;
const ODC_FILESIZE_SIZE: usize = 11;
const ODC_HEADER_SIZE: usize = 76;

// ---------------------------------------------------------------------------
// SVR4 newc / crc header layout (110 bytes)
// ---------------------------------------------------------------------------

const NEWC_MAGIC_OFFSET: usize = 0;
const NEWC_INO_OFFSET: usize = 6;
const NEWC_INO_SIZE: usize = 8;
const NEWC_MODE_OFFSET: usize = 14;
const NEWC_MODE_SIZE: usize = 8;
const NEWC_UID_OFFSET: usize = 22;
const NEWC_UID_SIZE: usize = 8;
const NEWC_GID_OFFSET: usize = 30;
const NEWC_GID_SIZE: usize = 8;
const NEWC_NLINK_OFFSET: usize = 38;
const NEWC_NLINK_SIZE: usize = 8;
const NEWC_MTIME_OFFSET: usize = 46;
const NEWC_MTIME_SIZE: usize = 8;
const NEWC_FILESIZE_OFFSET: usize = 54;
const NEWC_FILESIZE_SIZE: usize = 8;
const NEWC_DEVMAJOR_OFFSET: usize = 62;
const NEWC_DEVMAJOR_SIZE: usize = 8;
const NEWC_DEVMINOR_OFFSET: usize = 70;
const NEWC_DEVMINOR_SIZE: usize = 8;
const NEWC_RDEVMAJOR_OFFSET: usize = 78;
const NEWC_RDEVMAJOR_SIZE: usize = 8;
const NEWC_RDEVMINOR_OFFSET: usize = 86;
const NEWC_RDEVMINOR_SIZE: usize = 8;
const NEWC_NAMESIZE_OFFSET: usize = 94;
const NEWC_NAMESIZE_SIZE: usize = 8;
const NEWC_HEADER_SIZE: usize = 110;

// ---------------------------------------------------------------------------
// afio large ASCII header layout (116 bytes)
// ---------------------------------------------------------------------------

const AFIOL_DEV_OFFSET: usize = 6;
const AFIOL_DEV_SIZE: usize = 8;
const AFIOL_INO_OFFSET: usize = 14;
const AFIOL_INO_SIZE: usize = 16;
const AFIOL_INO_M_OFFSET: usize = 30;
const AFIOL_MODE_OFFSET: usize = 31;
const AFIOL_MODE_SIZE: usize = 6;
const AFIOL_UID_OFFSET: usize = 37;
const AFIOL_UID_SIZE: usize = 8;
const AFIOL_GID_OFFSET: usize = 45;
const AFIOL_GID_SIZE: usize = 8;
const AFIOL_NLINK_OFFSET: usize = 53;
const AFIOL_NLINK_SIZE: usize = 8;
const AFIOL_RDEV_OFFSET: usize = 61;
const AFIOL_RDEV_SIZE: usize = 8;
const AFIOL_MTIME_OFFSET: usize = 69;
const AFIOL_MTIME_SIZE: usize = 16;
const AFIOL_MTIME_N_OFFSET: usize = 85;
const AFIOL_NAMESIZE_OFFSET: usize = 86;
const AFIOL_NAMESIZE_SIZE: usize = 4;
const AFIOL_XSIZE_S_OFFSET: usize = 98;
const AFIOL_FILESIZE_OFFSET: usize = 99;
const AFIOL_FILESIZE_SIZE: usize = 16;
const AFIOL_FILESIZE_C_OFFSET: usize = 115;
const AFIOL_HEADER_SIZE: usize = 116;

// ---------------------------------------------------------------------------
// Security bounds & streaming chunk limit
// ---------------------------------------------------------------------------

/// POSIX `ENOMEM` errno value.
const ERRNO_NOMEM: i32 = 12;

/// Maximum accepted CPIO pathname length (1 MiB, including terminating NUL).
const CPIO_PATHNAME_MAX: usize = 1024 * 1024;

/// Maximum accepted CPIO symlink target length (1 MiB).
const CPIO_SYMLINK_MAX: i64 = 1024 * 1024;

/// Bounded per-call read buffer cap for O(1) memory streaming.
const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Hardlink tracking record keyed by `(dev, ino)`.
#[derive(Debug, Clone)]
struct HardlinkEntry {
    links_remaining: u32,
    name: Vec<u8>,
}

/// Active header parser selected during format bidding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderKind {
    Odc,
    Newc,
    BinLe,
    BinBe,
}

/// Parsed fixed-header metadata returned by each variant header parser.
#[derive(Debug, Clone, Copy)]
struct ParsedHeader {
    status: ArchiveStatus,
    namelength: usize,
    name_pad: usize,
}

/// Streaming CPIO [`ReadFormat`] supporting `odc`, `afio-large`, `newc`, `crc`,
/// `bin-le`, `bin-be`, and `pwb` (via option).
#[derive(Debug, Default)]
pub struct CpioReadFormat {
    header_kind: Option<HeaderKind>,
    links: HashMap<(u64, i64), HardlinkEntry>,
    entry_bytes_remaining: i64,
    entry_offset: i64,
    entry_padding: i64,
    opt_sconv: Option<StringConv>,
    init_default_conversion: bool,
    option_pwb: bool,
}

impl CpioReadFormat {
    /// Construct a fresh CPIO reader instance.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    fn parse_header_dispatch(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ParsedHeader> {
        let Some(kind) = self.header_kind else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "CPIO header reader was not initialized by format bidding",
            ));
        };
        match kind {
            HeaderKind::Odc => self.header_odc(ctx, entry),
            HeaderKind::Newc => self.header_newc(ctx, entry),
            HeaderKind::BinLe => self.header_bin_le(ctx, entry),
            HeaderKind::BinBe => self.header_bin_be(ctx, entry),
        }
    }

    fn header_newc(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ParsedHeader> {
        let status = find_newc_header(ctx)?;

        let Some(header) = ctx.peek_exact(NEWC_HEADER_SIZE)? else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "End of file trying to read next cpio header",
            ));
        };

        let magic = &header[NEWC_MAGIC_OFFSET..NEWC_MAGIC_OFFSET + 6];
        let format_info = if magic == b"070701" {
            Some((FormatCode::CPIO_SVR4_NOCRC, "ASCII cpio (SVR4 with no CRC)"))
        } else if magic == b"070702" {
            Some((FormatCode::CPIO_SVR4_CRC, "ASCII cpio (SVR4 with CRC)"))
        } else {
            None
        };

        let devmajor =
            atol16(&header[NEWC_DEVMAJOR_OFFSET..NEWC_DEVMAJOR_OFFSET + NEWC_DEVMAJOR_SIZE]) as u32;
        let devminor =
            atol16(&header[NEWC_DEVMINOR_OFFSET..NEWC_DEVMINOR_OFFSET + NEWC_DEVMINOR_SIZE]) as u32;
        let ino = atol16(&header[NEWC_INO_OFFSET..NEWC_INO_OFFSET + NEWC_INO_SIZE]);
        let mode = atol16(&header[NEWC_MODE_OFFSET..NEWC_MODE_OFFSET + NEWC_MODE_SIZE]) as u32;
        let uid = atol16(&header[NEWC_UID_OFFSET..NEWC_UID_OFFSET + NEWC_UID_SIZE]);
        let gid = atol16(&header[NEWC_GID_OFFSET..NEWC_GID_OFFSET + NEWC_GID_SIZE]);
        let nlink = atol16(&header[NEWC_NLINK_OFFSET..NEWC_NLINK_OFFSET + NEWC_NLINK_SIZE]) as u32;
        let rdevmajor =
            atol16(&header[NEWC_RDEVMAJOR_OFFSET..NEWC_RDEVMAJOR_OFFSET + NEWC_RDEVMAJOR_SIZE])
                as u32;
        let rdevminor =
            atol16(&header[NEWC_RDEVMINOR_OFFSET..NEWC_RDEVMINOR_OFFSET + NEWC_RDEVMINOR_SIZE])
                as u32;
        let mtime = atol16(&header[NEWC_MTIME_OFFSET..NEWC_MTIME_OFFSET + NEWC_MTIME_SIZE]);
        let namelength_raw =
            atol16u(&header[NEWC_NAMESIZE_OFFSET..NEWC_NAMESIZE_OFFSET + NEWC_NAMESIZE_SIZE]);
        let filesize =
            atol16(&header[NEWC_FILESIZE_OFFSET..NEWC_FILESIZE_OFFSET + NEWC_FILESIZE_SIZE]);

        if let Some((code, name)) = format_info {
            ctx.set_format(code, name);
        }

        let namelength = usize::try_from(namelength_raw).map_err(|_| {
            ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "cpio archive has invalid namelength",
            )
        })?;
        // Pad header (110 bytes) + name to a multiple of 4: 110 % 4 == 2.
        let name_pad = 2usize.wrapping_sub(namelength) & 3;
        if namelength.checked_add(name_pad).is_none() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "cpio archive has invalid namelength",
            ));
        }

        entry.set_devmajor(devmajor);
        entry.set_devminor(devminor);
        entry.set_ino(ino);
        entry.set_mode(mode);
        entry.set_uid(uid);
        entry.set_gid(gid);
        entry.set_nlink(nlink);
        entry.set_rdevmajor(rdevmajor);
        entry.set_rdevminor(rdevminor);
        entry.set_mtime(mtime, 0);

        self.entry_bytes_remaining = filesize;
        entry.set_size(filesize);
        // Pad file contents to a multiple of 4.
        self.entry_padding = ((filesize as u64).wrapping_neg() & 3) as i64;

        ctx.consume(NEWC_HEADER_SIZE as u64)?;
        Ok(ParsedHeader {
            status,
            namelength,
            name_pad,
        })
    }

    fn header_odc(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ParsedHeader> {
        ctx.set_format(FormatCode::CPIO_POSIX, "POSIX octet-oriented cpio");

        let (status, is_afiol) = find_odc_header(ctx)?;
        if is_afiol {
            let mut parsed = self.header_afiol(ctx, entry)?;
            if parsed.status == ArchiveStatus::Ok {
                parsed.status = status;
            }
            return Ok(parsed);
        }

        let Some(header) = ctx.peek_exact(ODC_HEADER_SIZE)? else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "End of file trying to read next cpio header",
            ));
        };

        let dev = atol8(&header[ODC_DEV_OFFSET..ODC_DEV_OFFSET + ODC_DEV_SIZE]) as u64;
        let ino = atol8(&header[ODC_INO_OFFSET..ODC_INO_OFFSET + ODC_INO_SIZE]);
        let mode = atol8(&header[ODC_MODE_OFFSET..ODC_MODE_OFFSET + ODC_MODE_SIZE]) as u32;
        let uid = atol8(&header[ODC_UID_OFFSET..ODC_UID_OFFSET + ODC_UID_SIZE]);
        let gid = atol8(&header[ODC_GID_OFFSET..ODC_GID_OFFSET + ODC_GID_SIZE]);
        let nlink = atol8(&header[ODC_NLINK_OFFSET..ODC_NLINK_OFFSET + ODC_NLINK_SIZE]) as u32;
        let rdev = atol8(&header[ODC_RDEV_OFFSET..ODC_RDEV_OFFSET + ODC_RDEV_SIZE]) as u64;
        let mtime = atol8(&header[ODC_MTIME_OFFSET..ODC_MTIME_OFFSET + ODC_MTIME_SIZE]);
        let namelength =
            atol8(&header[ODC_NAMESIZE_OFFSET..ODC_NAMESIZE_OFFSET + ODC_NAMESIZE_SIZE]) as usize;
        let filesize = atol8(&header[ODC_FILESIZE_OFFSET..ODC_FILESIZE_OFFSET + ODC_FILESIZE_SIZE]);

        entry.set_dev(dev);
        entry.set_ino(ino);
        entry.set_mode(mode);
        entry.set_uid(uid);
        entry.set_gid(gid);
        entry.set_nlink(nlink);
        entry.set_rdev(rdev);
        entry.set_mtime(mtime, 0);

        self.entry_bytes_remaining = filesize;
        entry.set_size(filesize);
        self.entry_padding = 0;

        ctx.consume(ODC_HEADER_SIZE as u64)?;
        Ok(ParsedHeader {
            status,
            namelength,
            name_pad: 0,
        })
    }

    fn header_afiol(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ParsedHeader> {
        ctx.set_format(FormatCode::CPIO_AFIO_LARGE, "afio large ASCII");

        let Some(header) = ctx.peek_exact(AFIOL_HEADER_SIZE)? else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "End of file trying to read next cpio header",
            ));
        };

        let dev = atol16(&header[AFIOL_DEV_OFFSET..AFIOL_DEV_OFFSET + AFIOL_DEV_SIZE]) as u64;
        let ino_u = atol16u(&header[AFIOL_INO_OFFSET..AFIOL_INO_OFFSET + AFIOL_INO_SIZE]);
        // Match libarchive 3.x: mask 64-bit inode to non-negative i64.
        let ino = (ino_u & (i64::MAX as u64)) as i64;
        let mode = atol8(&header[AFIOL_MODE_OFFSET..AFIOL_MODE_OFFSET + AFIOL_MODE_SIZE]) as u32;
        let uid = atol16(&header[AFIOL_UID_OFFSET..AFIOL_UID_OFFSET + AFIOL_UID_SIZE]);
        let gid = atol16(&header[AFIOL_GID_OFFSET..AFIOL_GID_OFFSET + AFIOL_GID_SIZE]);
        let nlink =
            atol16(&header[AFIOL_NLINK_OFFSET..AFIOL_NLINK_OFFSET + AFIOL_NLINK_SIZE]) as u32;
        let rdev = atol16(&header[AFIOL_RDEV_OFFSET..AFIOL_RDEV_OFFSET + AFIOL_RDEV_SIZE]) as u64;
        let mtime = atol16(&header[AFIOL_MTIME_OFFSET..AFIOL_MTIME_OFFSET + AFIOL_MTIME_SIZE]);
        let namelength =
            atol16u(&header[AFIOL_NAMESIZE_OFFSET..AFIOL_NAMESIZE_OFFSET + AFIOL_NAMESIZE_SIZE])
                as usize;
        let filesize =
            atol16(&header[AFIOL_FILESIZE_OFFSET..AFIOL_FILESIZE_OFFSET + AFIOL_FILESIZE_SIZE]);

        if filesize < 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Nonsensical file size",
            ));
        }

        entry.set_dev(dev);
        entry.set_ino(ino);
        entry.set_mode(mode);
        entry.set_uid(uid);
        entry.set_gid(gid);
        entry.set_nlink(nlink);
        entry.set_rdev(rdev);
        entry.set_mtime(mtime, 0);

        self.entry_bytes_remaining = filesize;
        entry.set_size(filesize);
        self.entry_padding = 0;

        ctx.consume(AFIOL_HEADER_SIZE as u64)?;
        Ok(ParsedHeader {
            status: ArchiveStatus::Ok,
            namelength,
            name_pad: 0,
        })
    }

    fn header_bin_le(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ParsedHeader> {
        ctx.set_format(FormatCode::CPIO_BIN_LE, "cpio (little-endian binary)");

        let Some(header) = ctx.peek_exact(BIN_HEADER_SIZE)? else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "End of file trying to read next cpio header",
            ));
        };

        let dev = u64::from(le16dec(&header[BIN_DEV_OFFSET..]).unwrap_or(0));
        let ino = i64::from(le16dec(&header[BIN_INO_OFFSET..]).unwrap_or(0));
        let mut mode = u32::from(le16dec(&header[BIN_MODE_OFFSET..]).unwrap_or(0));
        if self.option_pwb {
            // Turn off random bits left over from V6 inode.
            mode &= 0o67777;
            if (mode & AE_IFMT) == 0 {
                mode |= AE_IFREG;
            }
        }
        let uid = i64::from(le16dec(&header[BIN_UID_OFFSET..]).unwrap_or(0));
        let gid = i64::from(le16dec(&header[BIN_GID_OFFSET..]).unwrap_or(0));
        let nlink = u32::from(le16dec(&header[BIN_NLINK_OFFSET..]).unwrap_or(0));
        let rdev = u64::from(le16dec(&header[BIN_RDEV_OFFSET..]).unwrap_or(0));
        let mtime = bin_le32dec(&header[BIN_MTIME_OFFSET..]);
        let namelength = usize::from(le16dec(&header[BIN_NAMESIZE_OFFSET..]).unwrap_or(0));
        let name_pad = namelength & 1;
        let filesize = bin_le32dec(&header[BIN_FILESIZE_OFFSET..]);

        entry.set_dev(dev);
        entry.set_ino(ino);
        entry.set_mode(mode);
        entry.set_uid(uid);
        entry.set_gid(gid);
        entry.set_nlink(nlink);
        entry.set_rdev(rdev);
        entry.set_mtime(mtime, 0);

        self.entry_bytes_remaining = filesize;
        entry.set_size(filesize);
        self.entry_padding = filesize & 1;

        ctx.consume(BIN_HEADER_SIZE as u64)?;
        Ok(ParsedHeader {
            status: ArchiveStatus::Ok,
            namelength,
            name_pad,
        })
    }

    fn header_bin_be(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ParsedHeader> {
        ctx.set_format(FormatCode::CPIO_BIN_BE, "cpio (big-endian binary)");

        let Some(header) = ctx.peek_exact(BIN_HEADER_SIZE)? else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "End of file trying to read next cpio header",
            ));
        };

        let dev = u64::from(be16dec(&header[BIN_DEV_OFFSET..]).unwrap_or(0));
        let ino = i64::from(be16dec(&header[BIN_INO_OFFSET..]).unwrap_or(0));
        let mut mode = u32::from(be16dec(&header[BIN_MODE_OFFSET..]).unwrap_or(0));
        if self.option_pwb {
            // Turn off random bits left over from V6 inode.
            mode &= 0o67777;
            if (mode & AE_IFMT) == 0 {
                mode |= AE_IFREG;
            }
        }
        let uid = i64::from(be16dec(&header[BIN_UID_OFFSET..]).unwrap_or(0));
        let gid = i64::from(be16dec(&header[BIN_GID_OFFSET..]).unwrap_or(0));
        let nlink = u32::from(be16dec(&header[BIN_NLINK_OFFSET..]).unwrap_or(0));
        let rdev = u64::from(be16dec(&header[BIN_RDEV_OFFSET..]).unwrap_or(0));
        let mtime = bin_be32dec(&header[BIN_MTIME_OFFSET..]);
        let namelength = usize::from(be16dec(&header[BIN_NAMESIZE_OFFSET..]).unwrap_or(0));
        let name_pad = namelength & 1;
        let filesize = bin_be32dec(&header[BIN_FILESIZE_OFFSET..]);

        entry.set_dev(dev);
        entry.set_ino(ino);
        entry.set_mode(mode);
        entry.set_uid(uid);
        entry.set_gid(gid);
        entry.set_nlink(nlink);
        entry.set_rdev(rdev);
        entry.set_mtime(mtime, 0);

        self.entry_bytes_remaining = filesize;
        entry.set_size(filesize);
        self.entry_padding = filesize & 1;

        ctx.consume(BIN_HEADER_SIZE as u64)?;
        Ok(ParsedHeader {
            status: ArchiveStatus::Ok,
            namelength,
            name_pad,
        })
    }

    fn record_hardlink(&mut self, entry: &mut ArchiveEntry) -> ArchiveResult<()> {
        let nlink = entry.nlink();
        if nlink <= 1 {
            return Ok(());
        }

        let key = (entry.dev(), entry.ino64());

        if let Some(existing) = self.links.get_mut(&key) {
            entry.copy_hardlink(Some(&existing.name));
            existing.links_remaining = existing.links_remaining.saturating_sub(1);
            if existing.links_remaining == 0 {
                self.links.remove(&key);
            }
            return Ok(());
        }

        let Some(pathname) = entry.pathname_bytes() else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid hardlink entry with no pathname",
            ));
        };

        self.links.insert(
            key,
            HardlinkEntry {
                links_remaining: nlink - 1,
                name: pathname.to_vec(),
            },
        );
        Ok(())
    }
}

impl ReadFormat for CpioReadFormat {
    fn name(&self) -> &str {
        "cpio"
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
        let Some(h) = ctx.peek_exact(6)? else {
            return Ok(-1);
        };

        let magic6 = &h[..6];
        if magic6 == b"070707" || magic6 == b"070727" {
            self.header_kind = Some(HeaderKind::Odc);
            Ok(48)
        } else if magic6 == b"070701" || magic6 == b"070702" {
            self.header_kind = Some(HeaderKind::Newc);
            Ok(48)
        } else if be16dec(h) == Some(BIN_MAGIC) {
            self.header_kind = Some(HeaderKind::BinBe);
            Ok(16)
        } else if le16dec(h) == Some(BIN_MAGIC) {
            self.header_kind = Some(HeaderKind::BinLe);
            Ok(16)
        } else {
            Ok(ARCHIVE_WARN)
        }
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "compat-2x" => {
                self.init_default_conversion = value.is_some();
                Ok(OptionOutcome::Ok)
            }
            "hdrcharset" => {
                let Some(charset) = value.filter(|v| !v.is_empty()) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "cpio: hdrcharset option needs a character-set name",
                    ));
                };
                let conv = StringConv::from_charset(charset, false)
                    .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
                self.opt_sconv = Some(conv);
                Ok(OptionOutcome::Ok)
            }
            "pwb" => {
                self.option_pwb = value.is_some_and(|v| !v.is_empty());
                Ok(OptionOutcome::Ok)
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        if self.opt_sconv.is_none() && !self.init_default_conversion {
            self.init_default_conversion = true;
        }

        let parsed = self.parse_header_dispatch(ctx, entry)?;
        let mut status = parsed.status;
        let namelength = parsed.namelength;
        let name_pad = parsed.name_pad;

        if namelength > CPIO_PATHNAME_MAX {
            return Err(ArchiveError::fatal(
                ERRNO_NOMEM,
                "Rejecting malformed cpio archive: pathname exceeds 1 megabyte",
            ));
        }

        let total_name = namelength.checked_add(name_pad).ok_or_else(|| {
            ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "cpio archive has invalid namelength",
            )
        })?;

        let is_trailer = if total_name > 0 {
            let Some(h) = ctx.peek_exact(total_name)? else {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated cpio file name",
                ));
            };
            let name_bytes = &h[..namelength];
            let trailer = namelength == 11 && &name_bytes[..10] == b"TRAILER!!!";
            let sconv = self.opt_sconv.as_ref();
            let clean = entry
                .copy_pathname_l(name_bytes, sconv)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
            if !clean {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Pathname can't be converted from {} to current locale",
                        sconv.map_or("current locale", StringConv::charset_name)
                    ),
                );
                status = ArchiveStatus::Warn;
            }
            ctx.consume(total_name as u64)?;
            trailer
        } else {
            let sconv = self.opt_sconv.as_ref();
            let clean = entry
                .copy_pathname_l(&[], sconv)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
            if !clean {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!(
                        "Pathname can't be converted from {} to current locale",
                        sconv.map_or("current locale", StringConv::charset_name)
                    ),
                );
                status = ArchiveStatus::Warn;
            }
            false
        };

        self.entry_offset = 0;

        // If this is a symlink, read the link target from the entry payload.
        if entry.filetype() == AE_IFLNK {
            if self.entry_bytes_remaining > CPIO_SYMLINK_MAX {
                return Err(ArchiveError::fatal(
                    ERRNO_NOMEM,
                    "Rejecting malformed cpio archive: symlink contents exceed 1 megabyte",
                ));
            }
            let link_len = usize::try_from(self.entry_bytes_remaining).map_err(|_| {
                ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Invalid cpio symlink target length",
                )
            })?;
            let sconv = self.opt_sconv.as_ref();
            if link_len > 0 {
                let Some(hl) = ctx.peek_exact(link_len)? else {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Truncated cpio symlink target",
                    ));
                };
                let clean = entry
                    .copy_symlink_l(Some(&hl[..link_len]), sconv)
                    .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
                if !clean {
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Linkname can't be converted from {} to current locale",
                            sconv.map_or("current locale", StringConv::charset_name)
                        ),
                    );
                    status = ArchiveStatus::Warn;
                }
                ctx.consume(link_len as u64)?;
            } else {
                let clean = entry
                    .copy_symlink_l(Some(&[]), sconv)
                    .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
                if !clean {
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Linkname can't be converted from {} to current locale",
                            sconv.map_or("current locale", StringConv::charset_name)
                        ),
                    );
                    status = ArchiveStatus::Warn;
                }
            }
            self.entry_bytes_remaining = 0;
        }

        // Compare name to "TRAILER!!!" to detect end-of-archive.
        if is_trailer {
            ctx.clear_error();
            return Ok(ArchiveStatus::Eof);
        }

        // Detect and record hardlinks to previously-read entries.
        self.record_hardlink(entry)?;

        Ok(status)
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.entry_bytes_remaining > 0 {
            let max_chunk = STREAM_CHUNK_SIZE as i64;
            let to_read = self.entry_bytes_remaining.min(max_chunk) as usize;
            buf.resize(to_read, 0);
            let bytes_read = ctx.read_into(&mut buf[..to_read])?;
            if bytes_read == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated cpio file data",
                ));
            }
            buf.truncate(bytes_read);
            let offset = self.entry_offset;
            let read_i64 = i64::try_from(bytes_read).map_err(|_| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "CPIO entry offset overflow")
            })?;
            self.entry_offset = self.entry_offset.checked_add(read_i64).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "CPIO entry offset overflow")
            })?;
            self.entry_bytes_remaining -= read_i64;
            Ok(ReadDataStatus::Data {
                offset,
                len: bytes_read,
            })
        } else {
            if self.entry_padding > 0 {
                let pad = self.entry_padding as u64;
                let consumed = ctx
                    .consume(pad)
                    .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
                if consumed != pad {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Truncated cpio padding",
                    ));
                }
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
            .ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "CPIO skip length overflow")
            })?;
        if to_skip > 0 {
            let skip_u64 = to_skip as u64;
            let consumed = ctx
                .consume(skip_u64)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
            if consumed != skip_u64 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated cpio file data",
                ));
            }
        }
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.links.clear();
        self.opt_sconv = None;
        Ok(())
    }
}

/// Stateless [`ReadFormatFactory`] for [`CpioReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CpioReadFormatFactory;

impl ReadFormatFactory for CpioReadFormatFactory {
    fn name(&self) -> &'static str {
        "cpio"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::CPIO
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(CpioReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<CpioReadFormat>(), "cpio"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        let mut dummy = CpioReadFormat::new();
        let score = dummy.bid(ctx, best_bid)?;
        if score > 0 {
            // `CpioReadFormat::bid` records the matched CPIO dialect on `self`.
            Ok(None)
        } else {
            Ok(Some(score))
        }
    }
}

/// Register the streaming CPIO reader on an [`ArchiveReader`]
/// (`archive_read_support_format_cpio`).
pub fn support_format_cpio(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format(Box::new(CpioReadFormat::new()))
}

// ---------------------------------------------------------------------------
// Header resynchronization and parsing helpers
// ---------------------------------------------------------------------------

#[inline]
fn is_hex(bytes: &[u8]) -> bool {
    bytes.iter().all(u8::is_ascii_hexdigit)
}

#[inline]
fn is_octal(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| (b'0'..=b'7').contains(&b))
}

#[inline]
fn is_valid_newc_header(h: &[u8]) -> bool {
    h.len() >= NEWC_HEADER_SIZE
        && &h[..5] == b"07070"
        && (h[5] == b'1' || h[5] == b'2')
        && is_hex(&h[..NEWC_HEADER_SIZE])
}

#[inline]
fn is_valid_odc_header(h: &[u8]) -> bool {
    h.len() >= ODC_HEADER_SIZE && &h[..6] == b"070707" && is_octal(&h[..ODC_HEADER_SIZE])
}

#[inline]
fn is_afio_large(h: &[u8]) -> bool {
    if h.len() < AFIOL_HEADER_SIZE {
        return false;
    }
    if h[AFIOL_INO_M_OFFSET] != b'm'
        || h[AFIOL_MTIME_N_OFFSET] != b'n'
        || h[AFIOL_XSIZE_S_OFFSET] != b's'
        || h[AFIOL_FILESIZE_C_OFFSET] != b':'
    {
        return false;
    }
    is_hex(&h[AFIOL_DEV_OFFSET..AFIOL_INO_M_OFFSET])
        && is_hex(&h[AFIOL_MODE_OFFSET..AFIOL_MTIME_N_OFFSET])
        && is_hex(&h[AFIOL_NAMESIZE_OFFSET..AFIOL_XSIZE_S_OFFSET])
        && is_hex(&h[AFIOL_FILESIZE_OFFSET..AFIOL_FILESIZE_OFFSET + AFIOL_FILESIZE_SIZE])
}

#[inline]
fn is_valid_afio_large_header(h: &[u8]) -> bool {
    h.len() >= AFIOL_HEADER_SIZE && &h[..6] == b"070727" && is_afio_large(h)
}

/// Scan forward to the next valid `070701`/`070702` header.
fn find_newc_header(ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
    let mut skipped: u64 = 0;

    loop {
        let h = ctx.peek(NEWC_HEADER_SIZE)?;
        if h.len() < NEWC_HEADER_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "End of file trying to read next cpio header",
            ));
        }

        // Fast path: header begins immediately at the current stream position.
        if is_valid_newc_header(h) {
            if skipped > 0 {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Skipped {skipped} bytes before finding valid header"),
                );
                return Ok(ArchiveStatus::Warn);
            }
            return Ok(ArchiveStatus::Ok);
        }

        let mut pos = 0usize;
        let limit = h.len() - NEWC_HEADER_SIZE;
        let mut found = false;

        while pos <= limit {
            let slice = &h[pos..];
            match slice[5] {
                b'1' | b'2' => {
                    if is_valid_newc_header(slice) {
                        found = true;
                        break;
                    }
                    pos += 2;
                }
                b'7' => {
                    // A header may start two bytes further on.
                    pos += 2;
                }
                b'0' => {
                    pos += 1;
                }
                _ => {
                    pos += 6;
                }
            }
        }

        // `pos` is always in `1..=h.len()` when the fast path did not match
        // because `NEWC_HEADER_SIZE >= 6`.
        let skip = pos as u64;
        ctx.consume(skip)?;
        skipped = skipped.saturating_add(skip);

        if found {
            if skipped > 0 {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Skipped {skipped} bytes before finding valid header"),
                );
                return Ok(ArchiveStatus::Warn);
            }
            return Ok(ArchiveStatus::Ok);
        }
    }
}

/// Scan forward to the next valid `070707` (odc) or `070727` (afio-large) header.
/// Returns `(status, is_afio_large)`.
fn find_odc_header(ctx: &mut ReadContext<'_>) -> ArchiveResult<(ArchiveStatus, bool)> {
    let mut skipped: u64 = 0;

    loop {
        let h = ctx.peek(AFIOL_HEADER_SIZE)?;
        if h.len() < ODC_HEADER_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "End of file trying to read next cpio header",
            ));
        }

        let header_size = if h.len() >= AFIOL_HEADER_SIZE {
            AFIOL_HEADER_SIZE
        } else {
            ODC_HEADER_SIZE
        };

        // Fast path: header begins immediately at the current stream position.
        if is_valid_odc_header(h) {
            if skipped > 0 {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Skipped {skipped} bytes before finding valid header"),
                );
                return Ok((ArchiveStatus::Warn, false));
            }
            return Ok((ArchiveStatus::Ok, false));
        }
        if is_valid_afio_large_header(h) {
            if skipped > 0 {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Skipped {skipped} bytes before finding valid header"),
                );
                return Ok((ArchiveStatus::Warn, true));
            }
            return Ok((ArchiveStatus::Ok, true));
        }

        let mut pos = 0usize;
        let limit = h.len() - header_size;
        let mut found: Option<bool> = None;

        while pos <= limit {
            let slice = &h[pos..];
            match slice[5] {
                b'7' => {
                    if is_valid_odc_header(slice) {
                        found = Some(false);
                        break;
                    }
                    if is_valid_afio_large_header(slice) {
                        found = Some(true);
                        break;
                    }
                    pos += 2;
                }
                b'0' | b'2' => {
                    pos += 1;
                }
                _ => {
                    pos += 6;
                }
            }
        }

        let skip = pos as u64;
        ctx.consume(skip)?;
        skipped = skipped.saturating_add(skip);

        if let Some(is_afiol) = found {
            if skipped > 0 {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Skipped {skipped} bytes before finding valid header"),
                );
                return Ok((ArchiveStatus::Warn, is_afiol));
            }
            return Ok((ArchiveStatus::Ok, is_afiol));
        }
    }
}

/// Decode a PDP-11/binary-CPIO little-endian 32-bit value: high 16-bit LE word
/// followed by low 16-bit LE word.
#[inline]
fn bin_le32dec(p: &[u8]) -> i64 {
    let hi = i64::from(le16dec(p).unwrap_or(0));
    let lo = i64::from(p.get(2..).and_then(le16dec).unwrap_or(0));
    (hi << 16) | lo
}

/// Decode a binary-CPIO big-endian 32-bit value: high 16-bit BE word followed
/// by low 16-bit BE word.
#[inline]
fn bin_be32dec(p: &[u8]) -> i64 {
    let hi = i64::from(be16dec(p).unwrap_or(0));
    let lo = i64::from(p.get(2..).and_then(be16dec).unwrap_or(0));
    (hi << 16) | lo
}

/// Locale-independent ASCII octal parser matching `atol8`.
#[inline]
fn atol8(bytes: &[u8]) -> i64 {
    let mut value: u64 = 0;
    for &b in bytes {
        if (b'0'..=b'7').contains(&b) {
            value = (value << 3) | u64::from(b - b'0');
        } else {
            return value as i64;
        }
    }
    value as i64
}

/// Locale-independent unsigned ASCII hex parser matching `atol16u`.
#[inline]
fn atol16u(bytes: &[u8]) -> u64 {
    let mut value: u64 = 0;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return value,
        };
        value = (value << 4) | u64::from(digit);
    }
    value
}

/// Locale-independent signed ASCII hex parser matching `atol16`.
#[inline]
fn atol16(bytes: &[u8]) -> i64 {
    atol16u(bytes) as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_core::codes::FormatCode;
    use libarchive_core::endian::{be16enc, le16enc};
    use libarchive_engine::read::ArchiveReader;
    use libarchive_entry::entry::{AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG};

    fn pad4(len: usize) -> usize {
        (4 - (len & 3)) & 3
    }

    #[allow(clippy::too_many_arguments)]
    fn push_odc_entry(
        out: &mut Vec<u8>,
        dev: u32,
        ino: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        nlink: u32,
        rdev: u32,
        mtime: u64,
        name: &[u8],
        data: &[u8],
    ) {
        let namesize = name.len() + 1;
        let hdr = format!(
            "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
            dev,
            ino,
            mode,
            uid,
            gid,
            nlink,
            rdev,
            mtime,
            namesize,
            data.len()
        );
        assert_eq!(hdr.len(), ODC_HEADER_SIZE);
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(name);
        out.push(0);
        out.extend_from_slice(data);
    }

    fn push_odc_trailer(out: &mut Vec<u8>) {
        push_odc_entry(out, 0, 0, 0, 0, 0, 1, 0, 0, b"TRAILER!!!", &[]);
    }

    #[allow(clippy::too_many_arguments)]
    fn push_newc_entry(
        out: &mut Vec<u8>,
        magic: &str,
        ino: u32,
        mode: u32,
        uid: u32,
        gid: u32,
        nlink: u32,
        mtime: u32,
        devmajor: u32,
        devminor: u32,
        rdevmajor: u32,
        rdevminor: u32,
        name: &[u8],
        data: &[u8],
    ) {
        let namesize = name.len() + 1;
        let checksum: u32 = if magic == "070702" {
            data.iter()
                .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
        } else {
            0
        };
        let hdr = format!(
            "{magic}{ino:08x}{mode:08x}{uid:08x}{gid:08x}{nlink:08x}{mtime:08x}{:08x}{devmajor:08x}{devminor:08x}{rdevmajor:08x}{rdevminor:08x}{namesize:08x}{checksum:08x}",
            data.len()
        );
        assert_eq!(hdr.len(), NEWC_HEADER_SIZE);
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(name);
        out.push(0);
        let name_pad = pad4(NEWC_HEADER_SIZE + namesize);
        out.resize(out.len() + name_pad, 0);
        out.extend_from_slice(data);
        let data_pad = pad4(data.len());
        out.resize(out.len() + data_pad, 0);
    }

    fn push_newc_trailer(out: &mut Vec<u8>, magic: &str) {
        push_newc_entry(out, magic, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, b"TRAILER!!!", &[]);
    }

    #[allow(clippy::too_many_arguments)]
    fn push_afiol_entry(
        out: &mut Vec<u8>,
        dev: u32,
        ino: u64,
        mode: u32,
        uid: u32,
        gid: u32,
        nlink: u32,
        rdev: u32,
        mtime: u64,
        name: &[u8],
        filesize: u64,
        data: &[u8],
    ) {
        let namesize = name.len() + 1;
        let hdr = format!(
            "070727{dev:08x}{ino:016x}m{mode:06o}{uid:08x}{gid:08x}{nlink:08x}{rdev:08x}{mtime:016x}n{namesize:04x}00000000s{filesize:016x}:"
        );
        assert_eq!(hdr.len(), AFIOL_HEADER_SIZE);
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(name);
        out.push(0);
        out.extend_from_slice(data);
    }

    #[allow(clippy::too_many_arguments)]
    fn push_bin_entry(
        out: &mut Vec<u8>,
        big_endian: bool,
        dev: u16,
        ino: u16,
        mode: u16,
        uid: u16,
        gid: u16,
        nlink: u16,
        rdev: u16,
        mtime: u32,
        name: &[u8],
        data: &[u8],
    ) {
        let mut hdr = [0u8; BIN_HEADER_SIZE];
        let enc16: fn(&mut [u8], u16) -> Option<()> = if big_endian { be16enc } else { le16enc };
        enc16(&mut hdr[0..2], BIN_MAGIC);
        enc16(&mut hdr[BIN_DEV_OFFSET..], dev);
        enc16(&mut hdr[BIN_INO_OFFSET..], ino);
        enc16(&mut hdr[BIN_MODE_OFFSET..], mode);
        enc16(&mut hdr[BIN_UID_OFFSET..], uid);
        enc16(&mut hdr[BIN_GID_OFFSET..], gid);
        enc16(&mut hdr[BIN_NLINK_OFFSET..], nlink);
        enc16(&mut hdr[BIN_RDEV_OFFSET..], rdev);
        // Binary CPIO stores 32-bit fields as high 16-bit word then low 16-bit word.
        enc16(&mut hdr[BIN_MTIME_OFFSET..], (mtime >> 16) as u16);
        enc16(&mut hdr[BIN_MTIME_OFFSET + 2..], (mtime & 0xffff) as u16);
        let namesize = (name.len() + 1) as u16;
        enc16(&mut hdr[BIN_NAMESIZE_OFFSET..], namesize);
        let fsize = data.len() as u32;
        enc16(&mut hdr[BIN_FILESIZE_OFFSET..], (fsize >> 16) as u16);
        enc16(&mut hdr[BIN_FILESIZE_OFFSET + 2..], (fsize & 0xffff) as u16);

        out.extend_from_slice(&hdr);
        out.extend_from_slice(name);
        out.push(0);
        if (namesize & 1) != 0 {
            out.push(0);
        }
        out.extend_from_slice(data);
        if (data.len() & 1) != 0 {
            out.push(0);
        }
    }

    fn read_all_entry_data(reader: &mut ArchiveReader<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = reader.read_data(&mut chunk).expect("read_data failed");
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        out
    }

    fn open_cpio_reader<'a>(bytes: &'a [u8], options: Option<&str>) -> ArchiveReader<'a> {
        let mut r = ArchiveReader::new();
        r.support_filter_none().unwrap();
        support_format_cpio(&mut r).unwrap();
        if let Some(opts) = options {
            r.set_options(Some(opts)).unwrap();
        }
        r.open_memory(bytes).unwrap();
        r
    }

    #[test]
    fn read_odc_archive_with_various_entry_types_and_hardlinks() {
        let mut archive = Vec::new();
        push_odc_entry(
            &mut archive,
            1,
            10,
            AE_IFDIR | 0o755,
            1000,
            100,
            2,
            0,
            1_700_000_000,
            b"dir",
            &[],
        );
        push_odc_entry(
            &mut archive,
            1,
            11,
            AE_IFREG | 0o644,
            1000,
            100,
            2,
            0,
            1_700_000_001,
            b"dir/file1.txt",
            b"hello world",
        );
        push_odc_entry(
            &mut archive,
            1,
            11,
            AE_IFREG | 0o644,
            1000,
            100,
            2,
            0,
            1_700_000_001,
            b"dir/file1_link.txt",
            b"hello world",
        );
        push_odc_entry(
            &mut archive,
            1,
            12,
            AE_IFLNK | 0o777,
            1000,
            100,
            1,
            0,
            1_700_000_002,
            b"dir/sym",
            b"file1.txt",
        );
        push_odc_entry(
            &mut archive,
            1,
            13,
            AE_IFCHR | 0o600,
            0,
            0,
            1,
            0o030005,
            1_700_000_003,
            b"dir/chrdev",
            &[],
        );
        push_odc_entry(
            &mut archive,
            1,
            14,
            AE_IFIFO | 0o640,
            0,
            0,
            1,
            0,
            1_700_000_004,
            b"dir/pipe",
            &[],
        );
        push_odc_trailer(&mut archive);

        let mut reader = open_cpio_reader(&archive, None);

        let (e, st) = reader.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(reader.format(), FormatCode::CPIO_POSIX);
        assert_eq!(reader.format_name(), Some("POSIX octet-oriented cpio"));
        assert_eq!(e.pathname(), Some("dir"));
        assert_eq!(e.mode(), AE_IFDIR | 0o755);
        assert_eq!(e.uid(), 1000);
        assert_eq!(e.gid(), 100);
        assert_eq!(e.mtime(), 1_700_000_000);
        assert_eq!(e.hardlink(), None);

        let (e, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("dir/file1.txt"));
        assert_eq!(e.size(), 11);
        assert_eq!(e.nlink(), 2);
        assert_eq!(e.hardlink(), None);
        assert_eq!(read_all_entry_data(&mut reader), b"hello world");

        let (e, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("dir/file1_link.txt"));
        assert_eq!(e.hardlink(), Some("dir/file1.txt"));
        assert_eq!(e.size(), 11);
        // Exercise skipping payload directly via next_header.

        let (e, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("dir/sym"));
        assert_eq!(e.filetype(), AE_IFLNK);
        assert_eq!(e.symlink(), Some("file1.txt"));
        assert!(read_all_entry_data(&mut reader).is_empty());

        let (e, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("dir/chrdev"));
        assert_eq!(e.filetype(), AE_IFCHR);
        assert_eq!(e.rdev(), 0o030005);

        let (e, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("dir/pipe"));
        assert_eq!(e.filetype(), AE_IFIFO);

        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn read_newc_and_crc_with_padding_and_deferred_hardlinks() {
        for (magic, expected_code, expected_name) in [
            (
                "070701",
                FormatCode::CPIO_SVR4_NOCRC,
                "ASCII cpio (SVR4 with no CRC)",
            ),
            (
                "070702",
                FormatCode::CPIO_SVR4_CRC,
                "ASCII cpio (SVR4 with CRC)",
            ),
        ] {
            let mut archive = Vec::new();
            // Test all 4 name lengths mod 4 and all 4 data lengths mod 4.
            push_newc_entry(
                &mut archive,
                magic,
                100,
                AE_IFREG | 0o644,
                1,
                2,
                1,
                123456,
                3,
                4,
                0,
                0,
                b"a",
                b"1",
            );
            push_newc_entry(
                &mut archive,
                magic,
                101,
                AE_IFREG | 0o644,
                1,
                2,
                1,
                123457,
                3,
                4,
                0,
                0,
                b"ab",
                b"12",
            );
            push_newc_entry(
                &mut archive,
                magic,
                102,
                AE_IFREG | 0o644,
                1,
                2,
                1,
                123458,
                3,
                4,
                0,
                0,
                b"abc",
                b"123",
            );
            push_newc_entry(
                &mut archive,
                magic,
                103,
                AE_IFREG | 0o644,
                1,
                2,
                1,
                123459,
                3,
                4,
                0,
                0,
                b"abcd",
                b"1234",
            );
            // Symlink with non-4-byte-aligned target length to verify padding skip.
            push_newc_entry(
                &mut archive,
                magic,
                104,
                AE_IFLNK | 0o777,
                1,
                2,
                1,
                123460,
                3,
                4,
                0,
                0,
                b"lnk",
                b"target!",
            );
            // Deferred hardlink payload (3-way hardlink): first two have size 0, last has payload.
            push_newc_entry(
                &mut archive,
                magic,
                200,
                AE_IFREG | 0o600,
                1,
                2,
                3,
                123461,
                5,
                6,
                0,
                0,
                b"hl1",
                b"",
            );
            push_newc_entry(
                &mut archive,
                magic,
                200,
                AE_IFREG | 0o600,
                1,
                2,
                3,
                123461,
                5,
                6,
                0,
                0,
                b"hl2",
                b"",
            );
            push_newc_entry(
                &mut archive,
                magic,
                200,
                AE_IFREG | 0o600,
                1,
                2,
                3,
                123461,
                5,
                6,
                0,
                0,
                b"hl3",
                b"shared payload",
            );
            // Block device testing rdevmajor/rdevminor.
            push_newc_entry(
                &mut archive,
                magic,
                201,
                AE_IFBLK | 0o660,
                0,
                0,
                1,
                123462,
                5,
                6,
                8,
                16,
                b"sda",
                b"",
            );
            push_newc_trailer(&mut archive, magic);

            let mut reader = open_cpio_reader(&archive, None);

            for (expected_path, expected_data) in [
                ("a", &b"1"[..]),
                ("ab", &b"12"[..]),
                ("abc", &b"123"[..]),
                ("abcd", &b"1234"[..]),
            ] {
                let (e, st) = reader.next_header().unwrap().unwrap();
                assert_eq!(st, ArchiveStatus::Ok);
                assert_eq!(reader.format(), expected_code);
                assert_eq!(reader.format_name(), Some(expected_name));
                assert_eq!(e.pathname(), Some(expected_path));
                assert_eq!(e.devmajor(), 3);
                assert_eq!(e.devminor(), 4);
                assert_eq!(read_all_entry_data(&mut reader), expected_data);
            }

            let (e, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e.pathname(), Some("lnk"));
            assert_eq!(e.symlink(), Some("target!"));
            // Do not read_data here; next_header must skip the symlink's 1-byte padding cleanly.

            let (e, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e.pathname(), Some("hl1"));
            assert_eq!(e.hardlink(), None);
            assert_eq!(e.size(), 0);

            let (e, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e.pathname(), Some("hl2"));
            assert_eq!(e.hardlink(), Some("hl1"));
            assert_eq!(e.size(), 0);

            let (e, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e.pathname(), Some("hl3"));
            assert_eq!(e.hardlink(), Some("hl1"));
            assert_eq!(e.size(), 14);
            assert_eq!(read_all_entry_data(&mut reader), b"shared payload");

            let (e, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e.pathname(), Some("sda"));
            assert_eq!(e.filetype(), AE_IFBLK);
            assert_eq!(e.rdevmajor(), 8);
            assert_eq!(e.rdevminor(), 16);

            assert!(reader.next_header().unwrap().is_none());
        }
    }

    #[test]
    fn read_binary_le_and_be_with_pdp11_words_and_pwb_option() {
        for big_endian in [false, true] {
            let mut archive = Vec::new();
            // Include V6-style mode with high bits (0o100000 cleared -> 0o000644 + stray 0o100000 bit)
            // In PWB V6, mode & 0o67777 removes 0o110000; if filetype becomes 0, AE_IFREG is set.
            push_bin_entry(
                &mut archive,
                big_endian,
                7,
                42,
                0o000644,
                501,
                20,
                1,
                0,
                0x6543_2101,
                b"odd", // namesize = 4 (even)
                b"abc", // filesize = 3 (odd -> 1 pad byte)
            );
            push_bin_entry(
                &mut archive,
                big_endian,
                7,
                43,
                (AE_IFDIR | 0o755) as u16,
                501,
                20,
                1,
                0,
                0x6543_2102,
                b"even", // namesize = 5 (odd -> 1 pad byte)
                b"",
            );
            push_bin_entry(
                &mut archive,
                big_endian,
                7,
                44,
                (AE_IFLNK | 0o777) as u16,
                501,
                20,
                1,
                0,
                0x6543_2103,
                b"s",
                b"odd", // odd symlink target -> 1 pad byte
            );
            push_bin_entry(
                &mut archive,
                big_endian,
                0,
                0,
                0,
                0,
                0,
                1,
                0,
                0,
                b"TRAILER!!!",
                b"",
            );

            // Without pwb: mode 0o000644 stays 0o000644.
            let mut reader = open_cpio_reader(&archive, None);
            let (e, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(
                reader.format(),
                if big_endian {
                    FormatCode::CPIO_BIN_BE
                } else {
                    FormatCode::CPIO_BIN_LE
                }
            );
            assert_eq!(e.pathname(), Some("odd"));
            assert_eq!(e.mode(), 0o000644);
            assert_eq!(e.mtime(), 0x6543_2101);
            assert_eq!(read_all_entry_data(&mut reader), b"abc");

            let (e, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e.pathname(), Some("even"));
            assert_eq!(e.mode(), AE_IFDIR | 0o755);

            let (e, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e.pathname(), Some("s"));
            assert_eq!(e.symlink(), Some("odd"));

            assert!(reader.next_header().unwrap().is_none());

            // With pwb: mode 0o000644 has filetype promoted to AE_IFREG.
            let mut reader_pwb = open_cpio_reader(&archive, Some("cpio:pwb=1"));
            let (e, _) = reader_pwb.next_header().unwrap().unwrap();
            assert_eq!(e.pathname(), Some("odd"));
            assert_eq!(e.mode(), AE_IFREG | 0o644);
            assert_eq!(read_all_entry_data(&mut reader_pwb), b"abc");

            let (e, _) = reader_pwb.next_header().unwrap().unwrap();
            assert_eq!(e.mode(), AE_IFDIR | 0o755);
        }
    }

    #[test]
    fn read_afio_large_and_mixed_odc_stream() {
        let mut archive = Vec::new();
        push_afiol_entry(
            &mut archive,
            0x0012_3456,
            0x8000_0001_0000_0042, // top bit masked to INT64_MAX
            AE_IFREG | 0o644,
            0x0001_2345,
            0x0002_3456,
            1,
            0,
            0x0000_0001_0000_0005, // > 32-bit mtime
            b"large_meta.bin",
            5,
            b"hello",
        );
        // Mix a regular ODC entry in the same archive.
        push_odc_entry(
            &mut archive,
            1,
            2,
            AE_IFREG | 0o600,
            10,
            20,
            1,
            0,
            1000,
            b"small.txt",
            b"world",
        );
        push_odc_trailer(&mut archive);

        let mut reader = open_cpio_reader(&archive, None);

        let (e, st) = reader.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(reader.format(), FormatCode::CPIO_AFIO_LARGE);
        assert_eq!(reader.format_name(), Some("afio large ASCII"));
        assert_eq!(e.pathname(), Some("large_meta.bin"));
        assert_eq!(e.dev(), 0x0012_3456);
        assert_eq!(e.ino64(), 0x0000_0001_0000_0042);
        assert_eq!(e.mode(), AE_IFREG | 0o644);
        assert_eq!(e.uid(), 0x0001_2345);
        assert_eq!(e.gid(), 0x0002_3456);
        assert_eq!(e.mtime(), 0x0000_0001_0000_0005);
        assert_eq!(read_all_entry_data(&mut reader), b"hello");

        let (e, st) = reader.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(reader.format(), FormatCode::CPIO_POSIX);
        assert_eq!(e.pathname(), Some("small.txt"));
        assert_eq!(read_all_entry_data(&mut reader), b"world");

        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn resync_skips_garbage_with_warn_for_newc_and_odc() {
        // Test newc garbage skipping.
        let mut newc = Vec::new();
        push_newc_entry(
            &mut newc,
            "070701",
            1,
            AE_IFREG | 0o644,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            b"first",
            b"ok",
        );
        // Inject 37 bytes of junk including a fake partial magic "07070" and "070701zzz".
        newc.extend_from_slice(b"junk07070junk070701zzzzzz_extra_bytes");
        push_newc_entry(
            &mut newc,
            "070701",
            2,
            AE_IFREG | 0o644,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            b"second",
            b"recovered",
        );
        push_newc_trailer(&mut newc, "070701");

        let mut reader = open_cpio_reader(&newc, None);
        let (e, st) = reader.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("first"));
        assert_eq!(read_all_entry_data(&mut reader), b"ok");

        let (e, st) = reader.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Warn);
        assert!(reader
            .error_string()
            .unwrap()
            .contains("Skipped 37 bytes before finding valid header"));
        assert_eq!(e.pathname(), Some("second"));
        assert_eq!(read_all_entry_data(&mut reader), b"recovered");
        assert!(reader.next_header().unwrap().is_none());

        // Test odc garbage skipping before an afio-large header.
        let mut odc = Vec::new();
        push_odc_entry(
            &mut odc,
            0,
            1,
            AE_IFREG | 0o644,
            0,
            0,
            1,
            0,
            0,
            b"one",
            b"1",
        );
        odc.extend_from_slice(b"xx07072xx070707bad");
        push_afiol_entry(
            &mut odc,
            0,
            2,
            AE_IFREG | 0o644,
            0,
            0,
            1,
            0,
            0,
            b"two",
            3,
            b"222",
        );
        push_odc_trailer(&mut odc);

        let mut reader = open_cpio_reader(&odc, None);
        let (e, st) = reader.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("one"));
        assert_eq!(read_all_entry_data(&mut reader), b"1");

        let (e, st) = reader.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Warn);
        assert!(reader
            .error_string()
            .unwrap()
            .contains("Skipped 18 bytes before finding valid header"));
        assert_eq!(reader.format(), FormatCode::CPIO_AFIO_LARGE);
        assert_eq!(e.pathname(), Some("two"));
        assert_eq!(read_all_entry_data(&mut reader), b"222");
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn options_hdrcharset_compat2x_and_errors() {
        let mut archive = Vec::new();
        // CP437 byte 0x82 = 'é' (U+00E9)
        push_odc_entry(
            &mut archive,
            0,
            1,
            AE_IFREG | 0o644,
            0,
            0,
            1,
            0,
            0,
            b"caf\x82.txt",
            b"hi",
        );
        push_odc_trailer(&mut archive);

        let mut reader = open_cpio_reader(&archive, Some("cpio:hdrcharset=CP437,cpio:compat-2x"));
        let (e, st) = reader.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        // On macOS, FromCharset normalizes to NFD ("cafe\u{0301}.txt"); on Linux NFC ("caf\u{00e9}.txt").
        let name = e.pathname().expect("valid UTF-8 after CP437 conversion");
        assert!(name == "caf\u{00e9}.txt" || name == "cafe\u{0301}.txt");

        // Missing charset name fails.
        let mut r_empty = ArchiveReader::new();
        support_format_cpio(&mut r_empty).unwrap();
        assert!(r_empty
            .set_format_option(Some("cpio"), Some("hdrcharset"), Some(""))
            .is_err());

        // Unknown charset returns Fatal.
        let mut r_bad = ArchiveReader::new();
        support_format_cpio(&mut r_bad).unwrap();
        let err = r_bad
            .set_format_option(
                Some("cpio"),
                Some("hdrcharset"),
                Some("NO-SUCH-CHARSET-XYZ"),
            )
            .unwrap_err();
        assert!(err.is_fatal());

        // Invalid UTF-8 under hdrcharset=UTF-8 emits Warn.
        let mut bad_utf8 = Vec::new();
        push_odc_entry(
            &mut bad_utf8,
            0,
            1,
            AE_IFREG | 0o644,
            0,
            0,
            1,
            0,
            0,
            b"bad\xffname",
            b"",
        );
        push_odc_trailer(&mut bad_utf8);
        let mut r_warn = open_cpio_reader(&bad_utf8, Some("cpio:hdrcharset=UTF-8"));
        let (_e, st) = r_warn.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Warn);
        assert!(r_warn
            .error_string()
            .unwrap()
            .contains("Pathname can't be converted"));
    }

    #[test]
    fn security_bounds_and_malformed_inputs_do_not_panic() {
        // Oversized pathname (> 1 MiB) in newc header -> Fatal.
        let mut big_name = Vec::new();
        let hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            1u32,
            AE_IFREG | 0o644,
            0u32,
            0u32,
            1u32,
            0u32,
            0u32,
            0u32,
            0u32,
            0u32,
            0u32,
            (CPIO_PATHNAME_MAX + 1) as u32,
            0u32
        );
        big_name.extend_from_slice(hdr.as_bytes());
        let mut r = open_cpio_reader(&big_name, None);
        let err = r.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("pathname exceeds 1 megabyte"));

        // Oversized symlink (> 1 MiB) -> Fatal.
        let mut big_sym = Vec::new();
        let hdr = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            1u32,
            AE_IFLNK | 0o777,
            0u32,
            0u32,
            1u32,
            0u32,
            (CPIO_SYMLINK_MAX + 1) as u32,
            0u32,
            0u32,
            0u32,
            0u32,
            4u32,
            0u32
        );
        big_sym.extend_from_slice(hdr.as_bytes());
        big_sym.extend_from_slice(b"sym\0\0\0");
        let mut r = open_cpio_reader(&big_sym, None);
        let err = r.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("symlink contents exceed 1 megabyte"));

        // Negative afio-large file size (high bit set) -> Fatal.
        let mut neg_afiol = Vec::new();
        push_afiol_entry(
            &mut neg_afiol,
            0,
            1,
            AE_IFREG | 0o644,
            0,
            0,
            1,
            0,
            0,
            b"bad",
            0x8000_0000_0000_0001,
            b"",
        );
        let mut r = open_cpio_reader(&neg_afiol, None);
        let err = r.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Nonsensical file size"));

        // Truncated file payload -> Fatal.
        let mut trunc = Vec::new();
        push_odc_entry(
            &mut trunc,
            0,
            1,
            AE_IFREG | 0o644,
            0,
            0,
            1,
            0,
            0,
            b"trunc.bin",
            b"1234567890",
        );
        trunc.truncate(trunc.len() - 5);
        let mut r = open_cpio_reader(&trunc, None);
        let (_e, _) = r.next_header().unwrap().unwrap();
        let (first_chunk, offset) = r.read_data_block().unwrap().unwrap();
        assert_eq!(offset, 0);
        assert_eq!(first_chunk, b"12345");
        let err = r.read_data_block().unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Truncated cpio file data"));

        // Truncated name -> Fatal.
        let mut trunc_name = Vec::new();
        push_odc_entry(
            &mut trunc_name,
            0,
            1,
            AE_IFREG | 0o644,
            0,
            0,
            1,
            0,
            0,
            b"abcdef",
            b"",
        );
        trunc_name.truncate(ODC_HEADER_SIZE + 2);
        let mut r = open_cpio_reader(&trunc_name, None);
        let err = r.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Truncated cpio file name"));
    }

    #[test]
    fn streaming_large_entry_across_multiple_chunks() {
        let payload: Vec<u8> = (0..200_000usize).map(|i| (i % 251) as u8).collect();
        let mut archive = Vec::new();
        push_newc_entry(
            &mut archive,
            "070701",
            1,
            AE_IFREG | 0o644,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            b"big.bin",
            &payload,
        );
        push_newc_trailer(&mut archive, "070701");

        let mut reader = open_cpio_reader(&archive, None);
        let (e, st) = reader.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(e.size(), payload.len() as i64);

        let mut got = Vec::new();
        let mut blocks = 0usize;
        while let Some((chunk, offset)) = reader.read_data_block().unwrap() {
            assert_eq!(offset as usize, got.len());
            assert!(chunk.len() <= STREAM_CHUNK_SIZE);
            got.extend_from_slice(chunk);
            blocks += 1;
        }
        assert!(blocks >= 4);
        assert_eq!(got, payload);
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn bidding_rejects_non_cpio_and_short_inputs() {
        for bad in [&b""[..], &b"07070"[..], &b"not a cpio archive"[..]] {
            let mut r = ArchiveReader::new();
            r.support_filter_none().unwrap();
            support_format_cpio(&mut r).unwrap();
            assert!(r.open_memory(bad).is_err());
        }
    }

    #[test]
    fn raw_non_utf8_paths_hardlinks_empty_symlink_and_factory() {
        let mut archive = Vec::new();
        let raw_name: &[u8] = b"dir/raw_\xfe\xff.dat";
        let raw_link: &[u8] = b"dir/raw_\xfe\xff_link.dat";
        push_odc_entry(
            &mut archive,
            2,
            77,
            AE_IFREG | 0o644,
            0,
            0,
            2,
            0,
            100,
            raw_name,
            b"abc",
        );
        push_odc_entry(
            &mut archive,
            2,
            77,
            AE_IFREG | 0o644,
            0,
            0,
            2,
            0,
            100,
            raw_link,
            b"abc",
        );
        push_odc_entry(
            &mut archive,
            2,
            78,
            AE_IFLNK | 0o777,
            0,
            0,
            1,
            0,
            100,
            b"empty_sym",
            b"",
        );
        // Inject garbage right before TRAILER!!!; trailer should clear warning and return EOF.
        archive.extend_from_slice(b"trailing_junk_12345");
        push_odc_trailer(&mut archive);

        let factory = CpioReadFormatFactory;
        assert_eq!(factory.name(), "cpio");
        assert_eq!(factory.format_code(), FormatCode::CPIO);

        let mut r = ArchiveReader::new();
        r.support_filter_none().unwrap();
        r.register_format_factory(&factory).unwrap();
        r.open_memory(&archive).unwrap();

        let (e, st) = r.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(e.pathname_bytes(), Some(raw_name));
        assert_eq!(e.hardlink_bytes(), None);
        assert_eq!(read_all_entry_data(&mut r), b"abc");

        let (e, st) = r.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(e.pathname_bytes(), Some(raw_link));
        assert_eq!(e.hardlink_bytes(), Some(raw_name));

        let (e, st) = r.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("empty_sym"));
        assert_eq!(e.symlink(), Some(""));

        assert!(r.next_header().unwrap().is_none());
        assert!(r.error_string().is_none());
        r.close().unwrap();
    }

    #[test]
    fn symlink_and_hardlink_error_paths() {
        // Invalid UTF-8 symlink target under hdrcharset=UTF-8 emits Warn.
        let mut sym_warn = Vec::new();
        push_odc_entry(
            &mut sym_warn,
            0,
            1,
            AE_IFLNK | 0o777,
            0,
            0,
            1,
            0,
            0,
            b"link",
            b"bad\xfftarget",
        );
        push_odc_trailer(&mut sym_warn);
        let mut r = open_cpio_reader(&sym_warn, Some("cpio:hdrcharset=UTF-8"));
        let (_e, st) = r.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Warn);
        assert!(r
            .error_string()
            .unwrap()
            .contains("Linkname can't be converted"));

        // Truncated symlink target -> Fatal.
        let mut trunc_sym = Vec::new();
        push_odc_entry(
            &mut trunc_sym,
            0,
            1,
            AE_IFLNK | 0o777,
            0,
            0,
            1,
            0,
            0,
            b"link",
            b"long_target",
        );
        trunc_sym.truncate(ODC_HEADER_SIZE + 5 + 3);
        let mut r = open_cpio_reader(&trunc_sym, None);
        let err = r.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Truncated cpio symlink target"));

        // Hardlink entry whose pathname failed charset conversion -> Fatal.
        let mut bad_hl = Vec::new();
        push_odc_entry(
            &mut bad_hl,
            1,
            99,
            AE_IFREG | 0o644,
            0,
            0,
            2,
            0,
            0,
            b"bad\xffhl",
            b"",
        );
        push_odc_trailer(&mut bad_hl);
        let mut r = open_cpio_reader(&bad_hl, Some("cpio:hdrcharset=UTF-8"));
        let err = r.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert!(err
            .message()
            .contains("Invalid hardlink entry with no pathname"));
    }
}
