//! Streaming CPIO [`WriteFormat`] implementations matching libarchive 3.8.12:
//! - POSIX octet-oriented ASCII (`odc`, `archive_write_set_format_cpio_odc.c`)
//! - SVR4 portable ASCII without CRC (`newc`, `archive_write_set_format_cpio_newc.c`),
//!   including deferred hardlink payload emission via `LinkResolver` (`LinkStrategy::NewCpio`)
//! - 7th Edition little-endian binary (`bin`, `archive_write_set_format_cpio_binary.c`)
//! - PWB / 6th Edition binary (`pwb`, `archive_write_set_format_cpio_binary.c`)
//!
//! All writers operate in O(1) streaming memory per entry with `#![forbid(unsafe_code)]`
//! and checked arithmetic throughout.

use std::borrow::Cow;
use std::collections::HashMap;

use libarchive_core::codes::FormatCode;
use libarchive_core::endian::le16enc;
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
    ARCHIVE_ERRNO_PROGRAMMER,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::{mbs_nbytes, StringConv};
use libarchive_engine::write::{
    option_header_charset, ArchiveWriter, WriteContext, WriteFormat, WriteFormatFactory,
};
use libarchive_entry::entry::{
    ArchiveEntry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG, AE_IFSOCK,
};

// ---------------------------------------------------------------------------
// POSIX errno constants matching archive_write_set_format_cpio_*.c
// ---------------------------------------------------------------------------

/// POSIX `EINVAL` errno value.
const ERRNO_INVAL: i32 = ARCHIVE_ERRNO_PROGRAMMER;

/// POSIX `ERANGE` errno value.
const ERRNO_RANGE: i32 = 34;

/// Static zero bytes used for 2-byte and 4-byte alignment padding.
const PAD_ZEROS: [u8; 4] = [0u8; 4];

/// Lowercase ASCII hexadecimal digit lookup table.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

// ---------------------------------------------------------------------------
// SVR4 newc header layout (110 bytes)
// ---------------------------------------------------------------------------

const NEWC_MAGIC_OFFSET: usize = 0;
const NEWC_MAGIC_SIZE: usize = 6;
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
const NEWC_CHECKSUM_OFFSET: usize = 102;
const NEWC_CHECKSUM_SIZE: usize = 8;
const NEWC_HEADER_SIZE: usize = 110;

// ---------------------------------------------------------------------------
// POSIX ODC header layout (76 bytes)
// ---------------------------------------------------------------------------

const ODC_MAGIC_OFFSET: usize = 0;
const ODC_MAGIC_SIZE: usize = 6;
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

/// Maximum synthesized inode value representable in ODC (18-bit octal).
const ODC_MAX_INO: u64 = 0o777_777;

// ---------------------------------------------------------------------------
// Binary / PWB CPIO header layout (26 bytes)
// ---------------------------------------------------------------------------

const BIN_MAGIC: u16 = 0o070_707;
const BIN_MAGIC_OFFSET: usize = 0;
const BIN_DEV_OFFSET: usize = 2;
const BIN_INO_OFFSET: usize = 4;
const BIN_MODE_OFFSET: usize = 6;
const BIN_UID_OFFSET: usize = 8;
const BIN_GID_OFFSET: usize = 10;
const BIN_NLINK_OFFSET: usize = 12;
const BIN_MAJMIN_OFFSET: usize = 14;
const BIN_MTIME_OFFSET: usize = 16;
const BIN_NAMESIZE_OFFSET: usize = 20;
const BIN_FILESIZE_OFFSET: usize = 22;
const BIN_HEADER_SIZE: usize = 26;

/// Maximum synthesized inode value representable in binary/PWB CPIO (`077777`).
const BIN_MAX_INO: u64 = 0o77_777;

/// Maximum file size representable in PWB (6th Edition) binary CPIO (24-bit).
const PWB_MAX_FILESIZE: i64 = 256 * 256 * 256 - 1;

// ---------------------------------------------------------------------------
// Shared formatting, padding, and string-conversion helpers
// ---------------------------------------------------------------------------

/// Difference between `n` and the next multiple of 4 (`PAD4(n)`).
#[inline]
const fn pad4(n: usize) -> usize {
    n.wrapping_neg() & 3
}

/// Difference between `n` and the next multiple of 4 for `u64` lengths.
#[inline]
const fn pad4_u64(n: u64) -> u8 {
    (n.wrapping_neg() & 3) as u8
}

/// Format an unsigned integer into lowercase zero-padded ASCII hexadecimal.
///
/// Returns `true` if `value` exceeded the maximum representable value for
/// `out.len()` hex digits (in which case `out` is clamped to all `'f'`s).
fn format_hex_u64(value: u64, out: &mut [u8]) -> bool {
    let digits = out.len();
    let max = if digits >= 16 {
        u64::MAX
    } else {
        (1u64 << (digits * 4)) - 1
    };
    if value <= max {
        let mut v = value;
        for slot in out.iter_mut().rev() {
            *slot = HEX_DIGITS[(v & 0xf) as usize];
            v >>= 4;
        }
        false
    } else {
        out.fill(b'f');
        true
    }
}

/// Format a signed 64-bit integer into lowercase zero-padded ASCII hexadecimal.
///
/// Negative values or values exceeding `out.len()` hex digits clamp to all
/// `'f'`s and return `true`.
#[inline]
fn format_hex_i64(value: i64, out: &mut [u8]) -> bool {
    if value < 0 {
        out.fill(b'f');
        true
    } else {
        format_hex_u64(value as u64, out)
    }
}

/// Format an unsigned integer into zero-padded ASCII octal.
///
/// Returns `true` if `value` exceeded the maximum representable value for
/// `out.len()` octal digits (in which case `out` is clamped to all `'7'`s).
fn format_octal_u64(value: u64, out: &mut [u8]) -> bool {
    let digits = out.len();
    let max = if digits >= 21 {
        u64::MAX
    } else {
        (1u64 << (digits * 3)) - 1
    };
    if value <= max {
        let mut v = value;
        for slot in out.iter_mut().rev() {
            *slot = b'0' + (v & 7) as u8;
            v >>= 3;
        }
        false
    } else {
        out.fill(b'7');
        true
    }
}

/// Format a signed 64-bit integer into zero-padded ASCII octal.
///
/// Negative values or values exceeding `out.len()` octal digits clamp to all
/// `'7'`s and return `true`.
#[inline]
fn format_octal_i64(value: i64, out: &mut [u8]) -> bool {
    if value < 0 {
        out.fill(b'7');
        true
    } else {
        format_octal_u64(value as u64, out)
    }
}

/// Encode a 32-bit value in PDP-11 / binary-CPIO little-endian word order:
/// high 16-bit word in little-endian followed by low 16-bit word in
/// little-endian (matching `la_swap32` in `archive_write_set_format_cpio_binary.c`).
#[inline]
fn bin_le32enc(buf: &mut [u8], value: u32) {
    let _ = le16enc(buf, (value >> 16) as u16);
    if let Some(lo) = buf.get_mut(2..) {
        let _ = le16enc(lo, (value & 0xffff) as u16);
    }
}

/// Extract an entry's pathname bytes, converting through `sconv` if configured.
///
/// Returns `Ok(Some((bytes, clean)))` where `clean` is `false` if charset
/// conversion required lossy substitution, or `Ok(None)` if pathname is unset.
fn entry_pathname_bytes<'a>(
    entry: &'a ArchiveEntry,
    sconv: Option<&StringConv>,
) -> ArchiveResult<Option<(Cow<'a, [u8]>, bool)>> {
    let raw: Cow<'a, [u8]> = if let Some(b) = entry.pathname_bytes() {
        Cow::Borrowed(b)
    } else if let Some(s) = entry.pathname_lossy() {
        Cow::Owned(s.into_owned().into_bytes())
    } else {
        return Ok(None);
    };

    match sconv {
        None => Ok(Some((raw, true))),
        Some(sc) => {
            let res = sc
                .convert(&raw)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
            Ok(Some((Cow::Owned(res.bytes), !res.had_errors)))
        }
    }
}

/// Extract an entry's symlink target bytes, converting through `sconv` if configured.
///
/// Returns `Ok(Some((bytes, clean)))` if a symlink is set, or `Ok(None)` if unset.
fn entry_symlink_bytes<'a>(
    entry: &'a ArchiveEntry,
    sconv: Option<&StringConv>,
) -> ArchiveResult<Option<(Cow<'a, [u8]>, bool)>> {
    if !entry.symlink_is_set() {
        return Ok(None);
    }
    let raw: Cow<'a, [u8]> = if let Some(b) = entry.symlink_bytes() {
        Cow::Borrowed(b)
    } else if let Some(s) = entry.symlink_lossy() {
        Cow::Owned(s.into_owned().into_bytes())
    } else {
        return Ok(None);
    };

    match sconv {
        None => Ok(Some((raw, true))),
        Some(sc) => {
            let res = sc
                .convert(&raw)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
            Ok(Some((Cow::Owned(res.bytes), !res.had_errors)))
        }
    }
}

/// Build the standard synthetic `TRAILER!!!` entry used by all CPIO writers on close.
fn build_trailer_entry() -> ArchiveEntry {
    let mut trailer = ArchiveEntry::new();
    // nlink = 1 for GNU cpio compatibility.
    trailer.set_nlink(1);
    trailer.set_size(0);
    trailer.set_pathname("TRAILER!!!");
    trailer
}

/// Write bytes through `ctx`, normalizing any I/O error to `ARCHIVE_FATAL`.
#[inline]
fn write_output_fatal(ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<()> {
    ctx.write_output(data)
        .map_err(|err| err.with_status(ArchiveStatus::Fatal))
}

/// Write zero bytes through `ctx`, normalizing any I/O error to `ARCHIVE_FATAL`.
#[inline]
fn write_nulls_fatal(ctx: &mut WriteContext<'_>, count: u64) -> ArchiveResult<()> {
    if count == 0 {
        return Ok(());
    }
    ctx.write_nulls(count)
        .map_err(|err| err.with_status(ArchiveStatus::Fatal))
}

// ---------------------------------------------------------------------------
// POSIX octet-oriented (`odc`) CPIO writer
// ---------------------------------------------------------------------------

/// Streaming POSIX octet-oriented (`odc`, magic `"070707"`) CPIO writer
/// matching `libarchive/archive_write_set_format_cpio_odc.c`.
#[derive(Debug, Default)]
pub struct CpioOdcWriteFormat {
    entry_bytes_remaining: u64,
    ino_next: u64,
    ino_map: HashMap<(u64, i64), u64>,
    opt_sconv: Option<StringConv>,
}

impl CpioOdcWriteFormat {
    /// Construct a new `odc` CPIO writer.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Synthesize a unique 18-bit inode value (`0..=0o777777`), preserving
    /// identical synthetic inodes across hardlinks with the same `(dev, ino)`.
    fn synthesize_ino(&mut self, entry: &ArchiveEntry) -> ArchiveResult<u64> {
        let ino = entry.ino64();
        if ino == 0 {
            return Ok(0);
        }

        if entry.nlink() < 2 || entry.filetype() == AE_IFDIR {
            let next = self.ino_next.saturating_add(1);
            if next > ODC_MAX_INO {
                return Err(ArchiveError::fatal(
                    ERRNO_RANGE,
                    "Too many files for this cpio format",
                ));
            }
            self.ino_next = next;
            return Ok(next);
        }

        let key = (entry.dev(), ino);
        if let Some(&mapped) = self.ino_map.get(&key) {
            return Ok(mapped);
        }

        let next = self.ino_next.saturating_add(1);
        if next > ODC_MAX_INO {
            return Err(ArchiveError::fatal(
                ERRNO_RANGE,
                "Too many files for this cpio format",
            ));
        }
        self.ino_next = next;
        self.ino_map.insert(key, next);
        Ok(next)
    }

    fn write_header_inner(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut ret_final = ArchiveStatus::Ok;
        let sconv = self.opt_sconv.as_ref();

        let (path_bytes, path_clean) = match entry_pathname_bytes(entry, sconv)? {
            Some(pair) => pair,
            None => (Cow::Borrowed(&[][..]), true),
        };
        if !path_clean {
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate pathname '{}' to {}",
                    entry.pathname_lossy().unwrap_or(Cow::Borrowed("(null)")),
                    sconv.map_or("current locale", StringConv::charset_name)
                ),
            );
            ret_final = ArchiveStatus::Warn;
        }
        let pathlength = path_bytes.len().checked_add(1).ok_or_else(|| {
            ArchiveError::failed(ERRNO_RANGE, "Filename is too long for cpio format")
        })?;

        let mut h = [0u8; ODC_HEADER_SIZE];
        let _ = format_octal_u64(
            0o070_707,
            &mut h[ODC_MAGIC_OFFSET..ODC_MAGIC_OFFSET + ODC_MAGIC_SIZE],
        );
        let _ = format_octal_u64(
            entry.dev(),
            &mut h[ODC_DEV_OFFSET..ODC_DEV_OFFSET + ODC_DEV_SIZE],
        );

        if format_octal_u64(
            pathlength as u64,
            &mut h[ODC_NAMESIZE_OFFSET..ODC_NAMESIZE_OFFSET + ODC_NAMESIZE_SIZE],
        ) {
            return Err(ArchiveError::failed(
                ERRNO_RANGE,
                "Filename is too long for cpio format",
            ));
        }

        // Non-regular files do not store file data bodies.
        let effective_size = if entry.filetype() == AE_IFREG {
            entry.size().max(0)
        } else {
            0
        };

        // Symlinks store their target path as the entry payload.
        let symlink_bytes = match entry_symlink_bytes(entry, sconv)? {
            Some((bytes, clean)) => {
                if !clean {
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Can't translate linkname '{}' to {}",
                            entry.symlink_lossy().unwrap_or(Cow::Borrowed("(null)")),
                            sconv.map_or("current locale", StringConv::charset_name)
                        ),
                    );
                    ret_final = ArchiveStatus::Warn;
                }
                let sym_len = mbs_nbytes(&bytes);
                if sym_len > 0 {
                    Some((bytes, sym_len))
                } else {
                    None
                }
            }
            None => None,
        };

        let filesize_overflow = match symlink_bytes {
            Some((_, sym_len)) => format_octal_u64(
                sym_len as u64,
                &mut h[ODC_FILESIZE_OFFSET..ODC_FILESIZE_OFFSET + ODC_FILESIZE_SIZE],
            ),
            None => format_octal_i64(
                effective_size,
                &mut h[ODC_FILESIZE_OFFSET..ODC_FILESIZE_OFFSET + ODC_FILESIZE_SIZE],
            ),
        };
        if filesize_overflow {
            return Err(ArchiveError::failed(
                ERRNO_RANGE,
                "File is too large for cpio format",
            ));
        }

        let ino = self.synthesize_ino(entry)?;
        let _ = format_octal_u64(
            ino & ODC_MAX_INO,
            &mut h[ODC_INO_OFFSET..ODC_INO_OFFSET + ODC_INO_SIZE],
        );
        let _ = format_octal_u64(
            u64::from(entry.mode()),
            &mut h[ODC_MODE_OFFSET..ODC_MODE_OFFSET + ODC_MODE_SIZE],
        );
        let _ = format_octal_i64(
            entry.uid(),
            &mut h[ODC_UID_OFFSET..ODC_UID_OFFSET + ODC_UID_SIZE],
        );
        let _ = format_octal_i64(
            entry.gid(),
            &mut h[ODC_GID_OFFSET..ODC_GID_OFFSET + ODC_GID_SIZE],
        );
        let _ = format_octal_u64(
            u64::from(entry.nlink()),
            &mut h[ODC_NLINK_OFFSET..ODC_NLINK_OFFSET + ODC_NLINK_SIZE],
        );
        let rdev = if matches!(entry.filetype(), AE_IFBLK | AE_IFCHR) {
            entry.rdev()
        } else {
            0
        };
        let _ = format_octal_u64(
            rdev,
            &mut h[ODC_RDEV_OFFSET..ODC_RDEV_OFFSET + ODC_RDEV_SIZE],
        );
        let _ = format_octal_i64(
            entry.mtime(),
            &mut h[ODC_MTIME_OFFSET..ODC_MTIME_OFFSET + ODC_MTIME_SIZE],
        );

        write_output_fatal(ctx, &h)?;
        write_output_fatal(ctx, &path_bytes)?;
        write_output_fatal(ctx, &[0u8])?;

        if let Some((ref sym, sym_len)) = symlink_bytes {
            self.entry_bytes_remaining = 0;
            write_output_fatal(ctx, &sym[..sym_len])?;
        } else {
            self.entry_bytes_remaining = effective_size as u64;
        }

        Ok(ret_final)
    }
}

impl WriteFormat for CpioOdcWriteFormat {
    fn name(&self) -> &str {
        "cpio"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::CPIO_POSIX
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("POSIX cpio")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        option_header_charset("cpio", key, value, &mut self.opt_sconv)
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        if entry.filetype() == 0 && !entry.hardlink_is_set() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Filetype required",
            ));
        }

        let path_opt = entry_pathname_bytes(entry, self.opt_sconv.as_ref())?;
        if path_opt
            .as_ref()
            .is_none_or(|(b, _)| b.is_empty() || b[0] == 0)
        {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Pathname required",
            ));
        }

        if !entry.size_is_set() || entry.size() < 0 {
            return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Size required"));
        }

        self.write_header_inner(ctx, entry)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        let cap = usize::try_from(self.entry_bytes_remaining).unwrap_or(usize::MAX);
        let to_write = data.len().min(cap);
        if to_write == 0 {
            return Ok(0);
        }
        write_output_fatal(ctx, &data[..to_write])?;
        self.entry_bytes_remaining -= to_write as u64;
        Ok(to_write)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let remaining = self.entry_bytes_remaining;
        self.entry_bytes_remaining = 0;
        write_nulls_fatal(ctx, remaining)?;
        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let trailer = build_trailer_entry();
        self.write_header_inner(ctx, &trailer)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.ino_map.clear();
        self.opt_sconv = None;
        Ok(())
    }
}

/// Factory for [`CpioOdcWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CpioOdcWriteFormatFactory;

impl WriteFormatFactory for CpioOdcWriteFormatFactory {
    fn name(&self) -> &'static str {
        "cpio"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::CPIO_POSIX
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(CpioOdcWriteFormat::new())
    }
}

// ---------------------------------------------------------------------------
// SVR4 `newc` CPIO writer
// ---------------------------------------------------------------------------

/// Streaming SVR4 portable ASCII (`newc`, magic `"070701"`) CPIO writer
/// matching `libarchive/archive_write_set_format_cpio_newc.c`.
///
/// Supports deferred hardlink payload emission produced by
/// [`libarchive_entry::link_resolver::LinkResolver`] under
/// [`libarchive_entry::link_resolver::LinkStrategy::NewCpio`]: earlier links
/// arrive with `hardlink` set and `size` unset (emitted as zero-length entries
/// sharing the synthesized 32-bit inode for `(devmajor, devminor, ino)`), and
/// the final link carries the full file payload.
#[derive(Debug, Default)]
pub struct CpioNewcWriteFormat {
    entry_bytes_remaining: u64,
    padding: u8,
    ino_next: u32,
    ino_map: HashMap<(u32, u32, i64), u32>,
    opt_sconv: Option<StringConv>,
}

impl CpioNewcWriteFormat {
    /// Construct a new `newc` CPIO writer.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Synthesize a unique 32-bit inode value (`0..=u32::MAX`), reusing the
    /// same value for hardlinked non-directory entries sharing
    /// `(devmajor, devminor, ino)`.
    fn synthesize_ino(&mut self, entry: &ArchiveEntry) -> ArchiveResult<u32> {
        let ino = entry.ino64();
        if ino == 0 {
            return Ok(0);
        }

        // Directory link counts do not represent separate archive entries.
        if entry.nlink() < 2 || entry.filetype() == AE_IFDIR {
            let next = self.ino_next.checked_add(1).ok_or_else(|| {
                ArchiveError::fatal(ERRNO_RANGE, "No available inode values for cpio format")
            })?;
            self.ino_next = next;
            return Ok(next);
        }

        let key = (entry.devmajor(), entry.devminor(), ino);
        if let Some(&mapped) = self.ino_map.get(&key) {
            return Ok(mapped);
        }

        let next = self.ino_next.checked_add(1).ok_or_else(|| {
            ArchiveError::fatal(ERRNO_RANGE, "No available inode values for cpio format")
        })?;
        self.ino_next = next;
        self.ino_map.insert(key, next);
        Ok(next)
    }

    fn write_header_inner(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut ret_final = ArchiveStatus::Ok;
        let sconv = self.opt_sconv.as_ref();

        let (path_bytes, path_clean) = match entry_pathname_bytes(entry, sconv)? {
            Some(pair) => pair,
            None => (Cow::Borrowed(&[][..]), true),
        };
        if !path_clean {
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate pathname '{}' to {}",
                    entry.pathname_lossy().unwrap_or(Cow::Borrowed("(null)")),
                    sconv.map_or("current locale", StringConv::charset_name)
                ),
            );
            ret_final = ArchiveStatus::Warn;
        }
        let pathlength = path_bytes.len().checked_add(1).ok_or_else(|| {
            ArchiveError::failed(ERRNO_RANGE, "Filename is too long for cpio format")
        })?;

        let mut h = [0u8; NEWC_HEADER_SIZE];
        let _ = format_hex_u64(
            0x070701,
            &mut h[NEWC_MAGIC_OFFSET..NEWC_MAGIC_OFFSET + NEWC_MAGIC_SIZE],
        );

        if format_hex_u64(
            pathlength as u64,
            &mut h[NEWC_NAMESIZE_OFFSET..NEWC_NAMESIZE_OFFSET + NEWC_NAMESIZE_SIZE],
        ) {
            return Err(ArchiveError::failed(
                ERRNO_RANGE,
                "Filename is too long for cpio format",
            ));
        }

        // Non-regular files do not store file data bodies.
        let effective_size = if entry.filetype() == AE_IFREG {
            entry.size().max(0)
        } else {
            0
        };

        // Symlinks store their target path as the entry payload.
        let symlink_bytes = match entry_symlink_bytes(entry, sconv)? {
            Some((bytes, clean)) => {
                if !clean {
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Can't translate linkname '{}' to {}",
                            entry.symlink_lossy().unwrap_or(Cow::Borrowed("(null)")),
                            sconv.map_or("current locale", StringConv::charset_name)
                        ),
                    );
                    ret_final = ArchiveStatus::Warn;
                }
                let sym_len = mbs_nbytes(&bytes);
                if sym_len > 0 {
                    Some((bytes, sym_len))
                } else {
                    None
                }
            }
            None => None,
        };

        let filesize_overflow = match symlink_bytes {
            Some((_, sym_len)) => format_hex_u64(
                sym_len as u64,
                &mut h[NEWC_FILESIZE_OFFSET..NEWC_FILESIZE_OFFSET + NEWC_FILESIZE_SIZE],
            ),
            None => format_hex_i64(
                effective_size,
                &mut h[NEWC_FILESIZE_OFFSET..NEWC_FILESIZE_OFFSET + NEWC_FILESIZE_SIZE],
            ),
        };
        if filesize_overflow {
            return Err(ArchiveError::failed(
                ERRNO_RANGE,
                "File is too large for this format",
            ));
        }

        let ino = self.synthesize_ino(entry)?;
        let _ = format_hex_u64(
            u64::from(ino),
            &mut h[NEWC_INO_OFFSET..NEWC_INO_OFFSET + NEWC_INO_SIZE],
        );
        let _ = format_hex_u64(
            u64::from(entry.mode()),
            &mut h[NEWC_MODE_OFFSET..NEWC_MODE_OFFSET + NEWC_MODE_SIZE],
        );
        let _ = format_hex_i64(
            entry.uid(),
            &mut h[NEWC_UID_OFFSET..NEWC_UID_OFFSET + NEWC_UID_SIZE],
        );
        let _ = format_hex_i64(
            entry.gid(),
            &mut h[NEWC_GID_OFFSET..NEWC_GID_OFFSET + NEWC_GID_SIZE],
        );
        let _ = format_hex_u64(
            u64::from(entry.nlink()),
            &mut h[NEWC_NLINK_OFFSET..NEWC_NLINK_OFFSET + NEWC_NLINK_SIZE],
        );
        let _ = format_hex_i64(
            entry.mtime(),
            &mut h[NEWC_MTIME_OFFSET..NEWC_MTIME_OFFSET + NEWC_MTIME_SIZE],
        );
        let _ = format_hex_u64(
            u64::from(entry.devmajor()),
            &mut h[NEWC_DEVMAJOR_OFFSET..NEWC_DEVMAJOR_OFFSET + NEWC_DEVMAJOR_SIZE],
        );
        let _ = format_hex_u64(
            u64::from(entry.devminor()),
            &mut h[NEWC_DEVMINOR_OFFSET..NEWC_DEVMINOR_OFFSET + NEWC_DEVMINOR_SIZE],
        );
        let (rdevmajor, rdevminor) = if matches!(entry.filetype(), AE_IFBLK | AE_IFCHR) {
            (entry.rdevmajor(), entry.rdevminor())
        } else {
            (0, 0)
        };
        let _ = format_hex_u64(
            u64::from(rdevmajor),
            &mut h[NEWC_RDEVMAJOR_OFFSET..NEWC_RDEVMAJOR_OFFSET + NEWC_RDEVMAJOR_SIZE],
        );
        let _ = format_hex_u64(
            u64::from(rdevminor),
            &mut h[NEWC_RDEVMINOR_OFFSET..NEWC_RDEVMINOR_OFFSET + NEWC_RDEVMINOR_SIZE],
        );
        let _ = format_hex_u64(
            0,
            &mut h[NEWC_CHECKSUM_OFFSET..NEWC_CHECKSUM_OFFSET + NEWC_CHECKSUM_SIZE],
        );

        write_output_fatal(ctx, &h)?;
        write_output_fatal(ctx, &path_bytes)?;
        // Emit trailing NUL byte plus 4-byte alignment padding after header + pathname.
        let name_pad = pad4(pathlength.wrapping_add(NEWC_HEADER_SIZE));
        write_output_fatal(ctx, &PAD_ZEROS[..1 + name_pad])?;

        // Write symlink payload and its 4-byte alignment padding immediately.
        if let Some((ref sym, sym_len)) = symlink_bytes {
            self.entry_bytes_remaining = 0;
            self.padding = 0;
            write_output_fatal(ctx, &sym[..sym_len])?;
            let sym_pad = pad4(sym_len);
            if sym_pad > 0 {
                write_output_fatal(ctx, &PAD_ZEROS[..sym_pad])?;
            }
        } else {
            self.entry_bytes_remaining = effective_size as u64;
            self.padding = pad4_u64(self.entry_bytes_remaining);
        }

        Ok(ret_final)
    }
}

impl WriteFormat for CpioNewcWriteFormat {
    fn name(&self) -> &str {
        "cpio"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::CPIO_SVR4_NOCRC
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("SVR4 cpio nocrc")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        option_header_charset("cpio", key, value, &mut self.opt_sconv)
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        if entry.filetype() == 0 && !entry.hardlink_is_set() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Filetype required",
            ));
        }

        let path_opt = entry_pathname_bytes(entry, self.opt_sconv.as_ref())?;
        if path_opt
            .as_ref()
            .is_none_or(|(b, _)| b.is_empty() || b[0] == 0)
        {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Pathname required",
            ));
        }

        // Deferred hardlink entries from LinkResolver (`LinkStrategy::NewCpio`)
        // have `hardlink` set and `size` unset; allow those through with size 0.
        if !entry.hardlink_is_set() && (!entry.size_is_set() || entry.size() < 0) {
            return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Size required"));
        }

        self.write_header_inner(ctx, entry)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        let cap = usize::try_from(self.entry_bytes_remaining).unwrap_or(usize::MAX);
        let to_write = data.len().min(cap);
        if to_write == 0 {
            return Ok(0);
        }
        write_output_fatal(ctx, &data[..to_write])?;
        self.entry_bytes_remaining -= to_write as u64;
        Ok(to_write)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let nulls = self
            .entry_bytes_remaining
            .saturating_add(u64::from(self.padding));
        self.entry_bytes_remaining = 0;
        self.padding = 0;
        write_nulls_fatal(ctx, nulls)?;
        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let trailer = build_trailer_entry();
        // Bypass required filetype/size checks for the end-of-archive trailer.
        self.write_header_inner(ctx, &trailer)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.ino_map.clear();
        self.opt_sconv = None;
        Ok(())
    }
}

/// Factory for [`CpioNewcWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CpioNewcWriteFormatFactory;

impl WriteFormatFactory for CpioNewcWriteFormatFactory {
    fn name(&self) -> &'static str {
        "newc"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::CPIO_SVR4_NOCRC
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(CpioNewcWriteFormat::new())
    }
}

// ---------------------------------------------------------------------------
// Shared binary / PWB CPIO writer core
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct CpioBinaryCore {
    entry_bytes_remaining: u64,
    padding: u8,
    ino_next: u64,
    ino_map: HashMap<(u64, i64), u64>,
    opt_sconv: Option<StringConv>,
}

impl CpioBinaryCore {
    fn synthesize_ino(&mut self, entry: &ArchiveEntry) -> ArchiveResult<u16> {
        let ino = entry.ino64();
        if ino == 0 {
            return Ok(0);
        }

        if entry.nlink() < 2 || entry.filetype() == AE_IFDIR {
            let next = self.ino_next.saturating_add(1);
            if next > BIN_MAX_INO {
                return Err(ArchiveError::fatal(
                    ERRNO_RANGE,
                    "Too many files for this cpio format",
                ));
            }
            self.ino_next = next;
            return Ok(next as u16);
        }

        let key = (entry.dev(), ino);
        if let Some(&mapped) = self.ino_map.get(&key) {
            return Ok(mapped as u16);
        }

        let next = self.ino_next.saturating_add(1);
        if next > BIN_MAX_INO {
            return Err(ArchiveError::fatal(
                ERRNO_RANGE,
                "Too many files for this cpio format",
            ));
        }
        self.ino_next = next;
        self.ino_map.insert(key, next);
        Ok(next as u16)
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        option_header_charset("cpio", key, value, &mut self.opt_sconv)
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
        is_pwb: bool,
    ) -> ArchiveResult<ArchiveStatus> {
        if entry.filetype() == 0 && !entry.hardlink_is_set() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Filetype required",
            ));
        }

        let path_opt = entry_pathname_bytes(entry, self.opt_sconv.as_ref())?;
        if path_opt
            .as_ref()
            .is_none_or(|(b, _)| b.is_empty() || b[0] == 0)
        {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Pathname required",
            ));
        }

        if !entry.size_is_set() || entry.size() < 0 {
            return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Size required"));
        }

        self.write_header_inner(ctx, entry, is_pwb)
    }

    fn write_header_inner(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
        is_pwb: bool,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut ret_final = ArchiveStatus::Ok;
        let sconv = self.opt_sconv.as_ref();

        let (path_bytes, path_clean) = match entry_pathname_bytes(entry, sconv)? {
            Some(pair) => pair,
            None => (Cow::Borrowed(&[][..]), true),
        };
        if !path_clean {
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Can't translate pathname '{}' to {}",
                    entry.pathname_lossy().unwrap_or(Cow::Borrowed("(null)")),
                    sconv.map_or("current locale", StringConv::charset_name)
                ),
            );
            ret_final = ArchiveStatus::Warn;
        }
        let pathlength = path_bytes.len().checked_add(1).ok_or_else(|| {
            ArchiveError::failed(ERRNO_RANGE, "Filename is too long for cpio format")
        })?;
        if pathlength > usize::from(u16::MAX) {
            return Err(ArchiveError::failed(
                ERRNO_RANGE,
                "Filename is too long for cpio format",
            ));
        }

        let mode = entry.mode();
        let filetype = mode & AE_IFMT;
        if filetype == AE_IFSOCK || filetype == AE_IFIFO {
            return Err(ArchiveError::fatal(
                ERRNO_INVAL,
                "sockets and fifos cannot be represented in the binary cpio formats",
            ));
        }
        if is_pwb && filetype == AE_IFLNK {
            return Err(ArchiveError::fatal(
                ERRNO_INVAL,
                "symbolic links cannot be represented in the PWB cpio format",
            ));
        }

        let uid = entry.uid();
        let gid = entry.gid();
        if !(0..=i64::from(u16::MAX)).contains(&uid) || !(0..=i64::from(u16::MAX)).contains(&gid) {
            return Err(ArchiveError::failed(
                ERRNO_RANGE,
                "Numeric user or group ID out of range for binary cpio format",
            ));
        }

        // Non-regular files do not store file data bodies.
        let effective_size = if entry.filetype() == AE_IFREG {
            entry.size().max(0)
        } else {
            0
        };

        // Symlinks store their target path as the entry payload.
        let symlink_bytes = match entry_symlink_bytes(entry, sconv)? {
            Some((bytes, clean)) => {
                if !clean {
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Can't translate linkname '{}' to {}",
                            entry.symlink_lossy().unwrap_or(Cow::Borrowed("(null)")),
                            sconv.map_or("current locale", StringConv::charset_name)
                        ),
                    );
                    ret_final = ArchiveStatus::Warn;
                }
                let sym_len = mbs_nbytes(&bytes);
                if sym_len > 0 {
                    Some((bytes, sym_len))
                } else {
                    None
                }
            }
            None => None,
        };

        let header_filesize: u32 = if let Some((_, sym_len)) = symlink_bytes {
            if is_pwb {
                return Err(ArchiveError::fatal(
                    ERRNO_INVAL,
                    "symlinks are not supported by UNIX V6 or by PWB cpio",
                ));
            }
            if sym_len > i32::MAX as usize {
                return Err(ArchiveError::failed(
                    ERRNO_RANGE,
                    "File is too large for binary cpio format",
                ));
            }
            sym_len as u32
        } else if is_pwb && effective_size > PWB_MAX_FILESIZE {
            return Err(ArchiveError::failed(
                ERRNO_RANGE,
                "File is too large for PWB binary cpio format",
            ));
        } else if effective_size > i64::from(i32::MAX) {
            return Err(ArchiveError::failed(
                ERRNO_RANGE,
                "File is too large for binary cpio format",
            ));
        } else {
            effective_size as u32
        };

        let ino = self.synthesize_ino(entry)?;
        let majmin = if matches!(entry.filetype(), AE_IFBLK | AE_IFCHR) {
            entry.rdev() as u16
        } else {
            0
        };

        let mut h = [0u8; BIN_HEADER_SIZE];
        let _ = le16enc(&mut h[BIN_MAGIC_OFFSET..], BIN_MAGIC);
        let _ = le16enc(&mut h[BIN_DEV_OFFSET..], entry.dev() as u16);
        let _ = le16enc(&mut h[BIN_INO_OFFSET..], ino);
        let _ = le16enc(&mut h[BIN_MODE_OFFSET..], mode as u16);
        let _ = le16enc(&mut h[BIN_UID_OFFSET..], uid as u16);
        let _ = le16enc(&mut h[BIN_GID_OFFSET..], gid as u16);
        let _ = le16enc(&mut h[BIN_NLINK_OFFSET..], entry.nlink() as u16);
        let _ = le16enc(&mut h[BIN_MAJMIN_OFFSET..], majmin);
        bin_le32enc(&mut h[BIN_MTIME_OFFSET..], entry.mtime() as u32);
        let _ = le16enc(&mut h[BIN_NAMESIZE_OFFSET..], pathlength as u16);
        bin_le32enc(&mut h[BIN_FILESIZE_OFFSET..], header_filesize);

        write_output_fatal(ctx, &h)?;
        write_output_fatal(ctx, &path_bytes)?;
        // Emit trailing NUL byte plus 1 NUL pad byte when `pathlength` is odd.
        let name_pad = pathlength & 1;
        write_output_fatal(ctx, &PAD_ZEROS[..1 + name_pad])?;

        // Write symlink payload and optional 2-byte alignment padding immediately.
        if let Some((ref sym, sym_len)) = symlink_bytes {
            self.entry_bytes_remaining = 0;
            self.padding = 0;
            write_output_fatal(ctx, &sym[..sym_len])?;
            if (sym_len & 1) != 0 {
                write_output_fatal(ctx, &PAD_ZEROS[..1])?;
            }
        } else {
            self.entry_bytes_remaining = effective_size as u64;
            self.padding = (self.entry_bytes_remaining & 1) as u8;
        }

        Ok(ret_final)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        let cap = usize::try_from(self.entry_bytes_remaining).unwrap_or(usize::MAX);
        let to_write = data.len().min(cap);
        if to_write == 0 {
            return Ok(0);
        }
        write_output_fatal(ctx, &data[..to_write])?;
        self.entry_bytes_remaining -= to_write as u64;
        Ok(to_write)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let nulls = self
            .entry_bytes_remaining
            .saturating_add(u64::from(self.padding));
        self.entry_bytes_remaining = 0;
        self.padding = 0;
        write_nulls_fatal(ctx, nulls)?;
        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>, is_pwb: bool) -> ArchiveResult<ArchiveStatus> {
        let trailer = build_trailer_entry();
        self.write_header_inner(ctx, &trailer, is_pwb)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.ino_map.clear();
        self.opt_sconv = None;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 7th Edition binary CPIO (`bin`) writer
// ---------------------------------------------------------------------------

/// Streaming 7th Edition little-endian binary CPIO (`bin`) writer matching
/// `archive_write_set_format_cpio_bin` in
/// `libarchive/archive_write_set_format_cpio_binary.c`.
#[derive(Debug, Default)]
pub struct CpioBinWriteFormat {
    core: CpioBinaryCore,
}

impl CpioBinWriteFormat {
    /// Construct a new 7th Edition binary CPIO writer.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }
}

impl WriteFormat for CpioBinWriteFormat {
    fn name(&self) -> &str {
        "cpio"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::CPIO_BIN_LE
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("7th Edition cpio")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        self.core.set_option(key, value)
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        self.core.write_header(ctx, entry, false)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        self.core.write_data(ctx, data)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.core.finish_entry(ctx)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.core.close(ctx, false)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.core.cleanup()
    }
}

/// Factory for [`CpioBinWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CpioBinWriteFormatFactory;

impl WriteFormatFactory for CpioBinWriteFormatFactory {
    fn name(&self) -> &'static str {
        "bin"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::CPIO_BIN_LE
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(CpioBinWriteFormat::new())
    }
}

// ---------------------------------------------------------------------------
// PWB (6th Edition) binary CPIO (`pwb`) writer
// ---------------------------------------------------------------------------

/// Streaming PWB / 6th Edition binary CPIO (`pwb`) writer matching
/// `archive_write_set_format_cpio_pwb` in
/// `libarchive/archive_write_set_format_cpio_binary.c`.
#[derive(Debug, Default)]
pub struct CpioPwbWriteFormat {
    core: CpioBinaryCore,
}

impl CpioPwbWriteFormat {
    /// Construct a new PWB binary CPIO writer.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }
}

impl WriteFormat for CpioPwbWriteFormat {
    fn name(&self) -> &str {
        "cpio"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::CPIO_PWB
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("PWB cpio")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        self.core.set_option(key, value)
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        self.core.write_header(ctx, entry, true)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        self.core.write_data(ctx, data)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.core.finish_entry(ctx)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.core.close(ctx, true)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.core.cleanup()
    }
}

/// Factory for [`CpioPwbWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CpioPwbWriteFormatFactory;

impl WriteFormatFactory for CpioPwbWriteFormatFactory {
    fn name(&self) -> &'static str {
        "pwb"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::CPIO_PWB
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(CpioPwbWriteFormat::new())
    }
}

// ---------------------------------------------------------------------------
// Convenience format-setter functions (`archive_write_set_format_cpio*.c`)
// ---------------------------------------------------------------------------

/// Set output format to the default CPIO format (`odc`, matching
/// `archive_write_set_format_cpio`).
pub fn set_format_cpio(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    set_format_cpio_odc(writer)
}

/// Set output format to POSIX octet-oriented CPIO (`archive_write_set_format_cpio_odc`).
pub fn set_format_cpio_odc(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format(Box::new(CpioOdcWriteFormat::new()))
}

/// Set output format to SVR4 portable `newc` CPIO (`archive_write_set_format_cpio_newc`).
pub fn set_format_cpio_newc(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format(Box::new(CpioNewcWriteFormat::new()))
}

/// Set output format to 7th Edition binary CPIO (`archive_write_set_format_cpio_bin`).
pub fn set_format_cpio_bin(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format(Box::new(CpioBinWriteFormat::new()))
}

/// Set output format to PWB / 6th Edition binary CPIO (`archive_write_set_format_cpio_pwb`).
pub fn set_format_cpio_pwb(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format(Box::new(CpioPwbWriteFormat::new()))
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpio_read::support_format_cpio;
    use libarchive_core::endian::le16dec;
    use libarchive_engine::read::ArchiveReader;
    use libarchive_entry::link_resolver::{LinkResolver, LinkStrategy};

    fn read_all_cpio(archive: &[u8], option: Option<&str>) -> Vec<(ArchiveEntry, Vec<u8>)> {
        let mut reader = ArchiveReader::new();
        support_format_cpio(&mut reader).unwrap();
        if let Some(opt) = option {
            reader.set_options(Some(opt)).unwrap();
        }
        reader.open_memory(archive).unwrap();

        let mut out = Vec::new();
        while let Some((entry, _status)) = reader.next_header().unwrap() {
            let mut data = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = reader.read_data(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&chunk[..n]);
            }
            out.push((entry, data));
        }
        reader.close().unwrap();
        out
    }

    fn make_reg_entry(path: &str, mode: u32, data_len: i64) -> ArchiveEntry {
        let mut e = ArchiveEntry::new();
        e.set_pathname(path);
        e.set_mode(AE_IFREG | mode);
        e.set_uid(1000);
        e.set_gid(100);
        e.set_nlink(1);
        e.set_mtime(1_700_000_000, 0);
        e.set_dev(1);
        e.set_ino(42);
        e.set_size(data_len);
        e
    }

    #[test]
    fn format_hex_and_octal_boundaries_and_overflows() {
        let mut hex6 = [0u8; 6];
        assert!(!format_hex_u64(0x070701, &mut hex6));
        assert_eq!(&hex6, b"070701");

        let mut hex8 = [0u8; 8];
        assert!(!format_hex_u64(0xffff_ffff, &mut hex8));
        assert_eq!(&hex8, b"ffffffff");
        assert!(format_hex_u64(0x1_0000_0000, &mut hex8));
        assert_eq!(&hex8, b"ffffffff");
        assert!(format_hex_i64(-1, &mut hex8));
        assert_eq!(&hex8, b"ffffffff");

        let mut oct6 = [0u8; 6];
        assert!(!format_octal_u64(0o070_707, &mut oct6));
        assert_eq!(&oct6, b"070707");
        assert!(!format_octal_u64(0o777_777, &mut oct6));
        assert_eq!(&oct6, b"777777");
        assert!(format_octal_u64(0o1_000_000, &mut oct6));
        assert_eq!(&oct6, b"777777");

        let mut oct11 = [0u8; 11];
        assert!(!format_octal_u64(0o77_777_777_777, &mut oct11));
        assert_eq!(&oct11, b"77777777777");
        assert!(format_octal_u64(0o100_000_000_000, &mut oct11));
        assert_eq!(&oct11, b"77777777777");
        assert!(format_octal_i64(-5, &mut oct11));
        assert_eq!(&oct11, b"77777777777");

        let mut pdp = [0u8; 4];
        bin_le32enc(&mut pdp, 0x1234_5678);
        assert_eq!(pdp, [0x34, 0x12, 0x78, 0x56]);
    }

    #[test]
    fn odc_wire_layout_and_roundtrip_all_entry_types() {
        let mut archive = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            set_format_cpio(&mut writer).unwrap();
            assert_eq!(writer.format(), FormatCode::CPIO_POSIX);
            assert_eq!(writer.format_name(), Some("POSIX cpio"));
            writer.open_vec(&mut archive).unwrap();

            // 1. Regular file
            let mut reg = ArchiveEntry::new();
            reg.set_pathname("hello.txt");
            reg.set_mode(AE_IFREG | 0o644);
            reg.set_dev(0o12);
            reg.set_ino(500);
            reg.set_uid(1001);
            reg.set_gid(2002);
            reg.set_nlink(1);
            reg.set_mtime(0o1234567, 0);
            reg.set_size(11);
            writer.write_header(&reg).unwrap();
            assert_eq!(writer.write_data(b"hello ").unwrap(), 6);
            assert_eq!(writer.write_data(b"world").unwrap(), 5);
            writer.finish_entry().unwrap();

            // 2. Directory (non-zero size must be ignored in header & body)
            let mut dir = ArchiveEntry::new();
            dir.set_pathname("subdir");
            dir.set_mode(AE_IFDIR | 0o755);
            dir.set_ino(501);
            dir.set_nlink(2);
            dir.set_size(4096);
            writer.write_header(&dir).unwrap();
            writer.finish_entry().unwrap();

            // 3. Symlink
            let mut sym = ArchiveEntry::new();
            sym.set_pathname("link");
            sym.set_mode(AE_IFLNK | 0o777);
            sym.set_ino(502);
            sym.set_nlink(1);
            sym.set_size(0);
            sym.set_symlink("hello.txt");
            writer.write_header(&sym).unwrap();
            writer.finish_entry().unwrap();

            // 4. Character device
            let mut chr = ArchiveEntry::new();
            chr.set_pathname("devnull");
            chr.set_mode(AE_IFCHR | 0o666);
            chr.set_ino(503);
            chr.set_nlink(1);
            chr.set_rdev(0o307);
            chr.set_size(0);
            writer.write_header(&chr).unwrap();
            writer.finish_entry().unwrap();

            // 5. FIFO
            let mut fifo = ArchiveEntry::new();
            fifo.set_pathname("pipe");
            fifo.set_mode(AE_IFIFO | 0o600);
            fifo.set_ino(504);
            fifo.set_nlink(1);
            fifo.set_rdev(0o777); // must be zeroed for non-device
            fifo.set_size(0);
            writer.write_header(&fifo).unwrap();
            writer.finish_entry().unwrap();

            writer.close().unwrap();
        }

        // Verify exact ODC header magic and TRAILER!!! suffix (76 + 11 = 87 bytes)
        assert_eq!(&archive[..6], b"070707");
        let trailer_start = archive.len() - (ODC_HEADER_SIZE + 11);
        assert_eq!(
            &archive[trailer_start..trailer_start + ODC_HEADER_SIZE],
            b"0707070000000000000000000000000000000000010000000000000000000001300000000000"
        );
        assert_eq!(&archive[trailer_start + ODC_HEADER_SIZE..], b"TRAILER!!!\0");

        let entries = read_all_cpio(&archive, None);
        assert_eq!(entries.len(), 5);

        assert_eq!(entries[0].0.pathname(), Some("hello.txt"));
        assert_eq!(entries[0].0.mode(), AE_IFREG | 0o644);
        assert_eq!(entries[0].0.dev(), 0o12);
        assert_eq!(entries[0].0.ino64(), 1);
        assert_eq!(entries[0].0.uid(), 1001);
        assert_eq!(entries[0].0.gid(), 2002);
        assert_eq!(entries[0].0.mtime(), 0o1234567);
        assert_eq!(entries[0].1, b"hello world");

        assert_eq!(entries[1].0.pathname(), Some("subdir"));
        assert_eq!(entries[1].0.filetype(), AE_IFDIR);
        assert_eq!(entries[1].0.size(), 0);
        assert!(entries[1].1.is_empty());

        assert_eq!(entries[2].0.pathname(), Some("link"));
        assert_eq!(entries[2].0.filetype(), AE_IFLNK);
        assert_eq!(entries[2].0.symlink(), Some("hello.txt"));

        assert_eq!(entries[3].0.pathname(), Some("devnull"));
        assert_eq!(entries[3].0.filetype(), AE_IFCHR);
        assert_eq!(entries[3].0.rdev(), 0o307);

        assert_eq!(entries[4].0.pathname(), Some("pipe"));
        assert_eq!(entries[4].0.filetype(), AE_IFIFO);
        assert_eq!(entries[4].0.rdev(), 0);
    }

    #[test]
    fn newc_wire_layout_padding_and_roundtrip() {
        let mut archive = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            set_format_cpio_newc(&mut writer).unwrap();
            assert_eq!(writer.format(), FormatCode::CPIO_SVR4_NOCRC);
            assert_eq!(writer.format_name(), Some("SVR4 cpio nocrc"));
            writer.open_vec(&mut archive).unwrap();

            // Test every pathname length mod 4 and file size mod 4
            for i in 0..4usize {
                let name = format!("f{}", "x".repeat(i));
                let payload = vec![b'a' + (i as u8); i + 1];
                let mut e = ArchiveEntry::new();
                e.set_pathname(&name);
                e.set_mode(AE_IFREG | 0o644);
                e.set_devmajor(3);
                e.set_devminor(7);
                e.set_ino(100 + i as i64);
                e.set_nlink(1);
                e.set_uid(42);
                e.set_gid(99);
                e.set_mtime(0x1234_5678, 0);
                e.set_size(payload.len() as i64);
                writer.write_header(&e).unwrap();
                assert_eq!(writer.write_data(&payload).unwrap(), payload.len());
                writer.finish_entry().unwrap();
            }

            // Symlink with non-4-aligned target length ("abc" -> 3 bytes + 1 pad)
            let mut sym = ArchiveEntry::new();
            sym.set_pathname("sym");
            sym.set_mode(AE_IFLNK | 0o777);
            sym.set_ino(200);
            sym.set_nlink(1);
            sym.set_size(0);
            sym.set_symlink("abc");
            writer.write_header(&sym).unwrap();
            writer.finish_entry().unwrap();

            // Block device
            let mut blk = ArchiveEntry::new();
            blk.set_pathname("blk0");
            blk.set_mode(AE_IFBLK | 0o660);
            blk.set_ino(201);
            blk.set_nlink(1);
            blk.set_rdevmajor(8);
            blk.set_rdevminor(16);
            blk.set_size(0);
            writer.write_header(&blk).unwrap();
            writer.finish_entry().unwrap();

            writer.close().unwrap();
        }

        // Total archive size must be a multiple of 4 in newc (unblocked)
        assert_eq!(archive.len() % 4, 0);
        assert_eq!(&archive[..6], b"070701");
        // Verify TRAILER!!! block (110 + 11 + 3 = 124 bytes)
        let trailer_start = archive.len() - 124;
        assert_eq!(&archive[trailer_start..trailer_start + 6], b"070701");
        assert_eq!(
            &archive[trailer_start + NEWC_HEADER_SIZE..],
            b"TRAILER!!!\0\0\0\0"
        );

        let entries = read_all_cpio(&archive, None);
        assert_eq!(entries.len(), 6);
        for (i, (e, data)) in entries[..4].iter().enumerate() {
            assert_eq!(e.pathname(), Some(format!("f{}", "x".repeat(i)).as_str()));
            assert_eq!(e.devmajor(), 3);
            assert_eq!(e.devminor(), 7);
            assert_eq!(e.mtime(), 0x1234_5678);
            assert_eq!(data, &vec![b'a' + (i as u8); i + 1]);
        }
        assert_eq!(entries[4].0.pathname(), Some("sym"));
        assert_eq!(entries[4].0.symlink(), Some("abc"));
        assert_eq!(entries[5].0.pathname(), Some("blk0"));
        assert_eq!(entries[5].0.rdevmajor(), 8);
        assert_eq!(entries[5].0.rdevminor(), 16);
    }

    #[test]
    fn newc_deferred_hardlinks_via_link_resolver_and_eof_flush() {
        let mut archive = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            set_format_cpio_newc(&mut writer).unwrap();
            writer.open_vec(&mut archive).unwrap();

            let mut resolver = LinkResolver::with_strategy(writer.format());
            assert_eq!(resolver.strategy(), LinkStrategy::NewCpio);

            let mut emit = |entry: ArchiveEntry, payloads: &HashMap<String, &[u8]>| {
                writer.write_header(&entry).unwrap();
                if entry.size() > 0 {
                    let path = entry.pathname().unwrap();
                    let data = payloads[path];
                    assert_eq!(writer.write_data(data).unwrap(), data.len());
                }
                writer.finish_entry().unwrap();
            };

            let mut payloads: HashMap<String, &[u8]> = HashMap::new();
            payloads.insert("hl1".to_owned(), b"shared-payload");
            payloads.insert("hl2".to_owned(), b"shared-payload");
            payloads.insert("hl3".to_owned(), b"shared-payload");
            payloads.insert("partial_a".to_owned(), b"partial-body");
            payloads.insert("partial_b".to_owned(), b"partial-body");

            // 3-way hardlink with 64-bit inode > u32::MAX
            let large_ino: i64 = (1i64 << 40) + 77;
            for name in ["hl1", "hl2", "hl3"] {
                let mut e = ArchiveEntry::new();
                e.set_pathname(name);
                e.set_mode(AE_IFREG | 0o644);
                e.set_devmajor(5);
                e.set_devminor(2);
                e.set_ino64(large_ino);
                e.set_nlink(3);
                e.set_size(14);
                let (first, second) = resolver.linkify(Some(e));
                if let Some(a) = first {
                    emit(a, &payloads);
                }
                if let Some(b) = second {
                    emit(b, &payloads);
                }
            }

            // Incomplete hardlink group (nlink = 3, only 2 seen -> second flushed at EOF)
            for name in ["partial_a", "partial_b"] {
                let mut e = ArchiveEntry::new();
                e.set_pathname(name);
                e.set_mode(AE_IFREG | 0o600);
                e.set_devmajor(5);
                e.set_devminor(3); // different devminor, same 64-bit ino!
                e.set_ino64(large_ino);
                e.set_nlink(3);
                e.set_size(12);
                let (first, second) = resolver.linkify(Some(e));
                if let Some(a) = first {
                    emit(a, &payloads);
                }
                if let Some(b) = second {
                    emit(b, &payloads);
                }
            }

            // Directories with nlink >= 2 must receive distinct synthetic inodes
            for dir_name in ["d1", "d2"] {
                let mut d = ArchiveEntry::new();
                d.set_pathname(dir_name);
                d.set_mode(AE_IFDIR | 0o755);
                d.set_devmajor(5);
                d.set_devminor(2);
                d.set_ino64(large_ino);
                d.set_nlink(2);
                d.set_size(0);
                let (first, second) = resolver.linkify(Some(d));
                assert!(second.is_none());
                emit(first.unwrap(), &payloads);
            }

            // Flush deferred entries at EOF
            while let Some(flushed) = resolver.flush() {
                emit(flushed, &payloads);
            }

            writer.close().unwrap();
        }

        let entries = read_all_cpio(&archive, None);
        assert_eq!(entries.len(), 7);

        // hl1, hl2 have size 0; hl3 carries the deferred 14-byte payload; all share synthesized ino 1
        assert_eq!(entries[0].0.pathname(), Some("hl1"));
        assert_eq!(entries[0].0.size(), 0);
        assert!(entries[0].0.hardlink().is_none());
        let hl_ino = entries[0].0.ino64();
        assert_eq!(hl_ino, 1);

        assert_eq!(entries[1].0.pathname(), Some("hl2"));
        assert_eq!(entries[1].0.size(), 0);
        assert_eq!(entries[1].0.ino64(), hl_ino);
        assert_eq!(entries[1].0.hardlink(), Some("hl1"));

        assert_eq!(entries[2].0.pathname(), Some("hl3"));
        assert_eq!(entries[2].0.size(), 14);
        assert_eq!(entries[2].0.ino64(), hl_ino);
        assert_eq!(entries[2].0.hardlink(), Some("hl1"));
        assert_eq!(entries[2].1, b"shared-payload");

        // partial_a emitted with size 0; partial_b flushed at EOF with full payload & distinct synthesized ino
        assert_eq!(entries[3].0.pathname(), Some("partial_a"));
        assert_eq!(entries[3].0.size(), 0);
        let partial_ino = entries[3].0.ino64();
        assert_ne!(partial_ino, hl_ino);

        // d1 and d2 have distinct synthetic inodes (not coalesced with hl or each other)
        assert_eq!(entries[4].0.pathname(), Some("d1"));
        assert_eq!(entries[5].0.pathname(), Some("d2"));
        assert_ne!(entries[4].0.ino64(), entries[5].0.ino64());
        assert_ne!(entries[4].0.ino64(), hl_ino);

        assert_eq!(entries[6].0.pathname(), Some("partial_b"));
        assert_eq!(entries[6].0.size(), 12);
        assert_eq!(entries[6].0.ino64(), partial_ino);
        assert_eq!(entries[6].0.hardlink(), Some("partial_a"));
        assert_eq!(entries[6].1, b"partial-body");
    }

    #[test]
    fn bin_and_pwb_wire_layout_pdp11_words_and_roundtrip() {
        // Test 7th Edition binary (`bin`)
        let mut bin_archive = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            set_format_cpio_bin(&mut writer).unwrap();
            assert_eq!(writer.format(), FormatCode::CPIO_BIN_LE);
            assert_eq!(writer.format_name(), Some("7th Edition cpio"));
            writer.open_vec(&mut bin_archive).unwrap();

            // Odd pathname length ("ab" + NUL = 3 -> 1 pad) & odd file size (5 -> 1 pad)
            let mut f1 = ArchiveEntry::new();
            f1.set_pathname("ab");
            f1.set_mode(AE_IFREG | 0o644);
            f1.set_dev(0x0102);
            f1.set_ino(777);
            f1.set_uid(500);
            f1.set_gid(600);
            f1.set_nlink(2);
            f1.set_mtime(0x0102_0304, 0);
            f1.set_size(5);
            writer.write_header(&f1).unwrap();
            assert_eq!(writer.write_data(b"12345").unwrap(), 5);
            writer.finish_entry().unwrap();

            // Second hardlink to same inode -> shares synthesized ino 1
            let mut f2 = f1.clone();
            f2.set_pathname("cd");
            writer.write_header(&f2).unwrap();
            assert_eq!(writer.write_data(b"12345").unwrap(), 5);
            writer.finish_entry().unwrap();

            // Symlink with odd target length ("xyz" -> 3 + 1 pad)
            let mut sym = ArchiveEntry::new();
            sym.set_pathname("sl");
            sym.set_mode(AE_IFLNK | 0o777);
            sym.set_ino(778);
            sym.set_nlink(1);
            sym.set_size(0);
            sym.set_symlink("xyz");
            writer.write_header(&sym).unwrap();
            writer.finish_entry().unwrap();

            writer.close().unwrap();
        }

        // Verify binary header magic, PDP-11 mtime word order, and 2-byte alignment
        assert_eq!(bin_archive.len() % 2, 0);
        assert_eq!(le16dec(&bin_archive[0..2]), Some(BIN_MAGIC));
        assert_eq!(le16dec(&bin_archive[2..4]), Some(0x0102));
        assert_eq!(le16dec(&bin_archive[4..6]), Some(1)); // synthesized ino
                                                          // mtime = 0x0102_0304 -> hi16 LE = [0x02, 0x01], lo16 LE = [0x04, 0x03]
        assert_eq!(&bin_archive[16..20], &[0x02, 0x01, 0x04, 0x03]);
        // TRAILER!!! block is 26 + 11 + 1 = 38 bytes
        let trailer_start = bin_archive.len() - 38;
        assert_eq!(
            le16dec(&bin_archive[trailer_start..trailer_start + 2]),
            Some(BIN_MAGIC)
        );
        assert_eq!(
            &bin_archive[trailer_start + BIN_HEADER_SIZE..],
            b"TRAILER!!!\0\0"
        );

        let bin_entries = read_all_cpio(&bin_archive, None);
        assert_eq!(bin_entries.len(), 3);
        assert_eq!(bin_entries[0].0.pathname(), Some("ab"));
        assert_eq!(bin_entries[0].0.mtime(), 0x0102_0304);
        assert_eq!(bin_entries[0].0.ino64(), 1);
        assert_eq!(bin_entries[0].1, b"12345");
        assert_eq!(bin_entries[1].0.pathname(), Some("cd"));
        assert_eq!(bin_entries[1].0.ino64(), 1);
        assert_eq!(bin_entries[1].0.hardlink(), Some("ab"));
        assert_eq!(bin_entries[1].1, b"12345");
        assert_eq!(bin_entries[2].0.pathname(), Some("sl"));
        assert_eq!(bin_entries[2].0.symlink(), Some("xyz"));

        // Test PWB (`pwb`)
        let mut pwb_archive = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            set_format_cpio_pwb(&mut writer).unwrap();
            assert_eq!(writer.format(), FormatCode::CPIO_PWB);
            assert_eq!(writer.format_name(), Some("PWB cpio"));
            writer.open_vec(&mut pwb_archive).unwrap();

            let mut f = make_reg_entry("v6file", 0o644, 4);
            f.set_mtime(0x0010_0020, 0);
            writer.write_header(&f).unwrap();
            assert_eq!(writer.write_data(b"data").unwrap(), 4);
            writer.finish_entry().unwrap();

            writer.close().unwrap();
        }

        let pwb_entries = read_all_cpio(&pwb_archive, Some("cpio:pwb=1"));
        assert_eq!(pwb_entries.len(), 1);
        assert_eq!(pwb_entries[0].0.pathname(), Some("v6file"));
        assert_eq!(pwb_entries[0].0.filetype(), AE_IFREG);
        assert_eq!(pwb_entries[0].1, b"data");
    }

    #[test]
    fn validation_and_error_handling_across_all_formats() {
        // 1. Missing filetype, pathname, size on ODC and recovery after Failed
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(0).unwrap();
            set_format_cpio_odc(&mut w).unwrap();
            w.open_vec(&mut out).unwrap();

            let mut e = ArchiveEntry::new();
            e.set_pathname("no_type");
            e.set_size(0);
            let err = w.write_header(&e).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert!(err.message().contains("Filetype required"));

            let mut e2 = ArchiveEntry::new();
            e2.set_mode(AE_IFREG | 0o644);
            e2.set_size(0);
            let err = w.write_header(&e2).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert!(err.message().contains("Pathname required"));

            let mut e3 = ArchiveEntry::new();
            e3.set_pathname("no_size");
            e3.set_mode(AE_IFREG | 0o644);
            let err = w.write_header(&e3).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert!(err.message().contains("Size required"));

            // ODC rejects hardlink with unset size (unlike newc)
            e3.set_hardlink("other");
            let err = w.write_header(&e3).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);

            // ODC rejects file larger than 11 octal digits (8 GiB - 1)
            let mut big = make_reg_entry("huge", 0o644, 0o100_000_000_000);
            big.set_size(0o100_000_000_000);
            let err = w.write_header(&big).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.errno(), ERRNO_RANGE);

            // Writer stays usable after Failed errors
            let ok = make_reg_entry("ok.txt", 0o644, 2);
            w.write_header(&ok).unwrap();
            assert_eq!(w.write_data(b"ok").unwrap(), 2);
            w.close().unwrap();
        }
        let entries = read_all_cpio(&out, None);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("ok.txt"));
        assert_eq!(entries[0].1, b"ok");

        // 2. newc allows unset size & filetype=0 when hardlink is set, rejects filesize > 32-bit
        let mut newc_out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(0).unwrap();
            set_format_cpio_newc(&mut w).unwrap();
            w.open_vec(&mut newc_out).unwrap();

            let mut hl = ArchiveEntry::new();
            hl.set_pathname("hl_only");
            hl.set_hardlink("target");
            w.write_header(&hl).unwrap();
            w.finish_entry().unwrap();

            let too_big = make_reg_entry("big", 0o644, i64::from(u32::MAX) + 1);
            let err = w.write_header(&too_big).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.errno(), ERRNO_RANGE);

            w.close().unwrap();
        }
        assert!(!newc_out.is_empty());

        // 3. bin rejects sockets/fifos (Fatal), uid/gid > 0xffff (Failed), size > i32::MAX (Failed)
        for bad_ft in [AE_IFSOCK, AE_IFIFO] {
            let mut buf = Vec::new();
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(0).unwrap();
            set_format_cpio_bin(&mut w).unwrap();
            w.open_vec(&mut buf).unwrap();

            let mut e = ArchiveEntry::new();
            e.set_pathname("bad");
            e.set_mode(bad_ft | 0o600);
            e.set_size(0);
            let err = w.write_header(&e).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Fatal);
            assert_eq!(err.errno(), ERRNO_INVAL);
        }

        {
            let mut buf = Vec::new();
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(0).unwrap();
            set_format_cpio_bin(&mut w).unwrap();
            w.open_vec(&mut buf).unwrap();

            let mut bad_uid = make_reg_entry("u", 0o644, 0);
            bad_uid.set_uid(0x1_0000);
            let err = w.write_header(&bad_uid).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.errno(), ERRNO_RANGE);

            let mut bad_gid = make_reg_entry("g", 0o644, 0);
            bad_gid.set_gid(0x1_0000);
            let err = w.write_header(&bad_gid).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.errno(), ERRNO_RANGE);

            let too_big = make_reg_entry("big", 0o644, i64::from(i32::MAX) + 1);
            let err = w.write_header(&too_big).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.errno(), ERRNO_RANGE);

            let long_name = "a".repeat(0x1_0000);
            let too_long = make_reg_entry(&long_name, 0o644, 0);
            let err = w.write_header(&too_long).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.errno(), ERRNO_RANGE);

            w.close().unwrap();
        }

        // 4. pwb rejects symlinks (Fatal) and file sizes > 24-bit (Failed)
        {
            let mut buf = Vec::new();
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(0).unwrap();
            set_format_cpio_pwb(&mut w).unwrap();
            w.open_vec(&mut buf).unwrap();

            let mut big_pwb = make_reg_entry("big_v6", 0o644, PWB_MAX_FILESIZE + 1);
            big_pwb.set_size(PWB_MAX_FILESIZE + 1);
            let err = w.write_header(&big_pwb).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.errno(), ERRNO_RANGE);

            let mut sym = ArchiveEntry::new();
            sym.set_pathname("l");
            sym.set_mode(AE_IFLNK | 0o777);
            sym.set_symlink("target");
            sym.set_size(0);
            let err = w.write_header(&sym).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Fatal);
            assert_eq!(err.errno(), ERRNO_INVAL);
        }
    }

    #[test]
    fn short_writes_overwrites_and_raw_non_utf8_paths() {
        let mut archive = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(0).unwrap();
            set_format_cpio_newc(&mut w).unwrap();
            w.open_vec(&mut archive).unwrap();

            // Entry 1: declared 5 bytes, write only 2 -> finish_entry pads 3 zero data bytes + 3 alignment bytes
            let mut e1 = make_reg_entry("short", 0o644, 5);
            e1.set_pathname_bytes(b"raw/\xff\xfe.bin");
            w.write_header(&e1).unwrap();
            assert_eq!(w.write_data(b"hi").unwrap(), 2);
            w.finish_entry().unwrap();

            // Entry 2: declared 3 bytes, attempt to write 10 -> clamped to 3, alignment byte remains NUL
            let e2 = make_reg_entry("over", 0o644, 3);
            w.write_header(&e2).unwrap();
            assert_eq!(w.write_data(b"ABCDEFGHIJ").unwrap(), 3);
            assert_eq!(w.write_data(b"extra").unwrap(), 0);
            w.finish_entry().unwrap();

            w.close().unwrap();
        }

        let entries = read_all_cpio(&archive, None);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0].0.pathname_bytes(),
            Some(&b"raw/\xff\xfe.bin"[..])
        );
        assert_eq!(entries[0].1, b"hi\0\0\0");
        assert_eq!(entries[1].0.pathname(), Some("over"));
        assert_eq!(entries[1].1, b"ABC");
    }

    #[test]
    fn hdrcharset_option_and_lossy_warning_on_all_formats() {
        let factories: [&dyn WriteFormatFactory; 4] = [
            &CpioOdcWriteFormatFactory,
            &CpioNewcWriteFormatFactory,
            &CpioBinWriteFormatFactory,
            &CpioPwbWriteFormatFactory,
        ];

        for factory in factories {
            let mut out = Vec::new();
            {
                let mut w = ArchiveWriter::new();
                w.set_bytes_per_block(0).unwrap();
                w.set_format(factory.create()).unwrap();

                // Empty hdrcharset must fail
                assert!(w.set_options(Some("cpio:hdrcharset=")).is_err());
                // Unknown option must fail
                assert!(w.set_options(Some("cpio:unknown-opt=1")).is_err());
                // Valid ASCII hdrcharset via "cpio:" module prefix works on ALL 4 formats
                w.set_options(Some("cpio:hdrcharset=ASCII")).unwrap();
                w.open_vec(&mut out).unwrap();

                let e = make_reg_entry("caf\u{00e9}.txt", 0o644, 3);
                let status = w.write_header(&e).unwrap();
                assert_eq!(status, ArchiveStatus::Warn);
                assert_eq!(w.errno(), ARCHIVE_ERRNO_FILE_FORMAT);
                assert!(w
                    .error_string()
                    .is_some_and(|s| s.contains("Can't translate pathname")));
                assert_eq!(w.write_data(b"123").unwrap(), 3);
                w.close().unwrap();
            }

            let entries = read_all_cpio(&out, None);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].0.pathname(), Some("caf?.txt"));
            assert_eq!(entries[0].1, b"123");
        }
    }

    #[test]
    fn inode_exhaustion_returns_fatal_erange() {
        let mut odc = CpioOdcWriteFormat::new();
        odc.ino_next = ODC_MAX_INO;
        let e = make_reg_entry("overflow", 0o644, 0);
        let err = odc.synthesize_ino(&e).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Fatal);
        assert_eq!(err.errno(), ERRNO_RANGE);

        let mut newc = CpioNewcWriteFormat::new();
        newc.ino_next = u32::MAX;
        let err = newc.synthesize_ino(&e).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Fatal);
        assert_eq!(err.errno(), ERRNO_RANGE);

        let mut bin = CpioBinaryCore {
            ino_next: BIN_MAX_INO,
            ..Default::default()
        };
        let err = bin.synthesize_ino(&e).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Fatal);
        assert_eq!(err.errno(), ERRNO_RANGE);
    }

    #[test]
    fn symlink_lossy_charset_warning_and_512_byte_blocking() {
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(512).unwrap();
            w.set_bytes_in_last_block(0).unwrap();
            set_format_cpio_newc(&mut w).unwrap();
            w.set_options(Some("cpio:hdrcharset=ASCII")).unwrap();
            w.open_vec(&mut out).unwrap();

            let mut sym = ArchiveEntry::new();
            sym.set_pathname("link");
            sym.set_mode(AE_IFLNK | 0o777);
            sym.set_size(0);
            sym.set_symlink("t\u{00e9}st");
            let status = w.write_header(&sym).unwrap();
            assert_eq!(status, ArchiveStatus::Warn);
            assert!(w
                .error_string()
                .is_some_and(|s| s.contains("Can't translate linkname")));
            w.finish_entry().unwrap();
            w.close().unwrap();
        }

        // Output must be padded to a 512-byte block boundary.
        assert_eq!(out.len(), 512);
        let entries = read_all_cpio(&out, None);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("link"));
        assert_eq!(entries[0].0.symlink(), Some("t?st"));
    }
}
