//! POSIX `ustar` TAR format writer (`archive_write_set_format_ustar.c`)
//! and shared 512-byte `ustar` header formatter used by both `ustar` and `pax`.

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

// ---------------------------------------------------------------------------
// Portable errno constants matching POSIX / BSD / Linux / Windows
// ---------------------------------------------------------------------------

/// `ERANGE` (result too large) errno code.
pub(crate) const ERANGE: i32 = 34;

/// `ENAMETOOLONG` (file name too long) errno code.
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    target_os = "ios",
))]
pub(crate) const ENAMETOOLONG: i32 = 63;

/// `ENAMETOOLONG` (file name too long) errno code.
#[cfg(target_os = "windows")]
pub(crate) const ENAMETOOLONG: i32 = 38;

/// `ENAMETOOLONG` (file name too long) errno code.
#[cfg(not(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    target_os = "ios",
    target_os = "windows",
)))]
pub(crate) const ENAMETOOLONG: i32 = 36;

// ---------------------------------------------------------------------------
// Structure of POSIX `ustar` 512-byte TAR header
// ---------------------------------------------------------------------------

/// Standard TAR 512-byte block size.
pub(crate) const TAR_BLOCK_SIZE: usize = 512;

const USTAR_NAME_OFFSET: usize = 0;
const USTAR_NAME_SIZE: usize = 100;
const USTAR_MODE_OFFSET: usize = 100;
const USTAR_MODE_SIZE: usize = 6;
const USTAR_MODE_MAX_SIZE: usize = 8;
const USTAR_UID_OFFSET: usize = 108;
const USTAR_UID_SIZE: usize = 6;
const USTAR_UID_MAX_SIZE: usize = 8;
const USTAR_GID_OFFSET: usize = 116;
const USTAR_GID_SIZE: usize = 6;
const USTAR_GID_MAX_SIZE: usize = 8;
const USTAR_SIZE_OFFSET: usize = 124;
const USTAR_SIZE_SIZE: usize = 11;
const USTAR_SIZE_MAX_SIZE: usize = 12;
const USTAR_MTIME_OFFSET: usize = 136;
const USTAR_MTIME_SIZE: usize = 11;
const USTAR_MTIME_MAX_SIZE: usize = 11;
const USTAR_CHECKSUM_OFFSET: usize = 148;
const USTAR_TYPEFLAG_OFFSET: usize = 156;
const USTAR_LINKNAME_OFFSET: usize = 157;
const USTAR_LINKNAME_SIZE: usize = 100;
const USTAR_MAGIC_OFFSET: usize = 257;
const USTAR_UNAME_OFFSET: usize = 265;
const USTAR_UNAME_SIZE: usize = 32;
const USTAR_GNAME_OFFSET: usize = 297;
const USTAR_GNAME_SIZE: usize = 32;
const USTAR_RDEVMAJOR_OFFSET: usize = 329;
const USTAR_RDEVMAJOR_SIZE: usize = 6;
const USTAR_RDEVMAJOR_MAX_SIZE: usize = 8;
const USTAR_RDEVMINOR_OFFSET: usize = 337;
const USTAR_RDEVMINOR_SIZE: usize = 6;
const USTAR_RDEVMINOR_MAX_SIZE: usize = 8;
const USTAR_PREFIX_OFFSET: usize = 345;
const USTAR_PREFIX_SIZE: usize = 155;

/// Pre-filled 512-byte POSIX `ustar` template header.
const fn build_ustar_template_header() -> [u8; TAR_BLOCK_SIZE] {
    let mut h = [0u8; TAR_BLOCK_SIZE];
    // Mode, space-null termination: 8 bytes
    copy_const(&mut h, USTAR_MODE_OFFSET, b"000000 \0");
    // UID, space-null termination: 8 bytes
    copy_const(&mut h, USTAR_UID_OFFSET, b"000000 \0");
    // GID, space-null termination: 8 bytes
    copy_const(&mut h, USTAR_GID_OFFSET, b"000000 \0");
    // Size, space termination: 12 bytes
    copy_const(&mut h, USTAR_SIZE_OFFSET, b"00000000000 ");
    // Mtime, space termination: 12 bytes
    copy_const(&mut h, USTAR_MTIME_OFFSET, b"00000000000 ");
    // Initial checksum value: 8 spaces
    copy_const(&mut h, USTAR_CHECKSUM_OFFSET, b"        ");
    // Typeflag: '0' = regular file
    h[USTAR_TYPEFLAG_OFFSET] = b'0';
    // Magic: 6 bytes ("ustar\0"), Version: 2 bytes ("00")
    copy_const(&mut h, USTAR_MAGIC_OFFSET, b"ustar\x0000");
    // rdevmajor + space/null padding: 8 bytes
    copy_const(&mut h, USTAR_RDEVMAJOR_OFFSET, b"000000 \0");
    // rdevminor + space/null padding: 8 bytes
    copy_const(&mut h, USTAR_RDEVMINOR_OFFSET, b"000000 \0");
    h
}

pub(crate) const fn copy_const(dst: &mut [u8; TAR_BLOCK_SIZE], offset: usize, src: &[u8]) {
    let mut i = 0;
    while i < src.len() {
        dst[offset + i] = src[i];
        i += 1;
    }
}

const TEMPLATE_HEADER: [u8; TAR_BLOCK_SIZE] = build_ustar_template_header();

// ---------------------------------------------------------------------------
// Shared TAR writer helper functions
// ---------------------------------------------------------------------------

/// Compute the number of zero padding bytes needed to reach the next 512-byte
/// TAR block boundary.
#[inline]
pub(crate) const fn block_padding_512(len: u64) -> u64 {
    let rem = len & 0x1ff;
    if rem == 0 {
        0
    } else {
        (TAR_BLOCK_SIZE as u64) - rem
    }
}

/// Return the charset name used in translation diagnostics (`"current locale"`
/// when no explicit `StringConv` is configured).
#[inline]
pub(crate) fn sconv_charset_name(sconv: Option<&StringConv>) -> &str {
    sconv.map_or("current locale", StringConv::charset_name)
}

/// Result of converting an optional entry string field using `sconv`.
pub(crate) struct ConvertedField<'a> {
    /// Converted byte slice (best-effort if `had_errors` is true).
    pub bytes: Cow<'a, [u8]>,
    /// Whether any characters failed to translate cleanly.
    pub had_errors: bool,
    /// Whether the entry originally had a raw MBS/UTF-8 byte representation
    /// (as opposed to wide-char-only).
    pub has_mbs_fallback: bool,
}

/// Convert an optional entry string field (`raw_bytes`, `lossy_utf8`) into the
/// target charset of `sconv` without mutating the entry.
pub(crate) fn convert_entry_field<'a>(
    raw_bytes: Option<&'a [u8]>,
    lossy_utf8: Option<Cow<'a, str>>,
    sconv: Option<&StringConv>,
) -> ArchiveResult<Option<ConvertedField<'a>>> {
    if let Some(bytes) = raw_bytes {
        return match sconv {
            None => Ok(Some(ConvertedField {
                bytes: Cow::Borrowed(bytes),
                had_errors: false,
                has_mbs_fallback: true,
            })),
            Some(sc) => {
                let res = sc.convert(bytes)?;
                Ok(Some(ConvertedField {
                    bytes: Cow::Owned(res.bytes),
                    had_errors: res.had_errors,
                    has_mbs_fallback: true,
                }))
            }
        };
    }

    if let Some(utf8) = lossy_utf8 {
        return match sconv {
            None => Ok(Some(ConvertedField {
                bytes: Cow::Owned(utf8.into_owned().into_bytes()),
                had_errors: false,
                has_mbs_fallback: false,
            })),
            Some(sc) => {
                let utf8_conv = StringConv::between("UTF-8", sc.to_charset_name(), false)?;
                let res = utf8_conv.convert(utf8.as_bytes())?;
                Ok(Some(ConvertedField {
                    bytes: Cow::Owned(res.bytes),
                    had_errors: res.had_errors,
                    has_mbs_fallback: false,
                }))
            }
        };
    }

    Ok(None)
}

/// Check whether `entry` has a pathname set (in any representation).
#[inline]
pub(crate) fn entry_has_pathname(entry: &ArchiveEntry) -> bool {
    entry.pathname_bytes().is_some() || entry.pathname_lossy().is_some()
}

/// Check whether `entry` has a hardlink target set.
#[inline]
pub(crate) fn entry_has_hardlink(entry: &ArchiveEntry) -> bool {
    entry.hardlink_is_set()
        && (entry.hardlink_bytes().is_some() || entry.hardlink_lossy().is_some())
}

/// Check whether `entry` has a symlink target set.
#[inline]
pub(crate) fn entry_has_symlink(entry: &ArchiveEntry) -> bool {
    entry.symlink_is_set() && (entry.symlink_bytes().is_some() || entry.symlink_lossy().is_some())
}

/// Prepare a normalized view of `entry` for TAR header formatting:
/// - Only regular files without hardlink/symlink targets carry payload bytes;
///   all other entries have effective size `0`.
/// - Directory pathnames that are non-empty and lack a trailing `'/'` get a
///   trailing `'/'` appended.
pub(crate) fn normalize_tar_entry(entry: &ArchiveEntry) -> Cow<'_, ArchiveEntry> {
    let force_zero_size =
        (entry_has_hardlink(entry) || entry_has_symlink(entry) || entry.filetype() != AE_IFREG)
            && entry.size() != 0;

    let needs_dir_slash = if entry.filetype() == AE_IFDIR {
        if let Some(bytes) = entry.pathname_bytes() {
            !bytes.is_empty() && !bytes.ends_with(b"/")
        } else if let Some(s) = entry.pathname_lossy() {
            !s.is_empty() && !s.ends_with('/')
        } else {
            false
        }
    } else {
        false
    };

    if !force_zero_size && !needs_dir_slash {
        return Cow::Borrowed(entry);
    }

    let mut cloned = entry.clone_entry();
    if force_zero_size {
        cloned.set_size(0);
    }
    if needs_dir_slash {
        if let Some(bytes) = entry.pathname_bytes() {
            let mut path = Vec::with_capacity(bytes.len() + 1);
            path.extend_from_slice(bytes);
            path.push(b'/');
            cloned.set_pathname_bytes(&path);
        } else if let Some(s) = entry.pathname_lossy() {
            let mut path = String::with_capacity(s.len() + 1);
            path.push_str(&s);
            path.push('/');
            cloned.set_pathname(&path);
        }
    }
    Cow::Owned(cloned)
}

/// Format `v` into `field` using big-endian base-256 encoding with the high
/// marker bit (`0x80`) set on the first byte.
///
/// Handles both positive and negative `i64` values (using arithmetic right
/// shift for two's-complement sign extension), matching `format_256` in
/// `archive_write_set_format_ustar.c`.
pub(crate) fn format_256(mut v: i64, field: &mut [u8]) {
    if field.is_empty() {
        return;
    }
    for byte in field.iter_mut().rev() {
        *byte = (v & 0xff) as u8;
        v >>= 8;
    }
    field[0] |= 0x80;
}

/// Format `v` as a zero-padded octal integer into `field`.
///
/// Returns `true` on success, or `false` if `v < 0` (fills with `'0'`) or if
/// `v` overflows `field.len()` octal digits (fills with `'7'`).
pub(crate) fn format_octal(v: i64, field: &mut [u8]) -> bool {
    if v < 0 {
        field.fill(b'0');
        return false;
    }
    let mut val = v as u64;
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

/// Format `v` into `field[..maxsize]`, starting with `size` octal digits.
///
/// - When `strict` is `true`, only properly terminated octal values of length
///   `size` are permitted.
/// - When `strict` is `false`, non-negative values may expand octal digits up
///   to `maxsize` (overwriting field terminators), and larger or negative
///   values fall back to base-256 across `maxsize` bytes.
pub(crate) fn format_number(
    v: i64,
    field: &mut [u8],
    size: usize,
    maxsize: usize,
    strict: bool,
) -> bool {
    if strict {
        return format_octal(v, &mut field[..size]);
    }

    if v >= 0 {
        let val = u128::from(v as u64);
        let mut width = size;
        while width <= maxsize {
            let limit = 1u128 << (width * 3);
            if val < limit {
                return format_octal(v, &mut field[..width]);
            }
            width += 1;
        }
    }

    format_256(v, &mut field[..maxsize]);
    true
}

pub(crate) fn record_header_fail(
    ctx: &mut WriteContext<'_>,
    status: &mut ArchiveStatus,
    last_failed: &mut Option<ArchiveError>,
    err: ArchiveError,
) {
    ctx.set_error(err.errno(), err.message());
    *status = err_combine(*status, ArchiveStatus::Failed);
    *last_failed = Some(err);
}

// ---------------------------------------------------------------------------
// Shared 512-byte POSIX `ustar` header formatter
// ---------------------------------------------------------------------------

/// Format a 512-byte POSIX `ustar` header into `h`, matching
/// `__archive_write_format_header_ustar` in `archive_write_set_format_ustar.c`.
///
/// Always formats as much of `h` as possible (including computing the header
/// checksum) even if a non-fatal field validation fails.
///
/// - `tartype`: Optional explicit typeflag override (e.g., `Some(b'x')` for
///   PAX extended headers; when `Some(b'x')`, `uname`/`gname` exceeding 32
///   bytes are truncated without failing).
/// - `strict`: When `true`, numeric fields must fit strict octal limits; when
///   `false` (used by `pax`), numeric fields extend over terminators or fall
///   back to base-256.
/// - `sconv`: Optional character set converter (`hdrcharset`).
pub fn format_header_ustar(
    ctx: &mut WriteContext<'_>,
    h: &mut [u8; TAR_BLOCK_SIZE],
    entry: &ArchiveEntry,
    tartype: Option<u8>,
    strict: bool,
    sconv: Option<&StringConv>,
) -> ArchiveResult<ArchiveStatus> {
    let mut status = ArchiveStatus::Ok;
    let mut last_failed: Option<ArchiveError> = None;
    let mut mytartype: Option<u8> = None;

    h.copy_from_slice(&TEMPLATE_HEADER);

    // -- Pathname (name[100] + optional prefix[155]) --
    let path_conv = convert_entry_field(entry.pathname_bytes(), entry.pathname_lossy(), sconv)?;
    let path_bytes: Cow<'_, [u8]> = match path_conv {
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
    if copy_length <= USTAR_NAME_SIZE {
        h[USTAR_NAME_OFFSET..USTAR_NAME_OFFSET + copy_length].copy_from_slice(&path_bytes);
    } else {
        // Split into `prefix` (<= 155, non-empty) + '/' + `name` (<= 100, non-empty).
        let search_start = copy_length - USTAR_NAME_SIZE - 1;
        let mut split = path_bytes[search_start..]
            .iter()
            .position(|&b| b == b'/')
            .map(|rel| search_start + rel);

        // ustar format does not permit an empty prefix.
        if split == Some(0) {
            split = path_bytes[1..]
                .iter()
                .position(|&b| b == b'/')
                .map(|rel| 1 + rel);
        }

        match split {
            None => {
                record_header_fail(
                    ctx,
                    &mut status,
                    &mut last_failed,
                    ArchiveError::failed(ENAMETOOLONG, "Pathname too long"),
                );
            }
            Some(pos) if pos + 1 == copy_length => {
                // Only feasible separator is a final '/'; reject empty name.
                record_header_fail(
                    ctx,
                    &mut status,
                    &mut last_failed,
                    ArchiveError::failed(ENAMETOOLONG, "Pathname too long"),
                );
            }
            Some(pos) if pos > USTAR_PREFIX_SIZE => {
                record_header_fail(
                    ctx,
                    &mut status,
                    &mut last_failed,
                    ArchiveError::failed(ENAMETOOLONG, "Pathname too long"),
                );
            }
            Some(pos) => {
                let prefix_len = pos;
                let name_len = copy_length - pos - 1;
                h[USTAR_PREFIX_OFFSET..USTAR_PREFIX_OFFSET + prefix_len]
                    .copy_from_slice(&path_bytes[..prefix_len]);
                h[USTAR_NAME_OFFSET..USTAR_NAME_OFFSET + name_len]
                    .copy_from_slice(&path_bytes[pos + 1..]);
            }
        }
    }

    // -- Hardlink / Symlink (linkname[100]) --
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
        let copy_len = if lb.len() > USTAR_LINKNAME_SIZE {
            record_header_fail(
                ctx,
                &mut status,
                &mut last_failed,
                ArchiveError::failed(ENAMETOOLONG, "Link contents too long"),
            );
            USTAR_LINKNAME_SIZE
        } else {
            lb.len()
        };
        h[USTAR_LINKNAME_OFFSET..USTAR_LINKNAME_OFFSET + copy_len].copy_from_slice(&lb[..copy_len]);
    }

    // -- Uname (uname[32]) --
    if let Some(cf) = convert_entry_field(entry.uname_bytes(), entry.uname_lossy(), sconv)? {
        if cf.had_errors {
            let display = String::from_utf8_lossy(&cf.bytes);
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
        if !cf.bytes.is_empty() {
            let copy_len = if cf.bytes.len() > USTAR_UNAME_SIZE {
                if tartype != Some(b'x') {
                    record_header_fail(
                        ctx,
                        &mut status,
                        &mut last_failed,
                        ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Username too long"),
                    );
                }
                USTAR_UNAME_SIZE
            } else {
                cf.bytes.len()
            };
            h[USTAR_UNAME_OFFSET..USTAR_UNAME_OFFSET + copy_len]
                .copy_from_slice(&cf.bytes[..copy_len]);
        }
    }

    // -- Gname (gname[32]) --
    if let Some(cf) = convert_entry_field(entry.gname_bytes(), entry.gname_lossy(), sconv)? {
        if cf.had_errors {
            let display = String::from_utf8_lossy(&cf.bytes);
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
        if !cf.bytes.is_empty() {
            let copy_len = if cf.bytes.len() > USTAR_GNAME_SIZE {
                if tartype != Some(b'x') {
                    record_header_fail(
                        ctx,
                        &mut status,
                        &mut last_failed,
                        ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Group name too long"),
                    );
                }
                USTAR_GNAME_SIZE
            } else {
                cf.bytes.len()
            };
            h[USTAR_GNAME_OFFSET..USTAR_GNAME_OFFSET + copy_len]
                .copy_from_slice(&cf.bytes[..copy_len]);
        }
    }

    // -- Numeric fields --
    if !format_number(
        i64::from(entry.mode() & 0o7777),
        &mut h[USTAR_MODE_OFFSET..USTAR_MODE_OFFSET + USTAR_MODE_MAX_SIZE],
        USTAR_MODE_SIZE,
        USTAR_MODE_MAX_SIZE,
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
        &mut h[USTAR_UID_OFFSET..USTAR_UID_OFFSET + USTAR_UID_MAX_SIZE],
        USTAR_UID_SIZE,
        USTAR_UID_MAX_SIZE,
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
        &mut h[USTAR_GID_OFFSET..USTAR_GID_OFFSET + USTAR_GID_MAX_SIZE],
        USTAR_GID_SIZE,
        USTAR_GID_MAX_SIZE,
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
        &mut h[USTAR_SIZE_OFFSET..USTAR_SIZE_OFFSET + USTAR_SIZE_MAX_SIZE],
        USTAR_SIZE_SIZE,
        USTAR_SIZE_MAX_SIZE,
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
        &mut h[USTAR_MTIME_OFFSET..USTAR_MTIME_OFFSET + USTAR_MTIME_MAX_SIZE],
        USTAR_MTIME_SIZE,
        USTAR_MTIME_MAX_SIZE,
        strict,
    ) {
        record_header_fail(
            ctx,
            &mut status,
            &mut last_failed,
            ArchiveError::failed(ERANGE, "File modification time too large"),
        );
    }

    if entry.filetype() == AE_IFBLK || entry.filetype() == AE_IFCHR {
        if !format_number(
            i64::from(entry.rdevmajor()),
            &mut h[USTAR_RDEVMAJOR_OFFSET..USTAR_RDEVMAJOR_OFFSET + USTAR_RDEVMAJOR_MAX_SIZE],
            USTAR_RDEVMAJOR_SIZE,
            USTAR_RDEVMAJOR_MAX_SIZE,
            strict,
        ) {
            record_header_fail(
                ctx,
                &mut status,
                &mut last_failed,
                ArchiveError::failed(ERANGE, "Major device number too large"),
            );
        }

        if !format_number(
            i64::from(entry.rdevminor()),
            &mut h[USTAR_RDEVMINOR_OFFSET..USTAR_RDEVMINOR_OFFSET + USTAR_RDEVMINOR_MAX_SIZE],
            USTAR_RDEVMINOR_SIZE,
            USTAR_RDEVMINOR_MAX_SIZE,
            strict,
        ) {
            record_header_fail(
                ctx,
                &mut status,
                &mut last_failed,
                ArchiveError::failed(ERANGE, "Minor device number too large"),
            );
        }
    }

    // -- Typeflag --
    if let Some(tt) = tartype {
        h[USTAR_TYPEFLAG_OFFSET] = tt;
    } else if let Some(mtt) = mytartype {
        h[USTAR_TYPEFLAG_OFFSET] = mtt;
    } else {
        match entry.filetype() {
            AE_IFREG => h[USTAR_TYPEFLAG_OFFSET] = b'0',
            AE_IFLNK => h[USTAR_TYPEFLAG_OFFSET] = b'2',
            AE_IFCHR => h[USTAR_TYPEFLAG_OFFSET] = b'3',
            AE_IFBLK => h[USTAR_TYPEFLAG_OFFSET] = b'4',
            AE_IFDIR => h[USTAR_TYPEFLAG_OFFSET] = b'5',
            AE_IFIFO => h[USTAR_TYPEFLAG_OFFSET] = b'6',
            _ => {
                let err = ctx.entry_filetype_unsupported(entry, "ustar");
                status = err_combine(status, ArchiveStatus::Failed);
                last_failed = Some(err);
            }
        }
    }

    // -- Checksum --
    let checksum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    h[USTAR_CHECKSUM_OFFSET + 6] = 0; // byte +7 is already ' ' from template
    format_octal(
        i64::from(checksum),
        &mut h[USTAR_CHECKSUM_OFFSET..USTAR_CHECKSUM_OFFSET + 6],
    );

    if status == ArchiveStatus::Failed {
        return Err(last_failed.unwrap_or_else(|| {
            ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Failed to format ustar header")
        }));
    }
    Ok(status)
}

// ---------------------------------------------------------------------------
// UstarWriteFormat
// ---------------------------------------------------------------------------

/// Streaming POSIX `ustar` archive writer implementing [`WriteFormat`].
#[derive(Debug, Default)]
pub struct UstarWriteFormat {
    entry_bytes_remaining: u64,
    entry_padding: u64,
    opt_sconv: Option<StringConv>,
}

impl UstarWriteFormat {
    /// Construct a new POSIX `ustar` writer.
    pub fn new() -> Self {
        Self::default()
    }
}

impl WriteFormat for UstarWriteFormat {
    fn name(&self) -> &str {
        "ustar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::TAR_USTAR
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("POSIX ustar")
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        option_header_charset("ustar", key, value, &mut self.opt_sconv)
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
        let ret = format_header_ustar(
            ctx,
            &mut buff,
            &effective,
            None,
            true,
            self.opt_sconv.as_ref(),
        )?;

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

/// Factory for [`UstarWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct UstarWriteFormatFactory;

impl WriteFormatFactory for UstarWriteFormatFactory {
    fn name(&self) -> &'static str {
        "ustar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::TAR_USTAR
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(UstarWriteFormat::new())
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::TarReadFormat;
    use libarchive_core::state::{ArchiveBase, ArchiveMagic};
    use libarchive_engine::{
        ArchiveReader, ArchiveWriter, VecWriteSink, WriteFilterChain, WritePassphraseStore,
    };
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
    fn ustar_roundtrip_all_supported_filetypes_and_prefix_split() {
        let mut bytes = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            writer
                .set_format(Box::new(UstarWriteFormat::new()))
                .unwrap();
            writer.open_vec(&mut bytes).unwrap();

            // 1. Regular file with metadata
            let mut e1 = ArchiveEntry::new();
            e1.set_pathname("dir/hello.txt");
            e1.set_filetype(AE_IFREG);
            e1.set_perm(0o644);
            e1.set_uid(1000);
            e1.set_gid(1001);
            e1.set_uname("alice");
            e1.set_gname("staff");
            e1.set_mtime(1_700_000_000, 0);
            e1.set_size(11);
            assert_eq!(writer.write_header(&e1).unwrap(), ArchiveStatus::Ok);
            assert_eq!(writer.write_data(b"hello worldEXTRA").unwrap(), 11);

            // 2. Directory without trailing slash (must gain '/')
            let mut e2 = ArchiveEntry::new();
            e2.set_pathname("sub/folder");
            e2.set_filetype(AE_IFDIR);
            e2.set_perm(0o755);
            e2.set_size(999); // must be zeroed for non-regular
            assert_eq!(writer.write_header(&e2).unwrap(), ArchiveStatus::Ok);

            // 3. Symlink
            let mut e3 = ArchiveEntry::new();
            e3.set_pathname("link_to_hello");
            e3.set_filetype(AE_IFLNK);
            e3.set_perm(0o777);
            e3.set_symlink("dir/hello.txt");
            assert_eq!(writer.write_header(&e3).unwrap(), ArchiveStatus::Ok);

            // 4. Hardlink
            let mut e4 = ArchiveEntry::new();
            e4.set_pathname("hard_hello");
            e4.set_filetype(AE_IFREG);
            e4.set_perm(0o644);
            e4.set_hardlink("dir/hello.txt");
            e4.set_size(11); // hardlinks must have size 0
            assert_eq!(writer.write_header(&e4).unwrap(), ArchiveStatus::Ok);

            // 5. Character device
            let mut e5 = ArchiveEntry::new();
            e5.set_pathname("dev/null");
            e5.set_filetype(AE_IFCHR);
            e5.set_perm(0o666);
            e5.set_rdevmajor(3);
            e5.set_rdevminor(2);
            assert_eq!(writer.write_header(&e5).unwrap(), ArchiveStatus::Ok);

            // 6. Block device
            let mut e6 = ArchiveEntry::new();
            e6.set_pathname("dev/disk0");
            e6.set_filetype(AE_IFBLK);
            e6.set_perm(0o640);
            e6.set_rdevmajor(1);
            e6.set_rdevminor(0);
            assert_eq!(writer.write_header(&e6).unwrap(), ArchiveStatus::Ok);

            // 7. FIFO
            let mut e7 = ArchiveEntry::new();
            e7.set_pathname("pipe");
            e7.set_filetype(AE_IFIFO);
            e7.set_perm(0o600);
            assert_eq!(writer.write_header(&e7).unwrap(), ArchiveStatus::Ok);

            // 8. Max-length ustar prefix (155) + '/' + name (100) = 256 bytes
            let max_prefix = "p".repeat(155);
            let max_name = "n".repeat(100);
            let max_path = format!("{max_prefix}/{max_name}");
            assert_eq!(max_path.len(), 256);
            let mut e8 = ArchiveEntry::new();
            e8.set_pathname(&max_path);
            e8.set_filetype(AE_IFREG);
            e8.set_perm(0o644);
            e8.set_size(4);
            assert_eq!(writer.write_header(&e8).unwrap(), ArchiveStatus::Ok);
            assert_eq!(writer.write_data(b"data").unwrap(), 4);

            writer.close().unwrap();
        }

        // Verify ustar magic and trailing two 512-byte zero blocks
        assert_eq!(&bytes[257..265], b"ustar\x0000");
        assert!(bytes.len() >= 1024);
        assert!(bytes[bytes.len() - 1024..].iter().all(|&b| b == 0));

        let (fmt, entries) = read_back(&bytes);
        assert_eq!(fmt, FormatCode::TAR_USTAR);
        assert_eq!(entries.len(), 8);

        assert_eq!(entries[0].0.pathname(), Some("dir/hello.txt"));
        assert_eq!(entries[0].0.filetype(), AE_IFREG);
        assert_eq!(entries[0].0.perm(), 0o644);
        assert_eq!(entries[0].0.uid(), 1000);
        assert_eq!(entries[0].0.gid(), 1001);
        assert_eq!(entries[0].0.uname(), Some("alice"));
        assert_eq!(entries[0].0.gname(), Some("staff"));
        assert_eq!(entries[0].0.mtime(), 1_700_000_000);
        assert_eq!(entries[0].1, b"hello world");

        assert_eq!(entries[1].0.pathname(), Some("sub/folder/"));
        assert_eq!(entries[1].0.filetype(), AE_IFDIR);
        assert_eq!(entries[1].0.size(), 0);

        assert_eq!(entries[2].0.pathname(), Some("link_to_hello"));
        assert_eq!(entries[2].0.filetype(), AE_IFLNK);
        assert_eq!(entries[2].0.symlink(), Some("dir/hello.txt"));

        assert_eq!(entries[3].0.pathname(), Some("hard_hello"));
        assert_eq!(entries[3].0.hardlink(), Some("dir/hello.txt"));
        assert_eq!(entries[3].0.size(), 0);

        assert_eq!(entries[4].0.filetype(), AE_IFCHR);
        assert_eq!(entries[4].0.rdevmajor(), 3);
        assert_eq!(entries[4].0.rdevminor(), 2);

        assert_eq!(entries[5].0.filetype(), AE_IFBLK);
        assert_eq!(entries[5].0.rdevmajor(), 1);
        assert_eq!(entries[5].0.rdevminor(), 0);

        assert_eq!(entries[6].0.filetype(), AE_IFIFO);

        let expected_max = format!("{}/{}", "p".repeat(155), "n".repeat(100));
        assert_eq!(entries[7].0.pathname(), Some(expected_max.as_str()));
        assert_eq!(entries[7].1, b"data");
    }

    #[test]
    fn ustar_strict_validation_rejects_overflows_and_bad_types() {
        let mut bytes = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            writer
                .set_format(Box::new(UstarWriteFormat::new()))
                .unwrap();
            writer.open_vec(&mut bytes).unwrap();

            // Missing pathname
            let e = ArchiveEntry::new();
            let err = writer.write_header(&e).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);

            // Pathname > 100 with no '/'
            let mut e = ArchiveEntry::new();
            e.set_pathname(&"a".repeat(101));
            e.set_filetype(AE_IFREG);
            let err = writer.write_header(&e).unwrap_err();
            assert_eq!(err.errno(), ENAMETOOLONG);

            // Leading '/' only (empty prefix not permitted)
            let mut e = ArchiveEntry::new();
            e.set_pathname(&format!("/{}", "a".repeat(100)));
            e.set_filetype(AE_IFREG);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ENAMETOOLONG);

            // Trailing '/' only (empty name not permitted)
            let mut e = ArchiveEntry::new();
            e.set_pathname(&format!("{}/", "a".repeat(100)));
            e.set_filetype(AE_IFDIR);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ENAMETOOLONG);

            // Prefix > 155
            let mut e = ArchiveEntry::new();
            e.set_pathname(&format!("{}/{}", "p".repeat(156), "n".repeat(100)));
            e.set_filetype(AE_IFREG);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ENAMETOOLONG);

            // Linkname > 100
            let mut e = ArchiveEntry::new();
            e.set_pathname("sym");
            e.set_filetype(AE_IFLNK);
            e.set_symlink(&"t".repeat(101));
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ENAMETOOLONG);

            // Uname > 32
            let mut e = ArchiveEntry::new();
            e.set_pathname("u");
            e.set_filetype(AE_IFREG);
            e.set_uname(&"u".repeat(33));
            assert_eq!(
                writer.write_header(&e).unwrap_err().status(),
                ArchiveStatus::Failed
            );

            // Gname > 32
            let mut e = ArchiveEntry::new();
            e.set_pathname("g");
            e.set_filetype(AE_IFREG);
            e.set_gname(&"g".repeat(33));
            assert_eq!(
                writer.write_header(&e).unwrap_err().status(),
                ArchiveStatus::Failed
            );

            // UID overflow (> 0o777777 = 262143)
            let mut e = ArchiveEntry::new();
            e.set_pathname("uid");
            e.set_filetype(AE_IFREG);
            e.set_uid(1 << 18);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ERANGE);

            // GID overflow
            let mut e = ArchiveEntry::new();
            e.set_pathname("gid");
            e.set_filetype(AE_IFREG);
            e.set_gid(1 << 18);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ERANGE);

            // Size overflow (>= 8 GiB)
            let mut e = ArchiveEntry::new();
            e.set_pathname("big");
            e.set_filetype(AE_IFREG);
            e.set_size(1i64 << 33);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ERANGE);

            // Negative mtime in strict mode
            let mut e = ArchiveEntry::new();
            e.set_pathname("negtime");
            e.set_filetype(AE_IFREG);
            e.set_mtime(-10, 0);
            assert_eq!(writer.write_header(&e).unwrap_err().errno(), ERANGE);

            // Unsupported socket filetype
            let mut e = ArchiveEntry::new();
            e.set_pathname("sock");
            e.set_filetype(AE_IFSOCK);
            assert_eq!(
                writer.write_header(&e).unwrap_err().status(),
                ArchiveStatus::Failed
            );

            // Writer remained usable in HEADER state after failed entries
            let mut ok_entry = ArchiveEntry::new();
            ok_entry.set_pathname("good.txt");
            ok_entry.set_filetype(AE_IFREG);
            ok_entry.set_size(3);
            assert_eq!(writer.write_header(&ok_entry).unwrap(), ArchiveStatus::Ok);
            assert_eq!(writer.write_data(b"abc").unwrap(), 3);
            writer.close().unwrap();
        }

        let (_, entries) = read_back(&bytes);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("good.txt"));
        assert_eq!(entries[0].1, b"abc");
    }

    #[test]
    fn ustar_non_strict_base256_and_pax_x_truncation() {
        let mut base = ArchiveBase::new(ArchiveMagic::Write);
        let mut chain = WriteFilterChain::new(Box::new(VecWriteSink::new()));
        chain.open().unwrap();
        let mut pass = WritePassphraseStore::new();
        let mut ctx = WriteContext::new(&mut base, &mut chain, &mut pass);

        // Non-strict mode: oversized uid/gid/size and negative mtime use base-256
        let mut e = ArchiveEntry::new();
        e.set_pathname("large.bin");
        e.set_filetype(AE_IFREG);
        e.set_perm(0o644);
        e.set_uid(10_000_000_000);
        e.set_gid(20_000_000_000);
        e.set_size(100_000_000_000);
        e.set_mtime(-12345, 0);

        let mut hdr = [0u8; 512];
        let st = format_header_ustar(&mut ctx, &mut hdr, &e, None, false, None).unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_ne!(hdr[USTAR_UID_OFFSET] & 0x80, 0);
        assert_ne!(hdr[USTAR_GID_OFFSET] & 0x80, 0);
        assert_ne!(hdr[USTAR_SIZE_OFFSET] & 0x80, 0);
        assert_ne!(hdr[USTAR_MTIME_OFFSET] & 0x80, 0);
        // Negative mtime sign bit set in base-256
        assert_eq!(hdr[USTAR_MTIME_OFFSET], 0xff);

        // Non-strict mode: octal extension over field terminators before base-256
        let mut ext = ArchiveEntry::new();
        ext.set_pathname("ext_octal.bin");
        ext.set_filetype(AE_IFREG);
        ext.set_perm(0o644);
        // 1 << 18 = 0o1000000 (7 octal digits, overwrites trailing space)
        ext.set_uid(1 << 18);
        // 1 << 21 = 0o10000000 (8 octal digits, fills maxsize=8)
        ext.set_gid(1 << 21);
        // 1 << 33 = 0o100000000000 (12 octal digits, fills maxsize=12)
        ext.set_size(1i64 << 33);

        let mut ehdr = [0u8; 512];
        let st = format_header_ustar(&mut ctx, &mut ehdr, &ext, None, false, None).unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(&ehdr[USTAR_UID_OFFSET..USTAR_UID_OFFSET + 8], b"1000000\0");
        assert_eq!(&ehdr[USTAR_GID_OFFSET..USTAR_GID_OFFSET + 8], b"10000000");
        assert_eq!(
            &ehdr[USTAR_SIZE_OFFSET..USTAR_SIZE_OFFSET + 12],
            b"100000000000"
        );

        // PAX 'x' header allows truncating uname/gname > 32 bytes without failing
        let mut xe = ArchiveEntry::new();
        xe.set_pathname("PaxHeaders.0/file");
        xe.set_filetype(AE_IFREG);
        xe.set_perm(0o644);
        xe.set_uname(&"x".repeat(40));
        xe.set_gname(&"y".repeat(40));
        xe.set_size(10);

        let mut xhdr = [0u8; 512];
        let st = format_header_ustar(&mut ctx, &mut xhdr, &xe, Some(b'x'), true, None).unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(xhdr[USTAR_TYPEFLAG_OFFSET], b'x');
        assert_eq!(
            &xhdr[USTAR_UNAME_OFFSET..USTAR_UNAME_OFFSET + 32],
            "x".repeat(32).as_bytes()
        );
        assert_eq!(
            &xhdr[USTAR_GNAME_OFFSET..USTAR_GNAME_OFFSET + 32],
            "y".repeat(32).as_bytes()
        );
    }

    #[test]
    fn ustar_hdrcharset_conversion_and_short_write_padding() {
        let mut bytes = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            writer.set_bytes_per_block(0).unwrap();
            writer
                .set_format(Box::new(UstarWriteFormat::new()))
                .unwrap();
            writer
                .set_format_option(Some("ustar"), Some("hdrcharset"), Some("ISO-8859-1"))
                .unwrap();
            writer.open_vec(&mut bytes).unwrap();

            // Clean UTF-8 -> ISO-8859-1 conversion
            let mut e1 = ArchiveEntry::new();
            e1.set_pathname("café.txt");
            e1.set_filetype(AE_IFREG);
            e1.set_perm(0o644);
            e1.set_size(5);
            assert_eq!(writer.write_header(&e1).unwrap(), ArchiveStatus::Ok);
            // Write only 2 of 5 declared bytes; finish_entry must zero-pad the rest
            assert_eq!(writer.write_data(b"hi").unwrap(), 2);

            // Unrepresentable char in ISO-8859-1 produces ARCHIVE_WARN
            let mut e2 = ArchiveEntry::new();
            e2.set_pathname("euro_€.txt");
            e2.set_filetype(AE_IFREG);
            e2.set_perm(0o644);
            e2.set_size(0);
            assert_eq!(writer.write_header(&e2).unwrap(), ArchiveStatus::Warn);
            assert!(writer.error_string().unwrap().contains("ISO-8859-1"));

            writer.close().unwrap();
        }

        assert_eq!(&bytes[0..8], b"caf\xe9.txt");
        // Payload block for entry 1 starts at 512: "hi\0\0\0"
        assert_eq!(&bytes[512..517], b"hi\0\0\0");
    }

    #[test]
    fn ustar_blocking_multi_chunk_streaming_and_factory() {
        let factory = UstarWriteFormatFactory;
        assert_eq!(factory.name(), "ustar");
        assert_eq!(factory.format_code(), FormatCode::TAR_USTAR);

        let payload: Vec<u8> = (0..15_000).map(|i| (i % 251) as u8).collect();
        let mut bytes = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            // Default 10240-byte blocking with explicit full-block last-block padding
            writer.set_bytes_in_last_block(0).unwrap();
            writer.set_format_from_factory(&factory).unwrap();
            writer.open_vec(&mut bytes).unwrap();

            let mut e = ArchiveEntry::new();
            e.set_pathname("streamed.bin");
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            e.set_size(payload.len() as i64);
            writer.write_header(&e).unwrap();
            for chunk in payload.chunks(1000) {
                assert_eq!(writer.write_data(chunk).unwrap(), chunk.len());
            }
            writer.close().unwrap();
        }

        // Output padded to multiple of 10240 bytes
        assert_eq!(bytes.len() % 10_240, 0);
        let (fmt, entries) = read_back(&bytes);
        assert_eq!(fmt, FormatCode::TAR_USTAR);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("streamed.bin"));
        assert_eq!(entries[0].1, payload);
    }
}
