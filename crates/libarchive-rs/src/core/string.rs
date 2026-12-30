//! Byte-preserving archive strings, wide strings, multi-representation path strings,
//! charset conversion (UTF-8, CESU-8, UTF-16LE/BE, CP437, CP850, CP852, ISO-8859-1..16,
//! ASCII, `encoding_rs` charsets), NFC/NFD normalization, and safe `printf`-style
//! formatting matching libarchive 3.8.12 (`archive_string.c`, `archive_string.h`,
//! `archive_string_sprintf.c`).

use std::borrow::{Borrow, Cow};
use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::PathBuf;

use encoding_rs::{DecoderResult, EncoderResult, Encoding};
use rustix::io::Errno;

use crate::core::composition::{normalize_nfc_codepoints, normalize_nfd_codepoints};
use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus};

/// Maximum valid Unicode scalar value (`UNICODE_MAX`).
pub const UNICODE_MAX: u32 = 0x10_FFFF;

/// Unicode Replacement Character `U+FFFD` (`UNICODE_R_CHAR`).
pub const UNICODE_REPLACEMENT_CHAR: u32 = 0xFFFD;

/// UTF-8 encoding of `U+FFFD` (`utf8_replacement_char`).
pub const UTF8_REPLACEMENT_BYTES: [u8; 3] = [0xEF, 0xBF, 0xBD];

/// Option flag: decode UTF-8 created by libarchive 2.x (`SCONV_SET_OPT_UTF8_LIBARCHIVE2X`).
pub const SCONV_SET_OPT_UTF8_LIBARCHIVE2X: u32 = 1;
/// Option flag: normalize output/intermediate text to Unicode NFC (`SCONV_SET_OPT_NORMALIZATION_C`).
pub const SCONV_SET_OPT_NORMALIZATION_C: u32 = 2;
/// Option flag: normalize output/intermediate text to Unicode NFD (`SCONV_SET_OPT_NORMALIZATION_D`).
pub const SCONV_SET_OPT_NORMALIZATION_D: u32 = 4;

/// CP437 high-byte mapping (`0x80..=0xFF` -> Unicode BMP code point).
const CP437_HIGH: [u16; 128] = [
    0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7, 0x00EA, 0x00EB, 0x00E8, 0x00EF,
    0x00EE, 0x00EC, 0x00C4, 0x00C5, 0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9,
    0x00FF, 0x00D6, 0x00DC, 0x00A2, 0x00A3, 0x00A5, 0x20A7, 0x0192, 0x00E1, 0x00ED, 0x00F3, 0x00FA,
    0x00F1, 0x00D1, 0x00AA, 0x00BA, 0x00BF, 0x2310, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556, 0x2555, 0x2563, 0x2551, 0x2557,
    0x255D, 0x255C, 0x255B, 0x2510, 0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F,
    0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567, 0x2568, 0x2564, 0x2565, 0x2559,
    0x2558, 0x2552, 0x2553, 0x256B, 0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
    0x03B1, 0x00DF, 0x0393, 0x03C0, 0x03A3, 0x03C3, 0x00B5, 0x03C4, 0x03A6, 0x0398, 0x03A9, 0x03B4,
    0x221E, 0x03C6, 0x03B5, 0x2229, 0x2261, 0x00B1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00F7, 0x2248,
    0x00B0, 0x2219, 0x00B7, 0x221A, 0x207F, 0x00B2, 0x25A0, 0x00A0,
];

/// CP850 high-byte mapping (`0x80..=0xFF` -> Unicode BMP code point).
const CP850_HIGH: [u16; 128] = [
    0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x00E0, 0x00E5, 0x00E7, 0x00EA, 0x00EB, 0x00E8, 0x00EF,
    0x00EE, 0x00EC, 0x00C4, 0x00C5, 0x00C9, 0x00E6, 0x00C6, 0x00F4, 0x00F6, 0x00F2, 0x00FB, 0x00F9,
    0x00FF, 0x00D6, 0x00DC, 0x00F8, 0x00A3, 0x00D8, 0x00D7, 0x0192, 0x00E1, 0x00ED, 0x00F3, 0x00FA,
    0x00F1, 0x00D1, 0x00AA, 0x00BA, 0x00BF, 0x00AE, 0x00AC, 0x00BD, 0x00BC, 0x00A1, 0x00AB, 0x00BB,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x00C1, 0x00C2, 0x00C0, 0x00A9, 0x2563, 0x2551, 0x2557,
    0x255D, 0x00A2, 0x00A5, 0x2510, 0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x00E3, 0x00C3,
    0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x00A4, 0x00F0, 0x00D0, 0x00CA, 0x00CB,
    0x00C8, 0x0131, 0x00CD, 0x00CE, 0x00CF, 0x2518, 0x250C, 0x2588, 0x2584, 0x00A6, 0x00CC, 0x2580,
    0x00D3, 0x00DF, 0x00D4, 0x00D2, 0x00F5, 0x00D5, 0x00B5, 0x00FE, 0x00DE, 0x00DA, 0x00DB, 0x00D9,
    0x00FD, 0x00DD, 0x00AF, 0x00B4, 0x00AD, 0x00B1, 0x2017, 0x00BE, 0x00B6, 0x00A7, 0x00F7, 0x00B8,
    0x00B0, 0x00A8, 0x00B7, 0x00B9, 0x00B3, 0x00B2, 0x25A0, 0x00A0,
];

/// CP852 high-byte mapping (`0x80..=0xFF` -> Unicode BMP code point).
const CP852_HIGH: [u16; 128] = [
    0x00C7, 0x00FC, 0x00E9, 0x00E2, 0x00E4, 0x016F, 0x0107, 0x00E7, 0x0142, 0x00EB, 0x0150, 0x0151,
    0x00EE, 0x0179, 0x00C4, 0x0106, 0x00C9, 0x0139, 0x013A, 0x00F4, 0x00F6, 0x013D, 0x013E, 0x015A,
    0x015B, 0x00D6, 0x00DC, 0x0164, 0x0165, 0x0141, 0x00D7, 0x010D, 0x00E1, 0x00ED, 0x00F3, 0x00FA,
    0x0104, 0x0105, 0x017D, 0x017E, 0x0118, 0x0119, 0x00AC, 0x017A, 0x010C, 0x015F, 0x00AB, 0x00BB,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x00C1, 0x00C2, 0x011A, 0x015E, 0x2563, 0x2551, 0x2557,
    0x255D, 0x017B, 0x017C, 0x2510, 0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x0102, 0x0103,
    0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x00A4, 0x0111, 0x0110, 0x010E, 0x00CB,
    0x010F, 0x0147, 0x00CD, 0x00CE, 0x011B, 0x2518, 0x250C, 0x2588, 0x2584, 0x0162, 0x016E, 0x2580,
    0x00D3, 0x00DF, 0x00D4, 0x0143, 0x0144, 0x0148, 0x0160, 0x0161, 0x0154, 0x00DA, 0x0155, 0x0170,
    0x00FD, 0x00DD, 0x0163, 0x00B4, 0x00AD, 0x02DD, 0x02DB, 0x02C7, 0x02D8, 0x00A7, 0x00F7, 0x00B8,
    0x00B0, 0x00A8, 0x02D9, 0x0171, 0x0158, 0x0159, 0x25A0, 0x00A0,
];

/// Return the number of bytes before the first `0x00` byte (matching `mbsnbytes`).
#[inline]
pub fn mbs_nbytes(bytes: &[u8]) -> usize {
    bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())
}

/// Return the even byte count before the first aligned 16-bit NUL (`[0x00, 0x00]`)
/// (matching `utf16nbytes` in `archive_string.c`).
#[inline]
pub fn utf16_nbytes(bytes: &[u8]) -> usize {
    let pairs = bytes.len() / 2;
    for i in 0..pairs {
        if bytes[i * 2] == 0 && bytes[i * 2 + 1] == 0 {
            return i * 2;
        }
    }
    pairs * 2
}

#[inline]
const fn is_high_surrogate(uc: u32) -> bool {
    uc >= 0xD800 && uc <= 0xDBFF
}

#[inline]
const fn is_low_surrogate(uc: u32) -> bool {
    uc >= 0xDC00 && uc <= 0xDFFF
}

#[inline]
const fn is_surrogate(uc: u32) -> bool {
    uc >= 0xD800 && uc <= 0xDFFF
}

#[inline]
const fn combine_surrogate_pair(high: u32, low: u32) -> u32 {
    0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
}

/// Decode a single UTF-8 sequence following Unicode PR-121 maximal subpart rules,
/// allowing raw surrogate code points (internal helper matching `_utf8_to_unicode`).
///
/// Returns `(codepoint, consumed_bytes, is_valid)`.
fn utf8_to_unicode_raw(bytes: &[u8]) -> (u32, usize, bool) {
    if bytes.is_empty() {
        return (0, 0, true);
    }
    let b0 = bytes[0];
    let expected = match b0 {
        0x00..=0x7F => return (u32::from(b0), 1, true),
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => {
            // Invalid lead byte: consume maximal continuation subpart as in _utf8_to_unicode.
            let max_len = match b0 {
                0xC0 | 0xC1 => 2,
                0xF5..=0xF7 => 4,
                0xF8..=0xFB => 5,
                0xFC | 0xFD => 6,
                _ => 1,
            };
            let limit = max_len.min(bytes.len());
            let mut cnt = 1;
            while cnt < limit && (bytes[cnt] & 0xC0) == 0x80 {
                cnt += 1;
            }
            return (UNICODE_REPLACEMENT_CHAR, cnt, false);
        }
    };

    if bytes.len() < expected {
        let mut cnt = 1;
        while cnt < bytes.len() && (bytes[cnt] & 0xC0) == 0x80 {
            cnt += 1;
        }
        return (UNICODE_REPLACEMENT_CHAR, cnt, false);
    }

    match expected {
        2 => {
            let b1 = bytes[1];
            if (b1 & 0xC0) != 0x80 {
                return (UNICODE_REPLACEMENT_CHAR, 1, false);
            }
            let wc = ((u32::from(b0) & 0x1F) << 6) | (u32::from(b1) & 0x3F);
            (wc, 2, true)
        }
        3 => {
            let b1 = bytes[1];
            if (b1 & 0xC0) != 0x80 {
                return (UNICODE_REPLACEMENT_CHAR, 1, false);
            }
            let b2 = bytes[2];
            if (b2 & 0xC0) != 0x80 {
                return (UNICODE_REPLACEMENT_CHAR, 2, false);
            }
            let wc = ((u32::from(b0) & 0x0F) << 12)
                | ((u32::from(b1) & 0x3F) << 6)
                | (u32::from(b2) & 0x3F);
            if wc < 0x800 {
                return (UNICODE_REPLACEMENT_CHAR, 3, false);
            }
            (wc, 3, true)
        }
        4 => {
            let b1 = bytes[1];
            if (b1 & 0xC0) != 0x80 {
                return (UNICODE_REPLACEMENT_CHAR, 1, false);
            }
            let b2 = bytes[2];
            if (b2 & 0xC0) != 0x80 {
                return (UNICODE_REPLACEMENT_CHAR, 2, false);
            }
            let b3 = bytes[3];
            if (b3 & 0xC0) != 0x80 {
                return (UNICODE_REPLACEMENT_CHAR, 3, false);
            }
            let wc = ((u32::from(b0) & 0x07) << 18)
                | ((u32::from(b1) & 0x3F) << 12)
                | ((u32::from(b2) & 0x3F) << 6)
                | (u32::from(b3) & 0x3F);
            if !(0x10000..=UNICODE_MAX).contains(&wc) {
                return (UNICODE_REPLACEMENT_CHAR, 4, false);
            }
            (wc, 4, true)
        }
        _ => (UNICODE_REPLACEMENT_CHAR, 1, false),
    }
}

/// Decode a single strict UTF-8 sequence (rejecting surrogates and overlong encodings).
///
/// Returns `(codepoint, consumed_bytes, is_valid)`.
#[inline]
pub fn utf8_to_unicode(bytes: &[u8]) -> (u32, usize, bool) {
    let (wc, cnt, ok) = utf8_to_unicode_raw(bytes);
    if ok && cnt == 3 && is_surrogate(wc) {
        return (UNICODE_REPLACEMENT_CHAR, 3, false);
    }
    (wc, cnt, ok)
}

/// Decode a single UTF-8 or CESU-8 sequence, combining valid 6-byte CESU-8 surrogate
/// pairs into a supplementary Unicode scalar value (`cesu8_to_unicode` in `archive_string.c`).
///
/// Returns `(codepoint, consumed_bytes, is_valid)`.
pub fn cesu8_to_unicode(bytes: &[u8]) -> (u32, usize, bool) {
    let (wc, cnt, ok) = utf8_to_unicode_raw(bytes);
    if !ok {
        return (UNICODE_REPLACEMENT_CHAR, cnt, false);
    }
    if cnt == 3 && is_high_surrogate(wc) {
        if bytes.len() >= 6 {
            let (wc2, cnt2, ok2) = utf8_to_unicode_raw(&bytes[3..]);
            if ok2 && cnt2 == 3 && is_low_surrogate(wc2) {
                return (combine_surrogate_pair(wc, wc2), 6, true);
            }
        }
        return (UNICODE_REPLACEMENT_CHAR, 3, false);
    }
    if cnt == 3 && is_low_surrogate(wc) {
        return (UNICODE_REPLACEMENT_CHAR, 3, false);
    }
    (wc, cnt, true)
}

/// Decode a single UTF-16BE or UTF-16LE sequence into a Unicode scalar value
/// (`utf16_to_unicode` in `archive_string.c`).
///
/// Returns `(codepoint, consumed_bytes, is_valid)`.
fn utf16_to_unicode(bytes: &[u8], big_endian: bool) -> (u32, usize, bool) {
    if bytes.is_empty() {
        return (0, 0, true);
    }
    if bytes.len() == 1 {
        return (UNICODE_REPLACEMENT_CHAR, 1, false);
    }

    let u1 = if big_endian {
        u16::from_be_bytes([bytes[0], bytes[1]])
    } else {
        u16::from_le_bytes([bytes[0], bytes[1]])
    };
    let mut uc = u32::from(u1);
    let mut consumed = 2usize;

    if is_high_surrogate(uc) {
        if bytes.len() >= 4 {
            let u2 = if big_endian {
                u16::from_be_bytes([bytes[2], bytes[3]])
            } else {
                u16::from_le_bytes([bytes[2], bytes[3]])
            };
            let uc2 = u32::from(u2);
            if is_low_surrogate(uc2) {
                uc = combine_surrogate_pair(uc, uc2);
                consumed = 4;
            } else {
                return (UNICODE_REPLACEMENT_CHAR, 2, false);
            }
        } else {
            return (UNICODE_REPLACEMENT_CHAR, 2, false);
        }
    }

    if is_surrogate(uc) || uc > UNICODE_MAX {
        return (UNICODE_REPLACEMENT_CHAR, consumed, false);
    }
    (uc, consumed, true)
}

/// Decode a single UTF-16BE sequence (`utf16be_to_unicode`).
#[inline]
pub fn utf16be_to_unicode(bytes: &[u8]) -> (u32, usize, bool) {
    utf16_to_unicode(bytes, true)
}

/// Decode a single UTF-16LE sequence (`utf16le_to_unicode`).
#[inline]
pub fn utf16le_to_unicode(bytes: &[u8]) -> (u32, usize, bool) {
    utf16_to_unicode(bytes, false)
}

/// Append a Unicode scalar value encoded as UTF-8 to `out` (invalid/surrogate code points
/// are encoded as `U+FFFD`).
#[inline]
pub fn encode_unicode_utf8(cp: u32, out: &mut Vec<u8>) {
    let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
    let mut buf = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
}

/// Append a Unicode scalar value encoded as UTF-16BE to `out`.
#[inline]
pub fn encode_unicode_utf16be(cp: u32, out: &mut Vec<u8>) {
    let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
    let mut buf = [0u16; 2];
    for unit in ch.encode_utf16(&mut buf) {
        out.extend_from_slice(&unit.to_be_bytes());
    }
}

/// Append a Unicode scalar value encoded as UTF-16LE to `out`.
#[inline]
pub fn encode_unicode_utf16le(cp: u32, out: &mut Vec<u8>) {
    let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
    let mut buf = [0u16; 2];
    for unit in ch.encode_utf16(&mut buf) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
}

/// Convert a single CP437 byte into its Unicode scalar value.
#[inline]
pub const fn cp437_byte_to_char(b: u8) -> char {
    if b < 0x80 {
        b as char
    } else {
        // Every entry in CP437_HIGH is a valid non-surrogate BMP scalar value.
        match char::from_u32(CP437_HIGH[(b - 0x80) as usize] as u32) {
            Some(c) => c,
            None => '\u{FFFD}',
        }
    }
}

/// Convert a Unicode scalar value into its CP437 byte, if representable.
#[inline]
pub fn char_to_cp437_byte(c: char) -> Option<u8> {
    let cp = u32::from(c);
    if cp < 0x80 {
        return Some(cp as u8);
    }
    if cp <= 0xFFFF {
        let target = cp as u16;
        for (i, &mapped) in CP437_HIGH.iter().enumerate() {
            if mapped == target {
                return Some((0x80 + i) as u8);
            }
        }
    }
    None
}

#[inline]
fn high_table_decode(table: &[u16; 128], b: u8) -> u32 {
    if b < 0x80 {
        u32::from(b)
    } else {
        u32::from(table[(b - 0x80) as usize])
    }
}

#[inline]
fn high_table_encode(table: &[u16; 128], cp: u32) -> Option<u8> {
    if cp < 0x80 {
        return Some(cp as u8);
    }
    if cp <= 0xFFFF {
        let target = cp as u16;
        for (i, &mapped) in table.iter().enumerate() {
            if mapped == target {
                return Some((0x80 + i) as u8);
            }
        }
    }
    None
}

/// Decode CP437 bytes into a UTF-8 `String`.
pub fn decode_cp437(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        out.push(cp437_byte_to_char(b));
    }
    out
}

/// Encode a UTF-8 `&str` into CP437 bytes, substituting `?` for unmappable characters.
///
/// Returns `(encoded_bytes, had_errors)`.
pub fn encode_cp437(s: &str) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(s.len());
    let mut had_errors = false;
    for ch in s.chars() {
        if let Some(b) = char_to_cp437_byte(ch) {
            out.push(b);
        } else {
            out.push(b'?');
            had_errors = true;
        }
    }
    (out, had_errors)
}

/// Canonicalize common charset names (matching `canonical_charset_name` in `archive_string.c`).
pub fn canonical_charset_name(charset: &str) -> Cow<'_, str> {
    let trimmed = charset.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Cow::Borrowed(trimmed);
    }
    let upper = trimmed.to_ascii_uppercase();
    match upper.as_str() {
        "UTF-8" | "UTF8" | "UTF_8" => Cow::Borrowed("UTF-8"),
        "UTF-8-MAC" | "UTF8-MAC" => Cow::Borrowed("UTF-8-MAC"),
        "UTF-16BE" | "UTF16BE" | "UTF_16BE" => Cow::Borrowed("UTF-16BE"),
        "UTF-16LE" | "UTF16LE" | "UTF_16LE" => Cow::Borrowed("UTF-16LE"),
        "CP932" => Cow::Borrowed("CP932"),
        "CP437" | "IBM437" | "437" => Cow::Borrowed("CP437"),
        "CP850" | "IBM850" | "850" => Cow::Borrowed("CP850"),
        "CP852" | "IBM852" | "852" => Cow::Borrowed("CP852"),
        "ISO-8859-1" | "ISO8859-1" | "ISO_8859-1" | "LATIN1" => Cow::Borrowed("ISO-8859-1"),
        "ASCII" | "US-ASCII" | "ANSI_X3.4-1968" | "C" | "POSIX" => Cow::Borrowed("US-ASCII"),
        _ => Cow::Borrowed(trimmed),
    }
}

/// Detect the current process locale character set from standard POSIX environment
/// variables (`LC_ALL`, `LC_CTYPE`, `LANG`), defaulting to `"UTF-8"`.
pub fn default_locale_charset() -> String {
    for var in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Ok(val) = env::var(var) {
            let val = val.trim();
            if val.is_empty() {
                continue;
            }
            // Strip optional `@modifier` (e.g. `de_DE.ISO-8859-1@euro`).
            let base = val.split('@').next().unwrap_or(val);
            if let Some((_, codeset)) = base.split_once('.') {
                let codeset = codeset.trim();
                if !codeset.is_empty() {
                    return canonical_charset_name(codeset).into_owned();
                }
            }
            if base == "C" || base == "POSIX" {
                return "US-ASCII".to_owned();
            }
            return "UTF-8".to_owned();
        }
    }
    "UTF-8".to_owned()
}

/// Supported character encodings for `StringConv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Charset {
    /// UTF-8 (with CESU-8 surrogate pair tolerance on input).
    Utf8,
    /// macOS HFS+ UTF-8 (UTF-8 with NFD semantics).
    Utf8Mac,
    /// UTF-16 Big-Endian.
    Utf16Be,
    /// UTF-16 Little-Endian.
    Utf16Le,
    /// Strict 7-bit US-ASCII (`C`/`POSIX`).
    Ascii,
    /// Strict ISO-8859-1 (1:1 mapping `0x00..=0xFF` <-> `U+0000..=U+00FF`).
    Iso8859_1,
    /// IBM PC / DOS OEM US Code Page 437 (classic ZIP header charset).
    Cp437,
    /// IBM / DOS OEM Western European Code Page 850.
    Cp850,
    /// IBM / DOS OEM Central European Code Page 852.
    Cp852,
    /// Raw binary passthrough (e.g. PAX `hdrcharset=BINARY`).
    Binary,
    /// Any additional legacy encoding supported by `encoding_rs`.
    EncodingRs(&'static Encoding),
}

impl Charset {
    /// Resolve a charset name or alias into a [`Charset`].
    pub fn from_name(name: &str) -> Option<Self> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        let upper = trimmed.to_ascii_uppercase();
        match upper.as_str() {
            "UTF-8" | "UTF8" | "UTF_8" | "CP65001" | "65001" | "ISO-10646-UTF-8" => {
                return Some(Self::Utf8);
            }
            "UTF-8-MAC" | "UTF8-MAC" | "UTF-8-HFS" => return Some(Self::Utf8Mac),
            "UTF-16BE" | "UTF16BE" | "UTF_16BE" | "UCS-2BE" | "UCS2BE" | "CP1201" => {
                return Some(Self::Utf16Be);
            }
            "UTF-16LE" | "UTF16LE" | "UTF_16LE" | "UTF-16" | "UTF16" | "UCS-2LE" | "UCS2LE"
            | "UCS-2" | "CP1200" => {
                return Some(Self::Utf16Le);
            }
            "ASCII" | "US-ASCII" | "US_ASCII" | "US" | "ANSI_X3.4-1968" | "CP367" | "IBM367"
            | "ISO646-US" | "C" | "POSIX" => return Some(Self::Ascii),
            "ISO-8859-1" | "ISO8859-1" | "ISO_8859-1" | "ISO_8859_1" | "ISO88591" | "LATIN1"
            | "LATIN-1" | "L1" | "CP819" | "IBM819" => return Some(Self::Iso8859_1),
            "CP437" | "IBM437" | "437" | "OEM437" | "DOS437" | "CSPC8CODEPAGE437" => {
                return Some(Self::Cp437);
            }
            "CP850" | "IBM850" | "850" | "OEM850" | "DOS850" => return Some(Self::Cp850),
            "CP852" | "IBM852" | "852" | "OEM852" | "DOS852" => return Some(Self::Cp852),
            "BINARY" | "RAW" => return Some(Self::Binary),
            // Common iconv / Windows aliases not recognized directly by encoding_rs labels:
            "CP932" | "SJIS" | "SHIFT-JIS" | "SHIFT_JIS" | "MS_KANJI" | "WINDOWS-31J" => {
                return Some(Self::EncodingRs(encoding_rs::SHIFT_JIS));
            }
            "CP936" | "GB2312" | "GBK" | "EUC-CN" | "EUCCN" | "CHINESE" => {
                return Some(Self::EncodingRs(encoding_rs::GBK));
            }
            "GB18030" | "CP54936" => return Some(Self::EncodingRs(encoding_rs::GB18030)),
            "CP949" | "EUC-KR" | "EUCKR" | "KS_C_5601-1987" | "UHC" => {
                return Some(Self::EncodingRs(encoding_rs::EUC_KR));
            }
            "CP950" | "BIG5" | "BIG-5" | "BIG5-HKSCS" => {
                return Some(Self::EncodingRs(encoding_rs::BIG5));
            }
            "EUC-JP" | "EUCJP" | "CP51932" => return Some(Self::EncodingRs(encoding_rs::EUC_JP)),
            "ISO-2022-JP" | "CSISO2022JP" => {
                return Some(Self::EncodingRs(encoding_rs::ISO_2022_JP));
            }
            "CP866" | "IBM866" | "866" => return Some(Self::EncodingRs(encoding_rs::IBM866)),
            "CP874" | "WINDOWS-874" | "TIS-620" | "ISO-8859-11" | "ISO8859-11" => {
                return Some(Self::EncodingRs(encoding_rs::WINDOWS_874));
            }
            "CP1250" => return Some(Self::EncodingRs(encoding_rs::WINDOWS_1250)),
            "CP1251" => return Some(Self::EncodingRs(encoding_rs::WINDOWS_1251)),
            "CP1252" => return Some(Self::EncodingRs(encoding_rs::WINDOWS_1252)),
            "CP1253" => return Some(Self::EncodingRs(encoding_rs::WINDOWS_1253)),
            "CP1254" => return Some(Self::EncodingRs(encoding_rs::WINDOWS_1254)),
            "CP1255" => return Some(Self::EncodingRs(encoding_rs::WINDOWS_1255)),
            "CP1256" => return Some(Self::EncodingRs(encoding_rs::WINDOWS_1256)),
            "CP1257" => return Some(Self::EncodingRs(encoding_rs::WINDOWS_1257)),
            "CP1258" => return Some(Self::EncodingRs(encoding_rs::WINDOWS_1258)),
            "ISO8859-2" | "LATIN2" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_2)),
            "ISO8859-3" | "LATIN3" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_3)),
            "ISO8859-4" | "LATIN4" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_4)),
            "ISO8859-5" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_5)),
            "ISO8859-6" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_6)),
            "ISO8859-7" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_7)),
            "ISO8859-8" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_8)),
            "ISO8859-9" | "LATIN5" => return Some(Self::EncodingRs(encoding_rs::WINDOWS_1254)),
            "ISO8859-10" | "LATIN6" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_10)),
            "ISO8859-13" | "LATIN7" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_13)),
            "ISO8859-14" | "LATIN8" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_14)),
            "ISO8859-15" | "LATIN9" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_15)),
            "ISO8859-16" | "LATIN10" => return Some(Self::EncodingRs(encoding_rs::ISO_8859_16)),
            "KOI8-R" | "KOI8R" => return Some(Self::EncodingRs(encoding_rs::KOI8_R)),
            "KOI8-U" | "KOI8U" => return Some(Self::EncodingRs(encoding_rs::KOI8_U)),
            "MACINTOSH" | "MACROMAN" | "X-MAC-ROMAN" | "MAC" => {
                return Some(Self::EncodingRs(encoding_rs::MACINTOSH));
            }
            "X-MAC-CYRILLIC" | "MACCYRILLIC" => {
                return Some(Self::EncodingRs(encoding_rs::X_MAC_CYRILLIC));
            }
            _ => {}
        }

        let enc = Encoding::for_label(trimmed.as_bytes())?;
        if enc == encoding_rs::UTF_8 {
            Some(Self::Utf8)
        } else if enc == encoding_rs::UTF_16BE {
            Some(Self::Utf16Be)
        } else if enc == encoding_rs::UTF_16LE {
            Some(Self::Utf16Le)
        } else if enc == encoding_rs::REPLACEMENT {
            None
        } else {
            Some(Self::EncodingRs(enc))
        }
    }

    /// Return the canonical display name for this charset.
    pub fn name(self) -> &'static str {
        match self {
            Self::Utf8 => "UTF-8",
            Self::Utf8Mac => "UTF-8-MAC",
            Self::Utf16Be => "UTF-16BE",
            Self::Utf16Le => "UTF-16LE",
            Self::Ascii => "US-ASCII",
            Self::Iso8859_1 => "ISO-8859-1",
            Self::Cp437 => "CP437",
            Self::Cp850 => "CP850",
            Self::Cp852 => "CP852",
            Self::Binary => "BINARY",
            Self::EncodingRs(enc) => enc.name(),
        }
    }

    /// Returns `true` if this charset is UTF-8 or UTF-8-MAC.
    #[inline]
    pub const fn is_utf8(self) -> bool {
        matches!(self, Self::Utf8 | Self::Utf8Mac)
    }

    /// Returns `true` if this charset is UTF-16BE or UTF-16LE.
    #[inline]
    pub const fn is_utf16(self) -> bool {
        matches!(self, Self::Utf16Be | Self::Utf16Le)
    }

    /// Returns `true` if this charset can encode all Unicode scalar values.
    #[inline]
    pub const fn is_unicode(self) -> bool {
        matches!(
            self,
            Self::Utf8 | Self::Utf8Mac | Self::Utf16Be | Self::Utf16Le
        )
    }
}

/// Unicode normalization mode applied during conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Normalization {
    /// Do not normalize.
    #[default]
    None,
    /// Normalize to Unicode Normalization Form C (NFC).
    Nfc,
    /// Normalize to macOS/HFS+ Unicode Normalization Form D (NFD).
    Nfd,
}

/// Conversion direction matching `SCONV_FROM_CHARSET` / `SCONV_TO_CHARSET`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConversionDirection {
    /// Archive charset -> current locale charset.
    FromCharset,
    /// Current locale charset -> archive charset.
    ToCharset,
    /// Explicit direct conversion between two named charsets (no platform auto-normalization).
    Direct,
}

/// Options that can be applied to a [`StringConv`] (`archive_string_conversion_set_opt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SconvOpt {
    /// Emulate libarchive 2.x UTF-8 compatibility mode.
    Utf8Libarchive2x,
    /// Normalize converted strings to NFC.
    NormalizationC,
    /// Normalize converted strings to macOS/HFS+ NFD.
    NormalizationD,
    /// Disable Unicode normalization.
    NormalizationNone,
}

/// Output of a character-set conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversionResult {
    /// Resulting bytes (always populated; invalid or unmappable sequences are replaced
    /// with `U+FFFD` for Unicode targets or `?` for non-Unicode targets).
    pub bytes: Vec<u8>,
    /// `true` if any invalid byte sequence, unmappable character, or combining overflow
    /// occurred (matching a `-1` return from `archive_strncat_l`).
    pub had_errors: bool,
}

/// Character-set converter matching `struct archive_string_conv` in `archive_string.c`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringConv {
    from_charset_name: String,
    to_charset_name: String,
    from: Option<Charset>,
    to: Option<Charset>,
    same: bool,
    direction: ConversionDirection,
    best_effort: bool,
    normalization: Normalization,
    utf8_libarchive2x: bool,
}

impl StringConv {
    /// Construct a converter from `from_charset` to `to_charset` with explicit direction
    /// and best-effort flag.
    pub fn new(
        from_charset: &str,
        to_charset: &str,
        direction: ConversionDirection,
        best_effort: bool,
    ) -> ArchiveResult<Self> {
        let fc = canonical_charset_name(from_charset).into_owned();
        let tc = canonical_charset_name(to_charset).into_owned();
        let from = Charset::from_name(&fc);
        let to = Charset::from_name(&tc);

        let same = match (from, to) {
            (Some(a), Some(b)) => a == b,
            _ => fc.eq_ignore_ascii_case(&tc),
        };

        if !same && !best_effort && (from.is_none() || to.is_none()) {
            let bad = match direction {
                ConversionDirection::ToCharset => &tc,
                ConversionDirection::FromCharset => &fc,
                ConversionDirection::Direct => {
                    if from.is_none() {
                        &fc
                    } else {
                        &tc
                    }
                }
            };
            return Err(ArchiveError::misc(
                ArchiveStatus::Failed,
                format!("Cannot handle character set ``{bad}''"),
            ));
        }

        // Compute default normalization matching `create_sconv_object` in `archive_string.c`.
        let mut normalization = Normalization::None;
        let from_is_utf = from.is_some_and(Charset::is_unicode);
        let to_is_utf = to.is_some_and(Charset::is_unicode);
        let to_is_utf8 = to.is_some_and(Charset::is_utf8);

        match direction {
            ConversionDirection::FromCharset => {
                if from_is_utf {
                    #[cfg(target_os = "macos")]
                    {
                        normalization = if to_is_utf8 {
                            Normalization::Nfd
                        } else {
                            Normalization::Nfc
                        };
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        let _ = to_is_utf8;
                        normalization = Normalization::Nfc;
                    }
                } else {
                    #[cfg(target_os = "macos")]
                    if to_is_utf8 {
                        normalization = Normalization::Nfd;
                    }
                }
            }
            ConversionDirection::ToCharset => {
                #[cfg(target_os = "macos")]
                if from_is_utf && !to_is_utf {
                    normalization = Normalization::Nfc;
                }
                let _ = (from_is_utf, to_is_utf);
            }
            ConversionDirection::Direct => {
                if to == Some(Charset::Utf8Mac) {
                    normalization = Normalization::Nfd;
                } else if from == Some(Charset::Utf8Mac) && to != Some(Charset::Utf8Mac) {
                    normalization = Normalization::Nfc;
                }
            }
        }

        // Explicit UTF-8-MAC always enforces NFD on output or NFC on input if not already set.
        if to == Some(Charset::Utf8Mac) {
            normalization = Normalization::Nfd;
        } else if from == Some(Charset::Utf8Mac) && normalization == Normalization::None {
            normalization = Normalization::Nfc;
        }

        Ok(Self {
            from_charset_name: fc,
            to_charset_name: tc,
            from,
            to,
            same,
            direction,
            best_effort,
            normalization,
            utf8_libarchive2x: false,
        })
    }

    /// Create a converter from the current locale charset to `charset`
    /// (`archive_string_conversion_to_charset`).
    pub fn to_charset(charset: &str, best_effort: bool) -> ArchiveResult<Self> {
        let cur = default_locale_charset();
        Self::new(&cur, charset, ConversionDirection::ToCharset, best_effort)
    }

    /// Create a converter from `charset` to the current locale charset
    /// (`archive_string_conversion_from_charset`).
    pub fn from_charset(charset: &str, best_effort: bool) -> ArchiveResult<Self> {
        let cur = default_locale_charset();
        Self::new(charset, &cur, ConversionDirection::FromCharset, best_effort)
    }

    /// Create a converter from an explicit local charset to `target_charset`.
    pub fn to_charset_from(
        local_charset: &str,
        target_charset: &str,
        best_effort: bool,
    ) -> ArchiveResult<Self> {
        Self::new(
            local_charset,
            target_charset,
            ConversionDirection::ToCharset,
            best_effort,
        )
    }

    /// Create a converter from `source_charset` to an explicit local charset.
    pub fn from_charset_to(
        source_charset: &str,
        local_charset: &str,
        best_effort: bool,
    ) -> ArchiveResult<Self> {
        Self::new(
            source_charset,
            local_charset,
            ConversionDirection::FromCharset,
            best_effort,
        )
    }

    /// Create a direct deterministic converter between `from_charset` and `to_charset`
    /// with no platform-dependent automatic normalization.
    pub fn between(from_charset: &str, to_charset: &str, best_effort: bool) -> ArchiveResult<Self> {
        Self::new(
            from_charset,
            to_charset,
            ConversionDirection::Direct,
            best_effort,
        )
    }

    /// Create a direct converter with explicit [`Normalization`].
    pub fn with_normalization(
        from_charset: &str,
        to_charset: &str,
        normalization: Normalization,
        best_effort: bool,
    ) -> ArchiveResult<Self> {
        let mut sc = Self::between(from_charset, to_charset, best_effort)?;
        sc.normalization = normalization;
        Ok(sc)
    }

    /// Return the target or source charset name (`archive_string_conversion_charset_name`).
    #[inline]
    pub fn charset_name(&self) -> &str {
        match self.direction {
            ConversionDirection::ToCharset => &self.to_charset_name,
            ConversionDirection::FromCharset | ConversionDirection::Direct => {
                &self.from_charset_name
            }
        }
    }

    /// Return the source charset name.
    #[inline]
    pub fn from_charset_name(&self) -> &str {
        &self.from_charset_name
    }

    /// Return the destination charset name.
    #[inline]
    pub fn to_charset_name(&self) -> &str {
        &self.to_charset_name
    }

    /// Return the resolved source [`Charset`], if recognized.
    #[inline]
    pub const fn from_charset_kind(&self) -> Option<Charset> {
        self.from
    }

    /// Return the resolved destination [`Charset`], if recognized.
    #[inline]
    pub const fn to_charset_kind(&self) -> Option<Charset> {
        self.to
    }

    /// Return the active [`Normalization`] mode.
    #[inline]
    pub const fn normalization(&self) -> Normalization {
        self.normalization
    }

    /// Returns `true` if the source charset is UTF-16BE or UTF-16LE.
    #[inline]
    pub const fn is_from_utf16(&self) -> bool {
        matches!(self.from, Some(Charset::Utf16Be | Charset::Utf16Le))
    }

    /// Returns `true` if the destination charset is UTF-16BE or UTF-16LE.
    #[inline]
    pub const fn is_to_utf16(&self) -> bool {
        matches!(self.to, Some(Charset::Utf16Be | Charset::Utf16Le))
    }

    /// Configure an option (`archive_string_conversion_set_opt`).
    pub fn set_opt(&mut self, opt: SconvOpt) {
        match opt {
            SconvOpt::Utf8Libarchive2x => {
                self.utf8_libarchive2x = true;
            }
            SconvOpt::NormalizationC => {
                self.normalization = Normalization::Nfc;
            }
            SconvOpt::NormalizationD => {
                self.normalization = Normalization::Nfd;
            }
            SconvOpt::NormalizationNone => {
                self.normalization = Normalization::None;
            }
        }
    }

    /// Configure an option using the raw `SCONV_SET_OPT_*` flag constant.
    pub fn set_opt_flag(&mut self, flag: u32) {
        if flag & SCONV_SET_OPT_UTF8_LIBARCHIVE2X != 0 {
            self.set_opt(SconvOpt::Utf8Libarchive2x);
        }
        if flag & SCONV_SET_OPT_NORMALIZATION_C != 0 {
            self.set_opt(SconvOpt::NormalizationC);
        }
        if flag & SCONV_SET_OPT_NORMALIZATION_D != 0 {
            self.set_opt(SconvOpt::NormalizationD);
        }
    }

    /// Convert all bytes in `input` without stopping at NUL bytes.
    pub fn convert(&self, input: &[u8]) -> ArchiveResult<ConversionResult> {
        if input.is_empty() {
            return Ok(ConversionResult {
                bytes: Vec::new(),
                had_errors: false,
            });
        }

        // Binary passthrough on either side preserves exact bytes.
        if self.from == Some(Charset::Binary) || self.to == Some(Charset::Binary) {
            return Ok(ConversionResult {
                bytes: input.to_vec(),
                had_errors: false,
            });
        }

        // libarchive 2.x compatibility decoding.
        if self.utf8_libarchive2x {
            return self.convert_libarchive2x(input);
        }

        // Unrecognized charset -> best-effort ASCII fallback or same-charset copy.
        let (from, to) = match (self.from, self.to) {
            (Some(f), Some(t)) => (f, t),
            _ => {
                if self.same {
                    return Ok(ConversionResult {
                        bytes: input.to_vec(),
                        had_errors: false,
                    });
                }
                if self.best_effort {
                    return Ok(self.convert_best_effort(input));
                }
                return Err(ArchiveError::misc(
                    ArchiveStatus::Failed,
                    format!(
                        "Cannot convert between ``{}'' and ``{}''",
                        self.from_charset_name, self.to_charset_name
                    ),
                ));
            }
        };

        // Same charset with no normalization.
        if from == to && self.normalization == Normalization::None {
            match from {
                Charset::Iso8859_1 | Charset::Cp437 | Charset::Cp850 | Charset::Cp852 => {
                    return Ok(ConversionResult {
                        bytes: input.to_vec(),
                        had_errors: false,
                    });
                }
                Charset::Ascii => {
                    let had_errors = input.iter().any(|&b| b > 0x7F);
                    return Ok(ConversionResult {
                        bytes: input.to_vec(),
                        had_errors,
                    });
                }
                Charset::EncodingRs(enc) => {
                    let (_, had_errors) = decode_encoding_rs(enc, input);
                    return Ok(ConversionResult {
                        bytes: input.to_vec(),
                        had_errors,
                    });
                }
                Charset::Utf8 | Charset::Utf8Mac | Charset::Utf16Be | Charset::Utf16Le => {
                    // Fall through to canonicalize CESU-8 / validate surrogates / replace invalid sequences.
                }
                Charset::Binary => unreachable!(),
            }
        }

        // Stage 1: Decode source bytes -> Unicode scalar values.
        let (mut cps, mut had_errors) = decode_to_codepoints(from, input);

        // Stage 2: Apply Unicode normalization if requested.
        match self.normalization {
            Normalization::None => {}
            Normalization::Nfc => {
                let (norm, overflow) = normalize_nfc_codepoints(&cps);
                cps = norm;
                if overflow {
                    had_errors = true;
                }
            }
            Normalization::Nfd => {
                cps = normalize_nfd_codepoints(&cps);
            }
        }

        // Stage 3: Encode Unicode scalar values -> target charset bytes.
        let (bytes, enc_err) = encode_from_codepoints(to, &cps);
        if enc_err {
            had_errors = true;
        }

        Ok(ConversionResult { bytes, had_errors })
    }

    /// Convert `input` up to the first NUL terminator (`mbs_nbytes` or `utf16_nbytes`),
    /// matching `archive_strncat_l` semantics.
    pub fn convert_cstr(&self, input: &[u8]) -> ArchiveResult<ConversionResult> {
        let len = if self.is_from_utf16() {
            utf16_nbytes(input)
        } else {
            mbs_nbytes(input)
        };
        self.convert(&input[..len])
    }

    /// Convert `input` strictly, returning an `ArchiveStatus::Warn` (`EILSEQ`) error
    /// if any invalid or unmappable characters were encountered.
    pub fn convert_strict(&self, input: &[u8]) -> ArchiveResult<Vec<u8>> {
        let res = self.convert(input)?;
        if res.had_errors {
            return Err(ArchiveError::warn(
                Errno::ILSEQ.raw_os_error(),
                format!(
                    "Can't translate string from {} to {}",
                    self.from_charset_name, self.to_charset_name
                ),
            ));
        }
        Ok(res.bytes)
    }

    /// Append converted NUL-bounded `input` onto `dest` (mirrors `archive_strncat_l`).
    ///
    /// Returns `Ok(true)` if conversion succeeded cleanly, or `Ok(false)` if replacement
    /// characters were emitted.
    pub fn append_to(&self, dest: &mut ArchiveString, input: &[u8]) -> ArchiveResult<bool> {
        let res = self.convert_cstr(input)?;
        dest.try_append_bytes(&res.bytes)?;
        Ok(!res.had_errors)
    }

    /// Replace `dest` with converted NUL-bounded `input` (mirrors `archive_strncpy_l`).
    ///
    /// Returns `Ok(true)` if conversion succeeded cleanly, or `Ok(false)` if replacement
    /// characters were emitted.
    pub fn copy_to(&self, dest: &mut ArchiveString, input: &[u8]) -> ArchiveResult<bool> {
        dest.clear();
        self.append_to(dest, input)
    }

    /// Convert a NUL-bounded slice of Unicode scalar values (`&[char]`) directly into
    /// this converter's destination charset, honoring `self.normalization` and
    /// `self.best_effort`.
    fn convert_from_unicode(&self, chars: &[char]) -> ArchiveResult<ConversionResult> {
        let len = chars.iter().position(|&c| c == '\0').unwrap_or(chars.len());
        let slice = &chars[..len];
        if slice.is_empty() {
            return Ok(ConversionResult {
                bytes: Vec::new(),
                had_errors: false,
            });
        }

        if self.to == Some(Charset::Binary) {
            let mut bytes = Vec::with_capacity(slice.len());
            let mut tmp = [0u8; 4];
            for &c in slice {
                bytes.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
            }
            return Ok(ConversionResult {
                bytes,
                had_errors: false,
            });
        }

        let Some(to) = self.to else {
            if self.same {
                let mut bytes = Vec::with_capacity(slice.len());
                let mut tmp = [0u8; 4];
                for &c in slice {
                    bytes.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
                }
                return Ok(ConversionResult {
                    bytes,
                    had_errors: false,
                });
            }
            if self.best_effort {
                let mut bytes = Vec::with_capacity(slice.len());
                let mut had_errors = false;
                for &c in slice {
                    let cp = u32::from(c);
                    if cp <= 0x7F {
                        bytes.push(cp as u8);
                    } else {
                        bytes.push(b'?');
                        had_errors = true;
                    }
                }
                return Ok(ConversionResult { bytes, had_errors });
            }
            return Err(ArchiveError::misc(
                ArchiveStatus::Failed,
                format!(
                    "Cannot convert between ``{}'' and ``{}''",
                    self.from_charset_name, self.to_charset_name
                ),
            ));
        };

        let mut cps: Vec<u32> = slice.iter().map(|&c| u32::from(c)).collect();
        let mut had_errors = false;
        match self.normalization {
            Normalization::None => {}
            Normalization::Nfc => {
                let (norm, overflow) = normalize_nfc_codepoints(&cps);
                cps = norm;
                if overflow {
                    had_errors = true;
                }
            }
            Normalization::Nfd => {
                cps = normalize_nfd_codepoints(&cps);
            }
        }
        let (bytes, enc_err) = encode_from_codepoints(to, &cps);
        Ok(ConversionResult {
            bytes,
            had_errors: had_errors || enc_err,
        })
    }

    fn convert_libarchive2x(&self, input: &[u8]) -> ArchiveResult<ConversionResult> {
        let mut cps = Vec::with_capacity(input.len());
        let mut had_errors = false;
        let mut pos = 0usize;
        while pos < input.len() {
            let (wc, cnt, ok) = utf8_to_unicode_raw(&input[pos..]);
            if cnt == 0 {
                break;
            }
            pos += cnt;
            if ok {
                cps.push(wc);
            } else {
                cps.push(u32::from(b'?'));
                had_errors = true;
            }
        }
        let target = self.to.unwrap_or(Charset::Utf8);
        let (bytes, enc_err) = encode_from_codepoints(target, &cps);
        Ok(ConversionResult {
            bytes,
            had_errors: had_errors || enc_err,
        })
    }

    fn convert_best_effort(&self, input: &[u8]) -> ConversionResult {
        let mut out = Vec::with_capacity(input.len());
        let mut had_errors = false;

        match (self.from, self.to) {
            (Some(Charset::Utf16Be), _) => {
                let mut pos = 0usize;
                while pos < input.len() {
                    let (uc, cnt, ok) = utf16be_to_unicode(&input[pos..]);
                    if cnt == 0 {
                        break;
                    }
                    pos += cnt;
                    if !ok || uc > 0x7F {
                        out.push(b'?');
                        had_errors = true;
                    } else {
                        out.push(uc as u8);
                    }
                }
            }
            (Some(Charset::Utf16Le), _) => {
                let mut pos = 0usize;
                while pos < input.len() {
                    let (uc, cnt, ok) = utf16le_to_unicode(&input[pos..]);
                    if cnt == 0 {
                        break;
                    }
                    pos += cnt;
                    if !ok || uc > 0x7F {
                        out.push(b'?');
                        had_errors = true;
                    } else {
                        out.push(uc as u8);
                    }
                }
            }
            (_, Some(Charset::Utf16Be)) => {
                for &b in input {
                    let u = if b <= 0x7F {
                        u16::from(b)
                    } else {
                        had_errors = true;
                        UNICODE_REPLACEMENT_CHAR as u16
                    };
                    out.extend_from_slice(&u.to_be_bytes());
                }
            }
            (_, Some(Charset::Utf16Le)) => {
                for &b in input {
                    let u = if b <= 0x7F {
                        u16::from(b)
                    } else {
                        had_errors = true;
                        UNICODE_REPLACEMENT_CHAR as u16
                    };
                    out.extend_from_slice(&u.to_le_bytes());
                }
            }
            (_, Some(Charset::Utf8 | Charset::Utf8Mac)) => {
                for &b in input {
                    if b <= 0x7F {
                        out.push(b);
                    } else {
                        out.extend_from_slice(&UTF8_REPLACEMENT_BYTES);
                        had_errors = true;
                    }
                }
            }
            _ => {
                for &b in input {
                    if b <= 0x7F {
                        out.push(b);
                    } else {
                        out.push(b'?');
                        had_errors = true;
                    }
                }
            }
        }

        ConversionResult {
            bytes: out,
            had_errors,
        }
    }
}

fn decode_encoding_rs(enc: &'static Encoding, input: &[u8]) -> (Vec<u32>, bool) {
    let mut decoder = enc.new_decoder_without_bom_handling();
    let mut cps = Vec::with_capacity(input.len());
    let mut buf = [0u8; 256];
    let mut src = input;
    let mut had_errors = false;

    loop {
        let (result, read, written) =
            decoder.decode_to_utf8_without_replacement(src, &mut buf, true);
        if written > 0 {
            if let Ok(s) = std::str::from_utf8(&buf[..written]) {
                cps.extend(s.chars().map(u32::from));
            }
        }
        src = &src[read..];
        match result {
            DecoderResult::InputEmpty => break,
            DecoderResult::OutputFull => continue,
            DecoderResult::Malformed(_, _) => {
                cps.push(UNICODE_REPLACEMENT_CHAR);
                had_errors = true;
            }
        }
    }
    (cps, had_errors)
}

fn decode_to_codepoints(charset: Charset, input: &[u8]) -> (Vec<u32>, bool) {
    match charset {
        Charset::Utf8 | Charset::Utf8Mac => {
            let mut cps = Vec::with_capacity(input.len());
            let mut had_errors = false;
            let mut pos = 0usize;
            while pos < input.len() {
                let (uc, cnt, ok) = cesu8_to_unicode(&input[pos..]);
                if cnt == 0 {
                    break;
                }
                pos += cnt;
                if !ok {
                    had_errors = true;
                }
                cps.push(uc);
            }
            (cps, had_errors)
        }
        Charset::Utf16Be => {
            let mut cps = Vec::with_capacity(input.len() / 2);
            let mut had_errors = false;
            let mut pos = 0usize;
            while pos < input.len() {
                let (uc, cnt, ok) = utf16be_to_unicode(&input[pos..]);
                if cnt == 0 {
                    break;
                }
                pos += cnt;
                if !ok {
                    had_errors = true;
                }
                cps.push(uc);
            }
            (cps, had_errors)
        }
        Charset::Utf16Le => {
            let mut cps = Vec::with_capacity(input.len() / 2);
            let mut had_errors = false;
            let mut pos = 0usize;
            while pos < input.len() {
                let (uc, cnt, ok) = utf16le_to_unicode(&input[pos..]);
                if cnt == 0 {
                    break;
                }
                pos += cnt;
                if !ok {
                    had_errors = true;
                }
                cps.push(uc);
            }
            (cps, had_errors)
        }
        Charset::Ascii => {
            let mut cps = Vec::with_capacity(input.len());
            let mut had_errors = false;
            for &b in input {
                if b <= 0x7F {
                    cps.push(u32::from(b));
                } else {
                    cps.push(UNICODE_REPLACEMENT_CHAR);
                    had_errors = true;
                }
            }
            (cps, had_errors)
        }
        Charset::Iso8859_1 | Charset::Binary => {
            let cps = input.iter().map(|&b| u32::from(b)).collect();
            (cps, false)
        }
        Charset::Cp437 => {
            let cps = input
                .iter()
                .map(|&b| high_table_decode(&CP437_HIGH, b))
                .collect();
            (cps, false)
        }
        Charset::Cp850 => {
            let cps = input
                .iter()
                .map(|&b| high_table_decode(&CP850_HIGH, b))
                .collect();
            (cps, false)
        }
        Charset::Cp852 => {
            let cps = input
                .iter()
                .map(|&b| high_table_decode(&CP852_HIGH, b))
                .collect();
            (cps, false)
        }
        Charset::EncodingRs(enc) => decode_encoding_rs(enc, input),
    }
}

fn encode_from_codepoints(charset: Charset, cps: &[u32]) -> (Vec<u8>, bool) {
    match charset {
        Charset::Utf8 | Charset::Utf8Mac => {
            let mut out = Vec::with_capacity(cps.len());
            let mut had_errors = false;
            for &cp in cps {
                if char::from_u32(cp).is_none() {
                    had_errors = true;
                }
                encode_unicode_utf8(cp, &mut out);
            }
            (out, had_errors)
        }
        Charset::Utf16Be => {
            let mut out = Vec::with_capacity(cps.len().saturating_mul(2));
            let mut had_errors = false;
            for &cp in cps {
                if char::from_u32(cp).is_none() {
                    had_errors = true;
                }
                encode_unicode_utf16be(cp, &mut out);
            }
            (out, had_errors)
        }
        Charset::Utf16Le => {
            let mut out = Vec::with_capacity(cps.len().saturating_mul(2));
            let mut had_errors = false;
            for &cp in cps {
                if char::from_u32(cp).is_none() {
                    had_errors = true;
                }
                encode_unicode_utf16le(cp, &mut out);
            }
            (out, had_errors)
        }
        Charset::Ascii => {
            let mut out = Vec::with_capacity(cps.len());
            let mut had_errors = false;
            for &cp in cps {
                if cp <= 0x7F {
                    out.push(cp as u8);
                } else {
                    out.push(b'?');
                    had_errors = true;
                }
            }
            (out, had_errors)
        }
        Charset::Iso8859_1 | Charset::Binary => {
            let mut out = Vec::with_capacity(cps.len());
            let mut had_errors = false;
            for &cp in cps {
                if cp <= 0xFF {
                    out.push(cp as u8);
                } else {
                    out.push(b'?');
                    had_errors = true;
                }
            }
            (out, had_errors)
        }
        Charset::Cp437 => encode_with_high_table(&CP437_HIGH, cps),
        Charset::Cp850 => encode_with_high_table(&CP850_HIGH, cps),
        Charset::Cp852 => encode_with_high_table(&CP852_HIGH, cps),
        Charset::EncodingRs(enc) => {
            let mut utf8 = String::with_capacity(cps.len());
            let mut had_errors = false;
            for &cp in cps {
                match char::from_u32(cp) {
                    Some(c) => utf8.push(c),
                    None => {
                        utf8.push('\u{FFFD}');
                        had_errors = true;
                    }
                }
            }
            let mut encoder = enc.new_encoder();
            let mut out = Vec::with_capacity(utf8.len());
            let mut buf = [0u8; 256];
            let mut src = utf8.as_str();

            loop {
                let (result, read, written) =
                    encoder.encode_from_utf8_without_replacement(src, &mut buf, true);
                out.extend_from_slice(&buf[..written]);
                src = &src[read..];
                match result {
                    EncoderResult::InputEmpty => break,
                    EncoderResult::OutputFull => continue,
                    EncoderResult::Unmappable(_) => {
                        // In ISO-2022-JP stateful mode, flush shift-out back to ASCII before '?'.
                        if enc == encoding_rs::ISO_2022_JP {
                            let (_, _, w) =
                                encoder.encode_from_utf8_without_replacement("?", &mut buf, false);
                            out.extend_from_slice(&buf[..w]);
                        } else {
                            out.push(b'?');
                        }
                        had_errors = true;
                    }
                }
            }
            (out, had_errors)
        }
    }
}

fn encode_with_high_table(table: &[u16; 128], cps: &[u32]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(cps.len());
    let mut had_errors = false;
    for &cp in cps {
        if let Some(b) = high_table_encode(table, cp) {
            out.push(b);
        } else {
            out.push(b'?');
            had_errors = true;
        }
    }
    (out, had_errors)
}

/// Per-archive cache of [`StringConv`] objects (mirrors `a->sconv` + `a->current_code`).
#[derive(Debug, Clone)]
pub struct StringConvCache {
    current_charset: String,
    entries: Vec<StringConv>,
}

impl Default for StringConvCache {
    fn default() -> Self {
        Self::new()
    }
}

impl StringConvCache {
    /// Create a cache initialized with the current locale charset.
    pub fn new() -> Self {
        Self {
            current_charset: default_locale_charset(),
            entries: Vec::new(),
        }
    }

    /// Create a cache initialized with an explicit local charset (e.g., `"UTF-8"`).
    pub fn with_locale_charset(charset: impl Into<String>) -> Self {
        let canonical = canonical_charset_name(&charset.into()).into_owned();
        Self {
            current_charset: canonical,
            entries: Vec::new(),
        }
    }

    /// Return the local charset associated with this cache.
    #[inline]
    pub fn current_charset(&self) -> &str {
        &self.current_charset
    }

    /// Obtain or create a converter from the current locale charset to `charset`.
    #[allow(clippy::wrong_self_convention)]
    pub fn to_charset(
        &mut self,
        charset: &str,
        best_effort: bool,
    ) -> ArchiveResult<&mut StringConv> {
        let fc = self.current_charset.clone();
        let tc = canonical_charset_name(charset).into_owned();
        self.get_or_create(&fc, &tc, ConversionDirection::ToCharset, best_effort)
    }

    /// Obtain or create a converter from `charset` to the current locale charset.
    #[allow(clippy::wrong_self_convention)]
    pub fn from_charset(
        &mut self,
        charset: &str,
        best_effort: bool,
    ) -> ArchiveResult<&mut StringConv> {
        let fc = canonical_charset_name(charset).into_owned();
        let tc = self.current_charset.clone();
        self.get_or_create(&fc, &tc, ConversionDirection::FromCharset, best_effort)
    }

    fn get_or_create(
        &mut self,
        fc: &str,
        tc: &str,
        direction: ConversionDirection,
        best_effort: bool,
    ) -> ArchiveResult<&mut StringConv> {
        if let Some(pos) = self.entries.iter().position(|sc| {
            sc.from_charset_name == fc
                && sc.to_charset_name == tc
                && sc.direction == direction
                && sc.best_effort == best_effort
        }) {
            return Ok(&mut self.entries[pos]);
        }
        let sc = StringConv::new(fc, tc, direction, best_effort)?;
        self.entries.push(sc);
        let last = self.entries.len() - 1;
        Ok(&mut self.entries[last])
    }

    /// Release all cached converters (`archive_string_conversion_free`).
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Resizable, reusable byte-preserving string buffer matching `struct archive_string`.
///
/// Unlike Rust's `String`, an `ArchiveString` may hold arbitrary raw bytes (including
/// non-UTF-8 UNIX pathnames, legacy codepage strings, or UTF-16 byte sequences).
#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArchiveString {
    buf: Vec<u8>,
}

impl ArchiveString {
    /// Create an empty `ArchiveString`.
    #[inline]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Create an empty `ArchiveString` with preallocated capacity.
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Create an `ArchiveString` by copying raw bytes.
    #[inline]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            buf: bytes.to_vec(),
        }
    }

    /// Create an `ArchiveString` from an existing byte vector.
    #[inline]
    pub const fn from_vec(buf: Vec<u8>) -> Self {
        Self { buf }
    }

    /// Return the length in bytes (`archive_strlen`).
    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Return `true` if the buffer contains zero bytes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Return the allocated capacity in bytes.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// Set the string length to zero while retaining capacity (`archive_string_empty`).
    #[inline]
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Ensure the underlying buffer has capacity for at least `total_capacity` bytes
    /// without panicking on allocation overflow (`archive_string_ensure`).
    pub fn ensure(&mut self, total_capacity: usize) -> ArchiveResult<()> {
        if total_capacity <= self.buf.capacity() {
            return Ok(());
        }
        let additional = total_capacity.saturating_sub(self.buf.len());
        self.buf.try_reserve(additional).map_err(|_| {
            self.buf.clear();
            self.buf.shrink_to_fit();
            ArchiveError::fatal(Errno::NOMEM.raw_os_error(), "Out of memory")
        })
    }

    /// Return the underlying bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Return a mutable slice of the underlying bytes.
    #[inline]
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    /// Consume the buffer and return the inner `Vec<u8>`.
    #[inline]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Borrow as UTF-8 `&str` if valid UTF-8.
    #[inline]
    pub fn as_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.buf)
    }

    /// Convert to a UTF-8 string, substituting `U+FFFD` for invalid sequences.
    #[inline]
    pub fn to_string_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.buf)
    }

    /// Append a single byte (`archive_strappend_char`).
    #[inline]
    pub fn push_byte(&mut self, b: u8) {
        self.buf.push(b);
    }

    /// Append a UTF-8 encoded Unicode scalar value.
    #[inline]
    pub fn push_char(&mut self, c: char) {
        let mut tmp = [0u8; 4];
        self.buf
            .extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
    }

    /// Append raw bytes (`archive_array_append`).
    #[inline]
    pub fn append_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Fallibly append raw bytes, returning `ArchiveError` on allocation failure.
    pub fn try_append_bytes(&mut self, bytes: &[u8]) -> ArchiveResult<()> {
        let new_len = self
            .buf
            .len()
            .checked_add(bytes.len())
            .ok_or_else(|| ArchiveError::fatal(Errno::NOMEM.raw_os_error(), "Out of memory"))?;
        self.ensure(new_len)?;
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Append a UTF-8 string slice.
    #[inline]
    pub fn append_str(&mut self, s: &str) {
        self.buf.extend_from_slice(s.as_bytes());
    }

    /// Append up to `max_len` bytes, stopping at the first NUL byte (`archive_strncat`).
    pub fn append_cstr_bytes(&mut self, bytes: &[u8], max_len: usize) {
        let limit = bytes.len().min(max_len);
        let n = mbs_nbytes(&bytes[..limit]);
        self.buf.extend_from_slice(&bytes[..n]);
    }

    /// Append another `ArchiveString` (`archive_string_concat`).
    #[inline]
    pub fn concat(&mut self, other: &Self) {
        self.buf.extend_from_slice(&other.buf);
    }

    /// Copy from another `ArchiveString` (`archive_string_copy`).
    #[inline]
    pub fn copy_from(&mut self, other: &Self) {
        self.buf.clear();
        self.buf.extend_from_slice(&other.buf);
    }

    /// Replace contents with raw bytes.
    #[inline]
    pub fn copy_bytes(&mut self, bytes: &[u8]) {
        self.buf.clear();
        self.buf.extend_from_slice(bytes);
    }

    /// Replace contents with up to `max_len` NUL-terminated bytes (`archive_strncpy`).
    #[inline]
    pub fn copy_cstr_bytes(&mut self, bytes: &[u8], max_len: usize) {
        self.buf.clear();
        self.append_cstr_bytes(bytes, max_len);
    }

    /// Append converted NUL-bounded bytes using an optional [`StringConv`] (`archive_strncat_l`).
    ///
    /// Returns `Ok(true)` if clean, `Ok(false)` if lossy replacements occurred.
    pub fn append_l(&mut self, bytes: &[u8], sconv: Option<&StringConv>) -> ArchiveResult<bool> {
        match sconv {
            Some(sc) => sc.append_to(self, bytes),
            None => {
                let n = mbs_nbytes(bytes);
                self.try_append_bytes(&bytes[..n])?;
                Ok(true)
            }
        }
    }

    /// Replace contents with converted NUL-bounded bytes (`archive_strncpy_l`).
    pub fn copy_l(&mut self, bytes: &[u8], sconv: Option<&StringConv>) -> ArchiveResult<bool> {
        self.clear();
        self.append_l(bytes, sconv)
    }

    /// Append a slice of Unicode scalar values encoded as UTF-8 (`archive_string_append_from_wcs`).
    pub fn append_from_wcs(&mut self, chars: &[char]) -> ArchiveResult<()> {
        let mut tmp = [0u8; 4];
        for &c in chars {
            if c == '\0' {
                break;
            }
            let s = c.encode_utf8(&mut tmp);
            self.try_append_bytes(s.as_bytes())?;
        }
        Ok(())
    }

    /// Mutate in place to the POSIX `dirname(3)` of the path (`archive_string_dirname`).
    pub fn dirname(&mut self) -> &mut Self {
        // Strip trailing separators (keeping leading '/').
        while self.buf.len() > 1 && self.buf.last() == Some(&b'/') {
            self.buf.pop();
        }
        // Strip final path component.
        while !self.buf.is_empty() && self.buf.last() != Some(&b'/') {
            self.buf.pop();
        }
        // Empty path -> current directory ".".
        if self.buf.is_empty() {
            self.buf.push(b'.');
            return self;
        }
        // Strip trailing separator(s) (keeping root '/').
        while self.buf.len() > 1 && self.buf.last() == Some(&b'/') {
            self.buf.pop();
        }
        self
    }

    /// Append formatted text using libarchive's safe `printf`-style subset
    /// (`archive_string_sprintf`).
    pub fn append_printf(&mut self, fmt_str: &str, args: &[PrintfArg<'_>]) -> ArchiveResult<()> {
        archive_string_sprintf(self, fmt_str, args)
    }

    /// Append Rust `format_args!` output safely.
    pub fn append_fmt(&mut self, args: fmt::Arguments<'_>) -> ArchiveResult<()> {
        fmt::Write::write_fmt(self, args)
            .map_err(|_| ArchiveError::fatal(Errno::NOMEM.raw_os_error(), "Formatting failed"))
    }
}

impl fmt::Write for ArchiveString {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.buf.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

impl AsRef<[u8]> for ArchiveString {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Borrow<[u8]> for ArchiveString {
    #[inline]
    fn borrow(&self) -> &[u8] {
        &self.buf
    }
}

impl From<String> for ArchiveString {
    #[inline]
    fn from(s: String) -> Self {
        Self {
            buf: s.into_bytes(),
        }
    }
}

impl From<&str> for ArchiveString {
    #[inline]
    fn from(s: &str) -> Self {
        Self {
            buf: s.as_bytes().to_vec(),
        }
    }
}

impl From<Vec<u8>> for ArchiveString {
    #[inline]
    fn from(buf: Vec<u8>) -> Self {
        Self { buf }
    }
}

impl From<&[u8]> for ArchiveString {
    #[inline]
    fn from(bytes: &[u8]) -> Self {
        Self {
            buf: bytes.to_vec(),
        }
    }
}

/// Resizable wide-character string buffer matching `struct archive_wstring`.
#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArchiveWString {
    buf: Vec<char>,
}

impl ArchiveWString {
    /// Create an empty `ArchiveWString`.
    #[inline]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Create an empty `ArchiveWString` with preallocated capacity.
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Create an `ArchiveWString` from a slice of `char`s.
    #[inline]
    pub fn from_chars(chars: &[char]) -> Self {
        Self {
            buf: chars.to_vec(),
        }
    }

    /// Return the length in Unicode scalar values.
    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Return `true` if empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Clear contents while retaining allocated capacity (`archive_wstring_empty`).
    #[inline]
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Append a single Unicode scalar value (`archive_wstrappend_wchar`).
    #[inline]
    pub fn push(&mut self, c: char) {
        self.buf.push(c);
    }

    /// Append a slice of `char`s, stopping at `'\0'` or `max_len` (`archive_wstrncat`).
    pub fn append_chars(&mut self, chars: &[char], max_len: usize) {
        let limit = chars.len().min(max_len);
        for &c in &chars[..limit] {
            if c == '\0' {
                break;
            }
            self.buf.push(c);
        }
    }

    /// Append all scalar values from a UTF-8 `&str`.
    #[inline]
    pub fn append_str(&mut self, s: &str) {
        self.buf.extend(s.chars());
    }

    /// Append UTF-8 multibyte bytes (`archive_wstring_append_from_mbs`).
    ///
    /// Stops at NUL or the first invalid UTF-8 byte sequence, returning `Ok(true)` if
    /// all bytes up to NUL/end were valid UTF-8, or `Ok(false)` on invalid bytes.
    pub fn append_from_mbs(&mut self, bytes: &[u8]) -> ArchiveResult<bool> {
        let len = mbs_nbytes(bytes);
        let slice = &bytes[..len];
        let mut pos = 0usize;
        while pos < slice.len() {
            let (cp, cnt, ok) = utf8_to_unicode(&slice[pos..]);
            if cnt == 0 {
                break;
            }
            if !ok {
                return Ok(false);
            }
            if let Some(ch) = char::from_u32(cp) {
                self.buf.push(ch);
            } else {
                return Ok(false);
            }
            pos += cnt;
        }
        Ok(true)
    }

    /// Return the underlying `char` slice.
    #[inline]
    pub fn as_chars(&self) -> &[char] {
        &self.buf
    }

    /// Encode to a UTF-8 `String`.
    #[inline]
    pub fn to_utf8_string(&self) -> String {
        self.buf.iter().collect()
    }
}

impl From<&str> for ArchiveWString {
    #[inline]
    fn from(s: &str) -> Self {
        Self {
            buf: s.chars().collect(),
        }
    }
}

impl From<String> for ArchiveWString {
    #[inline]
    fn from(s: String) -> Self {
        Self::from(s.as_str())
    }
}

/// Multi-representation archive string matching `struct archive_mstring` in `archive_string.h`.
///
/// Preserves raw byte strings (including arbitrary non-UTF-8 UNIX paths) when set via
/// MBS APIs, while transparently converting between MBS, UTF-8, WCS, and archive charsets
/// on demand.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ArchiveMString {
    mbs: Option<ArchiveString>,
    utf8: Option<String>,
    wcs: Option<ArchiveWString>,
    mbs_in_locale: ArchiveString,
}

impl ArchiveMString {
    /// Create an unset `ArchiveMString`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            mbs: None,
            utf8: None,
            wcs: None,
            mbs_in_locale: ArchiveString::new(),
        }
    }

    /// Clear all representations (`archive_mstring_clean`).
    pub fn clean(&mut self) {
        self.mbs = None;
        self.utf8 = None;
        self.wcs = None;
        self.mbs_in_locale.clear();
    }

    /// Returns `true` if any representation (MBS, UTF-8, or WCS) is currently set.
    #[inline]
    pub const fn is_set(&self) -> bool {
        self.mbs.is_some() || self.utf8.is_some() || self.wcs.is_some()
    }

    /// Returns `true` if the raw/MBS representation is populated.
    #[inline]
    pub const fn has_mbs(&self) -> bool {
        self.mbs.is_some()
    }

    /// Returns `true` if the UTF-8 representation is populated.
    #[inline]
    pub const fn has_utf8(&self) -> bool {
        self.utf8.is_some()
    }

    /// Returns `true` if the WCS representation is populated.
    #[inline]
    pub const fn has_wcs(&self) -> bool {
        self.wcs.is_some()
    }

    /// Set raw byte-preserving MBS value directly (does not strip or alter non-UTF-8 bytes).
    pub fn set_bytes(&mut self, bytes: Vec<u8>) {
        self.mbs = Some(ArchiveString::from_vec(bytes));
        self.utf8 = None;
        self.wcs = None;
    }

    /// Copy a NUL-bounded MBS byte slice (`archive_mstring_copy_mbs`).
    pub fn copy_mbs(&mut self, bytes: Option<&[u8]>) {
        match bytes {
            None => self.clean(),
            Some(b) => self.copy_mbs_len(b, b.len()),
        }
    }

    /// Copy up to `len` NUL-bounded MBS bytes (`archive_mstring_copy_mbs_len`).
    pub fn copy_mbs_len(&mut self, bytes: &[u8], len: usize) {
        let mut s = ArchiveString::new();
        s.append_cstr_bytes(bytes, len);
        self.mbs = Some(s);
        self.utf8 = None;
        self.wcs = None;
    }

    /// Copy a UTF-8 string (`archive_mstring_copy_utf8`).
    pub fn copy_utf8(&mut self, utf8: Option<&str>) {
        match utf8 {
            None => self.clean(),
            Some(s) => {
                let n = mbs_nbytes(s.as_bytes());
                self.utf8 = Some(s[..n].to_owned());
                self.mbs = None;
                self.wcs = None;
            }
        }
    }

    /// Copy a wide character string (`archive_mstring_copy_wcs`).
    pub fn copy_wcs(&mut self, wcs: Option<&[char]>) {
        match wcs {
            None => self.clean(),
            Some(w) => self.copy_wcs_len(w, w.len()),
        }
    }

    /// Copy up to `len` wide characters stopping at `'\0'` (`archive_mstring_copy_wcs_len`).
    pub fn copy_wcs_len(&mut self, wcs: &[char], len: usize) {
        let mut w = ArchiveWString::new();
        w.append_chars(wcs, len);
        self.wcs = Some(w);
        self.mbs = None;
        self.utf8 = None;
    }

    /// Convert and copy `bytes` using an optional [`StringConv`] (`archive_mstring_copy_mbs_len_l`).
    ///
    /// Returns `Ok(true)` if clean, `Ok(false)` if lossy replacements occurred (leaving the
    /// string unset only on fatal error; note that unlike C which clears `aes_set` on any
    /// conversion error, this method clears `self` on conversion error when `strict` is true,
    /// or preserves the best-effort bytes when using `copy_mbs_len_l_lossy`).
    pub fn copy_mbs_len_l(
        &mut self,
        bytes: &[u8],
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        let mut out = ArchiveString::new();
        let ok = out.copy_l(bytes, sconv)?;
        self.utf8 = None;
        self.wcs = None;
        if ok {
            self.mbs = Some(out);
            Ok(true)
        } else {
            // Preserve the converted best-effort string in mbs_in_locale, clear mbs like C.
            self.mbs_in_locale = out;
            self.mbs = None;
            Ok(false)
        }
    }

    /// Convert and copy `bytes` using an optional [`StringConv`], keeping the converted
    /// (possibly lossy) string in `mbs` even if replacement characters were substituted.
    pub fn copy_mbs_len_l_lossy(
        &mut self,
        bytes: &[u8],
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        let mut out = ArchiveString::new();
        let ok = out.copy_l(bytes, sconv)?;
        self.mbs = Some(out);
        self.utf8 = None;
        self.wcs = None;
        Ok(ok)
    }

    /// Proactively store UTF-8 and update MBS and WCS (`archive_mstring_update_utf8`).
    ///
    /// Returns `Ok(true)` if all representations updated cleanly, or `Ok(false)` if
    /// conversion to the locale charset / WCS had lossy substitutions.
    pub fn update_utf8(
        &mut self,
        utf8: Option<&str>,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<bool> {
        let Some(s) = utf8 else {
            self.clean();
            return Ok(true);
        };
        let n = mbs_nbytes(s.as_bytes());
        let trimmed = &s[..n];
        self.utf8 = Some(trimmed.to_owned());
        self.mbs = None;
        self.wcs = None;

        let mut mbs_out = ArchiveString::new();
        let ok = match sconv {
            Some(sc) => sc.copy_to(&mut mbs_out, trimmed.as_bytes())?,
            None => {
                mbs_out.try_append_bytes(trimmed.as_bytes())?;
                true
            }
        };
        if !ok {
            return Ok(false);
        }
        let mut wcs_out = ArchiveWString::new();
        let wcs_ok = match sconv.and_then(|sc| {
            if sc.from_charset_kind() == Some(Charset::Binary) {
                None
            } else {
                sc.to_charset_kind().filter(|&t| t != Charset::Binary)
            }
        }) {
            Some(target) => {
                let (cps, had_errors) = decode_to_codepoints(target, mbs_out.as_bytes());
                if had_errors {
                    false
                } else {
                    let mut all_valid = true;
                    for cp in cps {
                        if let Some(ch) = char::from_u32(cp) {
                            wcs_out.push(ch);
                        } else {
                            all_valid = false;
                            break;
                        }
                    }
                    all_valid
                }
            }
            None => wcs_out.append_from_mbs(mbs_out.as_bytes())?,
        };
        self.mbs = Some(mbs_out);
        if !wcs_ok {
            return Ok(false);
        }
        self.wcs = Some(wcs_out);
        Ok(true)
    }

    /// Return raw bytes without mutating if MBS or UTF-8 is already populated.
    pub fn as_raw_bytes(&self) -> Option<&[u8]> {
        if let Some(mbs) = &self.mbs {
            Some(mbs.as_bytes())
        } else if let Some(u8s) = &self.utf8 {
            Some(u8s.as_bytes())
        } else {
            None
        }
    }

    /// Return a lossy UTF-8 view of whichever representation is set (without mutating).
    pub fn to_utf8_lossy(&self) -> Option<Cow<'_, str>> {
        if let Some(u8s) = &self.utf8 {
            Some(Cow::Borrowed(u8s.as_str()))
        } else if let Some(mbs) = &self.mbs {
            Some(mbs.to_string_lossy())
        } else {
            self.wcs.as_ref().map(|w| Cow::Owned(w.to_utf8_string()))
        }
    }

    /// Retrieve the MBS representation, converting lazily from WCS or UTF-8 if needed
    /// (`archive_mstring_get_mbs`).
    pub fn get_mbs(
        &mut self,
        from_utf8_sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<&[u8]>> {
        if self.mbs.is_some() {
            return Ok(self.mbs.as_ref().map(ArchiveString::as_bytes));
        }
        if let Some(wcs) = &self.wcs {
            let mut out = ArchiveString::new();
            let ok = match from_utf8_sconv {
                Some(sc) => {
                    let res = sc.convert_from_unicode(wcs.as_chars())?;
                    out.try_append_bytes(&res.bytes)?;
                    !res.had_errors
                }
                None => {
                    out.append_from_wcs(wcs.as_chars())?;
                    true
                }
            };
            if ok {
                self.mbs = Some(out);
                return Ok(self.mbs.as_ref().map(ArchiveString::as_bytes));
            }
            if self.utf8.is_none() {
                return Err(ArchiveError::warn(
                    Errno::ILSEQ.raw_os_error(),
                    "Cannot convert wide string to locale charset",
                ));
            }
        }
        if let Some(u8s) = &self.utf8 {
            let mut out = ArchiveString::new();
            let ok = match from_utf8_sconv {
                Some(sc) => sc.copy_to(&mut out, u8s.as_bytes())?,
                None => {
                    out.try_append_bytes(u8s.as_bytes())?;
                    true
                }
            };
            if ok {
                self.mbs = Some(out);
                return Ok(self.mbs.as_ref().map(ArchiveString::as_bytes));
            }
            return Err(ArchiveError::warn(
                Errno::ILSEQ.raw_os_error(),
                "Cannot convert UTF-8 string to locale charset",
            ));
        }
        Ok(None)
    }

    /// Retrieve the UTF-8 representation, converting lazily from MBS or WCS if needed
    /// (`archive_mstring_get_utf8`).
    pub fn get_utf8(&mut self, to_utf8_sconv: Option<&StringConv>) -> ArchiveResult<Option<&str>> {
        if self.utf8.is_some() {
            return Ok(self.utf8.as_deref());
        }
        if let Some(wcs) = &self.wcs {
            self.utf8 = Some(wcs.to_utf8_string());
            return Ok(self.utf8.as_deref());
        }
        if let Some(mbs) = &self.mbs {
            match to_utf8_sconv {
                Some(sc) => {
                    let res = sc.convert(mbs.as_bytes())?;
                    if res.had_errors {
                        return Err(ArchiveError::warn(
                            Errno::ILSEQ.raw_os_error(),
                            "Cannot convert string to UTF-8",
                        ));
                    }
                    let s = String::from_utf8(res.bytes).map_err(|_| {
                        ArchiveError::warn(
                            Errno::ILSEQ.raw_os_error(),
                            "Converted string is not valid UTF-8",
                        )
                    })?;
                    self.utf8 = Some(s);
                    return Ok(self.utf8.as_deref());
                }
                None => {
                    let s = std::str::from_utf8(mbs.as_bytes()).map_err(|_| {
                        ArchiveError::warn(
                            Errno::ILSEQ.raw_os_error(),
                            "Raw path bytes are not valid UTF-8",
                        )
                    })?;
                    self.utf8 = Some(s.to_owned());
                    return Ok(self.utf8.as_deref());
                }
            }
        }
        Ok(None)
    }

    /// Retrieve the WCS representation, converting lazily if needed (`archive_mstring_get_wcs`).
    pub fn get_wcs(&mut self) -> ArchiveResult<Option<&[char]>> {
        if self.wcs.is_some() {
            return Ok(self.wcs.as_ref().map(ArchiveWString::as_chars));
        }
        if let Some(u8s) = &self.utf8 {
            self.wcs = Some(ArchiveWString::from(u8s.as_str()));
            return Ok(self.wcs.as_ref().map(ArchiveWString::as_chars));
        }
        if let Some(mbs) = &self.mbs {
            let mut w = ArchiveWString::new();
            let ok = w.append_from_mbs(mbs.as_bytes())?;
            if !ok {
                return Err(ArchiveError::warn(
                    Errno::ILSEQ.raw_os_error(),
                    "Cannot convert multibyte string to wide characters",
                ));
            }
            self.wcs = Some(w);
            return Ok(self.wcs.as_ref().map(ArchiveWString::as_chars));
        }
        Ok(None)
    }

    /// Retrieve the string converted into the target charset of `sconv`
    /// (`archive_mstring_get_mbs_l`).
    ///
    /// Returns `Ok(Some((bytes, clean)))` where `clean` is `false` if lossy replacements
    /// occurred, `Ok(None)` if the string is unset, or `Err` if converting a non-MBS
    /// representation into `sconv`'s source charset fails.
    pub fn get_mbs_l(
        &mut self,
        sconv: Option<&StringConv>,
    ) -> ArchiveResult<Option<(&[u8], bool)>> {
        if self.mbs.is_none() {
            if !self.is_set() {
                return Ok(None);
            }
            match sconv {
                Some(sc) if sc.from_charset_kind() != Some(Charset::Utf8) => {
                    let to_src =
                        StringConv::between("UTF-8", sc.from_charset_name(), sc.best_effort)?;
                    self.get_mbs(Some(&to_src))?;
                }
                _ => {
                    self.get_mbs(None)?;
                }
            }
        }
        let Some(mbs) = &self.mbs else {
            return Ok(None);
        };
        match sconv {
            None => Ok(Some((mbs.as_bytes(), true))),
            Some(sc) => {
                let res = sc.convert(mbs.as_bytes())?;
                self.mbs_in_locale = ArchiveString::from_vec(res.bytes);
                Ok(Some((self.mbs_in_locale.as_bytes(), !res.had_errors)))
            }
        }
    }

    /// Convert to a platform [`OsString`], preserving arbitrary raw bytes on Unix.
    pub fn to_os_string(&self) -> Option<OsString> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            if let Some(bytes) = self.as_raw_bytes() {
                return Some(OsStr::from_bytes(bytes).to_os_string());
            }
            self.wcs
                .as_ref()
                .map(|w| OsString::from(w.to_utf8_string()))
        }
        #[cfg(not(unix))]
        {
            self.to_utf8_lossy().map(|s| OsString::from(s.into_owned()))
        }
    }

    /// Construct from a platform [`OsStr`], preserving arbitrary raw bytes on Unix.
    pub fn from_os_str(os: &OsStr) -> Self {
        let mut ms = Self::new();
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            ms.set_bytes(os.as_bytes().to_vec());
        }
        #[cfg(not(unix))]
        {
            ms.copy_utf8(Some(&os.to_string_lossy()));
        }
        ms
    }

    /// Convert to a [`PathBuf`], preserving arbitrary raw bytes on Unix.
    pub fn to_path_buf(&self) -> Option<PathBuf> {
        self.to_os_string().map(PathBuf::from)
    }
}

/// Typed argument for [`archive_string_sprintf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrintfArg<'a> {
    /// Signed integer (`%d`, `%ld`, `%lld`, `%jd`, `%zd`).
    Signed(i64),
    /// Unsigned integer (`%u`, `%o`, `%x`, `%X` with optional `l`/`ll`/`j`/`z`).
    Unsigned(u64),
    /// Single Unicode character (`%c`).
    Char(char),
    /// Single raw byte (`%c`).
    Byte(u8),
    /// Optional UTF-8 string (`%s`; `None` formats as `"(null)"`).
    Str(Option<&'a str>),
    /// Optional raw byte slice (`%s`; `None` formats as `"(null)"`).
    Bytes(Option<&'a [u8]>),
    /// Optional wide-character slice (`%ls`, `%lls`, `%S`; `None` formats as `"(null)"`).
    Wide(Option<&'a [char]>),
}

impl From<i32> for PrintfArg<'_> {
    #[inline]
    fn from(v: i32) -> Self {
        Self::Signed(i64::from(v))
    }
}

impl From<i64> for PrintfArg<'_> {
    #[inline]
    fn from(v: i64) -> Self {
        Self::Signed(v)
    }
}

impl From<isize> for PrintfArg<'_> {
    #[inline]
    fn from(v: isize) -> Self {
        Self::Signed(v as i64)
    }
}

impl From<u32> for PrintfArg<'_> {
    #[inline]
    fn from(v: u32) -> Self {
        Self::Unsigned(u64::from(v))
    }
}

impl From<u64> for PrintfArg<'_> {
    #[inline]
    fn from(v: u64) -> Self {
        Self::Unsigned(v)
    }
}

impl From<usize> for PrintfArg<'_> {
    #[inline]
    fn from(v: usize) -> Self {
        Self::Unsigned(v as u64)
    }
}

impl From<char> for PrintfArg<'_> {
    #[inline]
    fn from(v: char) -> Self {
        Self::Char(v)
    }
}

impl From<u8> for PrintfArg<'_> {
    #[inline]
    fn from(v: u8) -> Self {
        Self::Byte(v)
    }
}

impl<'a> From<&'a str> for PrintfArg<'a> {
    #[inline]
    fn from(v: &'a str) -> Self {
        Self::Str(Some(v))
    }
}

impl<'a> From<Option<&'a str>> for PrintfArg<'a> {
    #[inline]
    fn from(v: Option<&'a str>) -> Self {
        Self::Str(v)
    }
}

impl<'a> From<&'a [u8]> for PrintfArg<'a> {
    #[inline]
    fn from(v: &'a [u8]) -> Self {
        Self::Bytes(Some(v))
    }
}

impl<'a> From<&'a [char]> for PrintfArg<'a> {
    #[inline]
    fn from(v: &'a [char]) -> Self {
        Self::Wide(Some(v))
    }
}

fn append_uint(
    out: &mut ArchiveString,
    mut value: u64,
    base: u64,
    upper: bool,
) -> ArchiveResult<()> {
    const DIGITS_LOWER: &[u8; 16] = b"0123456789abcdef";
    const DIGITS_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let digits = if upper { DIGITS_UPPER } else { DIGITS_LOWER };

    let mut tmp = [0u8; 32];
    let mut len = 0usize;
    loop {
        tmp[len] = digits[(value % base) as usize];
        len += 1;
        value /= base;
        if value == 0 {
            break;
        }
    }
    tmp[..len].reverse();
    out.try_append_bytes(&tmp[..len])
}

fn append_int(out: &mut ArchiveString, value: i64, base: u64) -> ArchiveResult<()> {
    if value < 0 {
        out.try_append_bytes(b"-")?;
        append_uint(out, value.unsigned_abs(), base, false)
    } else {
        append_uint(out, value as u64, base, false)
    }
}

/// Safe `printf`-style formatter matching `archive_string_vsprintf` in
/// `archive_string_sprintf.c`.
///
/// Supports `%%`, `%c`, `%d`, `%u`, `%o`, `%x`, `%X`, `%s`, `%ls`, `%lls`, `%S`
/// with optional length modifiers `l`, `ll`, `j`, `z`. Unknown specifiers after `%`
/// rewind and emit `%` literally, matching libarchive.
///
/// Returns `Err(ArchiveError::programmer(...))` if an argument is missing or has an
/// incompatible variant.
pub fn archive_string_sprintf(
    dest: &mut ArchiveString,
    fmt_str: &str,
    args: &[PrintfArg<'_>],
) -> ArchiveResult<()> {
    dest.ensure(dest.len().saturating_add(64))?;

    let bytes = fmt_str.as_bytes();
    let mut i = 0usize;
    let mut arg_idx = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'%' {
            dest.push_byte(bytes[i]);
            i += 1;
            continue;
        }

        let saved_i = i;
        i += 1;
        if i >= bytes.len() {
            dest.push_byte(b'%');
            break;
        }

        let mut long_flag = 0u8;
        match bytes[i] {
            b'l' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'l' {
                    long_flag = b'L';
                    i += 2;
                } else {
                    long_flag = b'l';
                    i += 1;
                }
            }
            b'j' | b'z' => {
                long_flag = bytes[i];
                i += 1;
            }
            _ => {}
        }

        if i >= bytes.len() {
            // Rewind and emit literal '%'.
            dest.push_byte(b'%');
            i = saved_i + 1;
            continue;
        }

        let spec = bytes[i];
        i += 1;

        match spec {
            b'%' => dest.push_byte(b'%'),
            b'c' => {
                let arg = next_arg(args, &mut arg_idx, "%c")?;
                match arg {
                    PrintfArg::Char(c) => dest.push_char(c),
                    PrintfArg::Byte(b) => dest.push_byte(b),
                    PrintfArg::Signed(v) => dest.push_byte(v as u8),
                    PrintfArg::Unsigned(v) => dest.push_byte(v as u8),
                    _ => {
                        return Err(ArchiveError::programmer(
                            "archive_string_sprintf: incompatible argument for %c",
                        ));
                    }
                }
            }
            b'd' => {
                let arg = next_arg(args, &mut arg_idx, "%d")?;
                let val = match arg {
                    PrintfArg::Signed(v) => v,
                    PrintfArg::Unsigned(v) => v as i64,
                    _ => {
                        return Err(ArchiveError::programmer(
                            "archive_string_sprintf: incompatible argument for %d",
                        ));
                    }
                };
                append_int(dest, val, 10)?;
            }
            b'o' | b'u' | b'x' | b'X' => {
                let arg = next_arg(args, &mut arg_idx, "unsigned format")?;
                let val = match arg {
                    PrintfArg::Unsigned(v) => v,
                    PrintfArg::Signed(v) => v as u64,
                    _ => {
                        return Err(ArchiveError::programmer(
                            "archive_string_sprintf: incompatible argument for integer specifier",
                        ));
                    }
                };
                match spec {
                    b'o' => append_uint(dest, val, 8, false)?,
                    b'u' => append_uint(dest, val, 10, false)?,
                    b'x' => append_uint(dest, val, 16, false)?,
                    b'X' => append_uint(dest, val, 16, true)?,
                    _ => unreachable!(),
                }
            }
            b's' => {
                let arg = next_arg(args, &mut arg_idx, "%s")?;
                if long_flag == b'l' || long_flag == b'L' {
                    append_wide_arg(dest, arg)?;
                } else {
                    append_str_arg(dest, arg)?;
                }
            }
            b'S' => {
                let arg = next_arg(args, &mut arg_idx, "%S")?;
                append_wide_arg(dest, arg)?;
            }
            _ => {
                // Rewind and print the initial '%' literally (matches archive_string_sprintf.c).
                dest.push_byte(b'%');
                i = saved_i + 1;
            }
        }
    }

    Ok(())
}

fn next_arg<'a>(
    args: &[PrintfArg<'a>],
    idx: &mut usize,
    spec: &str,
) -> ArchiveResult<PrintfArg<'a>> {
    let arg = args.get(*idx).copied().ok_or_else(|| {
        ArchiveError::programmer(format!(
            "archive_string_sprintf: missing argument for {spec}"
        ))
    })?;
    *idx += 1;
    Ok(arg)
}

fn append_str_arg(dest: &mut ArchiveString, arg: PrintfArg<'_>) -> ArchiveResult<()> {
    match arg {
        PrintfArg::Str(Some(s)) => dest.try_append_bytes(s.as_bytes()),
        PrintfArg::Str(None) | PrintfArg::Bytes(None) => dest.try_append_bytes(b"(null)"),
        PrintfArg::Bytes(Some(b)) => {
            let n = mbs_nbytes(b);
            dest.try_append_bytes(&b[..n])
        }
        PrintfArg::Wide(Some(w)) => dest.append_from_wcs(w),
        PrintfArg::Wide(None) => dest.try_append_bytes(b"(null)"),
        _ => Err(ArchiveError::programmer(
            "archive_string_sprintf: incompatible argument for %s",
        )),
    }
}

fn append_wide_arg(dest: &mut ArchiveString, arg: PrintfArg<'_>) -> ArchiveResult<()> {
    match arg {
        PrintfArg::Wide(Some(w)) => dest.append_from_wcs(w),
        PrintfArg::Wide(None) | PrintfArg::Str(None) => dest.try_append_bytes(b"(null)"),
        PrintfArg::Str(Some(s)) => dest.try_append_bytes(s.as_bytes()),
        _ => Err(ArchiveError::programmer(
            "archive_string_sprintf: incompatible argument for %ls/%S",
        )),
    }
}

/// Convenience helper returning a newly formatted [`ArchiveString`].
pub fn format_archive_printf(
    fmt_str: &str,
    args: &[PrintfArg<'_>],
) -> ArchiveResult<ArchiveString> {
    let mut out = ArchiveString::new();
    archive_string_sprintf(&mut out, fmt_str, args)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_string_basic_and_dirname() {
        let mut s = ArchiveString::new();
        assert!(s.is_empty());
        s.append_str("hello");
        s.push_byte(b' ');
        s.append_cstr_bytes(b"world\0ignored", 16);
        assert_eq!(s.as_str(), Ok("hello world"));

        let cases = [
            ("", "."),
            ("/", "/"),
            ("///", "/"),
            ("foo", "."),
            ("foo/", "."),
            ("/foo", "/"),
            ("/foo/", "/"),
            ("a/b/c", "a/b"),
            ("a/b//c///", "a/b"),
            ("/a/b/", "/a"),
        ];
        for (input, expected) in cases {
            let mut p = ArchiveString::from(input);
            p.dirname();
            assert_eq!(p.as_str(), Ok(expected), "dirname({input:?})");
        }
    }

    #[test]
    fn utf8_and_cesu8_decoding() {
        // Valid 1, 2, 3, 4-byte UTF-8
        assert_eq!(utf8_to_unicode(b"A"), (0x41, 1, true));
        assert_eq!(utf8_to_unicode("é".as_bytes()), (0xE9, 2, true));
        assert_eq!(utf8_to_unicode("あ".as_bytes()), (0x3042, 3, true));
        assert_eq!(utf8_to_unicode("😀".as_bytes()), (0x1F600, 4, true));

        // Overlong encoding of '/' (C0 AF) rejected
        assert_eq!(
            utf8_to_unicode(&[0xC0, 0xAF]),
            (UNICODE_REPLACEMENT_CHAR, 2, false)
        );
        // Truncated 3-byte sequence (E2 82) rejected cleanly
        assert_eq!(
            utf8_to_unicode(&[0xE2, 0x82]),
            (UNICODE_REPLACEMENT_CHAR, 2, false)
        );

        // CESU-8 surrogate pair for U+1F600 (D83D DE00 -> ED A0 BD ED B8 80)
        let cesu8 = [0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80];
        assert_eq!(
            utf8_to_unicode(&cesu8),
            (UNICODE_REPLACEMENT_CHAR, 3, false)
        );
        assert_eq!(cesu8_to_unicode(&cesu8), (0x1F600, 6, true));

        // Unpaired high surrogate rejected in both
        let lone_high = [0xED, 0xA0, 0xBD, b'a'];
        assert_eq!(
            cesu8_to_unicode(&lone_high),
            (UNICODE_REPLACEMENT_CHAR, 3, false)
        );
    }

    #[test]
    fn utf16_be_and_le_roundtrip_and_malformed() {
        let sc_to_be = StringConv::between("UTF-8", "UTF-16BE", false).unwrap();
        let sc_from_be = StringConv::between("UTF-16BE", "UTF-8", false).unwrap();
        let sc_to_le = StringConv::between("UTF-8", "UTF-16LE", false).unwrap();
        let sc_from_le = StringConv::between("UTF-16LE", "UTF-8", false).unwrap();

        let sample = "Hello, 世界! 😀";
        let be = sc_to_be.convert(sample.as_bytes()).unwrap();
        assert!(!be.had_errors);
        let back_be = sc_from_be.convert(&be.bytes).unwrap();
        assert!(!back_be.had_errors);
        assert_eq!(back_be.bytes, sample.as_bytes());

        let le = sc_to_le.convert(sample.as_bytes()).unwrap();
        assert!(!le.had_errors);
        let back_le = sc_from_le.convert(&le.bytes).unwrap();
        assert!(!back_le.had_errors);
        assert_eq!(back_le.bytes, sample.as_bytes());

        // Trailing odd byte & unpaired surrogate do not panic and flag had_errors.
        let bad_le = sc_from_le.convert(&[0x41, 0x00, 0x00, 0xD8, 0x42]).unwrap();
        assert!(bad_le.had_errors);
        assert_eq!(
            std::str::from_utf8(&bad_le.bytes).unwrap(),
            "A\u{FFFD}\u{FFFD}"
        );

        // utf16_nbytes stops at aligned 16-bit NUL, not odd-aligned zeroes.
        assert_eq!(utf16_nbytes(&[0x41, 0x00, 0x00, 0x00, 0x42, 0x00]), 2);
        assert_eq!(utf16_nbytes(&[0x00, 0x41, 0x00, 0x42, 0x00]), 4);
    }

    #[test]
    fn cp437_cp850_iso8859_1_and_encoding_rs_conversions() {
        // CP437 <-> UTF-8 (classic DOS ZIP filenames)
        let cp437_cafe = b"caf\x82_\x9A\xE1.txt"; // café_Üß.txt
        let sc = StringConv::between("CP437", "UTF-8", false).unwrap();
        let res = sc.convert(cp437_cafe).unwrap();
        assert!(!res.had_errors);
        assert_eq!(std::str::from_utf8(&res.bytes).unwrap(), "café_Üß.txt");

        let sc_back = StringConv::between("UTF-8", "CP437", false).unwrap();
        let back = sc_back.convert("café_Üß.txt".as_bytes()).unwrap();
        assert!(!back.had_errors);
        assert_eq!(back.bytes, cp437_cafe);

        // Unmappable character in CP437 -> '?' + had_errors
        let lossy = sc_back.convert("café_日本".as_bytes()).unwrap();
        assert!(lossy.had_errors);
        assert_eq!(lossy.bytes, b"caf\x82_??");

        // Strict ISO-8859-1 preserves 0x80..0x9F as U+0080..U+009F (not Windows-1252 €)
        let iso_sc = StringConv::between("ISO-8859-1", "UTF-8", false).unwrap();
        let iso_res = iso_sc.convert(&[0x80, 0xE9, 0xFF]).unwrap();
        assert!(!iso_res.had_errors);
        assert_eq!(std::str::from_utf8(&iso_res.bytes).unwrap(), "\u{0080}éÿ");

        // Windows-1252 maps 0x80 -> € (U+20AC)
        let w1252_sc = StringConv::between("CP1252", "UTF-8", false).unwrap();
        let w1252_res = w1252_sc.convert(&[0x80, 0xE9]).unwrap();
        assert!(!w1252_res.had_errors);
        assert_eq!(std::str::from_utf8(&w1252_res.bytes).unwrap(), "€é");

        // Shift-JIS / CP932 via encoding_rs (and unmappable emits '?', NEVER "&#...;")
        let sjis_to_u8 = StringConv::between("CP932", "UTF-8", false).unwrap();
        let u8_to_sjis = StringConv::between("UTF-8", "CP932", false).unwrap();
        let sjis_bytes = u8_to_sjis.convert("日本語.txt".as_bytes()).unwrap();
        assert!(!sjis_bytes.had_errors);
        let roundtrip = sjis_to_u8.convert(&sjis_bytes.bytes).unwrap();
        assert!(!roundtrip.had_errors);
        assert_eq!(std::str::from_utf8(&roundtrip.bytes).unwrap(), "日本語.txt");

        let sjis_lossy = u8_to_sjis.convert("A😀B".as_bytes()).unwrap();
        assert!(sjis_lossy.had_errors);
        assert_eq!(sjis_lossy.bytes, b"A?B");

        // ISO-8859-2 via encoding_rs
        let l2_to_u8 = StringConv::between("ISO-8859-2", "UTF-8", false).unwrap();
        let u8_to_l2 = StringConv::between("UTF-8", "ISO-8859-2", false).unwrap();
        let l2_bytes = u8_to_l2.convert("Český".as_bytes()).unwrap();
        assert!(!l2_bytes.had_errors);
        let l2_back = l2_to_u8.convert(&l2_bytes.bytes).unwrap();
        assert!(!l2_back.had_errors);
        assert_eq!(std::str::from_utf8(&l2_back.bytes).unwrap(), "Český");
    }

    #[test]
    fn normalization_in_sconv_and_macos_hfs_compat() {
        let nfd = "cafe\u{0301}/\u{304B}\u{3099}/\u{1112}\u{1161}\u{11AB}";
        let nfc = "caf\u{00E9}/\u{304C}/\u{D55C}";

        let to_nfc =
            StringConv::with_normalization("UTF-8", "UTF-8", Normalization::Nfc, false).unwrap();
        let res_nfc = to_nfc.convert(nfd.as_bytes()).unwrap();
        assert!(!res_nfc.had_errors);
        assert_eq!(std::str::from_utf8(&res_nfc.bytes).unwrap(), nfc);

        let to_nfd =
            StringConv::with_normalization("UTF-8", "UTF-8", Normalization::Nfd, false).unwrap();
        let res_nfd = to_nfd.convert(nfc.as_bytes()).unwrap();
        assert!(!res_nfd.had_errors);
        assert_eq!(std::str::from_utf8(&res_nfd.bytes).unwrap(), nfd);

        // UTF-8-MAC -> CP437 composes NFD 'e' + U+0301 into 'é' before CP437 encoding!
        let mac_to_cp437 = StringConv::between("UTF-8-MAC", "CP437", false).unwrap();
        let encoded = mac_to_cp437.convert("cafe\u{0301}".as_bytes()).unwrap();
        assert!(!encoded.had_errors);
        assert_eq!(encoded.bytes, b"caf\x82");
    }

    #[test]
    fn unsupported_charset_and_best_effort() {
        let err = StringConv::between("NO-SUCH-CHARSET-XYZ", "UTF-8", false);
        assert!(err.is_err());

        let be = StringConv::between("NO-SUCH-CHARSET-XYZ", "UTF-8", true).unwrap();
        let ascii_only = be.convert(b"plain_ascii.txt").unwrap();
        assert!(!ascii_only.had_errors);
        assert_eq!(ascii_only.bytes, b"plain_ascii.txt");

        let non_ascii = be.convert(b"bad\xFFname").unwrap();
        assert!(non_ascii.had_errors);
        assert_eq!(
            std::str::from_utf8(&non_ascii.bytes).unwrap(),
            "bad\u{FFFD}name"
        );
    }

    #[test]
    fn raw_byte_preserving_mstring() {
        let mut ms = ArchiveMString::new();
        assert!(!ms.is_set());

        // Non-UTF-8 raw UNIX filename is preserved intact.
        let raw = b"dir/file_\xFF\xFE.bin";
        ms.copy_mbs(Some(raw));
        assert!(ms.is_set());
        assert_eq!(ms.as_raw_bytes(), Some(raw.as_slice()));
        assert_eq!(
            ms.to_utf8_lossy().as_deref(),
            Some("dir/file_\u{FFFD}\u{FFFD}.bin")
        );
        // Strict UTF-8 conversion reports warning without losing raw bytes.
        assert!(ms.get_utf8(None).is_err());
        assert_eq!(ms.as_raw_bytes(), Some(raw.as_slice()));

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let os = ms.to_os_string().unwrap();
            assert_eq!(os.as_bytes(), raw);
            let round = ArchiveMString::from_os_str(&os);
            assert_eq!(round.as_raw_bytes(), Some(raw.as_slice()));
        }

        // update_utf8 populates UTF-8, MBS, and WCS together.
        assert!(ms.update_utf8(Some("café"), None).unwrap());
        assert_eq!(ms.get_utf8(None).unwrap(), Some("café"));
        assert_eq!(ms.get_mbs(None).unwrap(), Some("café".as_bytes()));
        assert_eq!(ms.get_wcs().unwrap(), Some(&['c', 'a', 'f', 'é'][..]));
    }

    #[test]
    fn printf_formatting_matches_libarchive_sprintf() {
        let s = format_archive_printf(
            "begin %o %s (%lld, %zu, 0x%x, 0x%X, %c, %%)",
            &[
                PrintfArg::from(0o644u32),
                PrintfArg::from("file.txt"),
                PrintfArg::from(i64::MIN),
                PrintfArg::from(42usize),
                PrintfArg::from(0xdeadbeefu32),
                PrintfArg::from(0xCAFEu32),
                PrintfArg::from('Z'),
            ],
        )
        .unwrap();
        assert_eq!(
            s.as_str(),
            Ok("begin 644 file.txt (-9223372036854775808, 42, 0xdeadbeef, 0xCAFE, Z, %)")
        );

        // Null strings format as "(null)" and wide strings work via %ls / %S.
        let wide: Vec<char> = "β".chars().collect();
        let s2 = format_archive_printf(
            "%s|%ls|%S",
            &[
                PrintfArg::Str(None),
                PrintfArg::Wide(Some(&wide)),
                PrintfArg::Wide(None),
            ],
        )
        .unwrap();
        assert_eq!(s2.as_str(), Ok("(null)|β|(null)"));

        // Unknown specifiers rewind and emit '%' literally (matches archive_string_sprintf.c).
        let s3 = format_archive_printf("pad %04d and %q and trailing %", &[]).unwrap();
        assert_eq!(s3.as_str(), Ok("pad %04d and %q and trailing %"));

        // Missing or mismatched arguments return structured error without panicking.
        assert!(format_archive_printf("%d", &[]).is_err());
        assert!(format_archive_printf("%d", &[PrintfArg::from("oops")]).is_err());
    }

    #[test]
    fn sconv_cache_reuses_converters() {
        let mut cache = StringConvCache::with_locale_charset("UTF-8");
        assert_eq!(cache.current_charset(), "UTF-8");
        {
            let sc = cache.from_charset("CP437", false).unwrap();
            sc.set_opt(SconvOpt::NormalizationC);
            let res = sc.convert(b"caf\x82").unwrap();
            assert_eq!(res.bytes, "café".as_bytes());
        }
        // Second lookup retrieves the same cached converter with NormalizationC preserved.
        let sc2 = cache.from_charset("CP437", false).unwrap();
        assert_eq!(sc2.normalization(), Normalization::Nfc);
        cache.clear();
    }

    #[test]
    fn cesu8_canonicalization_binary_passthrough_and_oom_safety() {
        // CESU-8 surrogate pair in UTF-8 -> UTF-8 canonicalizes cleanly with had_errors == false.
        let sc_u8 = StringConv::between("UTF-8", "UTF-8", false).unwrap();
        let cesu8 = [0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80];
        let res = sc_u8.convert(&cesu8).unwrap();
        assert!(!res.had_errors);
        assert_eq!(res.bytes, "😀".as_bytes());

        // Strict conversion returns Warn/EILSEQ on malformed input.
        let err = sc_u8.convert_strict(&[0xFF, 0xFE]).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Warn);

        // BINARY charset preserves arbitrary bytes verbatim.
        let sc_bin = StringConv::between("BINARY", "UTF-8", false).unwrap();
        let raw = [0x80, 0xFF, 0x00, 0xFE, b'a'];
        let bin_res = sc_bin.convert(&raw).unwrap();
        assert!(!bin_res.had_errors);
        assert_eq!(bin_res.bytes, raw);

        // convert_cstr stops at NUL for UTF-8 and 16-bit NUL for UTF-16LE.
        let cstr_res = sc_u8.convert_cstr(b"abc\0def").unwrap();
        assert_eq!(cstr_res.bytes, b"abc");
        let sc_u16 = StringConv::between("UTF-16LE", "UTF-8", false).unwrap();
        let u16_res = sc_u16
            .convert_cstr(&[b'A', 0, b'B', 0, 0, 0, b'C', 0])
            .unwrap();
        assert_eq!(u16_res.bytes, b"AB");

        // CP850 and CP852 round-trip.
        let cp850_to_u8 = StringConv::between("CP850", "UTF-8", false).unwrap();
        let u8_to_cp850 = StringConv::between("UTF-8", "CP850", false).unwrap();
        let enc850 = u8_to_cp850.convert("©Ø×".as_bytes()).unwrap();
        assert!(!enc850.had_errors);
        assert_eq!(
            cp850_to_u8.convert(&enc850.bytes).unwrap().bytes,
            "©Ø×".as_bytes()
        );

        let cp852_to_u8 = StringConv::between("CP852", "UTF-8", false).unwrap();
        let u8_to_cp852 = StringConv::between("UTF-8", "CP852", false).unwrap();
        let enc852 = u8_to_cp852.convert("Łódź".as_bytes()).unwrap();
        assert!(!enc852.had_errors);
        assert_eq!(
            cp852_to_u8.convert(&enc852.bytes).unwrap().bytes,
            "Łódź".as_bytes()
        );

        // Huge allocation request returns structured NOMEM error rather than panicking.
        let mut big = ArchiveString::new();
        assert!(big.ensure(usize::MAX).is_err());

        // ArchiveMString copy_mbs_len_l / get_mbs_l roundtrip with CP437.
        let cp437_in =
            StringConv::with_normalization("CP437", "UTF-8", Normalization::None, false).unwrap();
        let cp437_out =
            StringConv::with_normalization("UTF-8", "CP437", Normalization::None, false).unwrap();
        let mut ms = ArchiveMString::new();
        assert!(ms.copy_mbs_len_l(b"caf\x82", Some(&cp437_in)).unwrap());
        assert_eq!(ms.get_utf8(None).unwrap(), Some("café"));
        let (encoded, clean) = ms.get_mbs_l(Some(&cp437_out)).unwrap().unwrap();
        assert!(clean);
        assert_eq!(encoded, b"caf\x82");

        // ISO-2022-JP unmappable character emits '?' cleanly without HTML entity fallback.
        let u8_to_2022 = StringConv::between("UTF-8", "ISO-2022-JP", false).unwrap();
        let res2022 = u8_to_2022.convert("A😀B".as_bytes()).unwrap();
        assert!(res2022.had_errors);
        assert_eq!(res2022.bytes, b"A?B");
    }

    #[test]
    fn mstring_update_utf8_populates_wcs_for_non_utf8_locales() {
        // ISO-8859-1 locale
        let u8_to_latin1 = StringConv::between("UTF-8", "ISO-8859-1", false).unwrap();
        let mut ms = ArchiveMString::new();
        assert!(ms.update_utf8(Some("café"), Some(&u8_to_latin1)).unwrap());
        assert!(ms.has_utf8());
        assert!(ms.has_mbs());
        assert!(ms.has_wcs());
        assert_eq!(ms.get_mbs(None).unwrap(), Some(&b"caf\xE9"[..]));
        assert_eq!(ms.get_wcs().unwrap(), Some(&['c', 'a', 'f', 'é'][..]));

        // CP437 locale
        let u8_to_cp437 = StringConv::between("UTF-8", "CP437", false).unwrap();
        let mut ms_cp437 = ArchiveMString::new();
        assert!(ms_cp437
            .update_utf8(Some("café_Üß.txt"), Some(&u8_to_cp437))
            .unwrap());
        assert!(ms_cp437.has_wcs());
        assert_eq!(
            ms_cp437.get_mbs(None).unwrap(),
            Some(&b"caf\x82_\x9A\xE1.txt"[..])
        );
        let expected_wcs: Vec<char> = "café_Üß.txt".chars().collect();
        assert_eq!(ms_cp437.get_wcs().unwrap(), Some(expected_wcs.as_slice()));

        // Windows-1252 locale
        let u8_to_w1252 = StringConv::between("UTF-8", "CP1252", false).unwrap();
        let mut ms_w1252 = ArchiveMString::new();
        assert!(ms_w1252
            .update_utf8(Some("€é"), Some(&u8_to_w1252))
            .unwrap());
        assert!(ms_w1252.has_wcs());
        assert_eq!(ms_w1252.get_mbs(None).unwrap(), Some(&b"\x80\xE9"[..]));
        assert_eq!(ms_w1252.get_wcs().unwrap(), Some(&['€', 'é'][..]));

        // CP932 (Shift-JIS) locale
        let u8_to_cp932 = StringConv::between("UTF-8", "CP932", false).unwrap();
        let mut ms_cp932 = ArchiveMString::new();
        assert!(ms_cp932
            .update_utf8(Some("日本語.txt"), Some(&u8_to_cp932))
            .unwrap());
        assert!(ms_cp932.has_wcs());
        let expected_jp: Vec<char> = "日本語.txt".chars().collect();
        assert_eq!(ms_cp932.get_wcs().unwrap(), Some(expected_jp.as_slice()));

        // UTF-8-MAC (NFD) preserves normalized scalar values in both MBS and WCS
        let u8_to_mac = StringConv::between("UTF-8", "UTF-8-MAC", false).unwrap();
        let mut ms_mac = ArchiveMString::new();
        assert!(ms_mac.update_utf8(Some("café"), Some(&u8_to_mac)).unwrap());
        assert_eq!(
            ms_mac.get_mbs(None).unwrap(),
            Some("cafe\u{0301}".as_bytes())
        );
        assert_eq!(
            ms_mac.get_wcs().unwrap(),
            Some(&['c', 'a', 'f', 'e', '\u{0301}'][..])
        );

        // Lossy conversion still returns Ok(false) and leaves MBS/WCS unset
        let mut ms_lossy = ArchiveMString::new();
        assert!(!ms_lossy
            .update_utf8(Some("café_日本"), Some(&u8_to_cp437))
            .unwrap());
        assert!(ms_lossy.has_utf8());
        assert!(!ms_lossy.has_mbs());
        assert!(!ms_lossy.has_wcs());
    }

    #[test]
    fn mstring_get_mbs_and_get_mbs_l_respect_charset_and_propagate_errors() {
        let u8_to_latin1 = StringConv::between("UTF-8", "ISO-8859-1", false).unwrap();
        let latin1_to_cp437 = StringConv::between("ISO-8859-1", "CP437", false).unwrap();

        // get_mbs respects from_utf8_sconv when only WCS is populated.
        let mut ms_wcs = ArchiveMString::new();
        ms_wcs.copy_wcs(Some(&['c', 'a', 'f', 'é']));
        assert_eq!(
            ms_wcs.get_mbs(Some(&u8_to_latin1)).unwrap(),
            Some(&b"caf\xE9"[..])
        );

        // get_mbs returns Err(Warn) when WCS contains characters unmappable in target locale.
        let mut ms_wcs_bad = ArchiveMString::new();
        ms_wcs_bad.copy_wcs(Some(&['c', 'a', 'f', 'é', '日']));
        let err = ms_wcs_bad.get_mbs(Some(&u8_to_latin1)).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Warn);
        assert!(!ms_wcs_bad.has_mbs());

        // get_mbs_l with non-UTF-8 source charset (ISO-8859-1 -> CP437) when only UTF-8 is set
        // converts cleanly without UTF-8 mojibake.
        let mut ms_utf8 = ArchiveMString::new();
        ms_utf8.copy_utf8(Some("café"));
        let (cp437_bytes, clean) = ms_utf8.get_mbs_l(Some(&latin1_to_cp437)).unwrap().unwrap();
        assert!(clean);
        assert_eq!(cp437_bytes, b"caf\x82");

        // Same when only WCS is set.
        let mut ms_wcs_only = ArchiveMString::new();
        ms_wcs_only.copy_wcs(Some(&['c', 'a', 'f', 'é']));
        let (cp437_bytes2, clean2) = ms_wcs_only
            .get_mbs_l(Some(&latin1_to_cp437))
            .unwrap()
            .unwrap();
        assert!(clean2);
        assert_eq!(cp437_bytes2, b"caf\x82");

        // get_mbs_l propagates conversion errors instead of silently collapsing to Ok(None).
        let mut ms_unmappable = ArchiveMString::new();
        ms_unmappable.copy_utf8(Some("café_日本"));
        let err = ms_unmappable.get_mbs_l(Some(&latin1_to_cp437)).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Warn);

        // Unset ArchiveMString still cleanly returns Ok(None).
        let mut ms_empty = ArchiveMString::new();
        assert_eq!(ms_empty.get_mbs_l(Some(&latin1_to_cp437)).unwrap(), None);
        assert_eq!(ms_empty.get_mbs_l(None).unwrap(), None);
    }
}
