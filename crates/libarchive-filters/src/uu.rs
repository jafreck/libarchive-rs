//! Streaming pure-Rust `uuencode` / `uudecode` read and write filters.
//!
//! Mirrors `libarchive/archive_read_support_filter_uu.c` and
//! `libarchive/archive_write_add_filter_uuencode.c` from libarchive 3.8.12:
//! - Automatic bidding and decoding for both classic UU (`begin <mode> <name>`)
//!   and POSIX Base64 (`begin-base64 <mode> <name>`), including GNU `-encoded`
//!   base64 filenames and ASCII preamble skipping.
//! - Exposes parsed header mode (`S_IFREG | mode`) and filename via
//!   [`ReadFilter::header_metadata`].
//! - Bounded lookahead (`MAX_LINE_LENGTH = 128 KiB`) and O(1) streaming memory.
//! - Streaming `uuencode` writer supporting `mode` (octal) and `name` options.

use std::io::Write as _;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

use libarchive_core::codes::FilterCode;
use libarchive_core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use libarchive_core::options::OptionOutcome;

use crate::chain::FilterNode;
use crate::traits::{
    FilterHeaderMetadata, ReadFilter, ReadFilterBidder, ReadStream, WriteFilter, WriteSink,
};

/// Maximum lookahead / line length allowed during bidding and decoding (128 KiB).
pub const MAX_LINE_LENGTH: usize = 128 * 1024;

/// Target decoded output batch size per pull from upstream (64 KiB).
const OUT_BUFF_SIZE: usize = 64 * 1024;

/// Number of raw bytes encoded per UU output line (`'M'` = 45 bytes).
const UU_LINE_BYTES: usize = 45;

/// Flush threshold for buffered encoded output on the write path (64 KiB).
const WRITE_BUFFER_THRESHOLD: usize = 64 * 1024;

/// POSIX regular file mode bit (`S_IFREG`).
const S_IFREG: u32 = 0o100_000;

/// Returns `true` if `b` is a valid UU-encoded character (`0x20..=0x60`).
#[inline]
pub(crate) const fn is_uuchar(b: u8) -> bool {
    b >= 0x20 && b <= 0x60
}

/// Decode a single UU character into its 6-bit value (`((c - 0x20) & 0x3f)`).
#[inline]
pub(crate) const fn uudecode_byte(b: u8) -> u8 {
    b.wrapping_sub(0x20) & 0x3f
}

/// Encode a 6-bit value (`0..=63`) as a UU character (mapping `0` to `` '`' ``).
#[inline]
const fn uuencode_byte(v: u8) -> u8 {
    if v == 0 {
        b'`'
    } else {
        v + 0x20
    }
}

/// Returns `true` if `b` is in the Base64 alphabet or padding `'='`.
#[inline]
pub(crate) const fn is_base64_char(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=')
}

/// Convert a Base64 alphabet byte to its 6-bit numeric value (matching `base64num`).
#[inline]
pub(crate) const fn base64_num(b: u8) -> u32 {
    match b {
        b'A'..=b'Z' => (b - b'A') as u32,
        b'a'..=b'z' => (b - b'a' + 26) as u32,
        b'0'..=b'9' => (b - b'0' + 52) as u32,
        b'+' => 62,
        b'/' => 63,
        _ => 0,
    }
}

/// Parse an octal `mode` filter option identically to `atol8()` in
/// `archive_write_add_filter_uuencode.c` and `archive_write_add_filter_b64encode.c`.
pub(crate) fn parse_octal_mode(value: Option<&str>) -> ArchiveResult<u32> {
    let Some(raw) = value else {
        return Err(ArchiveError::failed(
            ARCHIVE_ERRNO_MISC,
            "mode option requires octal digits",
        ));
    };
    if raw.is_empty() {
        return Err(ArchiveError::failed(
            ARCHIVE_ERRNO_MISC,
            "invalid mode option",
        ));
    }

    let mut acc: i64 = 0;
    for &b in raw.as_bytes() {
        if !(b'0'..=b'7').contains(&b) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "invalid mode option",
            ));
        }
        let digit = i64::from(b - b'0');
        acc = acc
            .checked_mul(8)
            .and_then(|v| v.checked_add(digit))
            .ok_or_else(|| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "invalid mode option"))?;
    }

    if acc < 0 || acc > i64::from(i32::MAX) {
        return Err(ArchiveError::failed(
            ARCHIVE_ERRNO_MISC,
            "invalid mode option",
        ));
    }

    Ok((acc as u32) & 0o777)
}

/// Body encoding declared by a `begin` header line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderEncoding {
    Uu,
    Base64,
}

/// Parsed fields of a `begin[-base64][-encoded] <mode> <name>` header line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedHeader {
    pub encoding: HeaderEncoding,
    pub mode: u32,
    pub name_offset: usize,
    pub encoded_name: bool,
}

/// Parse `begin[-base64][-encoded] <mode> <name>`.
///
/// Mirrors `parse_header()` in `archive_read_support_filter_uu.c`.
pub(crate) fn parse_header(line: &[u8]) -> Option<ParsedHeader> {
    if line.len() < 6 || !line.starts_with(b"begin") {
        return None;
    }

    let mut l = 5usize;
    let mut encoding = HeaderEncoding::Uu;
    let mut encoded_name = false;

    if line[l..].starts_with(b"-base64") {
        encoding = HeaderEncoding::Base64;
        l += 7;
    }
    if line[l..].starts_with(b"-encoded") {
        encoded_name = true;
        l += 8;
    }
    if l >= line.len() || line[l] != b' ' {
        return None;
    }
    l += 1;

    let mut mode: u32 = 0;
    let mut i = l;
    while i < line.len() && (b'0'..=b'7').contains(&line[i]) {
        mode = ((mode << 3) | u32::from(line[i] - b'0')) & 0o777;
        i += 1;
    }

    // Require at least 3 octal digits, a single space, and at least a 1-byte name.
    if i - l < 3 || i + 1 >= line.len() || line[i] != b' ' {
        return None;
    }

    Some(ParsedHeader {
        encoding,
        mode,
        name_offset: i + 1,
        encoded_name,
    })
}

/// Decode a GNU `-encoded` base64 filename, rejecting invalid padding,
/// non-base64 bytes, or embedded NUL bytes.
///
/// Mirrors `decode_name()` in `archive_read_support_filter_uu.c`.
fn decode_name(raw: &[u8]) -> Option<Vec<u8>> {
    let mut len = raw.len();
    if len == 0 || !len.is_multiple_of(4) {
        return None;
    }
    if raw[len - 1] == b'=' {
        len -= 1;
        if raw[len - 1] == b'=' {
            len -= 1;
        }
    }

    let mut out = Vec::with_capacity((len * 3) / 4);
    let mut value: u32 = 0;
    let mut bits: u32 = 0;

    for &b in &raw[..len] {
        if b > 127 || !is_base64_char(b) || b == b'=' {
            return None;
        }
        value = (value << 6) | base64_num(b);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let byte = (value >> bits) as u8;
            value &= (1u32 << bits) - 1;
            if byte == 0 {
                return None;
            }
            out.push(byte);
        }
    }

    Some(out)
}

/// Outcome of scanning ahead for a single ASCII line without consuming bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineSpan {
    /// Found a valid ASCII line at `offset..offset + len`; total bytes
    /// including `\r`, `\n`, or `\r\n` is `unconsumed`.
    Found { len: usize, unconsumed: usize },
    /// Exceeded `MAX_LINE_LENGTH` without seeing a line ending.
    TooLong,
    /// EOF reached, non-ASCII byte encountered, or incomplete buffered line
    /// when `already_parsed` is `true`.
    None,
}

/// Locate the next ASCII line starting at `start` without consuming bytes from
/// `upstream`.
///
/// Mirrors `read_line_ahead()` in `archive_read_support_filter_uu.c`.
fn find_line_ahead(
    upstream: &mut dyn ReadStream,
    already_parsed: bool,
    start: usize,
) -> ArchiveResult<LineSpan> {
    if start >= MAX_LINE_LENGTH {
        return Ok(LineSpan::None);
    }

    let mut step: usize = 160;
    let mut scan_offset = start;
    let mut request: usize = if start == 0 {
        1
    } else {
        start.saturating_add(step).min(MAX_LINE_LENGTH)
    };

    loop {
        let buf = upstream.peek(request)?;
        let eof_reached = buf.len() < request;
        let avail = buf.len().min(MAX_LINE_LENGTH);

        if avail <= scan_offset {
            return Ok(if avail >= MAX_LINE_LENGTH && start == 0 {
                LineSpan::TooLong
            } else {
                LineSpan::None
            });
        }

        let search = &buf[scan_offset..avail];
        let mut found: Option<(usize, usize)> = None;

        if let Some(rel) = search.iter().position(|&c| c == b'\n') {
            let abs = scan_offset + rel;
            if abs > start && buf[abs - 1] == b'\r' {
                found = Some((abs - 1, 2));
            } else {
                found = Some((abs, 1));
            }
        } else if let Some(rel) = search.iter().position(|&c| c == b'\r') {
            let abs = scan_offset + rel;
            if abs == avail - 1 && step > 1 && !eof_reached && avail < MAX_LINE_LENGTH {
                // Ambiguous trailing `\r`: pull 1 more byte to distinguish `\r` vs `\r\n`.
                step = 1;
            } else {
                found = Some((abs, 1));
            }
        }

        if let Some((line_end, nl)) = found {
            let line = &buf[start..line_end];
            // Only printable ASCII + DEL (`0x20..=0x7F`) are valid line bytes.
            if line.iter().any(|&c| !(0x20..=0x7F).contains(&c)) {
                return Ok(LineSpan::None);
            }
            let len = line_end - start;
            return Ok(LineSpan::Found {
                len,
                unconsumed: len + nl,
            });
        }

        if avail >= MAX_LINE_LENGTH {
            return Ok(LineSpan::TooLong);
        }
        // If no newline was found and any scanned byte is outside printable ASCII + DEL
        // (and not a deferred trailing `\r`), no valid ASCII line can exist here.
        if step != 1 && search.iter().any(|&c| !(0x20..=0x7F).contains(&c)) {
            return Ok(LineSpan::None);
        }
        if already_parsed || eof_reached {
            return Ok(LineSpan::None);
        }

        if step != 1 {
            scan_offset = avail;
        }
        let Some(next_req) = avail.checked_add(step) else {
            return Ok(LineSpan::None);
        };
        request = next_req.min(MAX_LINE_LENGTH);
    }
}

/// Shared bidding implementation for UU (`begin `) and Base64 (`begin-base64 `).
///
/// Mirrors `uudecode_bidder_bid()` in `archive_read_support_filter_uu.c`.
pub(crate) fn bid_stream(
    upstream: &mut dyn ReadStream,
    allow_uu: bool,
    allow_b64: bool,
) -> ArchiveResult<i32> {
    let mut offset: usize = 0;
    let mut firstline: i32 = 20;

    let header = loop {
        let LineSpan::Found { len, unconsumed } = find_line_ahead(upstream, false, offset)? else {
            return Ok(0);
        };
        let parsed = {
            let buf = upstream.peek(offset + unconsumed)?;
            parse_header(&buf[offset..offset + len])
        };
        let Some(next_offset) = offset.checked_add(unconsumed) else {
            return Ok(0);
        };
        offset = next_offset;
        if let Some(hdr) = parsed {
            break hdr;
        }
        firstline = 0;
    };

    let LineSpan::Found { len, unconsumed } = find_line_ahead(upstream, false, offset)? else {
        return Ok(0);
    };

    match header.encoding {
        HeaderEncoding::Uu => {
            if !allow_uu {
                return Ok(0);
            }
            let body_ok = {
                let buf = upstream.peek(offset + unconsumed)?;
                let line = &buf[offset..offset + len];
                if line.is_empty() || !is_uuchar(line[0]) {
                    return Ok(0);
                }
                let decoded_len = usize::from(uudecode_byte(line[0]));
                if decoded_len == 0 {
                    // Empty UU-encoded file.
                    return Ok(firstline + 30);
                }
                if decoded_len > UU_LINE_BYTES {
                    return Ok(0);
                }
                let body = &line[1..];
                if decoded_len > body.len() {
                    return Ok(0);
                }
                body[..decoded_len].iter().all(|&c| is_uuchar(c))
            };
            if !body_ok {
                return Ok(0);
            }

            let Some(next_offset) = offset.checked_add(unconsumed) else {
                return Ok(0);
            };
            offset = next_offset;

            let LineSpan::Found {
                len: next_len,
                unconsumed: next_unconsumed,
            } = find_line_ahead(upstream, false, offset)?
            else {
                return Ok(0);
            };
            let buf = upstream.peek(offset + next_unconsumed)?;
            let next_line = &buf[offset..offset + next_len];
            if !next_line.is_empty() && is_uuchar(next_line[0]) {
                Ok(firstline + 30)
            } else {
                Ok(0)
            }
        }
        HeaderEncoding::Base64 => {
            if !allow_b64 {
                return Ok(0);
            }
            let buf = upstream.peek(offset + unconsumed)?;
            let line = &buf[offset..offset + len];
            if line == b"====" {
                return Ok(firstline + 40);
            }
            if line.iter().all(|&c| is_base64_char(c)) {
                Ok(firstline + 30)
            } else {
                Ok(0)
            }
        }
    }
}

/// Bidder for UU (`begin`) and Base64 (`begin-base64`) encoded streams.
///
/// Matches `archive_read_support_filter_uu.c` in libarchive 3.8.12.
#[derive(Debug, Default, Clone, Copy)]
pub struct UuReadBidder;

impl UuReadBidder {
    /// Construct a new `uu` read filter bidder.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl ReadFilterBidder for UuReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Uu
    }

    #[inline]
    fn name(&self) -> &str {
        "uu"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        bid_stream(upstream, true, true)
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(UuReadFilter::new(upstream)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodeState {
    FindHead,
    ReadUu,
    UuEnd,
    ReadBase64,
    Ignore,
}

/// Streaming decoder for UU (`begin`) and POSIX Base64 (`begin-base64`) streams.
///
/// Reports `FilterCode::Uu` and `"uu"` for both variants, matching libarchive
/// 3.8.12 (`ARCHIVE_VERSION_NUMBER < 4000000`).
pub struct UuReadFilter<'a> {
    upstream: Box<FilterNode<'a>>,
    state: DecodeState,
    mode: Option<u32>,
    name: Option<Vec<u8>>,
    out_buf: Vec<u8>,
    out_pos: usize,
}

impl<'a> UuReadFilter<'a> {
    /// Wrap `upstream` in a streaming UU/Base64 decoder.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self {
            upstream,
            state: DecodeState::FindHead,
            mode: None,
            name: None,
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }

    /// Fill `self.out_buf` with decoded bytes from upstream lines.
    fn fill_output(&mut self) -> ArchiveResult<()> {
        self.out_buf.clear();
        self.out_pos = 0;

        while self.state != DecodeState::Ignore {
            let span = find_line_ahead(self.upstream.as_mut(), !self.out_buf.is_empty(), 0)?;
            let (len, unconsumed) = match span {
                LineSpan::Found { len, unconsumed } => (len, unconsumed),
                LineSpan::TooLong => {
                    return Err(ArchiveError::file_format("Invalid format data"));
                }
                LineSpan::None => {
                    if !self.out_buf.is_empty() {
                        break;
                    }
                    if self.state != DecodeState::FindHead {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Insufficient compressed data",
                        ));
                    }
                    self.state = DecodeState::Ignore;
                    break;
                }
            };

            match self.state {
                DecodeState::Ignore => break,
                DecodeState::FindHead => {
                    let parsed = {
                        let buf = self.upstream.peek(unconsumed)?;
                        let line = &buf[..len];
                        if let Some(hdr) = parse_header(line) {
                            let raw_name = &line[hdr.name_offset..];
                            let decoded_name = if raw_name.is_empty() {
                                None
                            } else if hdr.encoded_name {
                                let Some(decoded) = decode_name(raw_name) else {
                                    return Err(ArchiveError::file_format(
                                        "Invalid base64-encoded filename",
                                    ));
                                };
                                Some(decoded)
                            } else {
                                Some(raw_name.to_vec())
                            };
                            Some((hdr, decoded_name))
                        } else {
                            None
                        }
                    };

                    if let Some((hdr, decoded_name)) = parsed {
                        self.state = match hdr.encoding {
                            HeaderEncoding::Uu => DecodeState::ReadUu,
                            HeaderEncoding::Base64 => DecodeState::ReadBase64,
                        };
                        self.mode = Some(hdr.mode);
                        if decoded_name.is_some() {
                            self.name = decoded_name;
                        }
                    }
                }
                DecodeState::ReadUu => {
                    // A single UU line decodes to at most 63 bytes.
                    if !self.out_buf.is_empty()
                        && self.out_buf.len().saturating_add(64) > OUT_BUFF_SIZE
                    {
                        break;
                    }

                    let buf = self.upstream.peek(unconsumed)?;
                    let line = &buf[..len];
                    if line.is_empty() || !is_uuchar(line[0]) {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Insufficient compressed data",
                        ));
                    }

                    let mut remaining = usize::from(uudecode_byte(line[0]));
                    let mut body = &line[1..];
                    if remaining > body.len() {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Insufficient compressed data",
                        ));
                    }

                    if remaining == 0 {
                        self.state = DecodeState::UuEnd;
                    } else {
                        while remaining > 0 {
                            if body.len() < 2 || !is_uuchar(body[0]) || !is_uuchar(body[1]) {
                                break;
                            }
                            let mut n = (u32::from(uudecode_byte(body[0])) << 18)
                                | (u32::from(uudecode_byte(body[1])) << 12);
                            body = &body[2..];
                            self.out_buf.push((n >> 16) as u8);
                            remaining -= 1;

                            if remaining > 0 {
                                if body.is_empty() || !is_uuchar(body[0]) {
                                    break;
                                }
                                n |= u32::from(uudecode_byte(body[0])) << 6;
                                body = &body[1..];
                                self.out_buf.push(((n >> 8) & 0xff) as u8);
                                remaining -= 1;
                            }

                            if remaining > 0 {
                                if body.is_empty() || !is_uuchar(body[0]) {
                                    break;
                                }
                                n |= u32::from(uudecode_byte(body[0]));
                                body = &body[1..];
                                self.out_buf.push((n & 0xff) as u8);
                                remaining -= 1;
                            }
                        }

                        if remaining != 0 {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "Insufficient compressed data",
                            ));
                        }
                    }
                }
                DecodeState::UuEnd => {
                    let is_end = {
                        let buf = self.upstream.peek(unconsumed)?;
                        &buf[..len] == b"end"
                    };
                    if is_end {
                        self.state = DecodeState::Ignore;
                    } else {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Insufficient compressed data",
                        ));
                    }
                }
                DecodeState::ReadBase64 => {
                    let max_decoded = (len / 4).saturating_mul(3).saturating_add(3);
                    if !self.out_buf.is_empty()
                        && self.out_buf.len().saturating_add(max_decoded) > OUT_BUFF_SIZE
                    {
                        break;
                    }

                    let buf = self.upstream.peek(unconsumed)?;
                    let line = &buf[..len];
                    if line.len() >= 3 && line.starts_with(b"===") {
                        self.state = DecodeState::Ignore;
                    } else if !line.is_empty()
                        && line.len().is_multiple_of(4)
                        && line[0] != b'='
                        && STANDARD.decode_vec(line, &mut self.out_buf).is_ok()
                    {
                        // Fast bulk decode succeeded.
                    } else {
                        let mut pos = 0usize;
                        while pos < line.len() {
                            if line[pos] == b'=' {
                                break;
                            }
                            if pos + 2 > line.len()
                                || !is_base64_char(line[pos])
                                || !is_base64_char(line[pos + 1])
                                || line[pos + 1] == b'='
                            {
                                break;
                            }
                            let mut n =
                                (base64_num(line[pos]) << 18) | (base64_num(line[pos + 1]) << 12);
                            pos += 2;
                            self.out_buf.push((n >> 16) as u8);

                            if pos < line.len() {
                                if line[pos] == b'=' || !is_base64_char(line[pos]) {
                                    break;
                                }
                                n |= base64_num(line[pos]) << 6;
                                pos += 1;
                                self.out_buf.push(((n >> 8) & 0xff) as u8);
                            }

                            if pos < line.len() {
                                if line[pos] == b'=' || !is_base64_char(line[pos]) {
                                    break;
                                }
                                n |= base64_num(line[pos]);
                                pos += 1;
                                self.out_buf.push((n & 0xff) as u8);
                            }
                        }

                        if pos < line.len() && line[pos] != b'=' {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "Insufficient compressed data",
                            ));
                        }
                    }
                }
            }

            self.upstream.consume(unconsumed as u64)?;
        }

        Ok(())
    }

    /// Fast bulk Base64 decoder that processes an entire peeked upstream chunk
    /// directly into `dst`, avoiding per-line `peek`/`consume` and intermediate
    /// buffer copies. Falls back to [`Self::fill_output`] on partial/unusual
    /// lines or errors so edge-case semantics stay identical.
    fn decode_base64_direct(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        let mut dst_pos = 0usize;
        let mut cursor = 0usize;

        {
            let buf = self.upstream.peek(1)?;
            if buf.is_empty() {
                return Ok(0);
            }

            while cursor < buf.len() {
                let rem = &buf[cursor..];
                let dst_rem = dst.len() - dst_pos;

                // Hot path: standard 76-char Base64 line terminated by '\n' (57 decoded bytes).
                if rem.len() > 76
                    && rem[76] == b'\n'
                    && dst_rem >= 60
                    && rem[0] != b'='
                    && rem[75] != b'='
                {
                    if let Ok(57) = STANDARD.decode_slice(&rem[..76], &mut dst[dst_pos..]) {
                        dst_pos += 57;
                        cursor += 77;
                        continue;
                    }
                }

                // General fast line scan for other line lengths (e.g. 60/64 chars, CRLF, trailer).
                let Some(rel) = rem.iter().position(|&b| b == b'\n' || b == b'\r') else {
                    break;
                };
                let nl = if rem[rel] == b'\r' {
                    if rel + 1 == rem.len() {
                        // Ambiguous trailing '\r'; defer to `find_line_ahead`.
                        break;
                    }
                    if rem[rel + 1] == b'\n' {
                        2
                    } else {
                        1
                    }
                } else {
                    1
                };
                let line = &rem[..rel];
                let line_unconsumed = rel + nl;

                if line.len() >= 3 && line.starts_with(b"===") {
                    if line.iter().all(|&c| (0x20..=0x7F).contains(&c)) {
                        self.state = DecodeState::Ignore;
                        cursor += line_unconsumed;
                    }
                    break;
                }

                if line.is_empty() {
                    cursor += line_unconsumed;
                    continue;
                }

                let max_decoded = (line.len() / 4).saturating_mul(3).saturating_add(4);
                if dst_rem < max_decoded {
                    break;
                }

                if line.len().is_multiple_of(4) && line[0] != b'=' {
                    if let Ok(n) = STANDARD.decode_slice(line, &mut dst[dst_pos..]) {
                        dst_pos += n;
                        cursor += line_unconsumed;
                        continue;
                    }
                }

                // Unusual padding, non-multiple-of-4 line, or error: defer to scalar path.
                break;
            }
        }

        if cursor > 0 {
            self.upstream.consume(cursor as u64)?;
        }
        Ok(dst_pos)
    }
}

impl ReadFilter for UuReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Uu
    }

    #[inline]
    fn name(&self) -> &str {
        "uu"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }

        if self.out_pos >= self.out_buf.len() {
            if self.state == DecodeState::Ignore {
                return Ok(0);
            }
            if self.state == DecodeState::ReadBase64 && dst.len() >= 64 {
                let direct = self.decode_base64_direct(dst)?;
                if direct > 0 || self.state == DecodeState::Ignore {
                    return Ok(direct);
                }
            }
            self.fill_output()?;
        }

        let avail = self.out_buf.len().saturating_sub(self.out_pos);
        if avail == 0 {
            return Ok(0);
        }

        let n = avail.min(dst.len());
        dst[..n].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + n]);
        self.out_pos += n;
        if self.out_pos == self.out_buf.len() {
            self.out_buf.clear();
            self.out_pos = 0;
        }
        Ok(n)
    }

    fn header_metadata(&self) -> Option<FilterHeaderMetadata> {
        if self.mode.is_none() && self.name.is_none() {
            return None;
        }
        Some(FilterHeaderMetadata {
            pathname: self.name.clone(),
            mtime: None,
            mtime_nsec: 0,
            filetype: self.mode.map(|_| S_IFREG),
            mode: self.mode.map(|m| S_IFREG | m),
        })
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.upstream.close()
    }
}

/// Encode a single UU line (`chunk.len() <= 45`) into `out`.
///
/// Mirrors `uu_encode()` in `archive_write_add_filter_uuencode.c`.
fn uu_encode_line(out: &mut Vec<u8>, chunk: &[u8]) {
    out.push(uuencode_byte(chunk.len() as u8));

    let (triples, rem) = chunk.as_chunks::<3>();
    for &[b0, b1, b2] in triples {
        out.push(uuencode_byte(b0 >> 2));
        out.push(uuencode_byte(((b0 & 0x03) << 4) | ((b1 & 0xf0) >> 4)));
        out.push(uuencode_byte(((b1 & 0x0f) << 2) | ((b2 & 0xc0) >> 6)));
        out.push(uuencode_byte(b2 & 0x3f));
    }

    match rem {
        [b0] => {
            out.push(uuencode_byte(b0 >> 2));
            out.push(uuencode_byte((b0 & 0x03) << 4));
            out.push(b'`');
            out.push(b'`');
        }
        [b0, b1] => {
            out.push(uuencode_byte(b0 >> 2));
            out.push(uuencode_byte(((b0 & 0x03) << 4) | ((b1 & 0xf0) >> 4)));
            out.push(uuencode_byte((b1 & 0x0f) << 2));
            out.push(b'`');
        }
        _ => {}
    }

    out.push(b'\n');
}

/// Streaming write filter producing classic UU-encoded output
/// (`archive_write_add_filter_uuencode.c`).
#[derive(Debug, Clone)]
pub struct UuWriteFilter {
    mode: u32,
    name: String,
    encoded_buf: Vec<u8>,
    hold: [u8; UU_LINE_BYTES],
    hold_len: usize,
}

impl Default for UuWriteFilter {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl UuWriteFilter {
    /// Construct a `uuencode` write filter with libarchive defaults (`mode = 0644`, `name = "-"`).
    pub fn new() -> Self {
        Self {
            mode: 0o644,
            name: "-".to_owned(),
            encoded_buf: Vec::new(),
            hold: [0u8; UU_LINE_BYTES],
            hold_len: 0,
        }
    }

    /// Return the configured header permission bits (`0o000..=0o777`).
    #[inline]
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    /// Return the configured header filename.
    #[inline]
    pub fn file_name(&self) -> &str {
        &self.name
    }

    fn flush_if_full(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.encoded_buf.len() >= WRITE_BUFFER_THRESHOLD {
            next.write_all(&self.encoded_buf)?;
            self.encoded_buf.clear();
        }
        Ok(())
    }
}

impl WriteFilter for UuWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Uu
    }

    #[inline]
    fn name(&self) -> &str {
        "uuencode"
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "mode" => {
                self.mode = parse_octal_mode(value)?;
                Ok(OptionOutcome::Ok)
            }
            "name" => {
                let Some(val) = value else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "name option requires a string",
                    ));
                };
                self.name = val.to_owned();
                Ok(OptionOutcome::Ok)
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn open(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        self.encoded_buf.clear();
        self.hold_len = 0;
        let _ = writeln!(&mut self.encoded_buf, "begin {:o} {}", self.mode, self.name);
        Ok(())
    }

    fn write(&mut self, mut data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if data.is_empty() {
            return Ok(());
        }

        if self.hold_len > 0 {
            let need = UU_LINE_BYTES - self.hold_len;
            let take = need.min(data.len());
            self.hold[self.hold_len..self.hold_len + take].copy_from_slice(&data[..take]);
            self.hold_len += take;
            data = &data[take..];

            if self.hold_len < UU_LINE_BYTES {
                return Ok(());
            }

            let line = self.hold;
            uu_encode_line(&mut self.encoded_buf, &line);
            self.hold_len = 0;
            self.flush_if_full(next)?;
        }

        let (chunks, rem) = data.as_chunks::<UU_LINE_BYTES>();
        for chunk in chunks {
            uu_encode_line(&mut self.encoded_buf, chunk);
            self.flush_if_full(next)?;
        }

        if !rem.is_empty() {
            self.hold[..rem.len()].copy_from_slice(rem);
            self.hold_len = rem.len();
        }

        Ok(())
    }

    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.encoded_buf.is_empty() {
            next.write_all(&self.encoded_buf)?;
            self.encoded_buf.clear();
        }
        Ok(())
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.hold_len > 0 {
            let line = self.hold;
            let len = self.hold_len;
            uu_encode_line(&mut self.encoded_buf, &line[..len]);
            self.hold_len = 0;
        }
        self.encoded_buf.extend_from_slice(b"`\nend\n");
        // Disable final-block zero padding, matching archive_filter_uuencode_close().
        next.set_bytes_in_last_block(1);
        if !self.encoded_buf.is_empty() {
            next.write_all(&self.encoded_buf)?;
            self.encoded_buf.clear();
        }
        Ok(())
    }
}

/// Construct a boxed `uu` read filter bidder.
pub fn read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(UuReadBidder::new())
}

/// Construct a boxed `uuencode` write filter.
pub fn write_filter() -> Box<dyn WriteFilter> {
    Box::new(UuWriteFilter::new())
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use libarchive_core::codes::FilterCode;
    use libarchive_core::error::ArchiveStatus;
    use libarchive_core::options::OptionOutcome;

    use crate::chain::{FilterChain, WriteFilterChain};
    use crate::none::{SliceReadSource, VecWriteSink};
    use crate::traits::BlockConfig;

    use super::*;

    fn encode_uu(data: &[u8], mode: Option<&str>, name: Option<&str>) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut chain = WriteFilterChain::from_writer(&mut out)
                .with_block_config(BlockConfig::unbuffered());
            chain.add_filter_by_name("uuencode").unwrap();
            if let Some(m) = mode {
                assert_eq!(
                    chain.set_option(Some("uuencode"), "mode", Some(m)).unwrap(),
                    OptionOutcome::Ok
                );
            }
            if let Some(n) = name {
                assert_eq!(
                    chain.set_option(Some("uuencode"), "name", Some(n)).unwrap(),
                    OptionOutcome::Ok
                );
            }
            chain.open().unwrap();
            // Feed in uneven chunks to exercise `hold` buffering.
            for chunk in data.chunks(17) {
                chain.write(chunk).unwrap();
            }
            chain.close().unwrap();
        }
        out
    }

    #[test]
    fn uuencode_exact_wire_format_and_roundtrip() {
        let encoded = encode_uu(b"Cat", Some("755"), Some("cat.txt"));
        // 3 bytes "Cat" (0x43, 0x61, 0x74):
        // len 3 -> '#' (0x23)
        // 0x43 >> 2 = 0x10 -> '0'
        // ((0x43 & 3) << 4) | (0x61 >> 4) = 0x36 -> 'V'
        // ((0x61 & 0xf) << 2) | (0x74 >> 6) = 0x05 -> '%'
        // 0x74 & 0x3f = 0x34 -> 'T'
        assert_eq!(
            String::from_utf8(encoded.clone()).unwrap(),
            "begin 755 cat.txt\n#0V%T\n`\nend\n"
        );

        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Uu).unwrap();
        let mut chain = builder.open_slice(&encoded).unwrap();
        assert_eq!(chain.active_filter_codes(), vec![FilterCode::Uu]);
        assert_eq!(chain.active_filter_names(), vec!["uu"]);

        let mut decoded = Vec::new();
        chain.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"Cat");

        let meta = chain.header_metadata().unwrap();
        assert_eq!(meta.pathname.as_deref(), Some(b"cat.txt".as_slice()));
        assert_eq!(meta.mode, Some(S_IFREG | 0o755));
        assert_eq!(meta.filetype, Some(S_IFREG));
    }

    #[test]
    fn uu_roundtrip_empty_small_large_and_chunked_1byte() {
        // Empty payload
        let empty_enc = encode_uu(b"", None, None);
        assert_eq!(empty_enc, b"begin 644 -\n`\nend\n");
        let mut builder = FilterChain::builder();
        builder.support_filter_all().unwrap();
        let mut chain = builder.open_slice(&empty_enc).unwrap();
        assert_eq!(chain.active_filter_codes(), vec![FilterCode::Uu]);
        let mut decoded = Vec::new();
        chain.read_to_end(&mut decoded).unwrap();
        assert!(decoded.is_empty());

        // Remainder lengths 1, 2, 3, 44, 45, 46, and multi-block 200 KiB payload
        let sizes = [1usize, 2, 3, 44, 45, 46, 128, 200 * 1024 + 13];
        for size in sizes {
            let payload: Vec<u8> = (0..size).map(|i| ((i * 131 + 7) & 0xff) as u8).collect();
            let encoded = encode_uu(&payload, None, Some("blob.bin"));

            let mut b = FilterChain::builder();
            b.support_filter_by_code(FilterCode::Uu).unwrap();
            let mut reader = b.open_slice(&encoded).unwrap();
            let mut out = Vec::new();
            reader.read_to_end(&mut out).unwrap();
            assert_eq!(out, payload, "mismatch for size {size}");
        }

        // 1-byte upstream chunking + 1-byte caller read buffer
        let payload = b"The quick brown fox jumps over the lazy dog.\x00\xff\x01\xfe";
        let encoded = encode_uu(payload, Some("600"), Some("tiny"));
        let mut b = FilterChain::builder();
        b.support_filter_by_code(FilterCode::Uu).unwrap();
        let mut chain = b
            .open(Box::new(SliceReadSource::new(&encoded).with_chunk_size(1)))
            .unwrap();
        let mut out = Vec::new();
        let mut one = [0u8; 1];
        loop {
            let n = chain.read_into(&mut one).unwrap();
            if n == 0 {
                break;
            }
            out.push(one[0]);
        }
        assert_eq!(out, payload);
    }

    #[test]
    fn uu_preamble_crlf_cr_encoded_filename_and_trailing_text() {
        // Email-style ASCII preamble, CRLF line endings, GNU -encoded filename,
        // and trailing signature after `end`.
        // "hello world" in base64 = "aGVsbG8gd29ybGQ="
        let wire = concat!(
            "From: alice@example.com\r\n",
            "Subject: attachment\r\n",
            "\r\n",
            "begin-encoded 0640 aGVsbG8gd29ybGQ=\r\n",
            "#0V%T\r\n",
            "`\r\n",
            "end\r\n",
            "-- \r\n",
            "signature ignored\r\n",
        );

        let mut b = FilterChain::builder();
        b.support_filter_all().unwrap();
        let mut chain = b.open_slice(wire.as_bytes()).unwrap();
        assert_eq!(chain.active_filter_codes(), vec![FilterCode::Uu]);

        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"Cat");

        let meta = chain.header_metadata().unwrap();
        assert_eq!(meta.pathname.as_deref(), Some(b"hello world".as_slice()));
        assert_eq!(meta.mode, Some(S_IFREG | 0o640));

        // CR-only line endings (classic Mac)
        let cr_wire = b"begin 644 cr.txt\r#0V%T\r`\rend\r";
        let mut b2 = FilterChain::builder();
        b2.support_filter_by_code(FilterCode::Uu).unwrap();
        let mut chain2 = b2.open_slice(cr_wire).unwrap();
        let mut out2 = Vec::new();
        chain2.read_to_end(&mut out2).unwrap();
        assert_eq!(out2, b"Cat");
    }

    #[test]
    fn uu_invalid_encoded_filename_and_truncated_streams_fail_cleanly() {
        // Embedded NUL in base64-encoded filename ("AA==" decodes to 0x00)
        let bad_nul_name = b"begin-encoded 644 AA==\n#0V%T\n`\nend\n";
        let mut b = FilterChain::builder();
        b.support_filter_by_code(FilterCode::Uu).unwrap();
        let err = match b.open_slice(bad_nul_name) {
            Ok(_) => panic!("expected error for embedded NUL filename"),
            Err(e) => e,
        };
        assert_eq!(err.status(), ArchiveStatus::Fatal);
        assert!(err.message().contains("base64-encoded filename"));

        // Invalid base64 length in -encoded filename
        let bad_len_name = b"begin-encoded 644 abc\n#0V%T\n`\nend\n";
        let mut b2 = FilterChain::builder();
        b2.support_filter_by_code(FilterCode::Uu).unwrap();
        assert!(b2.open_slice(bad_len_name).is_err());

        // Missing `end` trailer (detected either during open lookahead or read)
        let missing_end = b"begin 644 x\n#0V%T\n`\n";
        let mut b3 = FilterChain::builder();
        b3.support_filter_by_code(FilterCode::Uu).unwrap();
        let err3 = match b3.open_slice(missing_end) {
            Err(e) => e.to_string(),
            Ok(mut chain3) => {
                let mut tmp = Vec::new();
                chain3.read_to_end(&mut tmp).unwrap_err().to_string()
            }
        };
        assert!(err3.contains("Insufficient compressed data"));

        // Large truncated binary stream (open succeeds in O(1); read_to_end catches missing trailer)
        let mut large_payload = vec![b'Z'; 80 * 1024];
        large_payload[0] = 0x00;
        let mut large_trunc = encode_uu(&large_payload, None, Some("trunc.bin"));
        large_trunc.truncate(large_trunc.len() - 6); // strip "`\nend\n"
        let mut b3b = FilterChain::builder();
        b3b.support_filter_by_code(FilterCode::Uu).unwrap();
        let mut chain3b = b3b.open_slice(&large_trunc).unwrap();
        let mut tmp3b = Vec::new();
        let err3b = chain3b.read_to_end(&mut tmp3b).unwrap_err();
        assert!(err3b.to_string().contains("Insufficient compressed data"));

        // Line exceeding MAX_LINE_LENGTH without newline
        let mut too_long = b"begin 644 big\n#0V%T\n".to_vec();
        too_long.resize(too_long.len() + MAX_LINE_LENGTH + 16, b'M');
        let mut b4 = FilterChain::builder();
        b4.append_filter_by_code(FilterCode::Uu).unwrap();
        let mut chain4 = b4.open_slice(&too_long).unwrap();
        let mut tmp4 = Vec::new();
        let err4 = chain4.read_to_end(&mut tmp4).unwrap_err();
        assert!(err4.to_string().contains("Invalid format data"));
    }

    #[test]
    fn uu_options_validation() {
        let mut wchain = WriteFilterChain::new(Box::new(VecWriteSink::new()));
        wchain.add_filter_by_name("uuencode").unwrap();

        assert_eq!(
            wchain
                .set_option(Some("uuencode"), "mode", Some("0755"))
                .unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            wchain
                .set_option(Some("uuencode"), "name", Some("archive.tar"))
                .unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            wchain
                .set_option(Some("uuencode"), "unknown", Some("1"))
                .unwrap(),
            OptionOutcome::UnknownOption
        );

        // Missing / invalid mode & missing name fail cleanly
        assert_eq!(
            wchain
                .set_option(Some("uuencode"), "mode", None)
                .unwrap_err()
                .status(),
            ArchiveStatus::Failed
        );
        assert_eq!(
            wchain
                .set_option(Some("uuencode"), "mode", Some("899"))
                .unwrap_err()
                .status(),
            ArchiveStatus::Failed
        );
        assert_eq!(
            wchain
                .set_option(Some("uuencode"), "mode", Some(""))
                .unwrap_err()
                .status(),
            ArchiveStatus::Failed
        );
        assert_eq!(
            wchain
                .set_option(Some("uuencode"), "name", None)
                .unwrap_err()
                .status(),
            ArchiveStatus::Failed
        );
    }

    #[test]
    fn uu_stacked_double_layer_auto_bidding() {
        let inner = encode_uu(b"layered payload!", Some("644"), Some("inner"));
        let outer = encode_uu(&inner, Some("600"), Some("outer"));

        let mut b = FilterChain::builder();
        b.support_filter_all().unwrap();
        let mut chain = b.open_slice(&outer).unwrap();
        assert_eq!(
            chain.active_filter_codes(),
            vec![FilterCode::Uu, FilterCode::Uu]
        );
        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"layered payload!");
    }

    #[test]
    fn uuencode_default_blocking_disables_last_block_padding() {
        let mut out = Vec::new();
        {
            // Default BlockConfig (bytes_per_block = 10240, bytes_in_last_block = -1)
            let mut chain = WriteFilterChain::from_writer(&mut out);
            chain.add_filter_by_name("uuencode").unwrap();
            chain.open().unwrap();
            chain.write(b"Cat").unwrap();
            chain.close().unwrap();
            assert_eq!(chain.bytes_in_last_block(), 1);
        }
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "begin 644 -\n#0V%T\n`\nend\n"
        );
    }
}
