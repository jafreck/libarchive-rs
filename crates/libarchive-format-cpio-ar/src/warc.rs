//! Streaming WARC (ISO 28500: WARC/0.12 through WARC/1.0 and WARC/1.1)
//! [`ReadFormat`] and [`WriteFormat`] implementations matching:
//! - `libarchive/archive_read_support_format_warc.c`
//! - `libarchive/archive_write_set_format_warc.c`
//!
//! All parsing, timestamp conversion, UUID v4 generation, and payload
//! streaming operate in O(1) memory with bounded header buffers in 100% safe
//! Rust (`#![forbid(unsafe_code)]`).

use std::borrow::Cow;
use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use libarchive_core::codes::FormatCode;
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
    ARCHIVE_ERRNO_PROGRAMMER,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::time::{civil_to_unix_raw, unix_to_civil};
use libarchive_core::version::ARCHIVE_VERSION_ONLY_STRING;
use libarchive_engine::read::{
    ArchiveReader, ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory,
};
use libarchive_engine::write::{ArchiveWriter, WriteContext, WriteFormat, WriteFormatFactory};
use libarchive_engine::ReadStream;
use libarchive_entry::entry::{ArchiveEntry, AE_IFREG};

// ---------------------------------------------------------------------------
// Constants & bounds
// ---------------------------------------------------------------------------

/// Minimum bytes needed to identify a WARC version line (`"WARC/X.Y\r\n\r\n"`).
const HDR_PROBE_LEN: usize = 12;

/// Maximum accepted WARC record header size (1 MiB, matching C `HDR_MAX_LEN`).
const HDR_MAX_LEN: usize = 1024 * 1024;

/// Minimum supported encoded WARC version (`WARC/0.12` -> `1200`).
const WARC_MIN_VERSION: u32 = 1200;

/// Maximum supported encoded WARC version (`WARC/1.1` -> `10100`).
const WARC_MAX_VERSION: u32 = 10100;

/// Bounded per-call read chunk size (64 KiB) for O(1) streaming memory.
const WARC_STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Maximum generated WARC write header size (`WARC_HEADER_MAX_SIZE` in C).
const WARC_HEADER_MAX_SIZE: usize = 512;

/// Default `warcinfo` payload emitted once per archive unless `omit-warcinfo`.
const WARCINFO_PAYLOAD_PREFIX: &str = "software: libarchive/";
const WARCINFO_PAYLOAD_SUFFIX: &str = "\r\nformat: WARC file version 1.0\r\n";

/// WARC record types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WarcType {
    None,
    Info,
    Resource,
    Response,
}

// ---------------------------------------------------------------------------
// Shared parsing helpers (WARC reader)
// ---------------------------------------------------------------------------

/// Find the first occurrence of `needle` in `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Find `\r\n\r\n` header terminator and return the byte index immediately
/// AFTER the `\r\n\r\n` sequence (matching `warc_find_eoh`).
fn warc_find_eoh(buf: &[u8]) -> Option<usize> {
    find_subslice(buf, b"\r\n\r\n").map(|pos| pos + 4)
}

/// Find `\r\n` line terminator and return its starting byte index.
fn warc_find_eol(buf: &[u8]) -> Option<usize> {
    find_subslice(buf, b"\r\n")
}

/// Locate a named WARC header field `"\r\n<field_name>:"` (ASCII
/// case-insensitive on the field name per ISO 28500) and return the value
/// slice up to `\r\n` (excluding the trailing `\r\n`).
fn warc_find_header_value<'a>(buf: &'a [u8], field_name: &[u8]) -> Option<&'a [u8]> {
    // Pattern is `\r\n` + `field_name` + `:`.
    let pat_len = 2 + field_name.len() + 1;
    if buf.len() < pat_len {
        return None;
    }

    let mut pos = 0usize;
    while pos + pat_len <= buf.len() {
        if buf[pos] == b'\r'
            && buf[pos + 1] == b'\n'
            && buf[pos + 2 + field_name.len()] == b':'
            && buf[pos + 2..pos + 2 + field_name.len()].eq_ignore_ascii_case(field_name)
        {
            let val_start = pos + pat_len;
            let rest = &buf[val_start..];
            let eol = warc_find_eol(rest)?;
            return Some(&rest[..eol]);
        }
        pos += 1;
    }
    None
}

/// Parse WARC version line (`"WARC/M.m\r\n"` or `"WARC/M.mm\r\n"`).
///
/// Encoding matches `warc_read_version` in `archive_read_support_format_warc.c`:
/// - `WARC/0.12\r\n` -> `1200`
/// - `WARC/1.0\r\n` -> `10000`
/// - `WARC/1.1\r\n` -> `10100`
/// - Returns `0` on invalid magic, syntax, or terminator.
fn warc_read_version(buf: &[u8]) -> u32 {
    const MAGIC: &[u8] = b"WARC/";
    if buf.len() < HDR_PROBE_LEN || !buf.starts_with(MAGIC) {
        return 0;
    }

    let rest = &buf[MAGIC.len()..];
    if !(rest[0].is_ascii_digit() && rest[1] == b'.' && rest[2].is_ascii_digit()) {
        return 0;
    }

    let (ver, end) = if rest[3].is_ascii_digit() {
        let v = u32::from(rest[0] - b'0') * 10_000
            + u32::from(rest[2] - b'0') * 1_000
            + u32::from(rest[3] - b'0') * 100;
        (v, 1usize)
    } else {
        let v = u32::from(rest[0] - b'0') * 10_000 + u32::from(rest[2] - b'0') * 100;
        (v, 0usize)
    };

    let term = &rest[3 + end..];
    if ver >= WARC_MIN_VERSION {
        if term.starts_with(b"\r\n") {
            ver
        } else {
            0
        }
    } else if term.first().is_some_and(|&c| c == b' ' || c == b'\t') {
        ver
    } else {
        0
    }
}

/// Parse `WARC-Type` header value.
fn warc_read_type(buf: &[u8]) -> WarcType {
    let Some(mut val) = warc_find_header_value(buf, b"WARC-Type") else {
        return WarcType::None;
    };
    while let Some(&b) = val.first() {
        if b == b' ' || b == b'\t' {
            val = &val[1..];
        } else {
            break;
        }
    }
    match val {
        b"resource" => WarcType::Resource,
        b"response" => WarcType::Response,
        _ => WarcType::None,
    }
}

/// Extract a usable archive pathname from `WARC-Target-URI`.
///
/// Matches `warc_read_uri` in `archive_read_support_format_warc.c`:
/// - `file://<path>` preserves `<path>` as-is.
/// - `http(s)://<host>/<path>` and `ftp(s)://<host>/<path>` strip the scheme
///   and authority up through the first `'/'`.
/// - Rejects URIs containing whitespace, NUL bytes, or unsupported schemes.
fn warc_read_uri(buf: &[u8]) -> Option<Vec<u8>> {
    let mut val = warc_find_header_value(buf, b"WARC-Target-URI")?;
    while let Some(&b) = val.first() {
        if b == b' ' || b == b'\t' {
            val = &val[1..];
        } else {
            break;
        }
    }

    let sep = find_subslice(val, b"://")?;

    // Spaces inside a URI are not allowed.
    if val
        .iter()
        .any(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r'))
    {
        return None;
    }

    // Shortest supported scheme is 3 bytes ("ftp").
    if sep < 3 {
        return None;
    }

    let after_sep = &val[sep + 3..];
    let uri = if val.starts_with(b"file") {
        after_sep
    } else if val.starts_with(b"http") || val.starts_with(b"ftp") {
        // Skip the domain and the first '/'.
        match after_sep.iter().position(|&b| b == b'/') {
            Some(slash) => &after_sep[slash + 1..],
            None => b"",
        }
    } else {
        return None;
    };

    if uri.contains(&0) {
        return None;
    }

    Some(uri.to_vec())
}

/// Parse non-negative `Content-Length` using checked arithmetic.
fn warc_read_length(buf: &[u8]) -> Option<i64> {
    let mut val = warc_find_header_value(buf, b"Content-Length")?;
    while let Some(&b) = val.first() {
        if b == b' ' || b == b'\t' {
            val = &val[1..];
        } else {
            break;
        }
    }
    if val.is_empty() {
        return None;
    }

    let mut len = 0i64;
    for &b in val {
        if !b.is_ascii_digit() {
            return None;
        }
        let digit = i64::from(b - b'0');
        len = len.checked_mul(10)?.checked_add(digit)?;
    }
    Some(len)
}

/// Parse a bounded decimal integer matching `strtoi_lim`.
fn parse_uint_lim(bytes: &[u8], llim: u32, ulim: u32) -> Option<(u32, &[u8])> {
    let mut res = 0u32;
    let mut rulim = ulim.max(10);
    let mut idx = 0usize;

    while idx < bytes.len()
        && rulim > 0
        && res.checked_mul(10).is_some_and(|v| v <= ulim)
        && bytes[idx].is_ascii_digit()
    {
        res = res * 10 + u32::from(bytes[idx] - b'0');
        idx += 1;
        rulim /= 10;
    }

    if idx == 0 || res < llim || res > ulim {
        return None;
    }
    Some((res, &bytes[idx..]))
}

/// Parse an ISO 8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff...]Z`),
/// supporting both WARC/1.0 integer seconds and WARC/1.1 fractional seconds.
///
/// Returns `(unix_seconds, nanoseconds)`.
fn parse_iso_utc_time(mut s: &[u8]) -> Option<(i64, i64)> {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }

    let (year, rest) = parse_uint_lim(s, 1583, 4095)?;
    let rest = rest.strip_prefix(b"-")?;
    let (month, rest) = parse_uint_lim(rest, 1, 12)?;
    let rest = rest.strip_prefix(b"-")?;
    let (day, rest) = parse_uint_lim(rest, 1, 31)?;
    let rest = rest.strip_prefix(b"T")?;
    let (hour, rest) = parse_uint_lim(rest, 0, 23)?;
    let rest = rest.strip_prefix(b":")?;
    let (minute, rest) = parse_uint_lim(rest, 0, 59)?;
    let rest = rest.strip_prefix(b":")?;
    let (second, rest) = parse_uint_lim(rest, 0, 60)?;

    let (nsec, rest) = if let Some(after_dot) = rest.strip_prefix(b".") {
        // WARC/1.1 optional fractional seconds (require at least one digit).
        let mut digits = 0usize;
        let mut ns = 0i64;
        let mut scale = 100_000_000i64;
        while digits < after_dot.len() && after_dot[digits].is_ascii_digit() {
            if scale > 0 {
                ns += i64::from(after_dot[digits] - b'0') * scale;
                scale /= 10;
            }
            digits += 1;
        }
        if digits == 0 {
            return None;
        }
        (ns, &after_dot[digits..])
    } else {
        (0i64, rest)
    };

    let rest = rest.strip_prefix(b"Z")?;
    if !rest.is_empty() {
        return None;
    }

    let secs = civil_to_unix_raw(
        i64::from(year),
        i64::from(month),
        i64::from(day),
        i64::from(hour),
        i64::from(minute),
        i64::from(second),
    )?;
    Some((secs, nsec))
}

/// Parse `WARC-Date` header timestamp.
fn warc_read_date(buf: &[u8]) -> Option<(i64, i64)> {
    let val = warc_find_header_value(buf, b"WARC-Date")?;
    parse_iso_utc_time(val)
}

/// Parse optional `Last-Modified` header timestamp.
fn warc_read_last_modified(buf: &[u8]) -> Option<(i64, i64)> {
    let val = warc_find_header_value(buf, b"Last-Modified")?;
    parse_iso_utc_time(val)
}

// ---------------------------------------------------------------------------
// WarcReadFormat (`archive_read_support_format_warc.c`)
// ---------------------------------------------------------------------------

/// Streaming WARC (`WARC/0.12` through `WARC/1.0` and `WARC/1.1`) reader.
///
/// Exposes `resource` and `response` records with usable `WARC-Target-URI`
/// paths as regular files (`0644`), mapping `WARC-Date` to `ctime` and
/// `Last-Modified` (or `WARC-Date` fallback) to `mtime`. Non-file records
/// (`warcinfo`, `metadata`, `request`, `revisit`, `conversion`, `continuation`,
/// and directory-endpoint URIs ending in `'/'`) are skipped cleanly in O(1)
/// memory.
#[derive(Debug, Default)]
pub struct WarcReadFormat {
    cntlen: i64,
    cntoff: i64,
    in_record: bool,
    pver: u32,
}

impl WarcReadFormat {
    /// Construct a new WARC reader.
    #[inline]
    pub const fn new() -> Self {
        Self {
            cntlen: 0,
            cntoff: 0,
            in_record: false,
            pver: 0,
        }
    }

    /// Skip the remaining payload bytes and 4-byte `\r\n\r\n` record trailer
    /// of the current WARC record.
    fn skip_current_record(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        if !self.in_record {
            return Ok(());
        }
        if self.cntoff > self.cntlen {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "WARC record offset exceeded Content-Length",
            ));
        }

        let rem = (self.cntlen - self.cntoff) as u64;
        if rem > 0 {
            ctx.consume(rem)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
        }
        // Consume the mandatory 4-byte `\r\n\r\n` end-of-record separator.
        ctx.consume(4)
            .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;

        self.cntlen = 0;
        self.cntoff = 0;
        self.in_record = false;
        Ok(())
    }
}

impl ReadFormat for WarcReadFormat {
    fn name(&self) -> &str {
        "warc"
    }

    fn supports_options(&self) -> bool {
        false
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
        let buf = ctx.peek(HDR_PROBE_LEN)?;
        if buf.len() < HDR_PROBE_LEN {
            return Ok(-1);
        }
        let ver = warc_read_version(buf);
        if !(WARC_MIN_VERSION..=WARC_MAX_VERSION).contains(&ver) {
            return Ok(-1);
        }
        Ok(64)
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        loop {
            // Probe for the next record header.
            let initial = ctx.peek(HDR_PROBE_LEN).map_err(|err| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("Bad record header: {err}"))
            })?;
            if initial.len() < HDR_PROBE_LEN {
                // Fewer than 12 bytes remain -> EOF.
                return Ok(ArchiveStatus::Eof);
            }

            // Incrementally expand lookahead until `\r\n\r\n` or HDR_MAX_LEN.
            let mut scanned = 0usize;
            let mut min_req = HDR_PROBE_LEN;
            let eoh = loop {
                let buf = ctx.peek(min_req).map_err(|err| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("Bad record header: {err}"))
                })?;
                if buf.len() < min_req {
                    return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Bad record header"));
                }
                let len = buf.len().min(HDR_MAX_LEN);
                if let Some(rel_eoh) = warc_find_eoh(&buf[scanned..len]) {
                    break scanned + rel_eoh;
                }
                if len >= HDR_MAX_LEN {
                    return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Bad record header"));
                }
                scanned = len.saturating_sub(3);
                min_req = len + 1;
            };

            // Parse all fields from the borrowed header slice before consuming.
            let (ver, cntlen, rtime, ftyp, fname, mtime) = {
                let hdr = &ctx.peek(eoh)?[..eoh];
                let ver = warc_read_version(hdr);
                if ver == 0 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Invalid record version",
                    ));
                }
                if !(WARC_MIN_VERSION..=WARC_MAX_VERSION).contains(&ver) {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "Unsupported record version: {}.{}",
                            ver / 10_000,
                            (ver % 10_000) / 100
                        ),
                    ));
                }

                let cntlen = warc_read_length(hdr).ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_PROGRAMMER, "Bad content length")
                })?;
                let rtime = warc_read_date(hdr).ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_PROGRAMMER, "Bad record time")
                })?;

                let ftyp = warc_read_type(hdr);
                let (fname, mtime) = match ftyp {
                    WarcType::Resource | WarcType::Response => {
                        let uri =
                            warc_read_uri(hdr).filter(|u| !u.is_empty() && !u.ends_with(b"/"));
                        let mt = if uri.is_some() {
                            warc_read_last_modified(hdr).unwrap_or(rtime)
                        } else {
                            rtime
                        };
                        (uri, mt)
                    }
                    _ => (None, rtime),
                };

                (ver, cntlen, rtime, ftyp, fname, mtime)
            };

            // Update archive format metadata.
            // Upstream `archive_read_support_format_warc.c` sets `archive_format`
            // to `ARCHIVE_FORMAT_WARC` and leaves `archive_format_name` unset (NULL).
            if ver != self.pver || ctx.format() != FormatCode::WARC {
                ctx.set_format_code(FormatCode::WARC);
                self.pver = ver;
            }

            // Record content state and consume header bytes.
            self.cntlen = cntlen;
            self.cntoff = 0;
            self.in_record = true;
            ctx.consume(eoh as u64)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;

            if matches!(ftyp, WarcType::Resource | WarcType::Response) {
                if let Some(pathname) = fname {
                    entry.set_filetype(AE_IFREG);
                    entry.set_pathname_bytes(&pathname);
                    entry.set_size(cntlen);
                    entry.set_perm(0o644);
                    entry.set_ctime(rtime.0, rtime.1);
                    entry.set_mtime(mtime.0, mtime.1);
                    return Ok(ArchiveStatus::Ok);
                }
            }

            // Skip non-file or non-exposed records and continue to the next record.
            self.skip_current_record(ctx)?;
        }
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.cntoff >= self.cntlen {
            buf.clear();
            return Ok(ReadDataStatus::Eof {
                offset: self.cntoff,
            });
        }

        let rem = self.cntlen - self.cntoff;
        let to_read = usize::try_from(rem)
            .unwrap_or(usize::MAX)
            .min(WARC_STREAM_CHUNK_SIZE);
        buf.resize(to_read, 0);

        let n = ctx.read_into(&mut buf[..to_read])?;
        if n == 0 {
            buf.clear();
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated WARC file data",
            ));
        }

        buf.truncate(n);
        let offset = self.cntoff;
        let n_i64 = i64::try_from(n).map_err(|_| {
            ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "WARC record offset overflow")
        })?;
        self.cntoff = self.cntoff.checked_add(n_i64).ok_or_else(|| {
            ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "WARC record offset overflow")
        })?;

        Ok(ReadDataStatus::Data { offset, len: n })
    }

    fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.skip_current_record(ctx)?;
        Ok(ArchiveStatus::Ok)
    }
}

/// Stateless [`ReadFormatFactory`] for [`WarcReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct WarcReadFormatFactory;

impl ReadFormatFactory for WarcReadFormatFactory {
    fn name(&self) -> &'static str {
        "warc"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::WARC
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(WarcReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<WarcReadFormat>(), "warc"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        let mut dummy = WarcReadFormat::new();
        Ok(Some(dummy.bid(ctx, best_bid)?))
    }
}

/// Register the `warc` read format on `reader`
/// (`archive_read_support_format_warc`).
pub fn support_format_warc(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format(Box::new(WarcReadFormat::new()))
}

// ---------------------------------------------------------------------------
// WarcWriteFormat (`archive_write_set_format_warc.c`)
// ---------------------------------------------------------------------------

struct WarcWriteHeader<'a> {
    record_type: WarcType,
    target_uri: Option<&'a [u8]>,
    record_id: Option<&'a str>,
    record_time: i64,
    modification_time: i64,
    content_type: Option<&'a str>,
    content_length: u64,
}

/// Generate a version 4 RFC 4122 UUID using OS-seeded `RandomState` entropy.
fn warc_generate_uuid() -> [u32; 4] {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let pid = std::process::id();

    let mut h1 = RandomState::new().build_hasher();
    seq.hash(&mut h1);
    now_nanos.hash(&mut h1);
    pid.hash(&mut h1);
    let r1 = h1.finish();

    let mut h2 = RandomState::new().build_hasher();
    r1.hash(&mut h2);
    seq.wrapping_add(0x9e37_79b9_7f4a_7c15).hash(&mut h2);
    let r2 = h2.finish();

    let mut words = [(r1 >> 32) as u32, r1 as u32, (r2 >> 32) as u32, r2 as u32];
    // Apply UUID v4 and RFC 4122 variant bits (matching warc_generate_uuid).
    words[1] = (words[1] & 0xffff_0fff) | 0x4000;
    words[2] = (words[2] & 0x3fff_ffff) | 0x8000_0000;
    words
}

/// Format an ISO 8601 UTC timestamp header line into `out`.
fn warc_format_time(out: &mut Vec<u8>, field: &str, unix_secs: i64) {
    let Some(dt) = unix_to_civil(unix_secs) else {
        return;
    };
    let mut line = String::with_capacity(field.len() + 24);
    let _ = write!(
        line,
        "{field}{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z\r\n",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    );
    out.extend_from_slice(line.as_bytes());
}

/// Build a WARC/1.0 record header into `out`, enforcing `max_size`.
fn warc_populate_header(
    out: &mut Vec<u8>,
    max_size: usize,
    header: &WarcWriteHeader<'_>,
) -> Option<usize> {
    let type_str = match header.record_type {
        WarcType::Info => "warcinfo",
        WarcType::Resource => "resource",
        _ => return None,
    };

    out.clear();
    out.extend_from_slice(b"WARC/1.0\r\n");
    out.extend_from_slice(b"WARC-Type: ");
    out.extend_from_slice(type_str.as_bytes());
    out.extend_from_slice(b"\r\n");

    if let Some(uri) = header.target_uri {
        let has_scheme = uri
            .iter()
            .position(|&b| b == b':')
            .is_some_and(|pos| uri.get(pos + 1) == Some(&b'/') && uri.get(pos + 2) == Some(&b'/'));
        out.extend_from_slice(b"WARC-Target-URI: ");
        if !has_scheme {
            out.extend_from_slice(b"file://");
        }
        out.extend_from_slice(uri);
        out.extend_from_slice(b"\r\n");
    }

    warc_format_time(out, "WARC-Date: ", header.record_time);
    warc_format_time(out, "Last-Modified: ", header.modification_time);

    let generated_id;
    let record_id = if let Some(id) = header.record_id {
        id
    } else {
        let u = warc_generate_uuid();
        generated_id = format!(
            "<urn:uuid:{:08x}-{:04x}-{:04x}-{:04x}-{:04x}{:08x}>",
            u[0],
            u[1] >> 16,
            u[1] & 0xffff,
            u[2] >> 16,
            u[2] & 0xffff,
            u[3]
        );
        &generated_id
    };
    out.extend_from_slice(b"WARC-Record-ID: ");
    out.extend_from_slice(record_id.as_bytes());
    out.extend_from_slice(b"\r\n");

    if let Some(ct) = header.content_type {
        out.extend_from_slice(b"Content-Type: ");
        out.extend_from_slice(ct.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    let mut cl_line = String::with_capacity(36);
    let _ = write!(cl_line, "Content-Length: {}\r\n\r\n", header.content_length);
    out.extend_from_slice(cl_line.as_bytes());

    if out.len() >= max_size {
        None
    } else {
        Some(out.len())
    }
}

/// Streaming WARC/1.0 writer (`ARCHIVE_FORMAT_WARC`).
///
/// Emits a `warcinfo` record before the first entry unless configured with the
/// `omit-warcinfo` format option, followed by `resource` records for regular
/// files.
#[derive(Debug)]
pub struct WarcWriteFormat {
    omit_warcinfo: bool,
    now: i64,
    filetype: u32,
    entry_bytes_remaining: u64,
}

impl Default for WarcWriteFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl WarcWriteFormat {
    /// Construct a new WARC/1.0 writer.
    pub fn new() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        Self {
            omit_warcinfo: false,
            now,
            filetype: 0,
            entry_bytes_remaining: 0,
        }
    }
}

impl WriteFormat for WarcWriteFormat {
    fn name(&self) -> &str {
        "warc"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::WARC
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Borrowed("WARC/1.0")
    }

    fn supports_options(&self) -> bool {
        true
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        if key == "omit-warcinfo" && matches!(value, None | Some("true") | Some("1")) {
            self.omit_warcinfo = true;
            return Ok(OptionOutcome::Ok);
        }
        Ok(OptionOutcome::UnknownOption)
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut header_buf = Vec::with_capacity(WARC_HEADER_MAX_SIZE);

        // Emit the warcinfo record once unless omitted.
        if !self.omit_warcinfo {
            let mut payload = String::with_capacity(
                WARCINFO_PAYLOAD_PREFIX.len()
                    + ARCHIVE_VERSION_ONLY_STRING.len()
                    + WARCINFO_PAYLOAD_SUFFIX.len(),
            );
            payload.push_str(WARCINFO_PAYLOAD_PREFIX);
            payload.push_str(ARCHIVE_VERSION_ONLY_STRING);
            payload.push_str(WARCINFO_PAYLOAD_SUFFIX);

            let warcinfo_hdr = WarcWriteHeader {
                record_type: WarcType::Info,
                target_uri: None,
                record_id: None,
                record_time: self.now,
                modification_time: self.now,
                content_type: Some("application/warc-fields"),
                content_length: payload.len() as u64,
            };
            if warc_populate_header(&mut header_buf, WARC_HEADER_MAX_SIZE, &warcinfo_hdr).is_none()
            {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Cannot archive warcinfo record",
                ));
            }
            header_buf.extend_from_slice(payload.as_bytes());
            header_buf.extend_from_slice(b"\r\n\r\n");
            ctx.write_output(&header_buf)?;
            self.omit_warcinfo = true;
        }

        let Some(pathname) = entry.pathname_bytes() else {
            self.filetype = 0;
            self.entry_bytes_remaining = 0;
            ctx.set_error(ARCHIVE_ERRNO_PROGRAMMER, "Invalid filename");
            return Ok(ArchiveStatus::Warn);
        };

        self.filetype = entry.filetype();
        self.entry_bytes_remaining = 0;

        if self.filetype == AE_IFREG {
            if !entry.size_is_set() || entry.size() < 0 {
                return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Size required"));
            }
            let content_length = entry.size() as u64;

            let resource_hdr = WarcWriteHeader {
                record_type: WarcType::Resource,
                target_uri: Some(pathname),
                record_id: None,
                record_time: self.now,
                modification_time: entry.mtime(),
                content_type: None,
                content_length,
            };
            if warc_populate_header(&mut header_buf, WARC_HEADER_MAX_SIZE, &resource_hdr).is_none()
            {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "WARC resource header is too large",
                ));
            }

            ctx.write_output(&header_buf)?;
            self.entry_bytes_remaining = content_length;
            return Ok(ArchiveStatus::Ok);
        }

        Err(ctx.entry_filetype_unsupported(entry, "WARC"))
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        if self.filetype == AE_IFREG {
            let to_write = usize::try_from(self.entry_bytes_remaining)
                .unwrap_or(usize::MAX)
                .min(data.len());
            ctx.write_output(&data[..to_write])?;
            self.entry_bytes_remaining -= to_write as u64;
            Ok(to_write)
        } else {
            Ok(data.len())
        }
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if self.filetype == AE_IFREG {
            if self.entry_bytes_remaining != 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "WARC entry is shorter than Content-Length",
                ));
            }
            ctx.write_output(b"\r\n\r\n")?;
        }
        self.filetype = 0;
        Ok(ArchiveStatus::Ok)
    }
}

/// Stateless [`WriteFormatFactory`] for [`WarcWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct WarcWriteFormatFactory;

impl WriteFormatFactory for WarcWriteFormatFactory {
    fn name(&self) -> &'static str {
        "warc"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::WARC
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(WarcWriteFormat::new())
    }
}

/// Configure `writer` to emit the `warc` format
/// (`archive_write_set_format_warc`).
pub fn set_format_warc(writer: &mut ArchiveWriter<'_>) -> ArchiveResult<ArchiveStatus> {
    writer.set_format(Box::new(WarcWriteFormat::new()))
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_entry::entry::AE_IFDIR;

    fn read_all_entries(data: &[u8]) -> Vec<(ArchiveEntry, Vec<u8>)> {
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_warc(&mut reader).unwrap();
        reader.open_memory(data).unwrap();

        let mut results = Vec::new();
        while let Some((entry, _)) = reader.next_header().unwrap() {
            let mut body = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read_data(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            results.push((entry, body));
        }
        results
    }

    #[test]
    fn warc_empty_archive_emits_zero_bytes() {
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            set_format_warc(&mut writer).unwrap();
            assert_eq!(writer.format(), FormatCode::WARC);
            assert_eq!(writer.format_name(), Some("WARC/1.0"));
            writer.open_vec(&mut out).unwrap();
            writer.close().unwrap();
        }
        assert!(out.is_empty());
    }

    #[test]
    fn warc_write_and_read_roundtrip_with_warcinfo_and_multiple_files() {
        let mut archive = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            set_format_warc(&mut writer).unwrap();
            writer.open_vec(&mut archive).unwrap();

            let mut e1 = ArchiveEntry::new();
            e1.set_pathname("docs/readme.txt");
            e1.set_filetype(AE_IFREG);
            e1.set_size(11);
            e1.set_mtime(1_700_000_000, 0);
            writer.write_header(&e1).unwrap();
            writer.write_data_all(b"hello warc!").unwrap();
            writer.finish_entry().unwrap();

            // URI with explicit scheme is preserved without prepending file://.
            let mut e2 = ArchiveEntry::new();
            e2.set_pathname("http://example.com/assets/logo.png");
            e2.set_filetype(AE_IFREG);
            e2.set_size(4);
            e2.set_mtime(1_700_001_234, 0);
            writer.write_header(&e2).unwrap();
            writer.write_data_all(b"\x89PNG").unwrap();
            writer.finish_entry().unwrap();

            writer.close().unwrap();
        }

        let text = String::from_utf8_lossy(&archive);
        assert!(text.starts_with("WARC/1.0\r\nWARC-Type: warcinfo\r\n"));
        assert!(text.contains("software: libarchive/3.8.12\r\nformat: WARC file version 1.0\r\n"));
        assert!(text.contains("WARC-Target-URI: file://docs/readme.txt\r\n"));
        assert!(text.contains("WARC-Target-URI: http://example.com/assets/logo.png\r\n"));

        let entries = read_all_entries(&archive);
        assert_eq!(entries.len(), 2);

        assert_eq!(entries[0].0.pathname(), Some("docs/readme.txt"));
        assert_eq!(entries[0].0.filetype(), AE_IFREG);
        assert_eq!(entries[0].0.perm(), 0o644);
        assert_eq!(entries[0].0.size(), 11);
        assert_eq!(entries[0].0.mtime(), 1_700_000_000);
        assert_eq!(entries[0].1, b"hello warc!");

        // http://example.com/assets/logo.png -> strips domain + leading '/'.
        assert_eq!(entries[1].0.pathname(), Some("assets/logo.png"));
        assert_eq!(entries[1].0.mtime(), 1_700_001_234);
        assert_eq!(entries[1].1, b"\x89PNG");
    }

    #[test]
    fn warc_omit_warcinfo_option_works() {
        for opt in ["omit-warcinfo", "omit-warcinfo=true", "warc:omit-warcinfo"] {
            let mut archive = Vec::new();
            {
                let mut writer = ArchiveWriter::new();
                set_format_warc(&mut writer).unwrap();
                writer.set_options(Some(opt)).unwrap();
                writer.open_vec(&mut archive).unwrap();

                let mut e = ArchiveEntry::new();
                e.set_pathname("a.txt");
                e.set_filetype(AE_IFREG);
                e.set_size(2);
                e.set_mtime(1_700_000_000, 0);
                writer.write_header(&e).unwrap();
                writer.write_data_all(b"ok").unwrap();
                writer.close().unwrap();
            }

            let text = String::from_utf8(archive).unwrap();
            assert!(text.starts_with("WARC/1.0\r\nWARC-Type: resource\r\n"));
            assert!(!text.contains("warcinfo"));
        }
    }

    #[test]
    fn warc_reader_supports_warc_1_1_fractional_dates_and_skips_non_file_records() {
        let warc11 = concat!(
            "WARC/1.1\r\n",
            "WARC-Type: warcinfo\r\n",
            "WARC-Date: 2023-11-14T22:13:20.500000Z\r\n",
            "WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-000000000001>\r\n",
            "Content-Length: 4\r\n",
            "\r\n",
            "info\r\n\r\n",
            // Directory endpoint (trailing '/') should be skipped.
            "WARC/1.1\r\n",
            "WARC-Type: response\r\n",
            "WARC-Target-URI: https://example.org/dir/\r\n",
            "WARC-Date: 2023-11-14T22:13:21.125Z\r\n",
            "WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-000000000002>\r\n",
            "Content-Length: 3\r\n",
            "\r\n",
            "dir\r\n\r\n",
            // Valid response record with WARC/1.1 fractional seconds and Last-Modified fallback.
            "WARC/1.1\r\n",
            "WARC-Type: response\r\n",
            "WARC-Target-URI: https://example.org/path/page.html\r\n",
            "WARC-Date: 2023-11-14T22:13:20.123456Z\r\n",
            "WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-000000000003>\r\n",
            "Content-Length: 13\r\n",
            "\r\n",
            "<html></html>\r\n\r\n",
            // Valid resource record via ftp:// with explicit Last-Modified.
            "WARC/1.1\r\n",
            "warc-type: resource\r\n",
            "warc-target-uri: ftp://ftp.example.org/pub/file.dat\r\n",
            "warc-date: 2023-11-14T22:13:25Z\r\n",
            "last-modified: 2023-11-14T22:13:20Z\r\n",
            "content-length: 5\r\n",
            "\r\n",
            "12345\r\n\r\n",
        );

        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_warc(&mut reader).unwrap();
        reader.open_memory(warc11.as_bytes()).unwrap();

        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(reader.format(), FormatCode::WARC);
        assert_eq!(reader.format_name(), None);
        assert_eq!(e1.pathname(), Some("path/page.html"));
        assert_eq!(e1.size(), 13);
        assert_eq!(e1.ctime(), 1_700_000_000);
        assert_eq!(e1.ctime_nsec(), 123_456_000);
        assert_eq!(e1.mtime(), 1_700_000_000);
        assert_eq!(e1.mtime_nsec(), 123_456_000);
        // Skip first entry payload without reading it explicitly.

        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("pub/file.dat"));
        assert_eq!(e2.ctime(), 1_700_000_005);
        assert_eq!(e2.mtime(), 1_700_000_000);
        let mut buf = [0u8; 16];
        let n = reader.read_data(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"12345");

        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn warc_writer_validation_and_error_cases() {
        // Directory entry fails with unsupported filetype.
        {
            let mut out = Vec::new();
            let mut writer = ArchiveWriter::new();
            set_format_warc(&mut writer).unwrap();
            writer.set_options(Some("omit-warcinfo")).unwrap();
            writer.open_vec(&mut out).unwrap();

            let mut dir = ArchiveEntry::new();
            dir.set_pathname("subdir");
            dir.set_filetype(AE_IFDIR);
            let err = writer.write_header(&dir).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert!(err
                .message()
                .contains("WARC format cannot archive directories"));
        }

        // Regular file without size fails with "Size required".
        {
            let mut out = Vec::new();
            let mut writer = ArchiveWriter::new();
            set_format_warc(&mut writer).unwrap();
            writer.set_options(Some("omit-warcinfo")).unwrap();
            writer.open_vec(&mut out).unwrap();

            let mut entry = ArchiveEntry::new();
            entry.set_pathname("nosize.txt");
            entry.set_filetype(AE_IFREG);
            let err = writer.write_header(&entry).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert!(err.message().contains("Size required"));
        }

        // Oversized pathname exceeding WARC_HEADER_MAX_SIZE (512 bytes) fails cleanly.
        {
            let mut out = Vec::new();
            let mut writer = ArchiveWriter::new();
            set_format_warc(&mut writer).unwrap();
            writer.set_options(Some("omit-warcinfo")).unwrap();
            writer.open_vec(&mut out).unwrap();

            let mut entry = ArchiveEntry::new();
            entry.set_pathname(&"a".repeat(500));
            entry.set_filetype(AE_IFREG);
            entry.set_size(0);
            let err = writer.write_header(&entry).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert!(err.message().contains("too large"));
        }

        // Short write triggers fatal error in finish_entry.
        {
            let mut out = Vec::new();
            let mut writer = ArchiveWriter::new();
            set_format_warc(&mut writer).unwrap();
            writer.set_options(Some("omit-warcinfo")).unwrap();
            writer.open_vec(&mut out).unwrap();

            let mut entry = ArchiveEntry::new();
            entry.set_pathname("short.txt");
            entry.set_filetype(AE_IFREG);
            entry.set_size(10);
            writer.write_header(&entry).unwrap();
            writer.write_data_all(b"123").unwrap();
            let err = writer.finish_entry().unwrap_err();
            assert!(err.is_fatal());
            assert!(err.message().contains("shorter than Content-Length"));
        }

        // Missing pathname returns ARCHIVE_WARN.
        {
            let mut out = Vec::new();
            let mut writer = ArchiveWriter::new();
            set_format_warc(&mut writer).unwrap();
            writer.set_options(Some("omit-warcinfo")).unwrap();
            writer.open_vec(&mut out).unwrap();

            let mut entry = ArchiveEntry::new();
            entry.set_filetype(AE_IFREG);
            let status = writer.write_header(&entry).unwrap();
            assert_eq!(status, ArchiveStatus::Warn);
            assert_eq!(writer.error_string(), Some("Invalid filename"));
        }
    }

    #[test]
    fn warc_reader_rejects_malformed_and_truncated_streams() {
        // Unsupported version WARC/2.0 fails bid.
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_warc(&mut reader).unwrap();
        assert!(reader.open_memory(b"WARC/2.0\r\n\r\n").is_err());

        // Truncated payload returns fatal error on read_data.
        let truncated = concat!(
            "WARC/1.0\r\n",
            "WARC-Type: resource\r\n",
            "WARC-Target-URI: file://trunc.bin\r\n",
            "WARC-Date: 2023-11-14T22:13:20Z\r\n",
            "Content-Length: 100\r\n",
            "\r\n",
            "short",
        );
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_warc(&mut reader).unwrap();
        reader.open_memory(truncated.as_bytes()).unwrap();
        let _ = reader.next_header().unwrap().unwrap();
        let mut buf = [0u8; 5];
        let n = reader.read_data(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"short");
        let err = reader.read_data(&mut buf).unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Truncated WARC"));

        // Missing Content-Length fails in read_header.
        let bad_len = concat!(
            "WARC/1.0\r\n",
            "WARC-Type: resource\r\n",
            "WARC-Target-URI: file://x\r\n",
            "WARC-Date: 2023-11-14T22:13:20Z\r\n",
            "\r\n",
        );
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_warc(&mut reader).unwrap();
        reader.open_memory(bad_len.as_bytes()).unwrap();
        let err = reader.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Bad content length"));

        // Invalid WARC-Date fails in read_header.
        let bad_date = concat!(
            "WARC/1.0\r\n",
            "WARC-Type: resource\r\n",
            "WARC-Target-URI: file://x\r\n",
            "WARC-Date: not-a-date\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        );
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_warc(&mut reader).unwrap();
        reader.open_memory(bad_date.as_bytes()).unwrap();
        let err = reader.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Bad record time"));
    }

    #[test]
    fn warc_reader_handles_warc_0_12_and_large_streaming_payload() {
        let payload: Vec<u8> = (0..150_000).map(|i| (i % 251) as u8).collect();
        let mut stream = Vec::new();
        stream.extend_from_slice(
            format!(
                "WARC/0.12\r\nWARC-Type: resource\r\nWARC-Target-URI: file://big.bin\r\nWARC-Date: 2008-06-01T00:00:00Z\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            )
            .as_bytes(),
        );
        stream.extend_from_slice(&payload);
        stream.extend_from_slice(b"\r\n\r\n");

        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_warc(&mut reader).unwrap();
        reader.open_memory(&stream).unwrap();

        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(reader.format(), FormatCode::WARC);
        assert_eq!(reader.format_name(), None);
        assert_eq!(entry.pathname(), Some("big.bin"));
        assert_eq!(entry.size(), payload.len() as i64);

        let mut out = Vec::new();
        let mut chunk = vec![0u8; 8192];
        loop {
            let n = reader.read_data(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(out, payload);
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn warc_uuid_generator_produces_distinct_rfc4122_v4_uuids() {
        let mut hdr1 = Vec::new();
        let mut hdr2 = Vec::new();
        let h = WarcWriteHeader {
            record_type: WarcType::Resource,
            target_uri: Some(b"a"),
            record_id: None,
            record_time: 1_700_000_000,
            modification_time: 1_700_000_000,
            content_type: None,
            content_length: 0,
        };
        warc_populate_header(&mut hdr1, WARC_HEADER_MAX_SIZE, &h).unwrap();
        warc_populate_header(&mut hdr2, WARC_HEADER_MAX_SIZE, &h).unwrap();
        assert_ne!(hdr1, hdr2);

        let id = warc_find_header_value(&hdr1, b"WARC-Record-ID").unwrap();
        let id_str = std::str::from_utf8(id).unwrap().trim();
        assert!(id_str.starts_with("<urn:uuid:"));
        assert!(id_str.ends_with('>'));
        let uuid = &id_str["<urn:uuid:".len()..id_str.len() - 1];
        assert_eq!(uuid.len(), 36);
        assert_eq!(&uuid[14..15], "4");
        assert!(matches!(&uuid[19..20], "8" | "9" | "a" | "b"));
    }
}
