//! Pure-Rust streaming `gzip` read/write filters and reusable raw DEFLATE /
//! zlib codec helpers.
//!
//! Mirrors `libarchive/archive_read_support_filter_gzip.c` and
//! `libarchive/archive_write_add_filter_gzip.c` using `flate2` with the
//! pure-Rust `miniz_oxide` backend (`#![forbid(unsafe_code)]`).
//!
//! Features:
//! - Automatic bidding (`27` verified header bits) and multi-member
//!   concatenated gzip streams.
//! - Clean EOF on trailing non-gzip padding (such as 10240-byte tape blocking).
//! - Strict bounds on optional `FNAME` and `FCOMMENT` fields (`1 MiB` each)
//!   mitigating CVE-2025-64031.
//! - Header metadata extraction (`FNAME` and `MTIME`) for downstream `raw`
//!   format readers.
//! - Write options: `compression-level` (`0`..=`9`), `timestamp` / `!timestamp`,
//!   and `original-filename` (capped at `32 KiB`).
//! - Reusable streaming and bounded one-shot raw DEFLATE (RFC 1951) and zlib
//!   (RFC 1950) helpers for archive formats (ZIP, 7-Zip, XAR, ISO9660/zisofs).

use std::io::{self, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::codes::FilterCode;
use crate::core::endian::{le16dec, le32dec, le32enc};
use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use crate::core::options::OptionOutcome;
use crate::crypto::crc32::Crc32;
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};

use crate::filters::chain::FilterNode;
use crate::filters::traits::{
    FilterHeaderMetadata, ReadFilter, ReadFilterBidder, ReadStream, WriteFilter, WriteSink,
};

/// Gzip magic + deflate compression method (`0x1f 0x8b 0x08`).
pub const GZIP_MAGIC: [u8; 3] = [0x1f, 0x8b, 0x08];

/// Gzip header flag: optional header CRC16 (`FHCRC`).
const FLAG_FHCRC: u8 = 0x02;
/// Gzip header flag: optional extra field (`FEXTRA`).
const FLAG_FEXTRA: u8 = 0x04;
/// Gzip header flag: optional NUL-terminated original filename (`FNAME`).
const FLAG_FNAME: u8 = 0x08;
/// Gzip header flag: optional NUL-terminated comment (`FCOMMENT`).
const FLAG_FCOMMENT: u8 = 0x10;
/// Reserved header flag bits that must be zero.
const FLAG_RESERVED_MASK: u8 = 0xE0;

/// Maximum permitted `FNAME` length in bytes (1 MiB, per CVE-2025-64031 and
/// `MAX_FILENAME_LENGTH` in `archive_read_support_filter_gzip.c`).
pub const MAX_FILENAME_LENGTH: usize = 1024 * 1024;

/// Maximum permitted `FCOMMENT` length in bytes (1 MiB, per CVE-2025-64031 and
/// `MAX_COMMENT_LENGTH` in `archive_read_support_filter_gzip.c`).
pub const MAX_COMMENT_LENGTH: usize = 1024 * 1024;

/// Maximum `original-filename` length written into a gzip header (32 KiB,
/// matching `archive_write_add_filter_gzip.c`).
pub const MAX_WRITE_ORIGINAL_FILENAME_LENGTH: usize = 32_768;

/// Default internal compression output buffer size (64 KiB).
const WRITE_BUF_SIZE: usize = 64 * 1024;

/// Parsed gzip member header returned by [`peek_at_header`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedGzipHeader {
    /// Total length of the gzip header in bytes.
    header_len: usize,
    /// Number of verified header bits for bidding (`27`).
    bits: i32,
    /// Modification timestamp (Unix seconds, LE32).
    mtime: u32,
    /// Optional `FNAME` bytes (without trailing NUL).
    name: Option<Vec<u8>>,
}

/// Result of inspecting upstream lookahead for a gzip member header.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderPeek {
    Valid(ParsedGzipHeader),
    NotGzip,
    Oversized(&'static str),
}

/// Bounded NUL-terminated field scan starting at byte offset `start` in
/// `upstream`, enforcing `field_len <= max_len` without unbounded lookahead.
///
/// Returns `Ok(Some((end_of_field, next_offset)))` on success where `end_of_field`
/// is the index of the NUL terminator and `next_offset = end_of_field + 1`,
/// `Ok(None)` on truncated input (EOF before NUL), or `Err(Oversized)` if the
/// field exceeds `max_len` or the stream's lookahead limit.
fn scan_nul_terminated_field(
    upstream: &mut dyn ReadStream,
    start: usize,
    max_len: usize,
    oversized_msg: &'static str,
) -> ArchiveResult<Result<Option<(usize, usize)>, &'static str>> {
    let max_end = start.saturating_add(max_len).saturating_add(1);
    let mut scanned = start;

    loop {
        let req = scanned.saturating_add(1);
        let buf = match upstream.peek(req) {
            Ok(b) => b,
            Err(err) if err.errno() == crate::core::error::ARCHIVE_ERRNO_FILE_FORMAT => {
                // Upstream lookahead cap exceeded while scanning an unbounded field.
                return Ok(Err(oversized_msg));
            }
            Err(err) => return Err(err),
        };

        if buf.len() <= scanned {
            // EOF reached before NUL terminator.
            return Ok(Ok(None));
        }

        let scan_end = buf.len().min(max_end);
        if let Some(rel_nul) = buf[scanned..scan_end].iter().position(|&b| b == 0) {
            let nul_pos = scanned + rel_nul;
            return Ok(Ok(Some((nul_pos, nul_pos + 1))));
        }

        if scan_end >= max_end {
            // Exceeded maximum allowed length without finding NUL.
            return Ok(Err(oversized_msg));
        }

        scanned = scan_end;
    }
}

/// Inspect and validate a gzip member header without consuming bytes from `upstream`.
fn peek_at_header(upstream: &mut dyn ReadStream, capture_name: bool) -> ArchiveResult<HeaderPeek> {
    let mut len: usize = 10;
    let p = upstream.peek(len)?;
    if p.len() < 10 {
        return Ok(HeaderPeek::NotGzip);
    }

    if p[0..3] != GZIP_MAGIC {
        return Ok(HeaderPeek::NotGzip);
    }
    let mut bits: i32 = 24;

    let flags = p[3];
    if (flags & FLAG_RESERVED_MASK) != 0 {
        return Ok(HeaderPeek::NotGzip);
    }
    bits += 3;

    let mtime = le32dec(&p[4..8]).unwrap_or(0);

    // Optional FEXTRA: 2-byte little-endian length + variable body.
    if (flags & FLAG_FEXTRA) != 0 {
        let need = match len.checked_add(2) {
            Some(v) => v,
            None => return Ok(HeaderPeek::NotGzip),
        };
        let p = upstream.peek(need)?;
        if p.len() < need {
            return Ok(HeaderPeek::NotGzip);
        }
        let xlen = usize::from(le16dec(&p[len..need]).unwrap_or(0));
        len = match need.checked_add(xlen) {
            Some(v) => v,
            None => return Ok(HeaderPeek::NotGzip),
        };
        let p = upstream.peek(len)?;
        if p.len() < len {
            return Ok(HeaderPeek::NotGzip);
        }
    }

    // Optional NUL-terminated FNAME (bounded to MAX_FILENAME_LENGTH).
    let mut name = None;
    if (flags & FLAG_FNAME) != 0 {
        let fname_start = len;
        match scan_nul_terminated_field(
            upstream,
            fname_start,
            MAX_FILENAME_LENGTH,
            "Gzip header filename exceeds maximum allowed length",
        )? {
            Ok(Some((nul_pos, next_pos))) => {
                if capture_name {
                    let p = upstream.peek(next_pos)?;
                    if p.len() < next_pos {
                        return Ok(HeaderPeek::NotGzip);
                    }
                    name = Some(p[fname_start..nul_pos].to_vec());
                }
                len = next_pos;
            }
            Ok(None) => return Ok(HeaderPeek::NotGzip),
            Err(msg) => return Ok(HeaderPeek::Oversized(msg)),
        }
    }

    // Optional NUL-terminated FCOMMENT (bounded to MAX_COMMENT_LENGTH).
    if (flags & FLAG_FCOMMENT) != 0 {
        let fcomment_start = len;
        match scan_nul_terminated_field(
            upstream,
            fcomment_start,
            MAX_COMMENT_LENGTH,
            "Gzip header comment exceeds maximum allowed length",
        )? {
            Ok(Some((_nul_pos, next_pos))) => {
                len = next_pos;
            }
            Ok(None) => return Ok(HeaderPeek::NotGzip),
            Err(msg) => return Ok(HeaderPeek::Oversized(msg)),
        }
    }

    // Optional 2-byte FHCRC (mirrors libarchive: verified for presence only).
    if (flags & FLAG_FHCRC) != 0 {
        let need = match len.checked_add(2) {
            Some(v) => v,
            None => return Ok(HeaderPeek::NotGzip),
        };
        let p = upstream.peek(need)?;
        if p.len() < need {
            return Ok(HeaderPeek::NotGzip);
        }
        len = need;
    }

    Ok(HeaderPeek::Valid(ParsedGzipHeader {
        header_len: len,
        bits,
        mtime,
        name,
    }))
}

/// Bidder for `gzip` decompression (`archive_read_support_filter_gzip.c`).
#[derive(Debug, Default, Clone, Copy)]
pub struct GzipReadBidder;

impl ReadFilterBidder for GzipReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Gzip
    }

    #[inline]
    fn name(&self) -> &str {
        "gzip"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        match peek_at_header(upstream, false)? {
            HeaderPeek::Valid(hdr) => Ok(hdr.bits),
            HeaderPeek::NotGzip | HeaderPeek::Oversized(_) => Ok(0),
        }
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(GzipReadFilter::new(upstream)))
    }
}

/// Streaming pure-Rust `gzip` decompression filter supporting concatenated
/// multi-member streams and header metadata extraction.
pub struct GzipReadFilter<'a> {
    upstream: Box<FilterNode<'a>>,
    decompress: Decompress,
    in_stream: bool,
    seen_member: bool,
    eof: bool,
    crc: Crc32,
    isize: u32,
    mtime: u32,
    name: Option<Vec<u8>>,
}

impl<'a> GzipReadFilter<'a> {
    /// Wrap an upstream [`FilterNode`] in a streaming gzip decompressor.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self {
            upstream,
            decompress: Decompress::new(false),
            in_stream: false,
            seen_member: false,
            eof: false,
            crc: Crc32::new(),
            isize: 0,
            mtime: 0,
            name: None,
        }
    }

    /// Consume the next gzip member header and reset the raw DEFLATE state.
    ///
    /// Returns `Ok(true)` if a new member started, or `Ok(false)` on clean EOF
    /// (no further gzip member header present).
    fn consume_header(&mut self) -> ArchiveResult<bool> {
        match peek_at_header(&mut *self.upstream, !self.seen_member)? {
            HeaderPeek::Valid(hdr) => {
                self.upstream.consume(hdr.header_len as u64)?;
                if !self.seen_member {
                    self.mtime = hdr.mtime;
                    self.name = hdr.name;
                }
                self.decompress.reset(false);
                self.crc.reset();
                self.isize = 0;
                self.in_stream = true;
                self.seen_member = true;
                Ok(true)
            }
            HeaderPeek::Oversized(msg) => {
                if !self.seen_member {
                    Err(ArchiveError::file_format(msg))
                } else {
                    Ok(false)
                }
            }
            HeaderPeek::NotGzip => Ok(false),
        }
    }

    /// Verify and consume the 8-byte gzip member trailer (CRC32 + ISIZE mod 2^32).
    fn consume_trailer(&mut self) -> ArchiveResult<()> {
        self.in_stream = false;
        let Some(trailer) = self.upstream.peek_exact(8)? else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Truncated gzip input",
            ));
        };
        let expected_crc = le32dec(&trailer[0..4]).unwrap_or(0);
        let expected_isize = le32dec(&trailer[4..8]).unwrap_or(0);

        if self.crc.value() != expected_crc {
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Gzip: CRC32 error"));
        }
        if self.isize != expected_isize {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Gzip: Uncompressed size error",
            ));
        }

        self.upstream.consume(8)?;
        Ok(())
    }
}

impl ReadFilter for GzipReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Gzip
    }

    #[inline]
    fn name(&self) -> &str {
        "gzip"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if dst.is_empty() || self.eof {
            return Ok(0);
        }

        let mut written: usize = 0;
        let mut min_peek: usize = 1;

        while written < dst.len() && !self.eof {
            if !self.in_stream {
                if !self.consume_header()? {
                    self.eof = true;
                    break;
                }
                min_peek = 1;
            }

            let avail = self.upstream.peek(min_peek)?;
            if avail.is_empty() {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "truncated gzip input",
                ));
            }
            let avail_len = avail.len();
            let hit_upstream_eof = avail_len < min_peek;

            let prev_in = self.decompress.total_in();
            let prev_out = self.decompress.total_out();

            let status = self
                .decompress
                .decompress(avail, &mut dst[written..], FlushDecompress::None)
                .map_err(|err| {
                    ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!("gzip decompression failed: {err}"),
                    )
                })?;

            let consumed = (self.decompress.total_in() - prev_in) as usize;
            let produced = (self.decompress.total_out() - prev_out) as usize;

            if produced > 0 {
                self.crc.update(&dst[written..written + produced]);
                self.isize = self.isize.wrapping_add(produced as u32);
                written += produced;
            }

            if consumed > 0 {
                self.upstream.consume(consumed as u64)?;
                min_peek = 1;
            }

            match status {
                Status::Ok => {
                    if consumed == 0 && produced == 0 {
                        if written > 0 {
                            break;
                        }
                        if hit_upstream_eof {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "truncated gzip input",
                            ));
                        }
                        min_peek = avail_len.saturating_add(1);
                    }
                }
                Status::BufError => {
                    if written > 0 {
                        break;
                    }
                    if consumed == 0 && produced == 0 {
                        if hit_upstream_eof {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "truncated gzip input",
                            ));
                        }
                        min_peek = avail_len.saturating_add(1);
                    }
                }
                Status::StreamEnd => {
                    self.consume_trailer()?;
                    min_peek = 1;
                }
            }
        }

        Ok(written)
    }

    fn header_metadata(&self) -> Option<FilterHeaderMetadata> {
        if self.mtime == 0 && self.name.is_none() {
            return None;
        }
        Some(FilterHeaderMetadata {
            pathname: self.name.clone(),
            mtime: if self.mtime != 0 {
                Some(i64::from(self.mtime))
            } else {
                None
            },
            mtime_nsec: 0,
            filetype: None,
            mode: None,
        })
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.upstream.close()
    }
}

/// Timestamp mode for [`GzipWriteFilter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimestampMode {
    /// Emit current Unix epoch seconds (default, or `timestamp` option).
    Current,
    /// Emit zero timestamp (`!timestamp` option).
    Disabled,
    /// Emit an explicit deterministic timestamp (programmatic helper).
    Fixed(u32),
}

/// Pure-Rust streaming `gzip` compression filter (`archive_write_add_filter_gzip.c`).
pub struct GzipWriteFilter {
    compression_level: u32,
    timestamp_mode: TimestampMode,
    original_filename: Option<String>,
    compress: Option<Compress>,
    crc: Crc32,
    total_in: u64,
    out_buf: Vec<u8>,
    out_pos: usize,
    opened: bool,
    finished: bool,
}

impl Default for GzipWriteFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl GzipWriteFilter {
    /// Create a new `gzip` write filter with default compression level (`6`)
    /// and current-time header timestamps.
    pub fn new() -> Self {
        Self {
            compression_level: Compression::default().level(),
            timestamp_mode: TimestampMode::Current,
            original_filename: None,
            compress: None,
            crc: Crc32::new(),
            total_in: 0,
            out_buf: Vec::new(),
            out_pos: 0,
            opened: false,
            finished: false,
        }
    }

    /// Configure compression level (`0..=9`). Invalid values are clamped to `9`.
    #[inline]
    pub fn with_compression_level(mut self, level: u32) -> Self {
        self.compression_level = level.min(9);
        self
    }

    /// Configure header timestamp (`None` disables timestamp / writes `0`;
    /// `Some(ts)` writes explicit Unix seconds `ts`).
    #[inline]
    pub fn with_fixed_timestamp(mut self, timestamp: Option<u32>) -> Self {
        self.timestamp_mode = match timestamp {
            Some(ts) => TimestampMode::Fixed(ts),
            None => TimestampMode::Disabled,
        };
        self
    }

    /// Configure optional `FNAME` header string.
    #[inline]
    pub fn with_original_filename(mut self, name: Option<String>) -> Self {
        self.original_filename = name;
        self
    }

    /// Flush buffered output bytes into `next`.
    fn flush_out_buf(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.out_pos > 0 {
            next.write_all(&self.out_buf[..self.out_pos])?;
            self.out_pos = 0;
        }
        Ok(())
    }

    /// Drive the raw DEFLATE compressor, flushing full output buffers to `next`.
    fn drive_compressor(
        &mut self,
        mut input: &[u8],
        finishing: bool,
        next: &mut dyn WriteSink,
    ) -> ArchiveResult<()> {
        let flush = if finishing {
            FlushCompress::Finish
        } else {
            FlushCompress::None
        };

        loop {
            if self.out_pos == self.out_buf.len() {
                self.flush_out_buf(next)?;
            }

            if !finishing && input.is_empty() {
                return Ok(());
            }

            let compress = self.compress.as_mut().ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Gzip compressor not initialized")
            })?;

            let prev_in = compress.total_in();
            let prev_out = compress.total_out();
            let status = compress
                .compress(input, &mut self.out_buf[self.out_pos..], flush)
                .map_err(|err| {
                    ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!("GZip compression failed: {err}"),
                    )
                })?;

            let consumed = (compress.total_in() - prev_in) as usize;
            let produced = (compress.total_out() - prev_out) as usize;
            input = &input[consumed..];
            self.out_pos += produced;

            match status {
                Status::Ok => {
                    if !finishing && input.is_empty() {
                        return Ok(());
                    }
                    if consumed == 0 && produced == 0 && self.out_pos > 0 {
                        self.flush_out_buf(next)?;
                    }
                }
                Status::BufError => {
                    if self.out_pos > 0 {
                        self.flush_out_buf(next)?;
                    } else if !finishing && input.is_empty() {
                        return Ok(());
                    } else {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "GZip compression made no progress",
                        ));
                    }
                }
                Status::StreamEnd => {
                    return Ok(());
                }
            }
        }
    }
}

impl WriteFilter for GzipWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Gzip
    }

    #[inline]
    fn name(&self) -> &str {
        "gzip"
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "compression-level" => {
                let Some(val) = value else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "compression-level invalid",
                    ));
                };
                let bytes = val.as_bytes();
                if bytes.len() != 1 || !bytes[0].is_ascii_digit() {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "compression-level invalid",
                    ));
                }
                self.compression_level = u32::from(bytes[0] - b'0');
                Ok(OptionOutcome::Ok)
            }
            "timestamp" => {
                self.timestamp_mode = if value.is_none() {
                    TimestampMode::Disabled
                } else {
                    TimestampMode::Current
                };
                Ok(OptionOutcome::Ok)
            }
            "original-filename" => {
                self.original_filename = value.map(ToOwned::to_owned);
                Ok(OptionOutcome::Ok)
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn open(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.opened {
            return Err(ArchiveError::programmer("Gzip write filter already opened"));
        }

        self.out_buf = vec![0u8; WRITE_BUF_SIZE];
        self.out_pos = 0;
        self.crc.reset();
        self.total_in = 0;

        // Prime output buffer with the 10-byte RFC 1952 gzip header.
        let mut header = [0u8; 10];
        header[0] = GZIP_MAGIC[0];
        header[1] = GZIP_MAGIC[1];
        header[2] = GZIP_MAGIC[2];
        header[3] = 0x00; // flags

        let mtime: u32 = match self.timestamp_mode {
            TimestampMode::Current => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as u32),
            TimestampMode::Disabled => 0,
            TimestampMode::Fixed(ts) => ts,
        };
        le32enc(&mut header[4..8], mtime);

        header[8] = match self.compression_level {
            9 => 2,
            1 => 4,
            _ => 0,
        };
        header[9] = 3; // OS = Unix

        // Optional FNAME capped below MAX_WRITE_ORIGINAL_FILENAME_LENGTH (32 KiB)
        // matching archive_write_add_filter_gzip.c.
        let fname_slice: Option<&[u8]> = self.original_filename.as_deref().and_then(|s| {
            let bytes = s.as_bytes();
            let raw = match bytes.iter().position(|&b| b == 0) {
                Some(idx) => &bytes[..idx],
                None => bytes,
            };
            let space_available = self.out_buf.len().saturating_sub(11);
            let max_len = MAX_WRITE_ORIGINAL_FILENAME_LENGTH.min(space_available);
            if raw.len() < max_len {
                Some(raw)
            } else {
                None
            }
        });

        if fname_slice.is_some() {
            header[3] |= FLAG_FNAME;
        }

        self.out_buf[..10].copy_from_slice(&header);
        self.out_pos = 10;

        if let Some(raw) = fname_slice {
            self.out_buf[self.out_pos..self.out_pos + raw.len()].copy_from_slice(raw);
            self.out_pos += raw.len();
            self.out_buf[self.out_pos] = 0;
            self.out_pos += 1;
        }

        self.compress = Some(Compress::new(
            Compression::new(self.compression_level),
            false,
        ));
        self.opened = true;
        self.finished = false;
        Ok(())
    }

    fn write(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened || self.finished {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Cannot write to gzip filter in current state",
            ));
        }
        if data.is_empty() {
            return Ok(());
        }
        self.crc.update(data);
        self.total_in = self.total_in.wrapping_add(data.len() as u64);
        self.drive_compressor(data, false, next)
    }

    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.opened && !self.finished {
            self.flush_out_buf(next)?;
        }
        Ok(())
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened || self.finished {
            return Ok(());
        }
        self.finished = true;
        self.drive_compressor(&[], true, next)?;
        self.flush_out_buf(next)?;

        let mut trailer = [0u8; 8];
        le32enc(&mut trailer[0..4], self.crc.value());
        le32enc(&mut trailer[4..8], self.total_in as u32);
        next.write_all(&trailer)?;
        self.compress = None;
        Ok(())
    }
}

/// Construct a boxed `gzip` read filter bidder.
pub fn read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(GzipReadBidder)
}

/// Construct a boxed `gzip` write filter.
pub fn write_filter() -> Box<dyn WriteFilter> {
    Box::new(GzipWriteFilter::new())
}

// ---------------------------------------------------------------------------
// Reusable raw DEFLATE (RFC 1951) and zlib (RFC 1950) codec helpers
// ---------------------------------------------------------------------------

/// Streaming raw DEFLATE (RFC 1951, no zlib/gzip wrapper) decoder for archive
/// formats such as ZIP, 7-Zip, and CAB/MSZIP.
pub struct RawDeflateDecoder<R> {
    inner: flate2::read::DeflateDecoder<R>,
}

impl<R: Read> RawDeflateDecoder<R> {
    /// Wrap `reader` in a streaming raw DEFLATE decoder.
    #[inline]
    pub fn new(reader: R) -> Self {
        Self {
            inner: flate2::read::DeflateDecoder::new(reader),
        }
    }

    /// Borrow the underlying reader.
    #[inline]
    pub fn get_ref(&self) -> &R {
        self.inner.get_ref()
    }

    /// Mutably borrow the underlying reader.
    #[inline]
    pub fn get_mut(&mut self) -> &mut R {
        self.inner.get_mut()
    }

    /// Consume the decoder and return the underlying reader.
    #[inline]
    pub fn into_inner(self) -> R {
        self.inner.into_inner()
    }

    /// Total compressed input bytes consumed so far.
    #[inline]
    pub fn total_in(&self) -> u64 {
        self.inner.total_in()
    }

    /// Total uncompressed output bytes produced so far.
    #[inline]
    pub fn total_out(&self) -> u64 {
        self.inner.total_out()
    }
}

impl<R: Read> Read for RawDeflateDecoder<R> {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

/// Streaming raw DEFLATE (RFC 1951, no zlib/gzip wrapper) encoder for archive
/// formats such as ZIP and 7-Zip.
pub struct RawDeflateEncoder<W: Write> {
    inner: flate2::write::DeflateEncoder<W>,
}

impl<W: Write> RawDeflateEncoder<W> {
    /// Wrap `writer` in a streaming raw DEFLATE encoder with compression level `0..=9`.
    #[inline]
    pub fn new(writer: W, level: u32) -> Self {
        Self {
            inner: flate2::write::DeflateEncoder::new(writer, Compression::new(level.min(9))),
        }
    }

    /// Borrow the underlying writer.
    #[inline]
    pub fn get_ref(&self) -> &W {
        self.inner.get_ref()
    }

    /// Mutably borrow the underlying writer.
    #[inline]
    pub fn get_mut(&mut self) -> &mut W {
        self.inner.get_mut()
    }

    /// Total uncompressed input bytes consumed so far.
    #[inline]
    pub fn total_in(&self) -> u64 {
        self.inner.total_in()
    }

    /// Total compressed output bytes emitted so far.
    #[inline]
    pub fn total_out(&self) -> u64 {
        self.inner.total_out()
    }

    /// Finalize the DEFLATE stream and return the underlying writer.
    pub fn finish(self) -> ArchiveResult<W> {
        self.inner.finish().map_err(|err| {
            ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Raw DEFLATE finish failed: {err}"),
            )
        })
    }
}

impl<W: Write> Write for RawDeflateEncoder<W> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Streaming zlib-wrapped DEFLATE (RFC 1950) decoder for archive formats such
/// as XAR and ISO9660/zisofs.
pub struct ZlibDecoder<R> {
    inner: flate2::read::ZlibDecoder<R>,
}

impl<R: Read> ZlibDecoder<R> {
    /// Wrap `reader` in a streaming zlib decoder.
    #[inline]
    pub fn new(reader: R) -> Self {
        Self {
            inner: flate2::read::ZlibDecoder::new(reader),
        }
    }

    /// Borrow the underlying reader.
    #[inline]
    pub fn get_ref(&self) -> &R {
        self.inner.get_ref()
    }

    /// Mutably borrow the underlying reader.
    #[inline]
    pub fn get_mut(&mut self) -> &mut R {
        self.inner.get_mut()
    }

    /// Consume the decoder and return the underlying reader.
    #[inline]
    pub fn into_inner(self) -> R {
        self.inner.into_inner()
    }

    /// Total compressed input bytes consumed so far.
    #[inline]
    pub fn total_in(&self) -> u64 {
        self.inner.total_in()
    }

    /// Total uncompressed output bytes produced so far.
    #[inline]
    pub fn total_out(&self) -> u64 {
        self.inner.total_out()
    }
}

impl<R: Read> Read for ZlibDecoder<R> {
    #[inline]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

/// Streaming zlib-wrapped DEFLATE (RFC 1950) encoder for archive formats such
/// as XAR.
pub struct ZlibEncoder<W: Write> {
    inner: flate2::write::ZlibEncoder<W>,
}

impl<W: Write> ZlibEncoder<W> {
    /// Wrap `writer` in a streaming zlib encoder with compression level `0..=9`.
    #[inline]
    pub fn new(writer: W, level: u32) -> Self {
        Self {
            inner: flate2::write::ZlibEncoder::new(writer, Compression::new(level.min(9))),
        }
    }

    /// Borrow the underlying writer.
    #[inline]
    pub fn get_ref(&self) -> &W {
        self.inner.get_ref()
    }

    /// Mutably borrow the underlying writer.
    #[inline]
    pub fn get_mut(&mut self) -> &mut W {
        self.inner.get_mut()
    }

    /// Total uncompressed input bytes consumed so far.
    #[inline]
    pub fn total_in(&self) -> u64 {
        self.inner.total_in()
    }

    /// Total compressed output bytes emitted so far.
    #[inline]
    pub fn total_out(&self) -> u64 {
        self.inner.total_out()
    }

    /// Finalize the zlib stream and return the underlying writer.
    pub fn finish(self) -> ArchiveResult<W> {
        self.inner.finish().map_err(|err| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("Zlib finish failed: {err}"))
        })
    }
}

impl<W: Write> Write for ZlibEncoder<W> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Outcome of one incremental step in [`InflateState`] or [`DeflateState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecStep {
    /// Number of input bytes consumed during this call.
    pub consumed: usize,
    /// Number of output bytes written during this call.
    pub produced: usize,
    /// `true` once the DEFLATE/zlib stream end marker has been reached.
    pub finished: bool,
}

/// Low-level sans-I/O DEFLATE/zlib decompressor wrapper for formats that push
/// raw compressed chunks directly (e.g., ZIP streaming, CAB MSZIP, 7-Zip).
pub struct InflateState {
    inner: Decompress,
    zlib_header: bool,
}

impl InflateState {
    /// Create a raw DEFLATE decompressor (RFC 1951, no header/trailer).
    #[inline]
    pub fn new_raw() -> Self {
        Self {
            inner: Decompress::new(false),
            zlib_header: false,
        }
    }

    /// Create a zlib-wrapped DEFLATE decompressor (RFC 1950).
    #[inline]
    pub fn new_zlib() -> Self {
        Self {
            inner: Decompress::new(true),
            zlib_header: true,
        }
    }

    /// Reset the decompressor for reuse on a new stream.
    #[inline]
    pub fn reset(&mut self) {
        self.inner.reset(self.zlib_header);
    }

    /// Total compressed input bytes consumed since creation or last reset.
    #[inline]
    pub fn total_in(&self) -> u64 {
        self.inner.total_in()
    }

    /// Total uncompressed output bytes produced since creation or last reset.
    #[inline]
    pub fn total_out(&self) -> u64 {
        self.inner.total_out()
    }

    /// Decompress from `input` into `output`.
    pub fn decompress(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        finish: bool,
    ) -> ArchiveResult<CodecStep> {
        let prev_in = self.inner.total_in();
        let prev_out = self.inner.total_out();
        let flush = if finish {
            FlushDecompress::Finish
        } else {
            FlushDecompress::None
        };
        let status = self.inner.decompress(input, output, flush).map_err(|err| {
            ArchiveError::file_format(format!("DEFLATE decompression error: {err}"))
        })?;
        Ok(CodecStep {
            consumed: (self.inner.total_in() - prev_in) as usize,
            produced: (self.inner.total_out() - prev_out) as usize,
            finished: matches!(status, Status::StreamEnd),
        })
    }
}

/// Low-level sans-I/O DEFLATE/zlib compressor wrapper for archive writers.
pub struct DeflateState {
    inner: Compress,
}

impl DeflateState {
    /// Create a raw DEFLATE compressor (RFC 1951) at level `0..=9`.
    #[inline]
    pub fn new_raw(level: u32) -> Self {
        Self {
            inner: Compress::new(Compression::new(level.min(9)), false),
        }
    }

    /// Create a zlib-wrapped DEFLATE compressor (RFC 1950) at level `0..=9`.
    #[inline]
    pub fn new_zlib(level: u32) -> Self {
        Self {
            inner: Compress::new(Compression::new(level.min(9)), true),
        }
    }

    /// Reset the compressor for reuse on a new stream.
    #[inline]
    pub fn reset(&mut self) {
        self.inner.reset();
    }

    /// Total uncompressed input bytes consumed since creation or last reset.
    #[inline]
    pub fn total_in(&self) -> u64 {
        self.inner.total_in()
    }

    /// Total compressed output bytes emitted since creation or last reset.
    #[inline]
    pub fn total_out(&self) -> u64 {
        self.inner.total_out()
    }

    /// Compress from `input` into `output`.
    pub fn compress(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        finish: bool,
    ) -> ArchiveResult<CodecStep> {
        let prev_in = self.inner.total_in();
        let prev_out = self.inner.total_out();
        let flush = if finish {
            FlushCompress::Finish
        } else {
            FlushCompress::None
        };
        let status = self.inner.compress(input, output, flush).map_err(|err| {
            ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("DEFLATE compression error: {err}"),
            )
        })?;
        Ok(CodecStep {
            consumed: (self.inner.total_in() - prev_in) as usize,
            produced: (self.inner.total_out() - prev_out) as usize,
            finished: matches!(status, Status::StreamEnd),
        })
    }
}

/// Compress `input` into a raw DEFLATE (RFC 1951) byte vector at `level` (`0..=9`).
pub fn deflate_raw(input: &[u8], level: u32) -> ArchiveResult<Vec<u8>> {
    let mut enc = RawDeflateEncoder::new(Vec::new(), level);
    enc.write_all(input).map_err(|err| {
        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("DEFLATE write error: {err}"))
    })?;
    enc.finish()
}

/// Compress `input` into a zlib-wrapped DEFLATE (RFC 1950) byte vector at `level` (`0..=9`).
pub fn zlib_compress(input: &[u8], level: u32) -> ArchiveResult<Vec<u8>> {
    let mut enc = ZlibEncoder::new(Vec::new(), level);
    enc.write_all(input).map_err(|err| {
        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("Zlib write error: {err}"))
    })?;
    enc.finish()
}

fn inflate_bounded(
    input: &[u8],
    zlib_header: bool,
    max_output: Option<usize>,
) -> ArchiveResult<Vec<u8>> {
    let mut dec = Decompress::new(zlib_header);
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let mut offset = 0usize;

    loop {
        let prev_in = dec.total_in();
        let prev_out = dec.total_out();
        let status = dec
            .decompress(&input[offset..], &mut chunk, FlushDecompress::None)
            .map_err(|err| {
                ArchiveError::file_format(format!("DEFLATE decompression failed: {err}"))
            })?;

        let consumed = (dec.total_in() - prev_in) as usize;
        let produced = (dec.total_out() - prev_out) as usize;
        offset += consumed;

        if produced > 0 {
            if let Some(limit) = max_output {
                if out.len().saturating_add(produced) > limit {
                    return Err(ArchiveError::file_format(format!(
                        "Decompressed output exceeds maximum allowed size ({limit} bytes)"
                    )));
                }
            }
            out.extend_from_slice(&chunk[..produced]);
        }

        match status {
            Status::StreamEnd => return Ok(out),
            Status::Ok => {
                if consumed == 0 && produced == 0 {
                    return Err(ArchiveError::file_format("Truncated DEFLATE stream"));
                }
            }
            Status::BufError => {
                if consumed == 0 && produced == 0 {
                    return Err(ArchiveError::file_format("Truncated DEFLATE stream"));
                }
            }
        }
    }
}

/// Decompress a raw DEFLATE (RFC 1951) buffer, optionally enforcing `max_output`
/// to bound memory against decompression bombs.
pub fn inflate_raw(input: &[u8], max_output: Option<usize>) -> ArchiveResult<Vec<u8>> {
    inflate_bounded(input, false, max_output)
}

/// Decompress a zlib-wrapped DEFLATE (RFC 1950) buffer, optionally enforcing
/// `max_output` to bound memory against decompression bombs.
pub fn zlib_decompress(input: &[u8], max_output: Option<usize>) -> ArchiveResult<Vec<u8>> {
    inflate_bounded(input, true, max_output)
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use crate::core::error::ArchiveStatus;

    use super::*;
    use crate::filters::chain::{FilterChain, WriteFilterChain};
    use crate::filters::none::{SliceReadSource, VecWriteSink};
    use crate::filters::traits::{BlockConfig, FilterLimits};

    fn gzip_compress_with_options(
        data: &[u8],
        level: u32,
        timestamp: Option<u32>,
        filename: Option<&str>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut chain = WriteFilterChain::from_writer(&mut out)
                .with_block_config(BlockConfig::unbuffered());
            let filter = GzipWriteFilter::new()
                .with_compression_level(level)
                .with_fixed_timestamp(timestamp)
                .with_original_filename(filename.map(ToOwned::to_owned));
            chain.add_filter(Box::new(filter)).unwrap();
            chain.open().unwrap();
            chain.write(data).unwrap();
            chain.close().unwrap();
        }
        out
    }

    #[test]
    fn gzip_roundtrip_all_levels_and_empty() {
        let payloads: &[&[u8]] = &[b"", b"a", b"Hello, libarchive-rs gzip!", &[0x42u8; 200_000]];
        let pseudo_random: Vec<u8> = (0..100_000usize)
            .map(|i| ((i.wrapping_mul(251) ^ (i >> 3)) & 0xff) as u8)
            .collect();

        for level in [0u32, 1, 6, 9] {
            for &payload in payloads {
                let gz = gzip_compress_with_options(payload, level, Some(1_700_000_000), None);
                assert_eq!(&gz[0..3], &GZIP_MAGIC);
                let expected_xfl = match level {
                    9 => 2,
                    1 => 4,
                    _ => 0,
                };
                assert_eq!(gz[8], expected_xfl);
                assert_eq!(gz[9], 3); // Unix OS

                let mut builder = FilterChain::builder();
                builder.support_filter_by_code(FilterCode::Gzip).unwrap();
                let mut chain = builder.open_slice(&gz).unwrap();
                assert_eq!(chain.active_filter_codes(), vec![FilterCode::Gzip]);
                let mut decoded = Vec::new();
                chain.read_to_end(&mut decoded).unwrap();
                assert_eq!(decoded, payload);
                chain.close().unwrap();
            }
        }

        // Pseudo-random data > 64 KiB across small read/write chunks
        let gz = gzip_compress_with_options(&pseudo_random, 6, None, Some("random.bin"));
        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Gzip).unwrap();
        let src = SliceReadSource::new(&gz).with_chunk_size(37);
        let mut chain = builder.open(Box::new(src)).unwrap();
        let meta = chain.header_metadata().expect("gzip metadata expected");
        assert_eq!(meta.pathname.as_deref(), Some(b"random.bin".as_slice()));
        assert_eq!(meta.mtime, None); // timestamp == 0 omitted

        let mut decoded = Vec::new();
        let mut small = [0u8; 29];
        loop {
            let n = chain.read(&mut small).unwrap();
            if n == 0 {
                break;
            }
            decoded.extend_from_slice(&small[..n]);
        }
        assert_eq!(decoded, pseudo_random);
    }

    #[test]
    fn gzip_multi_member_and_trailing_zero_padding() {
        let m1 =
            gzip_compress_with_options(b"first member ", 6, Some(1_234_567_890), Some("a.txt"));
        let m2 = gzip_compress_with_options(b"", 6, None, None);
        let m3 = gzip_compress_with_options(b"third member!", 9, Some(1_700_000_001), None);

        let mut combined = Vec::new();
        combined.extend_from_slice(&m1);
        combined.extend_from_slice(&m2);
        combined.extend_from_slice(&m3);
        // Append 10240-byte-style trailing zero padding (like blocked tar.gz).
        combined.extend_from_slice(&[0u8; 2048]);

        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Gzip).unwrap();
        let mut chain = builder.open_slice(&combined).unwrap();
        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"first member third member!");
    }

    #[test]
    fn gzip_header_all_optional_fields_fextra_fname_fcomment_fhcrc() {
        let payload = b"all header flags set";
        let raw = deflate_raw(payload, 6).unwrap();
        let crc = crate::crypto::crc32::crc32(payload);

        let mut gz = Vec::new();
        gz.extend_from_slice(&GZIP_MAGIC);
        gz.push(FLAG_FEXTRA | FLAG_FNAME | FLAG_FCOMMENT | FLAG_FHCRC);
        gz.extend_from_slice(&1_700_000_123u32.to_le_bytes()); // mtime
        gz.push(0); // xfl
        gz.push(3); // os
                    // FEXTRA (4 bytes)
        gz.extend_from_slice(&4u16.to_le_bytes());
        gz.extend_from_slice(b"ABCD");
        // FNAME
        gz.extend_from_slice(b"original.tar\0");
        // FCOMMENT
        gz.extend_from_slice(b"created by test suite\0");
        // FHCRC (2 bytes)
        let hcrc = (crate::crypto::crc32::crc32(&gz) & 0xffff) as u16;
        gz.extend_from_slice(&hcrc.to_le_bytes());
        // DEFLATE body + trailer
        gz.extend_from_slice(&raw);
        gz.extend_from_slice(&crc.to_le_bytes());
        gz.extend_from_slice(&(payload.len() as u32).to_le_bytes());

        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Gzip).unwrap();
        let mut chain = builder.open_slice(&gz).unwrap();
        let meta = chain.header_metadata().unwrap();
        assert_eq!(meta.pathname.as_deref(), Some(b"original.tar".as_slice()));
        assert_eq!(meta.mtime, Some(1_700_000_123));

        let mut decoded = Vec::new();
        chain.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn gzip_rejects_oversized_fname_and_fcomment_cve_2025_64031() {
        // Oversized FNAME (> 1 MiB without NUL)
        let mut bad_fname = Vec::with_capacity(10 + MAX_FILENAME_LENGTH + 64);
        bad_fname.extend_from_slice(&GZIP_MAGIC);
        bad_fname.push(FLAG_FNAME);
        bad_fname.extend_from_slice(&[0u8; 6]);
        bad_fname.resize(10 + MAX_FILENAME_LENGTH + 16, b'A');
        bad_fname.push(0);

        // Auto-bidder refuses it cleanly (bid == 0, no panic/OOM).
        let mut node = FilterNode::from_source(
            Box::new(SliceReadSource::new(&bad_fname)),
            FilterLimits::default(),
        );
        assert_eq!(GzipReadBidder.bid(&mut node).unwrap(), 0);

        // Explicitly appended gzip filter returns a structured file-format error.
        let mut builder = FilterChain::builder();
        builder.append_filter_by_code(FilterCode::Gzip).unwrap();
        let mut chain = builder.open_slice(&bad_fname).unwrap();
        let mut out = Vec::new();
        assert!(chain.read_to_end(&mut out).is_err());

        // Oversized FCOMMENT (> 1 MiB without NUL)
        let mut bad_comment = Vec::with_capacity(10 + MAX_COMMENT_LENGTH + 64);
        bad_comment.extend_from_slice(&GZIP_MAGIC);
        bad_comment.push(FLAG_FCOMMENT);
        bad_comment.extend_from_slice(&[0u8; 6]);
        bad_comment.resize(10 + MAX_COMMENT_LENGTH + 16, b'C');
        bad_comment.push(0);

        let mut node2 = FilterNode::from_source(
            Box::new(SliceReadSource::new(&bad_comment)),
            FilterLimits::default(),
        );
        assert_eq!(GzipReadBidder.bid(&mut node2).unwrap(), 0);
    }

    #[test]
    fn gzip_detects_corrupt_crc_isize_and_truncation() {
        let valid = gzip_compress_with_options(b"integrity check payload", 6, None, None);

        // Flip a bit in CRC32
        let mut bad_crc = valid.clone();
        let crc_idx = bad_crc.len() - 8;
        bad_crc[crc_idx] ^= 0x01;
        let mut b = FilterChain::builder();
        b.support_filter_by_code(FilterCode::Gzip).unwrap();
        let err = b
            .open_slice(&bad_crc)
            .and_then(|mut c| {
                let mut v = Vec::new();
                c.read_to_end(&mut v).map_err(ArchiveError::from)
            })
            .unwrap_err();
        assert!(err.message().contains("CRC32"));

        // Flip a bit in ISIZE
        let mut bad_isize = valid.clone();
        let isize_idx = bad_isize.len() - 4;
        bad_isize[isize_idx] ^= 0x01;
        let mut b = FilterChain::builder();
        b.support_filter_by_code(FilterCode::Gzip).unwrap();
        let err = b
            .open_slice(&bad_isize)
            .and_then(|mut c| {
                let mut v = Vec::new();
                c.read_to_end(&mut v).map_err(ArchiveError::from)
            })
            .unwrap_err();
        assert!(err.message().contains("Uncompressed size"));

        // Truncate trailer
        let truncated = &valid[..valid.len() - 3];
        let mut b = FilterChain::builder();
        b.support_filter_by_code(FilterCode::Gzip).unwrap();
        let res = b.open_slice(truncated).and_then(|mut c| {
            let mut v = Vec::new();
            c.read_to_end(&mut v).map_err(ArchiveError::from)
        });
        assert!(res.is_err());

        // Truncate mid-deflate stream
        let truncated_mid = &valid[..valid.len() - 10];
        let mut b = FilterChain::builder();
        b.support_filter_by_code(FilterCode::Gzip).unwrap();
        let res = b.open_slice(truncated_mid).and_then(|mut c| {
            let mut v = Vec::new();
            c.read_to_end(&mut v).map_err(ArchiveError::from)
        });
        assert!(res.is_err());
    }

    #[test]
    fn gzip_write_options_and_blocking_roundtrip() {
        let mut out = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut out); // default 10240-byte blocking
            wchain.add_filter_by_name("gzip").unwrap();
            assert_eq!(
                wchain
                    .set_option(Some("gzip"), "compression-level", Some("9"))
                    .unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(
                wchain.set_option(Some("gzip"), "timestamp", None).unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(
                wchain
                    .set_option(Some("gzip"), "original-filename", Some("hello.tar"))
                    .unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(
                wchain
                    .set_option(Some("gzip"), "unknown-opt", Some("1"))
                    .unwrap(),
                OptionOutcome::UnknownOption
            );
            // Invalid compression levels
            for bad in [None, Some(""), Some("10"), Some("-1"), Some("a")] {
                let err = wchain
                    .set_option(Some("gzip"), "compression-level", bad)
                    .unwrap_err();
                assert_eq!(err.status(), ArchiveStatus::Failed);
            }

            wchain.open().unwrap();
            wchain.write(b"blocked gzip payload").unwrap();
            wchain.close().unwrap();
        }
        // Output is padded to 10240 bytes with zeros.
        assert_eq!(out.len(), 10_240);
        // Timestamp was disabled (`!timestamp`), so bytes 4..8 are zero.
        assert_eq!(&out[4..8], &[0, 0, 0, 0]);
        assert_eq!(out[8], 2); // level 9 XFL

        // Reading back handles trailing zero padding cleanly and exposes FNAME.
        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Gzip).unwrap();
        let mut rchain = builder.open_slice(&out).unwrap();
        assert_eq!(
            rchain.header_metadata().unwrap().pathname.as_deref(),
            Some(b"hello.tar".as_slice())
        );
        let mut decoded = Vec::new();
        rchain.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"blocked gzip payload");

        // Oversized original-filename (>= 32 KiB) is safely omitted without failing.
        let mut big_name_out = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut big_name_out)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Gzip).unwrap();
            let huge_name = "x".repeat(40_000);
            wchain
                .set_option(Some("gzip"), "original-filename", Some(&huge_name))
                .unwrap();
            wchain.open().unwrap();
            wchain.write(b"ok").unwrap();
            wchain.close().unwrap();
        }
        assert_eq!(big_name_out[3] & FLAG_FNAME, 0);
    }

    #[test]
    fn gzip_decompression_bomb_stopped_by_filter_limits() {
        let zeros = vec![0u8; 2 * 1024 * 1024];
        let gz = gzip_compress_with_options(&zeros, 9, None, None);
        assert!(gz.len() < 4096);

        let limits = FilterLimits::default()
            .with_max_output_bytes(Some(256 * 1024))
            .with_max_decompression_ratio(Some(100))
            .with_min_ratio_check_bytes(64 * 1024);

        let mut builder = FilterChain::builder().with_limits(limits);
        builder.support_filter_by_code(FilterCode::Gzip).unwrap();
        let mut chain = builder.open_slice(&gz).unwrap();
        let mut out = Vec::new();
        assert!(chain.read_to_end(&mut out).is_err());
    }

    #[test]
    fn reusable_raw_deflate_and_zlib_helpers() {
        let payload = b"The quick brown fox jumps over the lazy dog. ".repeat(500);

        // One-shot raw DEFLATE + bounded inflate
        let raw = deflate_raw(&payload, 6).unwrap();
        assert_eq!(inflate_raw(&raw, Some(payload.len())).unwrap(), payload);
        assert!(inflate_raw(&raw, Some(payload.len() - 1)).is_err());

        // One-shot zlib + bounded decompress
        let z = zlib_compress(&payload, 9).unwrap();
        assert_eq!(zlib_decompress(&z, Some(payload.len())).unwrap(), payload);
        assert!(zlib_decompress(&z, Some(100)).is_err());

        // Streaming RawDeflateEncoder / RawDeflateDecoder
        let mut raw_enc = RawDeflateEncoder::new(Vec::new(), 6);
        raw_enc.write_all(&payload).unwrap();
        let raw_bytes = raw_enc.finish().unwrap();
        let mut raw_dec = RawDeflateDecoder::new(raw_bytes.as_slice());
        let mut raw_out = Vec::new();
        raw_dec.read_to_end(&mut raw_out).unwrap();
        assert_eq!(raw_out, payload);

        // Streaming ZlibEncoder / ZlibDecoder
        let mut z_enc = ZlibEncoder::new(Vec::new(), 6);
        z_enc.write_all(&payload).unwrap();
        let z_bytes = z_enc.finish().unwrap();
        let mut z_dec = ZlibDecoder::new(z_bytes.as_slice());
        let mut z_out = Vec::new();
        z_dec.read_to_end(&mut z_out).unwrap();
        assert_eq!(z_out, payload);

        // Low-level sans-IO DeflateState / InflateState
        let mut comp = DeflateState::new_raw(6);
        let mut compressed = vec![0u8; payload.len() + 256];
        let step = comp.compress(&payload, &mut compressed, true).unwrap();
        assert!(step.finished);
        compressed.truncate(step.produced);

        let mut decomp = InflateState::new_raw();
        let mut recovered = vec![0u8; payload.len()];
        let dstep = decomp
            .decompress(&compressed, &mut recovered, true)
            .unwrap();
        assert!(dstep.finished);
        assert_eq!(&recovered[..dstep.produced], payload.as_slice());
    }

    #[test]
    fn gzip_bidder_rejects_reserved_flags_and_short_inputs() {
        let mut short = FilterNode::from_source(
            Box::new(SliceReadSource::new(&[0x1f, 0x8b, 0x08, 0x00])),
            FilterLimits::default(),
        );
        assert_eq!(GzipReadBidder.bid(&mut short).unwrap(), 0);

        let reserved = [0x1f, 0x8b, 0x08, 0x20, 0, 0, 0, 0, 0, 3];
        let mut res_node = FilterNode::from_source(
            Box::new(SliceReadSource::new(&reserved)),
            FilterLimits::default(),
        );
        assert_eq!(GzipReadBidder.bid(&mut res_node).unwrap(), 0);

        // Verify valid minimal header bids 27 bits
        let minimal = [0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 3];
        let mut min_node = FilterNode::from_source(
            Box::new(SliceReadSource::new(&minimal)),
            FilterLimits::default(),
        );
        assert_eq!(GzipReadBidder.bid(&mut min_node).unwrap(), 27);

        // Stacked double-gzip filter test
        let inner = gzip_compress_with_options(b"double compressed", 6, None, None);
        let outer = gzip_compress_with_options(&inner, 6, None, None);
        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Gzip).unwrap();
        let mut chain = builder.open_slice(&outer).unwrap();
        assert_eq!(
            chain.active_filter_codes(),
            vec![FilterCode::Gzip, FilterCode::Gzip]
        );
        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"double compressed");

        // Write filter double-open programmer error
        let mut wf = GzipWriteFilter::new();
        let mut sink = VecWriteSink::new();
        wf.open(&mut sink).unwrap();
        assert!(wf.open(&mut sink).is_err());
    }

    #[test]
    fn gzip_decodes_python_multi_member_vector_one_byte_at_a_time() {
        // Real concatenated gzip stream produced by Python stdlib `gzip.compress`
        // (member 1: level 9, mtime=1700000000; member 2: level 1, mtime=0).
        const PY_GZ: &[u8] = &[
            31, 139, 8, 0, 0, 241, 83, 101, 2, 255, 203, 72, 205, 201, 201, 87, 72, 43, 202, 207,
            85, 40, 168, 44, 201, 200, 207, 83, 72, 175, 202, 44, 80, 4, 0, 188, 117, 193, 212, 23,
            0, 0, 0, 31, 139, 8, 0, 0, 0, 0, 0, 4, 255, 83, 40, 78, 77, 206, 207, 75, 81, 200, 77,
            205, 77, 74, 45, 2, 0, 185, 51, 81, 140, 14, 0, 0, 0,
        ];

        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Gzip).unwrap();
        let src = SliceReadSource::new(PY_GZ).with_chunk_size(1);
        let mut chain = builder.open(Box::new(src)).unwrap();
        assert_eq!(chain.header_metadata().unwrap().mtime, Some(1_700_000_000));

        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        while chain.read(&mut byte).unwrap() == 1 {
            out.push(byte[0]);
        }
        assert_eq!(out, b"hello from python gzip! second member");
    }

    #[test]
    fn gzip_truncated_fextra_fhcrc_and_embedded_nul_filename() {
        // Truncated FEXTRA (claims 10 bytes, only 4 present)
        let trunc_extra = [
            0x1f,
            0x8b,
            0x08,
            FLAG_FEXTRA,
            0,
            0,
            0,
            0,
            0,
            3,
            10,
            0,
            1,
            2,
            3,
            4,
        ];
        let mut n = FilterNode::from_source(
            Box::new(SliceReadSource::new(&trunc_extra)),
            FilterLimits::default(),
        );
        assert_eq!(GzipReadBidder.bid(&mut n).unwrap(), 0);

        // Truncated FHCRC (only 1 of 2 CRC bytes present)
        let trunc_hcrc = [0x1f, 0x8b, 0x08, FLAG_FHCRC, 0, 0, 0, 0, 0, 3, 0xab];
        let mut n2 = FilterNode::from_source(
            Box::new(SliceReadSource::new(&trunc_hcrc)),
            FilterLimits::default(),
        );
        assert_eq!(GzipReadBidder.bid(&mut n2).unwrap(), 0);

        // Embedded NUL in original-filename is truncated at the first NUL byte.
        let gz = gzip_compress_with_options(b"nul test", 6, None, Some("keep.txt\0ignored"));
        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Gzip).unwrap();
        let mut chain = builder.open_slice(&gz).unwrap();
        assert_eq!(
            chain.header_metadata().unwrap().pathname.as_deref(),
            Some(b"keep.txt".as_slice())
        );
        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"nul test");
    }
}
