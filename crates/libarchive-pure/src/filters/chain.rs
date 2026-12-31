//! Multi-layer streaming read and write filter chains with bounded lookahead,
//! safe skip/seek semantics, decompression-ratio bomb guards, and
//! libarchive-compatible bidding and registration.
//!
//! Mirrors `archive_read.c` (`choose_filters`, `__archive_read_filter_ahead`,
//! `__archive_read_filter_consume`, `__archive_read_filter_seek`),
//! `archive_read_append_filter.c`, `archive_read_support_filter_all.c`,
//! `archive_read_support_filter_by_code.c`, `archive_write.c`,
//! `archive_write_add_filter.c`, and `archive_write_add_filter_by_name.c`.

use std::borrow::Cow;
use std::io::{self, Read, Seek, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::core::codes::FilterCode;
use crate::core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC, ARCHIVE_ERRNO_PROGRAMMER,
};
use crate::core::options::OptionOutcome;

use crate::filters::none::{
    BlockingWriteSink, IoReadSource, IoWriteSink, NoneReadFilter, SeekableReadSource,
    SliceReadSource,
};
use crate::filters::traits::{
    BlockConfig, FilterHeaderMetadata, FilterLimits, ReadFilter, ReadFilterBidder, ReadSource,
    ReadStream, SeekWhence, WriteFilter, WriteFilterState, WriteSink,
};
use crate::filters::{b64, bzip2, compress, gzip, lz4, lzop, rpm, unsupported, uu, xz, zstd};

/// Threshold above which `advance` on a seekable non-skippable stream uses
/// `seek` instead of reading and discarding (matches `archive_read.c` line 1666).
const SEEK_SKIP_THRESHOLD: u64 = 64 * 1024;

/// Canonical registration order for [`FilterChainBuilder::support_filter_all`],
/// matching `archive_read_support_filter_all.c`.
pub const ALL_READ_FILTER_CODES: &[FilterCode] = &[
    FilterCode::Bzip2,
    FilterCode::Compress,
    FilterCode::Gzip,
    FilterCode::Lzip,
    FilterCode::Lzma,
    FilterCode::Xz,
    FilterCode::Uu,
    FilterCode::Rpm,
    FilterCode::Lrzip,
    FilterCode::Lzop,
    FilterCode::Grzip,
    FilterCode::Lz4,
    FilterCode::Zstd,
];

/// Canonical write filter names accepted by [`WriteFilterChain::add_filter_by_name`],
/// matching `archive_write_add_filter_by_name.c`.
pub const ALL_WRITE_FILTER_NAMES: &[&str] = &[
    "b64encode",
    "bzip2",
    "compress",
    "grzip",
    "gzip",
    "lrzip",
    "lz4",
    "lzip",
    "lzma",
    "lzop",
    "uuencode",
    "xz",
    "zstd",
];

/// Shared decompression-ratio and maximum-output-bytes guard attached to
/// [`FilterNode`] layers.
#[derive(Debug, Clone)]
pub struct RatioGuard {
    raw_bytes_in: Arc<AtomicU64>,
    max_output_bytes: Option<u64>,
    max_decompression_ratio: Option<u64>,
    min_ratio_check_bytes: u64,
    enforce_ratio: bool,
}

impl RatioGuard {
    /// Construct a new guard referencing the bottom layer's raw input byte counter.
    pub fn new(raw_bytes_in: Arc<AtomicU64>, limits: FilterLimits, enforce_ratio: bool) -> Self {
        Self {
            raw_bytes_in,
            max_output_bytes: limits.max_output_bytes,
            max_decompression_ratio: limits.max_decompression_ratio,
            min_ratio_check_bytes: limits.min_ratio_check_bytes,
            enforce_ratio,
        }
    }

    /// Validate that `output_bytes` does not violate configured output or
    /// decompression-ratio bounds.
    pub fn check(&self, output_bytes: u64) -> ArchiveResult<()> {
        if let Some(max_out) = self.max_output_bytes {
            if output_bytes > max_out {
                return Err(ArchiveError::file_format(format!(
                    "Decompressed output limit exceeded ({output_bytes} > {max_out} bytes)"
                )));
            }
        }
        if self.enforce_ratio {
            if let Some(max_ratio) = self.max_decompression_ratio {
                if output_bytes >= self.min_ratio_check_bytes {
                    let raw_in = self.raw_bytes_in.load(Ordering::Relaxed).max(1);
                    let max_allowed = u128::from(raw_in).saturating_mul(u128::from(max_ratio));
                    if u128::from(output_bytes) > max_allowed {
                        return Err(ArchiveError::file_format(format!(
                            "Decompression ratio limit exceeded ({output_bytes} output bytes from {raw_in} raw input bytes, max ratio {max_ratio}:1)"
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Static table of built-in read filter bidders in `ALL_READ_FILTER_CODES` order.
static ALL_BUILTIN_READ_BIDDERS: &[&(dyn ReadFilterBidder + Sync)] = &[
    &bzip2::Bzip2ReadBidder,
    &compress::CompressReadBidder,
    &gzip::GzipReadBidder,
    &xz::LzipReadBidder::new(),
    &xz::LzmaReadBidder::new(),
    &xz::XzReadBidder::new(),
    &uu::UuReadBidder,
    &rpm::RpmReadBidder,
    &unsupported::LrzipBidder,
    &lzop::LzopReadBidder,
    &unsupported::GrzipBidder,
    &lz4::Lz4ReadBidder,
    &zstd::ZstdReadBidder,
];

fn builtin_read_bidder_ref(
    code: FilterCode,
) -> Option<(&'static (dyn ReadFilterBidder + Sync), ArchiveStatus)> {
    match code {
        FilterCode::Gzip => Some((&gzip::GzipReadBidder, ArchiveStatus::Ok)),
        FilterCode::Bzip2 => Some((&bzip2::Bzip2ReadBidder, ArchiveStatus::Ok)),
        FilterCode::Compress => Some((&compress::CompressReadBidder, ArchiveStatus::Ok)),
        FilterCode::Lzma => {
            static BIDDER: xz::LzmaReadBidder = xz::LzmaReadBidder::new();
            Some((&BIDDER, ArchiveStatus::Ok))
        }
        FilterCode::Xz => {
            static BIDDER: xz::XzReadBidder = xz::XzReadBidder::new();
            Some((&BIDDER, ArchiveStatus::Ok))
        }
        FilterCode::Uu | FilterCode::B64 => Some((&uu::UuReadBidder, ArchiveStatus::Ok)),
        FilterCode::Rpm => Some((&rpm::RpmReadBidder, ArchiveStatus::Ok)),
        FilterCode::Lzip => {
            static BIDDER: xz::LzipReadBidder = xz::LzipReadBidder::new();
            Some((&BIDDER, ArchiveStatus::Ok))
        }
        FilterCode::Lrzip => Some((&unsupported::LrzipBidder, ArchiveStatus::Warn)),
        FilterCode::Lzop => Some((&lzop::LzopReadBidder, ArchiveStatus::Ok)),
        FilterCode::Grzip => Some((&unsupported::GrzipBidder, ArchiveStatus::Warn)),
        FilterCode::Lz4 => Some((&lz4::Lz4ReadBidder, ArchiveStatus::Ok)),
        FilterCode::Zstd => Some((&zstd::ZstdReadBidder, ArchiveStatus::Ok)),
        FilterCode::None | FilterCode::Program => None,
    }
}

/// Live metadata for a single layer in a read [`FilterChain`].
#[derive(Debug, Clone)]
pub struct FilterLayerInfo {
    code: FilterCode,
    name: Cow<'static, str>,
    position: Arc<AtomicU64>,
    bytes_produced: Arc<AtomicU64>,
}

impl FilterLayerInfo {
    /// Numeric filter code (`ARCHIVE_FILTER_*`).
    #[inline]
    pub const fn code(&self) -> FilterCode {
        self.code
    }

    /// Human-readable filter name.
    #[inline]
    pub fn name(&self) -> &str {
        self.name.as_ref()
    }

    /// Logical bytes consumed from this filter layer (`archive_filter_bytes`).
    #[inline]
    pub fn position(&self) -> u64 {
        self.position.load(Ordering::Relaxed)
    }

    /// Total bytes pulled from this filter layer (including buffered lookahead).
    #[inline]
    pub fn bytes_produced(&self) -> u64 {
        self.bytes_produced.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone, Copy, Default)]
enum LastSlice {
    #[default]
    Empty,
    Buf {
        start: usize,
        len: usize,
    },
    Source {
        start: usize,
        len: usize,
    },
}

/// Buffered streaming wrapper around a single [`ReadFilter`], providing bounded
/// lookahead (`peek`), strict `consume`, `skip`, `seek`, and [`std::io::Read`].
pub struct FilterNode<'a> {
    filter: Box<dyn ReadFilter + 'a>,
    buf: Vec<u8>,
    head: usize,
    tail: usize,
    last_slice: LastSlice,
    position: u64,
    position_counter: Arc<AtomicU64>,
    bytes_produced: u64,
    bytes_produced_counter: Arc<AtomicU64>,
    eof: bool,
    closed: bool,
    fatal: bool,
    read_chunk_size: usize,
    max_peek_bytes: usize,
    guard: Option<RatioGuard>,
}

impl<'a> FilterNode<'a> {
    /// Wrap a [`ReadFilter`] in a buffered [`FilterNode`] with shared counters
    /// and an optional [`RatioGuard`].
    pub fn new(
        filter: Box<dyn ReadFilter + 'a>,
        limits: FilterLimits,
        position_counter: Arc<AtomicU64>,
        bytes_produced_counter: Arc<AtomicU64>,
        guard: Option<RatioGuard>,
    ) -> Self {
        let max_peek = limits.max_peek_bytes.max(1);
        let preferred = if limits.read_chunk_size == crate::filters::traits::DEFAULT_READ_CHUNK_SIZE
        {
            filter
                .preferred_chunk_size()
                .unwrap_or(limits.read_chunk_size)
        } else {
            limits.read_chunk_size
        };
        let chunk = preferred.max(1).min(max_peek);
        Self {
            filter,
            buf: Vec::new(),
            head: 0,
            tail: 0,
            last_slice: LastSlice::Empty,
            position: 0,
            position_counter,
            bytes_produced: 0,
            bytes_produced_counter,
            eof: false,
            closed: false,
            fatal: false,
            read_chunk_size: chunk,
            max_peek_bytes: max_peek,
            guard,
        }
    }

    /// Wrap a raw [`ReadSource`] directly as a bottom-layer `none` [`FilterNode`].
    pub fn from_source(source: Box<dyn ReadSource + 'a>, limits: FilterLimits) -> Self {
        let pos = Arc::new(AtomicU64::new(0));
        let prod = Arc::new(AtomicU64::new(0));
        let guard = limits
            .max_output_bytes
            .map(|_| RatioGuard::new(Arc::clone(&prod), limits, false));
        Self::new(
            Box::new(NoneReadFilter::new(source)),
            limits,
            pos,
            prod,
            guard,
        )
    }

    /// Filter code of the wrapped [`ReadFilter`].
    #[inline]
    pub fn code(&self) -> FilterCode {
        self.filter.code()
    }

    /// Filter name of the wrapped [`ReadFilter`].
    #[inline]
    pub fn name(&self) -> &str {
        self.filter.name()
    }

    /// Optional header metadata exposed by the wrapped [`ReadFilter`].
    #[inline]
    pub fn header_metadata(&self) -> Option<FilterHeaderMetadata> {
        self.filter.header_metadata()
    }

    /// Number of lookahead bytes currently buffered in this node.
    #[inline]
    pub fn buffered_len(&self) -> usize {
        (self.tail - self.head) + self.filter.buffered_slice().len()
    }

    /// Maximum lookahead bytes permitted for a single `peek()` call on this node.
    #[inline]
    pub const fn max_peek_bytes(&self) -> usize {
        self.max_peek_bytes
    }

    /// Total bytes produced by the underlying [`ReadFilter`] so far.
    #[inline]
    pub const fn bytes_produced(&self) -> u64 {
        self.bytes_produced
    }

    /// Returns `true` if this node has encountered a fatal error.
    #[inline]
    pub const fn is_fatal(&self) -> bool {
        self.fatal
    }

    /// Returns `true` if this node has been closed.
    #[inline]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Close the wrapped filter. Idempotent if already closed.
    pub fn close(&mut self) -> ArchiveResult<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        self.filter.close()
    }

    #[inline]
    fn set_position(&mut self, pos: u64) {
        self.position = pos;
        self.position_counter.store(pos, Ordering::Relaxed);
    }

    #[inline]
    fn record_produced(&mut self, n: usize) -> ArchiveResult<()> {
        self.bytes_produced = self.bytes_produced.saturating_add(n as u64);
        self.bytes_produced_counter
            .store(self.bytes_produced, Ordering::Relaxed);
        if let Some(guard) = &self.guard {
            if let Err(err) = guard.check(self.bytes_produced) {
                self.fatal = true;
                return Err(err);
            }
        }
        Ok(())
    }

    #[inline]
    fn maybe_reset_or_shrink_buffer(&mut self) {
        if self.head == self.tail {
            self.head = 0;
            self.tail = 0;
            let shrink_threshold = self.read_chunk_size.saturating_mul(4);
            if self.buf.capacity() > shrink_threshold {
                self.buf.clear();
                self.buf.shrink_to(self.read_chunk_size);
            }
        }
    }

    /// Pull one chunk from `self.filter` into `self.buf[self.tail..]`.
    fn fill_once(&mut self, target_avail: usize) -> ArchiveResult<usize> {
        self.last_slice = LastSlice::Empty;
        self.maybe_reset_or_shrink_buffer();
        let avail = self.tail - self.head;
        let needed = target_avail.saturating_sub(avail);
        let pull_size = needed.max(self.read_chunk_size);

        // Compact if unread data is offset from 0 and remaining tail capacity is tight.
        if self.head > 0 && (self.buf.len().saturating_sub(self.tail) < pull_size) {
            self.buf.copy_within(self.head..self.tail, 0);
            self.tail -= self.head;
            self.head = 0;
        }

        // Ensure `self.buf` has room for `pull_size` bytes beyond `self.tail`,
        // bounded to prevent unbounded allocation.
        let required_len = self.tail.checked_add(pull_size).ok_or_else(|| {
            self.fatal = true;
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Filter buffer size overflow")
        })?;
        let hard_cap = self.max_peek_bytes;
        let capped_len = required_len.min(hard_cap);
        if capped_len <= self.tail {
            self.fatal = true;
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Lookahead buffer limit of {} bytes exceeded",
                    self.max_peek_bytes
                ),
            ));
        }
        if self.buf.len() < capped_len {
            self.buf.resize(capped_len, 0);
        }

        let dst_end = (self.tail + pull_size).min(self.buf.len());
        if self.filter.supports_borrowed_output() {
            if self.filter.buffered_slice().is_empty() {
                match self.filter.refill_buffered() {
                    Ok(0) => {
                        self.eof = true;
                        return Ok(0);
                    }
                    Ok(n) => {
                        self.record_produced(n)?;
                    }
                    Err(err) => {
                        if err.is_fatal() {
                            self.fatal = true;
                        }
                        return Err(err);
                    }
                }
            }
            let avail_slice = self.filter.buffered_slice();
            let take = avail_slice.len().min(dst_end - self.tail);
            self.buf[self.tail..self.tail + take].copy_from_slice(&avail_slice[..take]);
            self.filter.consume_buffered(take);
            self.tail += take;
            return Ok(take);
        }

        match self.filter.read(&mut self.buf[self.tail..dst_end]) {
            Ok(0) => {
                self.eof = true;
                Ok(0)
            }
            Ok(n) => {
                self.tail += n;
                self.record_produced(n)?;
                Ok(n)
            }
            Err(err) => {
                if err.is_fatal() {
                    self.fatal = true;
                }
                Err(err)
            }
        }
    }

    fn advance_up_to(&mut self, mut request: u64) -> ArchiveResult<u64> {
        if self.fatal {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Filter is in fatal state",
            ));
        }
        self.last_slice = LastSlice::Empty;
        if request == 0 {
            return Ok(0);
        }

        let mut total_skipped: u64 = 0;

        // 1. Drain buffered lookahead bytes first.
        let avail = (self.tail - self.head) as u64;
        if avail > 0 {
            let take = avail.min(request);
            self.head += take as usize;
            request -= take;
            total_skipped += take;
            let new_pos = self.position.checked_add(take).ok_or_else(|| {
                self.fatal = true;
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Stream position overflow")
            })?;
            self.set_position(new_pos);
            self.maybe_reset_or_shrink_buffer();
        }
        if request == 0 || (self.eof && self.filter.buffered_slice().is_empty()) {
            return Ok(total_skipped);
        }

        // 1b. Drain borrowed filter-owned buffer directly without copying.
        if self.filter.supports_borrowed_output() {
            let filter_avail = self.filter.buffered_slice().len() as u64;
            if filter_avail > 0 {
                let take = filter_avail.min(request);
                self.filter.consume_buffered(take as usize);
                request -= take;
                total_skipped += take;
                let new_pos = self.position.checked_add(take).ok_or_else(|| {
                    self.fatal = true;
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Stream position overflow")
                })?;
                self.set_position(new_pos);
            }
            if request == 0 || self.eof {
                return Ok(total_skipped);
            }
        }

        // 2. Use optimized filter skip if supported.
        if self.filter.can_skip() {
            let is_zero_copy_slice = self.filter.as_remaining_slice().is_some();
            while request > 0 {
                let got = self.filter.skip(request)?;
                if got > request {
                    self.fatal = true;
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Filter skip callback returned more bytes than requested",
                    ));
                }
                if got == 0 {
                    break;
                }
                let new_pos = self.position.checked_add(got).ok_or_else(|| {
                    self.fatal = true;
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Stream position overflow")
                })?;
                self.set_position(new_pos);
                if is_zero_copy_slice && new_pos > self.bytes_produced {
                    self.bytes_produced = new_pos;
                    self.bytes_produced_counter
                        .store(self.bytes_produced, Ordering::Relaxed);
                }
                total_skipped += got;
                request -= got;
            }
            if request == 0 {
                return Ok(total_skipped);
            }
        } else if self.filter.can_seek() && request > SEEK_SKIP_THRESHOLD {
            // 3. For large skips on seekable sources, jump directly without
            // overshooting EOF.
            let before = self.position;
            let end_pos = self.filter.seek(0, SeekWhence::End)?;
            if before >= end_pos {
                let _ = self.filter.seek(before as i64, SeekWhence::Start);
                self.eof = true;
                return Ok(total_skipped);
            }
            let desired = before.saturating_add(request);
            let target = desired.min(end_pos);
            let target_i64 = i64::try_from(target).map_err(|_| {
                self.fatal = true;
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Seek offset exceeds i64::MAX")
            })?;
            let landed = self.filter.seek(target_i64, SeekWhence::Start)?;
            if landed < before {
                self.fatal = true;
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Seek moved backwards during skip",
                ));
            }
            let skipped = landed - before;
            self.set_position(landed);
            total_skipped += skipped;
            if landed < desired {
                self.eof = true;
            }
            return Ok(total_skipped);
        }

        // 4. Fall back to reading and discarding chunks.
        if self.filter.supports_borrowed_output() && self.head == self.tail {
            while request > 0 && !self.eof {
                if self.filter.buffered_slice().is_empty() {
                    let n = match self.filter.refill_buffered() {
                        Ok(n) => n,
                        Err(err) => {
                            if err.is_fatal() {
                                self.fatal = true;
                            }
                            return Err(err);
                        }
                    };
                    if n == 0 {
                        self.eof = true;
                        break;
                    }
                    self.record_produced(n)?;
                }
                let avail_now = self.filter.buffered_slice().len() as u64;
                let take = avail_now.min(request);
                self.filter.consume_buffered(take as usize);
                request -= take;
                total_skipped += take;
                let new_pos = self.position.checked_add(take).ok_or_else(|| {
                    self.fatal = true;
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Stream position overflow")
                })?;
                self.set_position(new_pos);
            }
            return Ok(total_skipped);
        }

        while request > 0 && !self.eof {
            let n = self.fill_once(1)?;
            if n == 0 {
                break;
            }
            let avail_now = (self.tail - self.head) as u64;
            let take = avail_now.min(request);
            self.head += take as usize;
            request -= take;
            total_skipped += take;
            let new_pos = self.position.checked_add(take).ok_or_else(|| {
                self.fatal = true;
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Stream position overflow")
            })?;
            self.set_position(new_pos);
            self.maybe_reset_or_shrink_buffer();
        }

        Ok(total_skipped)
    }
    /// Advance by up to `max_len` bytes without copying them into a caller
    /// buffer; retrieve the taken bytes via [`Self::last_slice`].
    ///
    /// Returns `Ok(0)` at EOF. The slice returned by [`Self::last_slice`] stays
    /// valid until the next mutating call on this node.
    pub fn take_slice(&mut self, max_len: usize) -> ArchiveResult<usize> {
        if self.fatal {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Filter is in fatal state",
            ));
        }
        self.last_slice = LastSlice::Empty;
        if max_len == 0 {
            return Ok(0);
        }

        // Zero-copy fast path for contiguous in-memory sources (SliceReadSource).
        if self.head == self.tail && self.guard.is_none() {
            if let Some(rem) = self.filter.as_remaining_slice() {
                let rem_len = rem.len();
                if rem_len == 0 {
                    self.eof = true;
                    return Ok(0);
                }
                let want = rem_len.min(max_len);
                let start = self.position as usize;
                let skipped = self.filter.skip(want as u64)? as usize;
                if skipped == 0 {
                    self.eof = true;
                    return Ok(0);
                }
                let new_pos = self.position.checked_add(skipped as u64).ok_or_else(|| {
                    self.fatal = true;
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Stream position overflow")
                })?;
                self.set_position(new_pos);
                if new_pos > self.bytes_produced {
                    self.bytes_produced = new_pos;
                    self.bytes_produced_counter
                        .store(self.bytes_produced, Ordering::Relaxed);
                }
                self.last_slice = LastSlice::Source {
                    start,
                    len: skipped,
                };
                return Ok(skipped);
            }
        }

        // Zero-copy fast path for filters exposing their own decoded block buffer.
        if self.head == self.tail && self.filter.supports_borrowed_output() {
            self.maybe_reset_or_shrink_buffer();
            if self.filter.buffered_slice().is_empty() {
                if self.eof {
                    return Ok(0);
                }
                let n = match self.filter.refill_buffered() {
                    Ok(n) => n,
                    Err(err) => {
                        if err.is_fatal() {
                            self.fatal = true;
                        }
                        return Err(err);
                    }
                };
                if n == 0 {
                    self.eof = true;
                    return Ok(0);
                }
                self.record_produced(n)?;
            }
            let avail = self.filter.buffered_slice().len();
            let take = avail.min(max_len);
            let start = self.filter.buffered_offset();
            self.filter.consume_buffered(take);
            let new_pos = self.position.checked_add(take as u64).ok_or_else(|| {
                self.fatal = true;
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Stream position overflow")
            })?;
            self.set_position(new_pos);
            self.last_slice = LastSlice::Source { start, len: take };
            return Ok(take);
        }

        // Buffered zero-extra-copy path (works for streaming & compressed layers).
        if self.head == self.tail {
            self.maybe_reset_or_shrink_buffer();
            if self.eof {
                return Ok(0);
            }
            let n = self.fill_once(1)?;
            if n == 0 {
                return Ok(0);
            }
        }

        let avail = self.tail - self.head;
        let take = avail.min(max_len);
        let start = self.head;
        self.head += take;
        let new_pos = self.position.checked_add(take as u64).ok_or_else(|| {
            self.fatal = true;
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Stream position overflow")
        })?;
        self.set_position(new_pos);
        self.last_slice = LastSlice::Buf { start, len: take };
        Ok(take)
    }

    /// Borrow the byte slice produced by the most recent [`Self::take_slice`] call.
    #[inline]
    pub fn last_slice(&self) -> &[u8] {
        match self.last_slice {
            LastSlice::Empty => &[],
            LastSlice::Buf { start, len } => &self.buf[start..start + len],
            LastSlice::Source { start, len } => self.filter.slice_at(start, len).unwrap_or(&[]),
        }
    }
}

impl ReadStream for FilterNode<'_> {
    fn peek(&mut self, min: usize) -> ArchiveResult<&[u8]> {
        if self.fatal {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Filter is in fatal state",
            ));
        }
        if min > self.max_peek_bytes {
            self.fatal = true;
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Peek request of {min} bytes exceeds maximum lookahead limit of {} bytes",
                    self.max_peek_bytes
                ),
            ));
        }

        if self.head == self.tail && self.guard.is_none() {
            if let Some(rem_len) = self.filter.as_remaining_slice().map(<[u8]>::len) {
                let slice_cap =
                    if self.read_chunk_size >= crate::filters::traits::DEFAULT_READ_CHUNK_SIZE {
                        self.read_chunk_size.max(256 * 1024)
                    } else {
                        self.read_chunk_size
                    };
                let cap = min.max(slice_cap).min(self.max_peek_bytes);
                if rem_len == 0 {
                    self.eof = true;
                } else {
                    let exposed = self.position.saturating_add(rem_len.min(cap) as u64);
                    if exposed > self.bytes_produced {
                        self.bytes_produced = exposed;
                        self.bytes_produced_counter
                            .store(self.bytes_produced, Ordering::Relaxed);
                    }
                }
                let rem = self.filter.as_remaining_slice().unwrap_or(&[]);
                return Ok(&rem[..rem.len().min(cap)]);
            }
        }

        let target = if min == 0 { 1 } else { min };
        if self.head == self.tail && self.filter.supports_borrowed_output() {
            if self.filter.buffered_slice().is_empty() && !self.eof {
                let n = match self.filter.refill_buffered() {
                    Ok(n) => n,
                    Err(err) => {
                        if err.is_fatal() {
                            self.fatal = true;
                        }
                        return Err(err);
                    }
                };
                if n == 0 {
                    self.eof = true;
                } else {
                    self.record_produced(n)?;
                }
            }
            let filter_avail = self.filter.buffered_slice().len();
            if filter_avail >= target || self.eof {
                return Ok(self.filter.buffered_slice());
            }
            // Peek spans a block boundary: copy the tail of the current block
            // into `self.buf` and fall through to pull the next block.
            if filter_avail > 0 {
                self.maybe_reset_or_shrink_buffer();
                let needed_len = filter_avail.max(target).min(self.max_peek_bytes);
                if self.buf.len() < needed_len {
                    self.buf.resize(needed_len, 0);
                }
                self.buf[..filter_avail].copy_from_slice(self.filter.buffered_slice());
                self.filter.consume_buffered(filter_avail);
                self.head = 0;
                self.tail = filter_avail;
            }
        }

        while (self.tail - self.head) < target && !self.eof {
            let n = self.fill_once(target)?;
            if n == 0 {
                break;
            }
        }
        Ok(&self.buf[self.head..self.tail])
    }

    fn consume(&mut self, amount: u64) -> ArchiveResult<u64> {
        if amount == 0 {
            return Ok(0);
        }
        let skipped = self.advance_up_to(amount)?;
        if skipped == amount {
            return Ok(skipped);
        }
        self.fatal = true;
        Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            format!("Truncated input file (needed {amount} bytes, only {skipped} available)"),
        ))
    }

    fn skip(&mut self, amount: u64) -> ArchiveResult<u64> {
        self.advance_up_to(amount)
    }

    fn read_into(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if self.fatal {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Filter is in fatal state",
            ));
        }
        self.last_slice = LastSlice::Empty;
        if dst.is_empty() {
            return Ok(0);
        }

        let avail = self.tail - self.head;
        if avail > 0 {
            let n = avail.min(dst.len());
            dst[..n].copy_from_slice(&self.buf[self.head..self.head + n]);
            self.head += n;
            let new_pos = self.position.checked_add(n as u64).ok_or_else(|| {
                self.fatal = true;
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Stream position overflow")
            })?;
            self.set_position(new_pos);
            self.maybe_reset_or_shrink_buffer();
            return Ok(n);
        }

        if self.filter.supports_borrowed_output() {
            if self.filter.buffered_slice().is_empty() {
                if self.eof {
                    return Ok(0);
                }
                let n = match self.filter.refill_buffered() {
                    Ok(n) => n,
                    Err(err) => {
                        if err.is_fatal() {
                            self.fatal = true;
                        }
                        return Err(err);
                    }
                };
                if n == 0 {
                    self.eof = true;
                    return Ok(0);
                }
                self.record_produced(n)?;
            }
            let avail_slice = self.filter.buffered_slice();
            let n = avail_slice.len().min(dst.len());
            dst[..n].copy_from_slice(&avail_slice[..n]);
            self.filter.consume_buffered(n);
            let new_pos = self.position.checked_add(n as u64).ok_or_else(|| {
                self.fatal = true;
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Stream position overflow")
            })?;
            self.set_position(new_pos);
            return Ok(n);
        }

        if self.eof {
            return Ok(0);
        }

        // Fast path: when buffer is empty, read directly into caller's slice.
        match self.filter.read(dst) {
            Ok(0) => {
                self.eof = true;
                Ok(0)
            }
            Ok(n) => {
                self.record_produced(n)?;
                let new_pos = self.position.checked_add(n as u64).ok_or_else(|| {
                    self.fatal = true;
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Stream position overflow")
                })?;
                self.set_position(new_pos);
                Ok(n)
            }
            Err(err) => {
                if err.is_fatal() {
                    self.fatal = true;
                }
                Err(err)
            }
        }
    }

    #[inline]
    fn can_skip(&self) -> bool {
        self.filter.can_skip()
    }

    #[inline]
    fn can_seek(&self) -> bool {
        self.filter.can_seek()
    }

    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        if self.closed || self.fatal {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Cannot seek closed or fatal filter",
            ));
        }
        self.last_slice = LastSlice::Empty;
        if !self.filter.can_seek() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking is not supported on this stream",
            ));
        }

        // Resolve SEEK_CUR relative to logical position (not physical underlying
        // offset which may be ahead due to lookahead buffering).
        let (effective_offset, effective_whence) = match whence {
            SeekWhence::Start => {
                if offset < 0 {
                    self.fatal = true;
                    self.head = 0;
                    self.tail = 0;
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Seek position is outside the input",
                    ));
                }
                (offset, SeekWhence::Start)
            }
            SeekWhence::Current => {
                let target = i128::from(self.position) + i128::from(offset);
                if target < 0 || target > i128::from(i64::MAX) {
                    self.fatal = true;
                    self.head = 0;
                    self.tail = 0;
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Seek position is outside the input",
                    ));
                }
                (target as i64, SeekWhence::Start)
            }
            SeekWhence::End => (offset, SeekWhence::End),
        };

        // Fast path: if seeking forward within already-buffered lookahead data,
        // avoid discarding the buffer or invoking the underlying seek callback.
        if effective_whence == SeekWhence::Start {
            let target_u64 = effective_offset as u64;
            let buffered_end = self.position.saturating_add((self.tail - self.head) as u64);
            if target_u64 >= self.position && target_u64 <= buffered_end {
                let delta = (target_u64 - self.position) as usize;
                self.head += delta;
                self.set_position(target_u64);
                self.maybe_reset_or_shrink_buffer();
                return Ok(target_u64);
            }
        }

        match self.filter.seek(effective_offset, effective_whence) {
            Ok(new_pos) => {
                self.head = 0;
                self.tail = 0;
                self.eof = false;
                self.set_position(new_pos);
                Ok(new_pos)
            }
            Err(err) => {
                if err.status() != ArchiveStatus::Failed {
                    self.head = 0;
                    self.tail = 0;
                    self.fatal = true;
                }
                Err(err)
            }
        }
    }

    #[inline]
    fn position(&self) -> u64 {
        self.position
    }

    #[inline]
    fn is_eof(&self) -> bool {
        self.eof && self.head == self.tail && self.filter.buffered_slice().is_empty()
    }
}

impl Read for FilterNode<'_> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.read_into(dst).map_err(io::Error::from)
    }
}

enum RegisteredBidder {
    Static(&'static (dyn ReadFilterBidder + Sync)),
    Owned(Box<dyn ReadFilterBidder>),
}

impl RegisteredBidder {
    #[inline]
    fn as_bidder(&self) -> &dyn ReadFilterBidder {
        match self {
            Self::Static(b) => *b,
            Self::Owned(b) => b.as_ref(),
        }
    }
}

/// Builder configuring read-filter bidders or explicit filter chains before
/// opening an input stream.
pub struct FilterChainBuilder {
    builtin_all: bool,
    bidders: Vec<RegisteredBidder>,
    appended: Vec<Box<dyn ReadFilterBidder>>,
    bypass_bidding: bool,
    limits: FilterLimits,
}

impl Default for FilterChainBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl FilterChainBuilder {
    /// Create an empty read filter chain builder with default [`FilterLimits`].
    pub fn new() -> Self {
        Self {
            builtin_all: false,
            bidders: Vec::new(),
            appended: Vec::new(),
            bypass_bidding: false,
            limits: FilterLimits::default(),
        }
    }

    /// Override security and resource [`FilterLimits`].
    #[inline]
    pub const fn with_limits(mut self, limits: FilterLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Return the configured [`FilterLimits`].
    #[inline]
    pub const fn limits(&self) -> FilterLimits {
        self.limits
    }

    /// Register a custom [`ReadFilterBidder`] for automatic bidding.
    pub fn support_filter(&mut self, bidder: Box<dyn ReadFilterBidder>) {
        self.bidders.push(RegisteredBidder::Owned(bidder));
    }

    /// No-op matching `archive_read_support_filter_none`.
    pub fn support_filter_none(&mut self) -> ArchiveResult<ArchiveStatus> {
        Ok(ArchiveStatus::Ok)
    }

    /// Register a built-in read filter bidder by [`FilterCode`].
    ///
    /// Matches `archive_read_support_filter_by_code.c`. Returns
    /// `Ok(ArchiveStatus::Warn)` for `Lrzip` and `Grzip` (external-program-only
    /// filters), matching upstream libarchive's warning contract.
    pub fn support_filter_by_code(&mut self, code: FilterCode) -> ArchiveResult<ArchiveStatus> {
        if code == FilterCode::None {
            return Ok(ArchiveStatus::Ok);
        }
        if code == FilterCode::Program {
            return Err(ArchiveError::programmer(
                "Cannot enable program filter by code; use support_filter_program()",
            ));
        }
        if let Some((bidder, status)) = builtin_read_bidder_ref(code) {
            self.bidders.push(RegisteredBidder::Static(bidder));
            return Ok(status);
        }
        Ok(ArchiveStatus::Ok)
    }

    /// Enable all built-in read filter bidders (matching
    /// `archive_read_support_filter_all.c`).
    ///
    /// Always returns `Ok(ArchiveStatus::Ok)`, even though `lrzip` and `grzip`
    /// individually warn.
    pub fn support_filter_all(&mut self) -> ArchiveResult<ArchiveStatus> {
        if self.bidders.is_empty() {
            self.builtin_all = true;
        } else {
            self.bidders.reserve(ALL_BUILTIN_READ_BIDDERS.len());
            for &bidder in ALL_BUILTIN_READ_BIDDERS {
                self.bidders.push(RegisteredBidder::Static(bidder));
            }
        }
        Ok(ArchiveStatus::Ok)
    }

    /// Enable the `gzip` read filter bidder.
    #[inline]
    pub fn support_filter_gzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Gzip)
    }

    /// Enable the `bzip2` read filter bidder.
    #[inline]
    pub fn support_filter_bzip2(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Bzip2)
    }

    /// Enable the Unix `compress` (`.Z`) read filter bidder.
    #[inline]
    pub fn support_filter_compress(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Compress)
    }

    /// Enable the legacy `lzma` read filter bidder.
    #[inline]
    pub fn support_filter_lzma(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Lzma)
    }

    /// Enable the `xz` read filter bidder.
    #[inline]
    pub fn support_filter_xz(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Xz)
    }

    /// Enable the `uu` (and `begin-base64`) read filter bidder.
    #[inline]
    pub fn support_filter_uu(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Uu)
    }

    /// Enable the `b64` read filter bidder (delegates to `uu` matching libarchive 3.8.12).
    #[inline]
    pub fn support_filter_b64(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::B64)
    }

    /// Enable the `rpm` lead/header read filter bidder.
    #[inline]
    pub fn support_filter_rpm(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Rpm)
    }

    /// Enable the `lzip` read filter bidder.
    #[inline]
    pub fn support_filter_lzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Lzip)
    }

    /// Enable the `lrzip` magic-detection stub bidder (returns `Warn`).
    #[inline]
    pub fn support_filter_lrzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Lrzip)
    }

    /// Enable the `lzop` read filter bidder.
    #[inline]
    pub fn support_filter_lzop(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Lzop)
    }

    /// Enable the `grzip` magic-detection stub bidder (returns `Warn`).
    #[inline]
    pub fn support_filter_grzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Grzip)
    }

    /// Enable the `lz4` read filter bidder.
    #[inline]
    pub fn support_filter_lz4(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Lz4)
    }

    /// Enable the `zstd` read filter bidder.
    #[inline]
    pub fn support_filter_zstd(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.support_filter_by_code(FilterCode::Zstd)
    }

    /// Register an unchecked external-program read filter stub (no process will
    /// ever be spawned).
    pub fn support_filter_program(
        &mut self,
        command: impl Into<String>,
    ) -> ArchiveResult<ArchiveStatus> {
        self.bidders
            .push(RegisteredBidder::Owned(unsupported::program_read_bidder(
                command,
            )));
        Ok(ArchiveStatus::Ok)
    }

    /// Register a signature-gated external-program read filter stub (no process
    /// will ever be spawned).
    pub fn support_filter_program_signature(
        &mut self,
        command: impl Into<String>,
        signature: &[u8],
    ) -> ArchiveResult<ArchiveStatus> {
        self.bidders.push(RegisteredBidder::Owned(
            unsupported::program_read_bidder_with_signature(command, signature)?,
        ));
        Ok(ArchiveStatus::Ok)
    }

    /// Explicitly append a read filter bidder in outermost-to-innermost order,
    /// bypassing automatic bidding (matching `archive_read_append_filter`).
    pub fn append_filter(&mut self, bidder: Box<dyn ReadFilterBidder>) {
        self.bypass_bidding = true;
        self.appended.push(bidder);
    }

    /// Explicitly append a built-in read filter by [`FilterCode`].
    ///
    /// Matches `archive_read_append_filter.c`: `FilterCode::None` is a no-op,
    /// and `FilterCode::Program` returns a programmer error.
    pub fn append_filter_by_code(&mut self, code: FilterCode) -> ArchiveResult<ArchiveStatus> {
        if code == FilterCode::None {
            return Ok(ArchiveStatus::Ok);
        }
        if code == FilterCode::Program {
            return Err(ArchiveError::programmer(
                "Cannot append program filter using archive_read_append_filter",
            ));
        }
        let (bidder, status): (Box<dyn ReadFilterBidder>, ArchiveStatus) = match code {
            FilterCode::Gzip => (gzip::read_bidder(), ArchiveStatus::Ok),
            FilterCode::Bzip2 => (bzip2::read_bidder(), ArchiveStatus::Ok),
            FilterCode::Compress => (compress::read_bidder(), ArchiveStatus::Ok),
            FilterCode::Lzma => (xz::lzma_read_bidder(), ArchiveStatus::Ok),
            FilterCode::Xz => (xz::xz_read_bidder(), ArchiveStatus::Ok),
            FilterCode::Uu => (uu::read_bidder(), ArchiveStatus::Ok),
            FilterCode::B64 => (b64::read_bidder(), ArchiveStatus::Ok),
            FilterCode::Rpm => (rpm::read_bidder(), ArchiveStatus::Ok),
            FilterCode::Lzip => (xz::lzip_read_bidder(), ArchiveStatus::Ok),
            FilterCode::Lrzip => (unsupported::lrzip_read_bidder(), ArchiveStatus::Warn),
            FilterCode::Lzop => (lzop::read_bidder(), ArchiveStatus::Ok),
            FilterCode::Grzip => (unsupported::grzip_read_bidder(), ArchiveStatus::Warn),
            FilterCode::Lz4 => (lz4::read_bidder(), ArchiveStatus::Ok),
            FilterCode::Zstd => (zstd::read_bidder(), ArchiveStatus::Ok),
            FilterCode::None | FilterCode::Program => unreachable!(),
        };
        self.append_filter(bidder);
        Ok(status)
    }

    /// Explicitly append an external-program read filter stub (never spawns a
    /// child process).
    pub fn append_filter_program(
        &mut self,
        command: impl Into<String>,
    ) -> ArchiveResult<ArchiveStatus> {
        self.append_filter(unsupported::program_read_bidder(command));
        Ok(ArchiveStatus::Ok)
    }

    /// Explicitly append a signature-checked external-program read filter stub.
    pub fn append_filter_program_signature(
        &mut self,
        command: impl Into<String>,
        signature: &[u8],
    ) -> ArchiveResult<ArchiveStatus> {
        self.append_filter(unsupported::program_read_bidder_with_signature(
            command, signature,
        )?);
        Ok(ArchiveStatus::Ok)
    }

    /// Open a [`ReadSource`] and construct the multi-layer [`FilterChain`].
    pub fn open<'a>(self, source: Box<dyn ReadSource + 'a>) -> ArchiveResult<FilterChain<'a>> {
        let raw_pos = Arc::new(AtomicU64::new(0));
        let raw_produced = Arc::new(AtomicU64::new(0));
        let bottom_guard = self
            .limits
            .max_output_bytes
            .map(|_| RatioGuard::new(Arc::clone(&raw_produced), self.limits, false));

        let mut head = FilterNode::new(
            Box::new(NoneReadFilter::new(source)),
            self.limits,
            Arc::clone(&raw_pos),
            Arc::clone(&raw_produced),
            bottom_guard,
        );
        let mut layers = vec![FilterLayerInfo {
            code: FilterCode::None,
            name: Cow::Borrowed("none"),
            position: raw_pos,
            bytes_produced: Arc::clone(&raw_produced),
        }];

        if self.bypass_bidding {
            if self.appended.len() > self.limits.max_filter_layers {
                let _ = head.close();
                return Err(ArchiveError::file_format(
                    "Input requires too many filters for decoding",
                ));
            }
            for bidder in &self.appended {
                let bid = match bidder.bid(&mut head) {
                    Ok(bid) => bid,
                    Err(err) => {
                        let _ = head.close();
                        return Err(err);
                    }
                };
                if bid < 0 {
                    let _ = head.close();
                    return Err(ArchiveError::file_format(
                        "Registered filter does not match",
                    ));
                }
                let filter = bidder.init(Box::new(head))?;
                let layer_pos = Arc::new(AtomicU64::new(0));
                let layer_prod = Arc::new(AtomicU64::new(0));
                let guard = RatioGuard::new(
                    Arc::clone(&raw_produced),
                    self.limits,
                    filter.code() != FilterCode::None,
                );
                layers.push(FilterLayerInfo {
                    code: filter.code(),
                    name: Cow::Owned(filter.name().to_owned()),
                    position: Arc::clone(&layer_pos),
                    bytes_produced: Arc::clone(&layer_prod),
                });
                head = FilterNode::new(filter, self.limits, layer_pos, layer_prod, Some(guard));
            }
            return Ok(FilterChain {
                head,
                layers,
                limits: self.limits,
            });
        }

        // Auto-bidding loop (mirrors choose_filters() in archive_read.c).
        let builtin_slice: &[&(dyn ReadFilterBidder + Sync)] = if self.builtin_all {
            ALL_BUILTIN_READ_BIDDERS
        } else {
            &[]
        };
        for _layer_idx in 0..self.limits.max_filter_layers {
            let mut best_bid: i32 = 0;
            let mut best_bidder: Option<&dyn ReadFilterBidder> = None;

            for &bidder in builtin_slice {
                let bid = match bidder.bid(&mut head) {
                    Ok(bid) => bid,
                    Err(err) => {
                        let _ = head.close();
                        return Err(err);
                    }
                };
                if bid > best_bid {
                    best_bid = bid;
                    best_bidder = Some(bidder);
                }
            }
            for reg in &self.bidders {
                let bidder = reg.as_bidder();
                let bid = match bidder.bid(&mut head) {
                    Ok(bid) => bid,
                    Err(err) => {
                        let _ = head.close();
                        return Err(err);
                    }
                };
                if bid > best_bid {
                    best_bid = bid;
                    best_bidder = Some(bidder);
                }
            }

            let Some(winner) = best_bidder else {
                // Verify the resulting stream is readable by peeking 1 byte.
                if let Err(err) = head.peek(1) {
                    let _ = head.close();
                    return Err(err);
                }
                return Ok(FilterChain {
                    head,
                    layers,
                    limits: self.limits,
                });
            };

            let filter = winner.init(Box::new(head))?;
            let layer_pos = Arc::new(AtomicU64::new(0));
            let layer_prod = Arc::new(AtomicU64::new(0));
            let guard = RatioGuard::new(
                Arc::clone(&raw_produced),
                self.limits,
                filter.code() != FilterCode::None,
            );
            layers.push(FilterLayerInfo {
                code: filter.code(),
                name: Cow::Owned(filter.name().to_owned()),
                position: Arc::clone(&layer_pos),
                bytes_produced: Arc::clone(&layer_prod),
            });
            head = FilterNode::new(filter, self.limits, layer_pos, layer_prod, Some(guard));
        }

        let _ = head.close();
        Err(ArchiveError::file_format(
            "Input requires too many filters for decoding",
        ))
    }

    /// Convenience helper to open an in-memory slice as a seekable [`FilterChain`].
    pub fn open_slice<'a>(self, data: &'a [u8]) -> ArchiveResult<FilterChain<'a>> {
        self.open(Box::new(SliceReadSource::new(data)))
    }

    /// Convenience helper to open any [`std::io::Read`] as a non-seekable [`FilterChain`].
    pub fn open_reader<'a, R: Read + Send + 'a>(self, reader: R) -> ArchiveResult<FilterChain<'a>> {
        self.open(Box::new(IoReadSource::new(reader)))
    }

    /// Convenience helper to open any [`std::io::Read`] + [`std::io::Seek`] as a
    /// seekable [`FilterChain`].
    pub fn open_seekable<'a, R: Read + Seek + Send + 'a>(
        self,
        reader: R,
    ) -> ArchiveResult<FilterChain<'a>> {
        self.open(Box::new(SeekableReadSource::new(reader)))
    }
}

/// Active multi-layer streaming read filter pipeline.
pub struct FilterChain<'a> {
    head: FilterNode<'a>,
    /// Stored bottom-to-top (`layers[0]` is always the bottom `none` source,
    /// `layers.last()` is the topmost / innermost filter closest to the format).
    layers: Vec<FilterLayerInfo>,
    limits: FilterLimits,
}

impl<'a> FilterChain<'a> {
    /// Start configuring a new [`FilterChainBuilder`].
    #[inline]
    pub fn builder() -> FilterChainBuilder {
        FilterChainBuilder::new()
    }

    /// Open a raw [`ReadSource`] directly with only the `none` pass-through filter.
    pub fn from_source(source: Box<dyn ReadSource + 'a>) -> ArchiveResult<Self> {
        FilterChainBuilder::new().open(source)
    }

    /// Open an in-memory slice directly with only the `none` pass-through filter.
    pub fn from_slice(data: &'a [u8]) -> ArchiveResult<Self> {
        FilterChainBuilder::new().open_slice(data)
    }

    /// Return the configured [`FilterLimits`].
    #[inline]
    pub const fn limits(&self) -> FilterLimits {
        self.limits
    }

    /// Number of filters in the chain, including the bottom `none` source
    /// (matches `archive_filter_count`).
    #[inline]
    pub fn filter_count(&self) -> usize {
        self.layers.len()
    }

    fn layer_by_libarchive_index(&self, index: i32) -> Option<&FilterLayerInfo> {
        if index == -1 {
            return self.layers.first();
        }
        if index < 0 {
            return None;
        }
        let idx = index as usize;
        if idx >= self.layers.len() {
            return None;
        }
        // Index 0 is the top filter (closest to archive format); count-1 is bottom `none`.
        let rev = self.layers.len() - 1 - idx;
        self.layers.get(rev)
    }

    /// Return the [`FilterCode`] at libarchive index `index` (`0` = top/innermost,
    /// `-1` = bottom `none` source).
    pub fn filter_code(&self, index: i32) -> Option<FilterCode> {
        self.layer_by_libarchive_index(index)
            .map(FilterLayerInfo::code)
    }

    /// Return the filter name at libarchive index `index` (`0` = top/innermost,
    /// `-1` = bottom `none` source).
    pub fn filter_name(&self, index: i32) -> Option<&str> {
        self.layer_by_libarchive_index(index)
            .map(FilterLayerInfo::name)
    }

    /// Return logical bytes read from the filter at libarchive index `index`
    /// (`0` = uncompressed output bytes, `-1` = raw compressed bytes).
    pub fn filter_bytes(&self, index: i32) -> Option<u64> {
        self.layer_by_libarchive_index(index)
            .map(FilterLayerInfo::position)
    }

    /// Return active filter codes in libarchive order (top-to-bottom), omitting
    /// [`FilterCode::None`].
    pub fn active_filter_codes(&self) -> Vec<FilterCode> {
        self.layers
            .iter()
            .rev()
            .filter(|l| l.code != FilterCode::None)
            .map(|l| l.code)
            .collect()
    }

    /// Return active filter names in libarchive order (top-to-bottom), omitting
    /// `"none"`.
    pub fn active_filter_names(&self) -> Vec<&str> {
        self.layers
            .iter()
            .rev()
            .filter(|l| l.code != FilterCode::None)
            .map(|l| l.name.as_ref())
            .collect()
    }

    /// Total raw bytes pulled from the bottom [`ReadSource`] so far.
    pub fn raw_bytes_read(&self) -> u64 {
        self.layers
            .first()
            .map_or(0, FilterLayerInfo::bytes_produced)
    }

    /// Optional header metadata supplied by the topmost filter layer.
    #[inline]
    pub fn header_metadata(&self) -> Option<FilterHeaderMetadata> {
        self.head.header_metadata()
    }

    /// Close the filter chain.
    pub fn close(&mut self) -> ArchiveResult<()> {
        self.head.close()
    }

    /// Advance the top filter by up to `max_len` bytes without copying into a
    /// caller buffer; borrow the resulting bytes via [`Self::last_slice`].
    #[inline]
    pub fn take_slice(&mut self, max_len: usize) -> ArchiveResult<usize> {
        self.head.take_slice(max_len)
    }

    /// Borrow the slice produced by the most recent [`Self::take_slice`] call.
    #[inline]
    pub fn last_slice(&self) -> &[u8] {
        self.head.last_slice()
    }
}

impl ReadStream for FilterChain<'_> {
    #[inline]
    fn peek(&mut self, min: usize) -> ArchiveResult<&[u8]> {
        self.head.peek(min)
    }

    #[inline]
    fn consume(&mut self, amount: u64) -> ArchiveResult<u64> {
        self.head.consume(amount)
    }

    #[inline]
    fn skip(&mut self, amount: u64) -> ArchiveResult<u64> {
        self.head.skip(amount)
    }

    #[inline]
    fn read_into(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        self.head.read_into(dst)
    }

    #[inline]
    fn can_skip(&self) -> bool {
        self.head.can_skip()
    }

    #[inline]
    fn can_seek(&self) -> bool {
        self.head.can_seek()
    }

    #[inline]
    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        self.head.seek(offset, whence)
    }

    #[inline]
    fn position(&self) -> u64 {
        self.head.position()
    }

    #[inline]
    fn is_eof(&self) -> bool {
        self.head.is_eof()
    }
}

impl Read for FilterChain<'_> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.head.read(dst)
    }
}

// ---------------------------------------------------------------------------
// Write Filter Chain
// ---------------------------------------------------------------------------

struct WriteFilterStage<'a> {
    filter: Box<dyn WriteFilter + 'a>,
    state: WriteFilterState,
    bytes_written: u64,
}

/// Borrowed downstream sink bridging stage `k` to stages `k+1..` and the final
/// [`BlockingWriteSink`].
struct ChainDownstream<'a, 'b> {
    stages: &'b mut [WriteFilterStage<'a>],
    sink: &'b mut BlockingWriteSink<'a>,
}

impl WriteSink for ChainDownstream<'_, '_> {
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        let Some((first, rest)) = self.stages.split_first_mut() else {
            return self.sink.write_all(data);
        };
        if first.state != WriteFilterState::Open {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Cannot write to a filter that is not open",
            ));
        }
        first.bytes_written = first
            .bytes_written
            .checked_add(data.len() as u64)
            .ok_or_else(|| {
                first.state = WriteFilterState::Fatal;
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Filter written byte count overflow")
            })?;
        let mut downstream = ChainDownstream {
            stages: rest,
            sink: self.sink,
        };
        let res = first.filter.write(data, &mut downstream);
        if let Err(ref err) = res {
            if err.is_fatal() {
                first.state = WriteFilterState::Fatal;
            }
        }
        res
    }

    fn flush(&mut self) -> ArchiveResult<()> {
        let Some((first, rest)) = self.stages.split_first_mut() else {
            return self.sink.flush();
        };
        let mut downstream = ChainDownstream {
            stages: rest,
            sink: self.sink,
        };
        if first.state == WriteFilterState::Open {
            first.filter.flush(&mut downstream)?;
        }
        downstream.flush()
    }

    fn set_bytes_in_last_block(&mut self, bytes_in_last_block: i32) {
        self.sink.set_bytes_in_last_block(bytes_in_last_block);
    }
}

/// Multi-layer streaming write filter pipeline with libarchive-compatible open
/// (reverse), write/flush/close (forward), option dispatch, and final-block
/// padding.
pub struct WriteFilterChain<'a> {
    stages: Vec<WriteFilterStage<'a>>,
    sink: BlockingWriteSink<'a>,
    opened: bool,
    closed: bool,
    fatal: bool,
}

impl<'a> WriteFilterChain<'a> {
    /// Create a new write filter chain targeting `sink` with default blocking
    /// (`bytes_per_block = 10240`, `bytes_in_last_block = -1`).
    pub fn new(sink: Box<dyn WriteSink + 'a>) -> Self {
        Self {
            stages: Vec::new(),
            sink: BlockingWriteSink::new(sink, BlockConfig::default()),
            opened: false,
            closed: false,
            fatal: false,
        }
    }

    /// Create a write filter chain targeting any [`std::io::Write`].
    pub fn from_writer<W: Write + Send + 'a>(writer: W) -> Self {
        Self::new(Box::new(IoWriteSink::new(writer)))
    }

    /// Configure blocking parameters before opening.
    pub fn with_block_config(mut self, config: BlockConfig) -> Self {
        self.sink.set_config(config);
        self
    }

    /// Set `bytes_per_block` (must be called before [`Self::open`]).
    pub fn set_bytes_per_block(&mut self, bytes_per_block: usize) -> ArchiveResult<()> {
        if self.opened {
            return Err(ArchiveError::programmer(
                "Cannot change bytes_per_block after write filter chain is open",
            ));
        }
        let mut cfg = self.sink.config();
        cfg.bytes_per_block = bytes_per_block;
        self.sink.set_config(cfg);
        Ok(())
    }

    /// Set `bytes_in_last_block` (mirrors `archive_write_set_bytes_in_last_block`).
    pub fn set_bytes_in_last_block(&mut self, bytes_in_last_block: i32) {
        let mut cfg = self.sink.config();
        cfg.bytes_in_last_block = bytes_in_last_block;
        self.sink.set_config(cfg);
    }

    /// Return configured `bytes_per_block`.
    #[inline]
    pub const fn bytes_per_block(&self) -> usize {
        self.sink.config().bytes_per_block
    }

    /// Return configured `bytes_in_last_block`.
    #[inline]
    pub const fn bytes_in_last_block(&self) -> i32 {
        self.sink.config().bytes_in_last_block
    }

    /// Append a custom [`WriteFilter`] stage to the pipeline (must be called
    /// before [`Self::open`]).
    pub fn add_filter(&mut self, filter: Box<dyn WriteFilter + 'a>) -> ArchiveResult<()> {
        if self.opened {
            return Err(ArchiveError::programmer(
                "Cannot add write filters after chain is open",
            ));
        }
        self.stages.push(WriteFilterStage {
            filter,
            state: WriteFilterState::New,
            bytes_written: 0,
        });
        Ok(())
    }

    /// No-op matching `archive_write_add_filter_none`.
    pub fn add_filter_none(&mut self) -> ArchiveResult<ArchiveStatus> {
        if self.opened {
            return Err(ArchiveError::programmer(
                "Cannot add write filters after chain is open",
            ));
        }
        Ok(ArchiveStatus::Ok)
    }

    /// Add a built-in write filter by [`FilterCode`].
    ///
    /// Matches `archive_write_add_filter.c`.
    pub fn add_filter_by_code(&mut self, code: FilterCode) -> ArchiveResult<ArchiveStatus> {
        if self.opened {
            return Err(ArchiveError::programmer(
                "Cannot add write filters after chain is open",
            ));
        }
        match code {
            FilterCode::None => Ok(ArchiveStatus::Ok),
            FilterCode::Gzip => {
                self.add_filter(gzip::write_filter())?;
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Bzip2 => {
                self.add_filter(bzip2::write_filter())?;
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Compress => {
                self.add_filter(compress::write_filter())?;
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Grzip => {
                self.add_filter(unsupported::grzip_write_filter())?;
                Ok(ArchiveStatus::Warn)
            }
            FilterCode::Lrzip => {
                self.add_filter(unsupported::lrzip_write_filter())?;
                Ok(ArchiveStatus::Warn)
            }
            FilterCode::Lz4 => {
                self.add_filter(lz4::write_filter())?;
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Lzip => {
                self.add_filter(xz::lzip_write_filter())?;
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Lzma => {
                self.add_filter(xz::lzma_write_filter())?;
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Lzop => {
                self.add_filter(lzop::write_filter())?;
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::B64 => {
                self.add_filter(b64::write_filter())?;
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Uu => {
                self.add_filter(uu::write_filter())?;
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Xz => {
                self.add_filter(xz::xz_write_filter())?;
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Zstd => {
                self.add_filter(zstd::write_filter())?;
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Rpm | FilterCode::Program => {
                Err(ArchiveError::programmer("No such filter"))
            }
        }
    }

    /// Add a built-in write filter by canonical name.
    ///
    /// Matches `archive_write_add_filter_by_name.c`.
    pub fn add_filter_by_name(&mut self, name: &str) -> ArchiveResult<ArchiveStatus> {
        if self.opened {
            return Err(ArchiveError::programmer(
                "Cannot add write filters after chain is open",
            ));
        }
        let Some(code) = FilterCode::from_write_name(name) else {
            self.fatal = true;
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                format!("No such filter '{name}'"),
            ));
        };
        self.add_filter_by_code(code)
    }

    /// Add the `gzip` write filter.
    #[inline]
    pub fn add_filter_gzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Gzip)
    }

    /// Add the `bzip2` write filter.
    #[inline]
    pub fn add_filter_bzip2(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Bzip2)
    }

    /// Add the Unix `compress` (`.Z`) write filter.
    #[inline]
    pub fn add_filter_compress(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Compress)
    }

    /// Add the `grzip` unsupported-stub write filter (returns `Warn`).
    #[inline]
    pub fn add_filter_grzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Grzip)
    }

    /// Add the `lrzip` unsupported-stub write filter (returns `Warn`).
    #[inline]
    pub fn add_filter_lrzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Lrzip)
    }

    /// Add the `lz4` write filter.
    #[inline]
    pub fn add_filter_lz4(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Lz4)
    }

    /// Add the `lzip` write filter.
    #[inline]
    pub fn add_filter_lzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Lzip)
    }

    /// Add the legacy `lzma` write filter.
    #[inline]
    pub fn add_filter_lzma(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Lzma)
    }

    /// Add the `lzop` write filter.
    #[inline]
    pub fn add_filter_lzop(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Lzop)
    }

    /// Add the `b64encode` write filter.
    #[inline]
    pub fn add_filter_b64encode(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::B64)
    }

    /// Add the `uuencode` write filter.
    #[inline]
    pub fn add_filter_uuencode(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Uu)
    }

    /// Add the `xz` write filter.
    #[inline]
    pub fn add_filter_xz(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Xz)
    }

    /// Add the `zstd` write filter.
    #[inline]
    pub fn add_filter_zstd(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Zstd)
    }

    /// Add an external-program write filter stub (never spawns a child process).
    pub fn add_filter_program(
        &mut self,
        command: impl Into<String>,
    ) -> ArchiveResult<ArchiveStatus> {
        self.add_filter(unsupported::program_write_filter(command))?;
        Ok(ArchiveStatus::Ok)
    }

    /// Dispatch a filter option `(module, key, value)` to matching stages.
    pub fn set_option(
        &mut self,
        module: Option<&str>,
        key: &str,
        value: Option<&str>,
    ) -> ArchiveResult<OptionOutcome> {
        if self.opened {
            return Err(ArchiveError::programmer(
                "Cannot set filter options after write chain is open",
            ));
        }

        let mut matched_module = module.is_none();
        let mut best = OptionOutcome::UnknownOption;

        for stage in &mut self.stages {
            if let Some(m) = module {
                if stage.filter.name() != m {
                    continue;
                }
                matched_module = true;
            }
            match stage.filter.set_option(key, value) {
                Ok(OptionOutcome::Fatal) => return Ok(OptionOutcome::Fatal),
                Ok(OptionOutcome::Ok) => best = OptionOutcome::Ok,
                Ok(OptionOutcome::Failed) => {
                    if !matches!(best, OptionOutcome::Ok) {
                        best = OptionOutcome::Failed;
                    }
                }
                Ok(OptionOutcome::UnknownOption | OptionOutcome::UnknownModule) => {}
                Err(err) => {
                    if err.is_fatal() {
                        self.fatal = true;
                    }
                    return Err(err);
                }
            }
        }

        if !matched_module {
            return Ok(OptionOutcome::UnknownModule);
        }
        Ok(best)
    }

    /// Open the write filter chain (sink first, then stages in reverse order,
    /// matching `__archive_write_open_filter`).
    pub fn open(&mut self) -> ArchiveResult<()> {
        if self.fatal {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Write filter chain is in fatal state",
            ));
        }
        if self.opened {
            return Err(ArchiveError::programmer(
                "Write filter chain is already open",
            ));
        }

        if let Err(err) = self.sink.open() {
            self.fatal = true;
            return Err(err);
        }

        for idx in (0..self.stages.len()).rev() {
            let (left, right) = self.stages.split_at_mut(idx + 1);
            let stage = &mut left[idx];
            let mut downstream = ChainDownstream {
                stages: right,
                sink: &mut self.sink,
            };
            match stage.filter.open(&mut downstream) {
                Ok(()) => stage.state = WriteFilterState::Open,
                Err(err) => {
                    stage.state = WriteFilterState::Fatal;
                    self.fatal = true;
                    let _ = self.close_open_stages();
                    return Err(err);
                }
            }
        }

        self.opened = true;
        Ok(())
    }

    /// Write `data` into the first filter stage (or directly to the client sink
    /// if no filters were added).
    pub fn write(&mut self, data: &[u8]) -> ArchiveResult<()> {
        if !self.opened || self.closed || self.fatal {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Write filter chain is not open",
            ));
        }
        let mut downstream = ChainDownstream {
            stages: &mut self.stages,
            sink: &mut self.sink,
        };
        let res = downstream.write_all(data);
        if let Err(ref err) = res {
            if err.is_fatal() {
                self.fatal = true;
            }
        }
        res
    }

    /// Write `count` zero bytes through the pipeline (mirrors `__archive_write_nulls`).
    pub fn write_nulls(&mut self, mut count: u64) -> ArchiveResult<()> {
        const ZEROS: [u8; 1024] = [0u8; 1024];
        while count > 0 {
            let chunk = (count as usize).min(ZEROS.len());
            self.write(&ZEROS[..chunk])?;
            count -= chunk as u64;
        }
        Ok(())
    }

    /// Flush all open filter stages that have received data, in forward order
    /// (mirrors `__archive_write_filters_flush`).
    pub fn flush(&mut self) -> ArchiveResult<()> {
        if !self.opened || self.closed || self.fatal {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Write filter chain is not open",
            ));
        }

        let mut first_err: Option<ArchiveError> = None;
        for idx in 0..self.stages.len() {
            let (left, right) = self.stages.split_at_mut(idx + 1);
            let stage = &mut left[idx];
            if stage.state == WriteFilterState::Open && stage.bytes_written > 0 {
                let mut downstream = ChainDownstream {
                    stages: right,
                    sink: &mut self.sink,
                };
                if let Err(err) = stage.filter.flush(&mut downstream) {
                    if err.status().code() < ArchiveStatus::Warn.code() {
                        stage.state = WriteFilterState::Fatal;
                        self.fatal = true;
                    }
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Err(err) = self.sink.flush() {
            if first_err.is_none() {
                first_err = Some(err);
            }
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn close_open_stages(&mut self) -> ArchiveResult<()> {
        let mut first_err: Option<ArchiveError> = None;
        for idx in 0..self.stages.len() {
            let (left, right) = self.stages.split_at_mut(idx + 1);
            let stage = &mut left[idx];
            if stage.state == WriteFilterState::Open {
                let mut downstream = ChainDownstream {
                    stages: right,
                    sink: &mut self.sink,
                };
                match stage.filter.finish(&mut downstream) {
                    Ok(()) => stage.state = WriteFilterState::Closed,
                    Err(err) => {
                        stage.state = WriteFilterState::Fatal;
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
        }
        if let Err(err) = self.sink.close_and_pad() {
            if first_err.is_none() {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Close all open filters in forward order, pad the final output block, and
    /// close the underlying sink. Idempotent if already closed.
    pub fn close(&mut self) -> ArchiveResult<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        if !self.opened {
            return Ok(());
        }
        self.close_open_stages()
    }

    /// Number of filters in the write pipeline, including the final client
    /// `none` blocking stage.
    #[inline]
    pub fn filter_count(&self) -> usize {
        self.stages.len() + 1
    }

    /// Return [`FilterCode`] at libarchive write-filter index `index` (`0` =
    /// first filter, `-1` or `stages.len()` = final client `none` stage).
    pub fn filter_code(&self, index: i32) -> Option<FilterCode> {
        if index == -1 || (index >= 0 && index as usize == self.stages.len()) {
            return Some(FilterCode::None);
        }
        if index < 0 {
            return None;
        }
        self.stages.get(index as usize).map(|s| s.filter.code())
    }

    /// Return filter name at libarchive write-filter index `index`.
    pub fn filter_name(&self, index: i32) -> Option<&str> {
        if index == -1 || (index >= 0 && index as usize == self.stages.len()) {
            return Some("none");
        }
        if index < 0 {
            return None;
        }
        self.stages.get(index as usize).map(|s| s.filter.name())
    }

    /// Return bytes written into the filter at libarchive index `index`
    /// (`0` = uncompressed archive bytes, `-1` = final output bytes to client).
    pub fn filter_bytes(&self, index: i32) -> Option<u64> {
        if index == -1 || (index >= 0 && index as usize == self.stages.len()) {
            return Some(self.sink.bytes_written());
        }
        if index < 0 {
            return None;
        }
        self.stages.get(index as usize).map(|s| s.bytes_written)
    }

    /// Return active write filter codes (omitting [`FilterCode::None`]).
    pub fn active_filter_codes(&self) -> Vec<FilterCode> {
        self.stages
            .iter()
            .filter(|s| s.filter.code() != FilterCode::None)
            .map(|s| s.filter.code())
            .collect()
    }

    /// Return active write filter names (omitting `"none"`).
    pub fn active_filter_names(&self) -> Vec<&str> {
        self.stages
            .iter()
            .filter(|s| s.filter.code() != FilterCode::None)
            .map(|s| s.filter.name())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filters::none::{IoWriteSink, VecWriteSink};
    use std::io::Cursor;

    // -----------------------------------------------------------------------
    // Synthetic streaming test codecs (multi-layer & bomb verification)
    // -----------------------------------------------------------------------

    const XOR_MAGIC: &[u8; 4] = b"XOR1";
    const RLE_MAGIC: &[u8; 4] = b"RLE1";
    const BOMB_MAGIC: &[u8; 4] = b"BMB1";

    struct XorReadFilter<'a> {
        upstream: Box<FilterNode<'a>>,
        key: u8,
        header_parsed: bool,
    }

    impl ReadFilter for XorReadFilter<'_> {
        fn code(&self) -> FilterCode {
            FilterCode::Gzip
        }

        fn name(&self) -> &str {
            "xor-test"
        }

        fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
            if !self.header_parsed {
                self.upstream.consume(5)?;
                self.header_parsed = true;
            }
            let n = self.upstream.read_into(dst)?;
            for b in &mut dst[..n] {
                *b ^= self.key;
            }
            Ok(n)
        }

        fn header_metadata(&self) -> Option<FilterHeaderMetadata> {
            Some(FilterHeaderMetadata {
                pathname: Some(b"inner.bin".to_vec()),
                mtime: Some(1_700_000_000),
                mtime_nsec: 0,
                filetype: None,
                mode: None,
            })
        }
    }

    struct XorBidder;

    impl ReadFilterBidder for XorBidder {
        fn code(&self) -> FilterCode {
            FilterCode::Gzip
        }

        fn name(&self) -> &str {
            "xor-test"
        }

        fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
            let Some(p) = upstream.peek_exact(5)? else {
                return Ok(0);
            };
            if &p[..4] == XOR_MAGIC {
                Ok(32)
            } else {
                Ok(0)
            }
        }

        fn init<'a>(
            &self,
            mut upstream: Box<FilterNode<'a>>,
        ) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
            let key = upstream
                .peek_exact(5)?
                .ok_or_else(|| ArchiveError::file_format("Truncated XOR header"))?[4];
            Ok(Box::new(XorReadFilter {
                upstream,
                key,
                header_parsed: false,
            }))
        }
    }

    /// Simple `(count, byte)` run-length decoder with 4-byte `RLE1` header.
    struct RleReadFilter<'a> {
        upstream: Box<FilterNode<'a>>,
        header_parsed: bool,
        pending_byte: u8,
        pending_count: usize,
    }

    impl ReadFilter for RleReadFilter<'_> {
        fn code(&self) -> FilterCode {
            FilterCode::Bzip2
        }

        fn name(&self) -> &str {
            "rle-test"
        }

        fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
            if !self.header_parsed {
                self.upstream.consume(4)?;
                self.header_parsed = true;
            }
            let mut written = 0;
            while written < dst.len() {
                if self.pending_count == 0 {
                    let mut pair = [0u8; 2];
                    let mut got = 0;
                    while got < 2 {
                        let n = self.upstream.read_into(&mut pair[got..])?;
                        if n == 0 {
                            if got == 0 {
                                return Ok(written);
                            }
                            return Err(ArchiveError::file_format("Truncated RLE pair"));
                        }
                        got += n;
                    }
                    self.pending_count = pair[0] as usize;
                    self.pending_byte = pair[1];
                }
                let take = self.pending_count.min(dst.len() - written);
                dst[written..written + take].fill(self.pending_byte);
                written += take;
                self.pending_count -= take;
            }
            Ok(written)
        }
    }

    struct RleBidder;

    impl ReadFilterBidder for RleBidder {
        fn code(&self) -> FilterCode {
            FilterCode::Bzip2
        }

        fn name(&self) -> &str {
            "rle-test"
        }

        fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
            let Some(p) = upstream.peek_exact(4)? else {
                return Ok(0);
            };
            if &p[..4] == RLE_MAGIC {
                Ok(32)
            } else {
                Ok(0)
            }
        }

        fn init<'a>(
            &self,
            upstream: Box<FilterNode<'a>>,
        ) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
            Ok(Box::new(RleReadFilter {
                upstream,
                header_parsed: false,
                pending_byte: 0,
                pending_count: 0,
            }))
        }
    }

    /// Synthetic bomb filter that expands a tiny 4-byte `BMB1` stream into
    /// gigabytes of zeros to test [`RatioGuard`].
    struct BombReadFilter<'a> {
        upstream: Box<FilterNode<'a>>,
        header_parsed: bool,
    }

    impl ReadFilter for BombReadFilter<'_> {
        fn code(&self) -> FilterCode {
            FilterCode::Xz
        }

        fn name(&self) -> &str {
            "bomb-test"
        }

        fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
            if !self.header_parsed {
                self.upstream.consume(4)?;
                self.header_parsed = true;
            }
            dst.fill(0xAA);
            Ok(dst.len())
        }
    }

    struct BombBidder;

    impl ReadFilterBidder for BombBidder {
        fn code(&self) -> FilterCode {
            FilterCode::Xz
        }

        fn name(&self) -> &str {
            "bomb-test"
        }

        fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
            let Some(p) = upstream.peek_exact(4)? else {
                return Ok(0);
            };
            if &p[..4] == BOMB_MAGIC {
                Ok(32)
            } else {
                Ok(0)
            }
        }

        fn init<'a>(
            &self,
            upstream: Box<FilterNode<'a>>,
        ) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
            Ok(Box::new(BombReadFilter {
                upstream,
                header_parsed: false,
            }))
        }
    }

    /// Infinite-layer bidder used to verify `max_filter_layers` protection.
    struct AlwaysBidFilter<'a>(Box<FilterNode<'a>>);

    impl ReadFilter for AlwaysBidFilter<'_> {
        fn code(&self) -> FilterCode {
            FilterCode::Compress
        }
        fn name(&self) -> &str {
            "loop"
        }
        fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
            self.0.read_into(dst)
        }
    }

    struct AlwaysBidder;

    impl ReadFilterBidder for AlwaysBidder {
        fn code(&self) -> FilterCode {
            FilterCode::Compress
        }
        fn name(&self) -> &str {
            "loop"
        }
        fn bid(&self, _upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
            Ok(16)
        }
        fn init<'a>(
            &self,
            upstream: Box<FilterNode<'a>>,
        ) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
            Ok(Box::new(AlwaysBidFilter(upstream)))
        }
    }

    struct XorWriteFilter {
        key: u8,
        trailer_written: bool,
    }

    impl XorWriteFilter {
        fn new(key: u8) -> Self {
            Self {
                key,
                trailer_written: false,
            }
        }
    }

    impl WriteFilter for XorWriteFilter {
        fn code(&self) -> FilterCode {
            FilterCode::Gzip
        }
        fn name(&self) -> &str {
            "xor-test"
        }
        fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
            if key == "xor-key" {
                let Some(v) = value else {
                    return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "missing xor-key"));
                };
                self.key = v
                    .parse::<u8>()
                    .map_err(|_| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "invalid xor-key"))?;
                return Ok(OptionOutcome::Ok);
            }
            Ok(OptionOutcome::UnknownOption)
        }
        fn open(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
            let mut hdr = [0u8; 5];
            hdr[..4].copy_from_slice(XOR_MAGIC);
            hdr[4] = self.key;
            next.write_all(&hdr)
        }
        fn write(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
            let encoded: Vec<u8> = data.iter().map(|b| b ^ self.key).collect();
            next.write_all(&encoded)
        }
        fn finish(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
            self.trailer_written = true;
            Ok(())
        }
    }

    fn encode_xor(key: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.extend_from_slice(XOR_MAGIC);
        out.push(key);
        out.extend(payload.iter().map(|b| b ^ key));
        out
    }

    fn encode_rle(runs: &[(u8, u8)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + runs.len() * 2);
        out.extend_from_slice(RLE_MAGIC);
        for &(count, byte) in runs {
            out.push(count);
            out.push(byte);
        }
        out
    }

    #[test]
    fn none_chain_peek_consume_skip_seek_and_io_read() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let src = SliceReadSource::new(&data).with_chunk_size(17);
        let mut chain = FilterChain::from_source(Box::new(src)).unwrap();

        assert_eq!(chain.filter_count(), 1);
        assert_eq!(chain.filter_code(0), Some(FilterCode::None));
        assert_eq!(chain.filter_code(-1), Some(FilterCode::None));
        assert_eq!(chain.filter_name(0), Some("none"));
        assert!(chain.active_filter_codes().is_empty());
        assert!(chain.can_seek());
        assert!(chain.can_skip());

        // Cross-chunk peek without advancing position
        let p = chain.peek(64).unwrap();
        assert!(p.len() >= 64);
        assert_eq!(&p[..64], &data[..64]);
        assert_eq!(chain.position(), 0);

        // Consume part of peeked buffer
        assert_eq!(chain.consume(20).unwrap(), 20);
        assert_eq!(chain.position(), 20);

        // std::io::Read drains buffered bytes seamlessly then streams
        let mut read_buf = [0u8; 30];
        chain.read_exact(&mut read_buf).unwrap();
        assert_eq!(&read_buf, &data[20..50]);
        assert_eq!(chain.position(), 50);

        // Seek relative to current logical position (with buffered data present)
        let _ = chain.peek(10).unwrap();
        assert_eq!(chain.seek(5, SeekWhence::Current).unwrap(), 55);
        assert_eq!(chain.peek_exact(4).unwrap().unwrap()[..4], data[55..59]);

        // Seek from End and Start
        assert_eq!(chain.seek(-10, SeekWhence::End).unwrap(), 99_990);
        assert_eq!(chain.peek_exact(10).unwrap().unwrap(), &data[99_990..]);
        assert_eq!(chain.seek(0, SeekWhence::Start).unwrap(), 0);

        // Large skip (> 64 KiB) and past-EOF skip vs strict consume
        assert_eq!(chain.skip(80_000).unwrap(), 80_000);
        assert_eq!(chain.position(), 80_000);
        assert_eq!(chain.skip(50_000).unwrap(), 20_000);
        assert_eq!(chain.position(), 100_000);
        assert_eq!(chain.peek(1).unwrap(), &[]);
        assert!(chain.is_eof());

        // Strict consume past EOF fails with truncated error
        assert_eq!(chain.seek(99_995, SeekWhence::Start).unwrap(), 99_995);
        let err = chain.consume(10).unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Truncated input file"));
    }

    #[test]
    fn seekable_non_skippable_large_skip_handles_eof_cleanly() {
        let data = vec![0x5Au8; 90_000];
        let mut chain = FilterChain::builder()
            .open_seekable(Cursor::new(data))
            .unwrap();
        assert!(chain.can_seek());
        assert!(!chain.can_skip());

        // Large skip within bounds (> 64 KiB)
        assert_eq!(chain.skip(70_000).unwrap(), 70_000);
        assert_eq!(chain.position(), 70_000);

        // Large skip past EOF clamps to EOF without fatal error
        assert_eq!(chain.skip(100_000).unwrap(), 20_000);
        assert_eq!(chain.position(), 90_000);
        assert!(chain.is_eof());

        // Out-of-bounds seek rejected cleanly
        assert_eq!(chain.seek(0, SeekWhence::Start).unwrap(), 0);
        let err = chain.seek(90_001, SeekWhence::Start).unwrap_err();
        assert!(err.message().contains("outside the input"));
    }

    #[test]
    fn multi_layer_auto_bidding_and_metadata() {
        // Innermost payload: RLE-encoded, then wrapped in outer XOR layer.
        let rle = encode_rle(&[(10, b'A'), (5, b'B')]);
        let wire = encode_xor(0x3C, &rle);

        let mut builder = FilterChain::builder();
        builder.support_filter(Box::new(XorBidder));
        builder.support_filter(Box::new(RleBidder));

        let mut chain = builder
            .open(Box::new(SliceReadSource::new(&wire).with_chunk_size(3)))
            .unwrap();

        // Layers top-to-bottom: [rle-test, xor-test, none]
        assert_eq!(chain.filter_count(), 3);
        assert_eq!(chain.filter_name(0), Some("rle-test"));
        assert_eq!(chain.filter_name(1), Some("xor-test"));
        assert_eq!(chain.filter_name(2), Some("none"));
        assert_eq!(chain.filter_name(-1), Some("none"));
        assert_eq!(chain.active_filter_names(), vec!["rle-test", "xor-test"]);
        assert_eq!(
            chain.active_filter_codes(),
            vec![FilterCode::Bzip2, FilterCode::Gzip]
        );
        // Compression filters disable seeking
        assert!(!chain.can_seek());
        assert_eq!(
            chain.seek(0, SeekWhence::Start).unwrap_err().status(),
            ArchiveStatus::Failed
        );

        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"AAAAAAAAAABBBBB");
        assert_eq!(chain.filter_bytes(0), Some(15));
        assert_eq!(chain.filter_bytes(-1), Some(wire.len() as u64));
    }

    #[test]
    fn header_metadata_exposed_from_top_filter() {
        let wire = encode_xor(0x55, b"hello");
        let mut builder = FilterChain::builder();
        builder.support_filter(Box::new(XorBidder));
        let chain = builder.open_slice(&wire).unwrap();

        let meta = chain.header_metadata().unwrap();
        assert_eq!(meta.pathname.as_deref(), Some(b"inner.bin".as_slice()));
        assert_eq!(meta.mtime, Some(1_700_000_000));
    }

    #[test]
    fn max_filter_layers_enforced() {
        let mut builder =
            FilterChain::builder().with_limits(FilterLimits::default().with_max_filter_layers(4));
        builder.support_filter(Box::new(AlwaysBidder));
        let err = match builder.open_slice(b"anything") {
            Ok(_) => panic!("expected max filter layers error"),
            Err(err) => err,
        };
        assert_eq!(
            err.message(),
            "Input requires too many filters for decoding"
        );
    }

    #[test]
    fn peek_limit_enforced_without_oom() {
        let data = vec![1u8; 4096];
        let mut chain = FilterChain::builder()
            .with_limits(FilterLimits::default().with_max_peek_bytes(128))
            .open_slice(&data)
            .unwrap();
        assert_eq!(chain.peek(128).unwrap().len(), 128);
        let err = chain.peek(129).unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("maximum lookahead limit"));
    }

    #[test]
    fn decompression_ratio_guard_and_max_output_bytes_catch_bombs() {
        // Test ratio guard
        let limits = FilterLimits::default()
            .with_read_chunk_size(4096)
            .with_min_ratio_check_bytes(8192)
            .with_max_decompression_ratio(Some(100));
        let mut builder = FilterChain::builder().with_limits(limits);
        builder.support_filter(Box::new(BombBidder));
        let mut chain = builder.open_slice(BOMB_MAGIC).unwrap();

        let mut buf = [0u8; 4096];
        let mut failed = false;
        for _ in 0..10 {
            match chain.read_into(&mut buf) {
                Ok(_) => {}
                Err(err) => {
                    assert!(err.message().contains("Decompression ratio limit exceeded"));
                    failed = true;
                    break;
                }
            }
        }
        assert!(failed, "bomb should have triggered ratio guard");

        // Test hard max_output_bytes cap
        let cap_limits = FilterLimits::default()
            .with_read_chunk_size(1024)
            .with_max_decompression_ratio(None)
            .with_max_output_bytes(Some(3072));
        let mut builder2 = FilterChain::builder().with_limits(cap_limits);
        builder2.support_filter(Box::new(BombBidder));
        let mut chain2 = builder2.open_slice(BOMB_MAGIC).unwrap();
        let mut sink = [0u8; 1024];
        assert!(chain2.read_into(&mut sink).is_ok());
        assert!(chain2.read_into(&mut sink).is_ok());
        assert!(chain2.read_into(&mut sink).is_ok());
        let err = chain2.read_into(&mut sink).unwrap_err();
        assert!(err.message().contains("Decompressed output limit exceeded"));
    }

    #[test]
    fn explicit_append_filter_chain_order() {
        let rle = encode_rle(&[(4, b'Z')]);
        let wire = encode_xor(0x11, &rle);

        let mut builder = FilterChain::builder();
        assert_eq!(
            builder.append_filter_by_code(FilterCode::None).unwrap(),
            ArchiveStatus::Ok
        );
        assert!(builder.append_filter_by_code(FilterCode::Program).is_err());

        // Outermost first (XOR), innermost second (RLE)
        builder.append_filter(Box::new(XorBidder));
        builder.append_filter(Box::new(RleBidder));

        let mut chain = builder.open_slice(&wire).unwrap();
        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"ZZZZ");
    }

    #[test]
    fn unsupported_lrzip_grzip_and_program_detection_without_spawning() {
        // Valid lrzip v0.6 magic
        let mut builder = FilterChain::builder();
        builder.support_filter_all().unwrap();
        let err = match builder.open_slice(b"LRZI\x00\x06rest-of-stream") {
            Ok(_) => panic!("expected lrzip unsupported error"),
            Err(e) => e,
        };
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert!(err.message().contains("lrzip"));

        // Invalid lrzip minor version (v0.5) should NOT trigger lrzip
        let mut builder2 = FilterChain::builder();
        builder2.support_filter_all().unwrap();
        let chain2 = builder2.open_slice(b"LRZI\x00\x05plain").unwrap();
        assert!(chain2.active_filter_codes().is_empty());

        // Valid grzip magic
        let mut builder3 = FilterChain::builder();
        builder3.support_filter_all().unwrap();
        let mut grzip_stream = unsupported::GRZIP_MAGIC.to_vec();
        grzip_stream.extend_from_slice(b"payload");
        let err3 = match builder3.open_slice(&grzip_stream) {
            Ok(_) => panic!("expected grzip unsupported error"),
            Err(e) => e,
        };
        assert_eq!(err3.status(), ArchiveStatus::Failed);
        assert!(err3.message().contains("grzip"));

        // Program bidder with signature
        let mut builder4 = FilterChain::builder();
        builder4
            .support_filter_program_signature("custom-decomp", b"MYMG")
            .unwrap();
        let err4 = match builder4.open_slice(b"MYMGdata") {
            Ok(_) => panic!("expected program unsupported error"),
            Err(e) => e,
        };
        assert_eq!(err4.status(), ArchiveStatus::Failed);
        assert!(err4.message().contains("custom-decomp"));

        // Program bidder with non-matching signature passes through as none
        let mut builder5 = FilterChain::builder();
        builder5
            .support_filter_program_signature("custom-decomp", b"MYMG")
            .unwrap();
        let chain5 = builder5.open_slice(b"OTHERdata").unwrap();
        assert!(chain5.active_filter_codes().is_empty());

        // Unchecked program bidder bids once and fails with unsupported error
        let mut builder6 = FilterChain::builder();
        builder6.support_filter_program("cat").unwrap();
        let err6 = match builder6.open_slice(b"hello") {
            Ok(_) => panic!("expected unchecked program unsupported error"),
            Err(e) => e,
        };
        assert!(err6.message().contains("cat"));
    }

    #[test]
    fn write_filter_chain_multi_layer_options_and_blocking() {
        let mut output = Vec::new();
        {
            let mut chain = WriteFilterChain::new(Box::new(IoWriteSink::new(&mut output)))
                .with_block_config(BlockConfig::new(16, 4));
            chain
                .add_filter(Box::new(XorWriteFilter::new(0x01)))
                .unwrap();
            chain
                .add_filter(Box::new(XorWriteFilter::new(0x02)))
                .unwrap();

            // Option dispatch: module match & mismatch
            assert_eq!(
                chain
                    .set_option(Some("xor-test"), "xor-key", Some("42"))
                    .unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(
                chain
                    .set_option(Some("nonexistent"), "xor-key", Some("1"))
                    .unwrap(),
                OptionOutcome::UnknownModule
            );
            assert_eq!(
                chain.set_option(None, "unknown-opt", Some("1")).unwrap(),
                OptionOutcome::UnknownOption
            );

            assert_eq!(chain.filter_count(), 3);
            assert_eq!(chain.filter_code(0), Some(FilterCode::Gzip));
            assert_eq!(chain.filter_code(-1), Some(FilterCode::None));
            assert_eq!(chain.active_filter_names(), vec!["xor-test", "xor-test"]);

            chain.open().unwrap();
            chain.write(b"abc").unwrap();
            chain.write_nulls(2).unwrap();
            chain.flush().unwrap();
            assert_eq!(chain.filter_bytes(0), Some(5));
            chain.close().unwrap();
        }

        // Output had 5-byte outer header + 5-byte inner header + 5-byte payload = 15 bytes,
        // rounded up to next multiple of bytes_in_last_block (4) = 16 bytes!
        assert_eq!(output.len(), 16);
        assert_eq!(output[15], 0);

        // Decode first 15 bytes back through two XOR layers (both key 42)
        let mut reader = FilterChain::builder();
        reader.support_filter(Box::new(XorBidder));
        let mut decoded = Vec::new();
        reader
            .open_slice(&output[..15])
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, b"abc\0\0");
    }

    #[test]
    fn write_filter_chain_unbuffered_and_full_block_padding() {
        // Unbuffered (bytes_per_block == 0)
        let mut unbuf = Vec::new();
        {
            let mut chain = WriteFilterChain::from_writer(&mut unbuf)
                .with_block_config(BlockConfig::unbuffered());
            chain.open().unwrap();
            chain.write(b"hello").unwrap();
            chain.close().unwrap();
        }
        assert_eq!(unbuf, b"hello");

        // Full block padding (bytes_per_block = 32, bytes_in_last_block = -1)
        let mut padded = Vec::new();
        {
            let mut chain = WriteFilterChain::from_writer(&mut padded)
                .with_block_config(BlockConfig::new(32, -1));
            chain.open().unwrap();
            chain.write(b"hi").unwrap();
            chain.close().unwrap();
        }
        assert_eq!(padded.len(), 32);
        assert_eq!(&padded[..2], b"hi");
        assert!(padded[2..].iter().all(|&b| b == 0));

        // Exact block boundary emits no extra zero block
        let mut exact = Vec::new();
        {
            let mut chain = WriteFilterChain::from_writer(&mut exact)
                .with_block_config(BlockConfig::new(8, -1));
            chain.open().unwrap();
            chain.write(b"12345678").unwrap();
            chain.close().unwrap();
        }
        assert_eq!(exact, b"12345678");
    }

    #[test]
    fn write_filter_unsupported_stubs_and_name_lookup() {
        let mut chain = WriteFilterChain::new(Box::new(VecWriteSink::new()));
        assert_eq!(
            chain.add_filter_by_name("lrzip").unwrap(),
            ArchiveStatus::Warn
        );
        assert_eq!(
            chain
                .set_option(Some("lrzip"), "compression", Some("gzip"))
                .unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            chain
                .set_option(Some("lrzip"), "compression-level", Some("9"))
                .unwrap(),
            OptionOutcome::Ok
        );
        assert!(chain
            .set_option(Some("lrzip"), "compression-level", Some("0"))
            .is_err());

        let err = chain.open().unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert!(err.message().contains("lrzip"));

        let mut chain2 = WriteFilterChain::new(Box::new(VecWriteSink::new()));
        assert_eq!(
            chain2.add_filter_by_name("grzip").unwrap(),
            ArchiveStatus::Warn
        );
        assert!(chain2.open().unwrap_err().message().contains("grzip"));

        let mut chain3 = WriteFilterChain::new(Box::new(VecWriteSink::new()));
        chain3.add_filter_program("zstd -9").unwrap();
        assert_eq!(chain3.filter_name(0), Some("Program: zstd -9"));
        assert!(chain3.open().unwrap_err().message().contains("zstd -9"));

        let mut chain4 = WriteFilterChain::new(Box::new(VecWriteSink::new()));
        let err4 = chain4.add_filter_by_name("bogus").unwrap_err();
        assert!(err4.message().contains("No such filter 'bogus'"));
    }

    fn encode_with_filters(filters: &[&str], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut out)
                .with_block_config(BlockConfig::unbuffered());
            for &name in filters {
                assert_eq!(
                    wchain.add_filter_by_name(name).unwrap(),
                    ArchiveStatus::Ok,
                    "failed to add write filter {name}"
                );
            }
            wchain.open().unwrap();
            for chunk in payload.chunks(4099) {
                wchain.write(chunk).unwrap();
            }
            wchain.close().unwrap();
        }
        out
    }

    fn decode_all_auto(
        wire: &[u8],
        chunk_size: usize,
    ) -> ArchiveResult<(Vec<u8>, Vec<FilterCode>, Vec<String>)> {
        let mut builder = FilterChain::builder();
        assert_eq!(builder.support_filter_all()?, ArchiveStatus::Ok);
        let mut chain = builder.open(Box::new(
            SliceReadSource::new(wire).with_chunk_size(chunk_size),
        ))?;
        let codes = chain.active_filter_codes();
        let names = chain
            .active_filter_names()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let mut decoded = Vec::new();
        chain
            .read_to_end(&mut decoded)
            .map_err(ArchiveError::from)?;
        chain.close()?;
        Ok((decoded, codes, names))
    }

    fn build_synthetic_rpm(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        // 96-byte RPM v3.0 binary lead
        let mut lead = [0u8; 96];
        lead[0..4].copy_from_slice(&rpm::RPM_LEAD_MAGIC);
        lead[4] = 3; // major
        lead[5] = 0; // minor
        lead[6] = 0; // type high
        lead[7] = 0; // binary package
        out.extend_from_slice(&lead);

        // Signature header (1 index entry = 16 bytes, 8 data bytes) + 8-byte NUL padding
        out.extend_from_slice(&rpm::RPM_HEADER_MAGIC);
        out.extend_from_slice(&[0u8; 4]); // reserved
        out.extend_from_slice(&1u32.to_be_bytes()); // nindex
        out.extend_from_slice(&8u32.to_be_bytes()); // hsize
        out.extend_from_slice(&[0x11u8; 16]); // index entry
        out.extend_from_slice(&[0x22u8; 8]); // data store
        out.extend_from_slice(&[0u8; 4]); // NUL padding

        // Main header (0 index entries, 4 data bytes) + NUL padding
        out.extend_from_slice(&rpm::RPM_HEADER_MAGIC);
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&4u32.to_be_bytes());
        out.extend_from_slice(&[0x33u8; 4]);
        out.extend_from_slice(&[0u8; 2]);

        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn all_native_filters_registered_by_code_name_and_convenience_methods() {
        // Every read filter code via support_filter_by_code
        let mut builder = FilterChain::builder();
        for code in [
            FilterCode::None,
            FilterCode::Gzip,
            FilterCode::Bzip2,
            FilterCode::Compress,
            FilterCode::Lzma,
            FilterCode::Xz,
            FilterCode::Uu,
            FilterCode::B64,
            FilterCode::Rpm,
            FilterCode::Lzip,
            FilterCode::Lzop,
            FilterCode::Lz4,
            FilterCode::Zstd,
        ] {
            assert_eq!(
                builder.support_filter_by_code(code).unwrap(),
                ArchiveStatus::Ok
            );
        }
        assert_eq!(
            builder.support_filter_by_code(FilterCode::Lrzip).unwrap(),
            ArchiveStatus::Warn
        );
        assert_eq!(
            builder.support_filter_by_code(FilterCode::Grzip).unwrap(),
            ArchiveStatus::Warn
        );
        assert!(builder.support_filter_by_code(FilterCode::Program).is_err());

        // Plain data passes through untouched with all bidders active
        let mut chain = builder.open_slice(b"plain-archive-bytes").unwrap();
        assert!(chain.active_filter_codes().is_empty());
        let mut buf = Vec::new();
        chain.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"plain-archive-bytes");

        // All per-filter convenience methods on FilterChainBuilder
        let mut conv = FilterChain::builder();
        assert_eq!(conv.support_filter_none().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_gzip().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_bzip2().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_compress().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_lzma().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_xz().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_uu().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_b64().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_rpm().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_lzip().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_lrzip().unwrap(), ArchiveStatus::Warn);
        assert_eq!(conv.support_filter_lzop().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_grzip().unwrap(), ArchiveStatus::Warn);
        assert_eq!(conv.support_filter_lz4().unwrap(), ArchiveStatus::Ok);
        assert_eq!(conv.support_filter_zstd().unwrap(), ArchiveStatus::Ok);
        let mut empty_chain = conv.open_slice(b"").unwrap();
        assert!(empty_chain.active_filter_codes().is_empty());
        assert_eq!(empty_chain.peek(1).unwrap(), &[]);

        // Every write filter name from archive_write_add_filter_by_name.c
        for &name in ALL_WRITE_FILTER_NAMES {
            let mut wchain = WriteFilterChain::new(Box::new(VecWriteSink::new()));
            let expected_status = if name == "lrzip" || name == "grzip" {
                ArchiveStatus::Warn
            } else {
                ArchiveStatus::Ok
            };
            assert_eq!(
                wchain.add_filter_by_name(name).unwrap(),
                expected_status,
                "write filter {name}"
            );
            assert_eq!(wchain.filter_name(0), Some(name));
            if expected_status == ArchiveStatus::Ok {
                wchain.open().unwrap();
                wchain.write(b"ok").unwrap();
                wchain.close().unwrap();
            } else {
                assert_eq!(wchain.open().unwrap_err().status(), ArchiveStatus::Failed);
            }
        }

        // Per-filter convenience methods on WriteFilterChain
        let mut wconv = WriteFilterChain::new(Box::new(VecWriteSink::new()));
        assert_eq!(wconv.add_filter_none().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.add_filter_gzip().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.add_filter_bzip2().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.add_filter_compress().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.add_filter_lz4().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.add_filter_lzip().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.add_filter_lzma().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.add_filter_lzop().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.add_filter_b64encode().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.add_filter_uuencode().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.add_filter_xz().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.add_filter_zstd().unwrap(), ArchiveStatus::Ok);
        assert_eq!(wconv.active_filter_names().len(), 11);

        let mut wwarn = WriteFilterChain::new(Box::new(VecWriteSink::new()));
        assert_eq!(wwarn.add_filter_lrzip().unwrap(), ArchiveStatus::Warn);
        assert_eq!(wwarn.add_filter_grzip().unwrap(), ArchiveStatus::Warn);

        // Invalid / read-only filter names & codes, plus post-open guards
        for bad_name in ["none", "rpm", "program", "bogus", ""] {
            let mut w = WriteFilterChain::new(Box::new(VecWriteSink::new()));
            let err = w.add_filter_by_name(bad_name).unwrap_err();
            assert!(err.is_fatal());
            assert_eq!(err.errno(), ARCHIVE_ERRNO_PROGRAMMER);
            assert!(err
                .message()
                .contains(&format!("No such filter '{bad_name}'")));
            // Chain is now in fatal state and cannot open
            assert!(w.open().is_err());
        }

        let mut wrpm = WriteFilterChain::new(Box::new(VecWriteSink::new()));
        assert_eq!(
            wrpm.add_filter_by_code(FilterCode::Rpm)
                .unwrap_err()
                .errno(),
            ARCHIVE_ERRNO_PROGRAMMER
        );
        assert_eq!(
            wrpm.add_filter_by_code(FilterCode::Program)
                .unwrap_err()
                .errno(),
            ARCHIVE_ERRNO_PROGRAMMER
        );
        assert_eq!(
            wrpm.add_filter_by_code(FilterCode::None).unwrap(),
            ArchiveStatus::Ok
        );
        wrpm.open().unwrap();
        assert!(wrpm.add_filter_none().is_err());
        assert!(wrpm.add_filter_by_name("gzip").is_err());
        assert!(wrpm.add_filter_by_code(FilterCode::Gzip).is_err());
        assert!(wrpm
            .set_option(None, "compression-level", Some("1"))
            .is_err());
        wrpm.close().unwrap();
    }

    #[test]
    fn every_writable_filter_roundtrips_via_all_and_by_code_and_append() {
        let mut mixed_payload = Vec::with_capacity(40_000);
        for i in 0..40_000usize {
            if (i / 256) % 2 == 0 {
                mixed_payload.push(b'A' + (i % 7) as u8);
            } else {
                mixed_payload.push(((i.wrapping_mul(131) ^ (i >> 3)) & 0xff) as u8);
            }
        }

        let filters: &[(&str, FilterCode, FilterCode, &str)] = &[
            ("gzip", FilterCode::Gzip, FilterCode::Gzip, "gzip"),
            ("bzip2", FilterCode::Bzip2, FilterCode::Bzip2, "bzip2"),
            (
                "compress",
                FilterCode::Compress,
                FilterCode::Compress,
                "compress (.Z)",
            ),
            ("xz", FilterCode::Xz, FilterCode::Xz, "xz"),
            ("lzma", FilterCode::Lzma, FilterCode::Lzma, "lzma"),
            ("lzip", FilterCode::Lzip, FilterCode::Lzip, "lzip"),
            ("zstd", FilterCode::Zstd, FilterCode::Zstd, "zstd"),
            ("lz4", FilterCode::Lz4, FilterCode::Lz4, "lz4"),
            ("lzop", FilterCode::Lzop, FilterCode::Lzop, "lzop"),
            ("uuencode", FilterCode::Uu, FilterCode::Uu, "uu"),
            ("b64encode", FilterCode::B64, FilterCode::Uu, "uu"),
        ];

        let payloads: &[&[u8]] = &[
            b"",
            b"libarchive-rs streaming filter round-trip test payload!\n",
            &mixed_payload,
        ];

        for &(write_name, register_code, expected_read_code, expected_read_name) in filters {
            for &payload in payloads {
                let wire = encode_with_filters(&[write_name], payload);

                // 1. Auto-bidding via support_filter_all with tiny streaming chunks
                let (decoded, codes, names) = decode_all_auto(&wire, 13).unwrap_or_else(|e| {
                    panic!(
                        "{write_name} (len={}) auto-decode failed: {e}",
                        payload.len()
                    )
                });
                assert_eq!(
                    decoded,
                    payload,
                    "payload mismatch for {write_name} (len={})",
                    payload.len()
                );
                assert_eq!(
                    codes,
                    vec![expected_read_code],
                    "code mismatch for {write_name}"
                );
                assert_eq!(
                    names,
                    vec![expected_read_name],
                    "name mismatch for {write_name}"
                );

                // 2. Single-filter bidding via support_filter_by_code
                let mut by_code = FilterChain::builder();
                assert_eq!(
                    by_code.support_filter_by_code(register_code).unwrap(),
                    ArchiveStatus::Ok
                );
                let mut c2 = by_code.open_slice(&wire).unwrap();
                let mut out2 = Vec::new();
                c2.read_to_end(&mut out2).unwrap();
                assert_eq!(out2, payload, "by_code mismatch for {write_name}");
                assert_eq!(c2.filter_count(), 2);
                assert_eq!(c2.filter_bytes(0), Some(payload.len() as u64));

                // 3. Explicit append_filter_by_code (bypasses auto-bidding)
                let mut appended = FilterChain::builder();
                assert_eq!(
                    appended.append_filter_by_code(register_code).unwrap(),
                    ArchiveStatus::Ok
                );
                let mut c3 = appended.open_slice(&wire).unwrap();
                let mut out3 = Vec::new();
                c3.read_to_end(&mut out3).unwrap();
                assert_eq!(out3, payload, "append mismatch for {write_name}");
            }
        }
    }

    #[test]
    fn multi_layer_filter_chain_roundtrips_with_auto_bidding_and_explicit_append() {
        let payload: Vec<u8> = (0..24_576usize)
            .map(|i| {
                if i % 5 == 0 {
                    b'\n'
                } else {
                    ((i.wrapping_mul(37) + 17) & 0x7f) as u8
                }
            })
            .collect();

        struct MultiLayerCase {
            write_layers: &'static [&'static str],
            exp_codes: &'static [FilterCode],
            exp_names: &'static [&'static str],
            append_order: &'static [FilterCode],
        }

        // Write filters are inner->outer; explicit append codes are outer->inner.
        let cases: &[MultiLayerCase] = &[
            MultiLayerCase {
                write_layers: &["gzip", "b64encode"],
                exp_codes: &[FilterCode::Gzip, FilterCode::Uu],
                exp_names: &["gzip", "uu"],
                append_order: &[FilterCode::B64, FilterCode::Gzip],
            },
            MultiLayerCase {
                write_layers: &["bzip2", "uuencode"],
                exp_codes: &[FilterCode::Bzip2, FilterCode::Uu],
                exp_names: &["bzip2", "uu"],
                append_order: &[FilterCode::Uu, FilterCode::Bzip2],
            },
            MultiLayerCase {
                write_layers: &["xz", "gzip"],
                exp_codes: &[FilterCode::Xz, FilterCode::Gzip],
                exp_names: &["xz", "gzip"],
                append_order: &[FilterCode::Gzip, FilterCode::Xz],
            },
            MultiLayerCase {
                write_layers: &["zstd", "lz4"],
                exp_codes: &[FilterCode::Zstd, FilterCode::Lz4],
                exp_names: &["zstd", "lz4"],
                append_order: &[FilterCode::Lz4, FilterCode::Zstd],
            },
            MultiLayerCase {
                write_layers: &["lzop", "compress"],
                exp_codes: &[FilterCode::Lzop, FilterCode::Compress],
                exp_names: &["lzop", "compress (.Z)"],
                append_order: &[FilterCode::Compress, FilterCode::Lzop],
            },
            MultiLayerCase {
                write_layers: &["lzip", "bzip2"],
                exp_codes: &[FilterCode::Lzip, FilterCode::Bzip2],
                exp_names: &["lzip", "bzip2"],
                append_order: &[FilterCode::Bzip2, FilterCode::Lzip],
            },
            MultiLayerCase {
                write_layers: &["lzma", "gzip"],
                exp_codes: &[FilterCode::Lzma, FilterCode::Gzip],
                exp_names: &["lzma", "gzip"],
                append_order: &[FilterCode::Gzip, FilterCode::Lzma],
            },
            MultiLayerCase {
                write_layers: &["gzip", "gzip"],
                exp_codes: &[FilterCode::Gzip, FilterCode::Gzip],
                exp_names: &["gzip", "gzip"],
                append_order: &[FilterCode::Gzip, FilterCode::Gzip],
            },
            MultiLayerCase {
                write_layers: &["gzip", "bzip2", "b64encode"],
                exp_codes: &[FilterCode::Gzip, FilterCode::Bzip2, FilterCode::Uu],
                exp_names: &["gzip", "bzip2", "uu"],
                append_order: &[FilterCode::B64, FilterCode::Bzip2, FilterCode::Gzip],
            },
            MultiLayerCase {
                write_layers: &["zstd", "xz", "lz4", "uuencode"],
                exp_codes: &[
                    FilterCode::Zstd,
                    FilterCode::Xz,
                    FilterCode::Lz4,
                    FilterCode::Uu,
                ],
                exp_names: &["zstd", "xz", "lz4", "uu"],
                append_order: &[
                    FilterCode::Uu,
                    FilterCode::Lz4,
                    FilterCode::Xz,
                    FilterCode::Zstd,
                ],
            },
        ];

        for case in cases {
            let wire = encode_with_filters(case.write_layers, &payload);

            // Auto-bidding via support_filter_all with small chunk size
            let (decoded, codes, names) = decode_all_auto(&wire, 17).unwrap_or_else(|e| {
                panic!(
                    "multi-layer {:?} auto-decode failed: {e}",
                    case.write_layers
                )
            });
            assert_eq!(decoded, payload, "mismatch for {:?}", case.write_layers);
            assert_eq!(
                codes, case.exp_codes,
                "codes mismatch for {:?}",
                case.write_layers
            );
            let expected_names: Vec<String> =
                case.exp_names.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(
                names, expected_names,
                "names mismatch for {:?}",
                case.write_layers
            );

            // Explicit append_filter_by_code (outermost to innermost)
            let mut app = FilterChain::builder();
            for &code in case.append_order {
                assert_eq!(app.append_filter_by_code(code).unwrap(), ArchiveStatus::Ok);
            }
            let mut chain = app.open_slice(&wire).unwrap();
            assert_eq!(chain.filter_count(), case.write_layers.len() + 1);
            assert_eq!(chain.filter_code(-1), Some(FilterCode::None));
            assert_eq!(chain.filter_code(0), Some(case.exp_codes[0]));
            let mut explicit_out = Vec::new();
            chain.read_to_end(&mut explicit_out).unwrap();
            assert_eq!(
                explicit_out, payload,
                "append mismatch for {:?}",
                case.write_layers
            );
            assert_eq!(chain.filter_bytes(0), Some(payload.len() as u64));
        }

        // Default 10240-byte blocked write output: binary filters zero-pad the
        // final block, while ASCII encoders (`b64encode` / `uuencode`) set
        // `bytes_in_last_block = 1` on close (matching libarchive 3.8.12).
        {
            let mut blocked_wire = Vec::new();
            {
                let mut wchain = WriteFilterChain::from_writer(&mut blocked_wire);
                wchain.add_filter_by_name("bzip2").unwrap();
                wchain.add_filter_by_name("xz").unwrap();
                wchain.open().unwrap();
                wchain.write(&payload).unwrap();
                wchain.close().unwrap();
            }
            assert_eq!(
                blocked_wire.len() % crate::filters::traits::DEFAULT_BYTES_PER_BLOCK,
                0
            );
            let (decoded, _, _) = decode_all_auto(&blocked_wire, 29)
                .unwrap_or_else(|e| panic!("blocked multi-layer bzip2+xz decode failed: {e}"));
            assert_eq!(decoded, payload);
        }

        for &(ascii_filter, expected_trailer) in &[
            ("b64encode", &b"====\n"[..]),
            ("uuencode", &b"`\nend\n"[..]),
        ] {
            let mut blocked_wire = Vec::new();
            {
                let mut wchain = WriteFilterChain::from_writer(&mut blocked_wire);
                wchain.add_filter_by_name("gzip").unwrap();
                wchain.add_filter_by_name(ascii_filter).unwrap();
                wchain.open().unwrap();
                wchain.write(&payload).unwrap();
                wchain.close().unwrap();
                assert_eq!(wchain.bytes_in_last_block(), 1);
            }
            assert!(
                blocked_wire.ends_with(expected_trailer),
                "default-blocked gzip+{ascii_filter} output must end cleanly without NUL padding"
            );
            let (decoded, _, _) = decode_all_auto(&blocked_wire, 29).unwrap_or_else(|e| {
                panic!("blocked multi-layer gzip+{ascii_filter} decode failed: {e}")
            });
            assert_eq!(decoded, payload);
        }
    }

    #[test]
    fn rpm_multi_layer_filter_chains_auto_bid_inner_compressors() {
        let payload = b"07070100000001...synthetic cpio payload inside rpm...";
        for &(inner_name, inner_code) in &[
            ("gzip", FilterCode::Gzip),
            ("bzip2", FilterCode::Bzip2),
            ("xz", FilterCode::Xz),
            ("zstd", FilterCode::Zstd),
        ] {
            let compressed = encode_with_filters(&[inner_name], payload);
            let rpm_wire = build_synthetic_rpm(&compressed);
            let (decoded, codes, names) = decode_all_auto(&rpm_wire, 19)
                .unwrap_or_else(|e| panic!("rpm+{inner_name} decode failed: {e}"));
            assert_eq!(decoded, payload);
            assert_eq!(codes, vec![inner_code, FilterCode::Rpm]);
            assert_eq!(names, vec![inner_name.to_owned(), "rpm".to_owned()]);
        }
    }

    #[test]
    fn multi_layer_write_options_module_isolation_and_header_metadata() {
        let payload = b"multi-layer options and header metadata verification";
        let mut wire = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut wire)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_gzip().unwrap();
            wchain.add_filter_b64encode().unwrap();
            wchain.add_filter_uuencode().unwrap();

            // Strict module isolation: b64encode and uuencode share FilterCode::Uu
            // in libarchive 3.8.12, but must NEVER steal each other's module options.
            assert_eq!(
                wchain
                    .set_option(Some("gzip"), "compression-level", Some("1"))
                    .unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(
                wchain
                    .set_option(Some("gzip"), "timestamp", Some("1"))
                    .unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(
                wchain
                    .set_option(Some("b64encode"), "name", Some("inner.gz"))
                    .unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(
                wchain
                    .set_option(Some("b64encode"), "mode", Some("600"))
                    .unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(
                wchain
                    .set_option(Some("uuencode"), "name", Some("outer.b64"))
                    .unwrap(),
                OptionOutcome::Ok
            );
            assert_eq!(
                wchain
                    .set_option(Some("uuencode"), "mode", Some("640"))
                    .unwrap(),
                OptionOutcome::Ok
            );
            // Non-canonical read alias "uu" does not match write filter names
            assert_eq!(
                wchain
                    .set_option(Some("uu"), "name", Some("wrong"))
                    .unwrap(),
                OptionOutcome::UnknownModule
            );

            wchain.open().unwrap();
            wchain.write(payload).unwrap();
            wchain.close().unwrap();
        }

        // Verify outer uuencode header got "640 outer.b64" (not "600 inner.gz")
        let wire_text = String::from_utf8(wire.clone()).unwrap();
        assert!(wire_text.starts_with("begin 640 outer.b64\n"));

        // Decode outer uu layer alone to verify inner b64encode got "600 inner.gz"
        let mut outer_only = FilterChain::builder();
        outer_only.append_filter_by_code(FilterCode::Uu).unwrap();
        let mut c_outer = outer_only.open_slice(&wire).unwrap();
        let mut mid = Vec::new();
        c_outer.read_to_end(&mut mid).unwrap();
        let mid_text = String::from_utf8(mid).unwrap();
        assert!(mid_text.starts_with("begin-base64 600 inner.gz\n"));

        // Full 3-layer auto-bidding decodes back to payload and exposes top gzip metadata
        let mut full = FilterChain::builder();
        full.support_filter_all().unwrap();
        let mut chain = full.open_slice(&wire).unwrap();
        assert_eq!(
            chain.active_filter_codes(),
            vec![FilterCode::Gzip, FilterCode::Uu, FilterCode::Uu]
        );
        let mut decoded = Vec::new();
        chain.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, payload);
        assert!(chain.header_metadata().is_some());
    }

    #[test]
    fn malformed_single_and_multi_layer_inputs_fail_cleanly_without_panicking() {
        let sample = b"The quick brown fox jumps over the lazy dog 0123456789".repeat(12);

        // 1. Truncated & corrupted streams for every writable native filter
        for &name in &[
            "gzip",
            "bzip2",
            "compress",
            "xz",
            "lzma",
            "lzip",
            "zstd",
            "lz4",
            "lzop",
            "uuencode",
            "b64encode",
        ] {
            let valid = encode_with_filters(&[name], &sample);
            assert!(valid.len() > 16, "{name} output unexpectedly tiny");

            // Truncated mid-stream (keep enough header for bidder to recognize)
            let trunc_len = (valid.len() / 2).max(12).min(valid.len() - 1);
            let truncated = &valid[..trunc_len];
            // Truncated compress (.Z) can legitimately EOF on a code boundary,
            // while all framed/checksummed/delimited codecs must error.
            let trunc_res = decode_all_auto(truncated, 7);
            if name != "compress" {
                assert!(
                    trunc_res.is_err(),
                    "truncated {name} stream should have returned Err"
                );
            }

            // Corrupted body/trailer bytes
            let mut corrupted = valid.clone();
            let mid = (corrupted.len() * 3) / 4;
            corrupted[mid] ^= 0xFF;
            let last = corrupted.len() - 1;
            corrupted[last] ^= 0xFF;
            let corr_res = decode_all_auto(&corrupted, 11);
            if name != "compress" {
                // Either errors or (for uu/b64 corrupted delimiter/data) errors
                assert!(
                    corr_res.is_err() || corr_res.as_ref().unwrap().0 != sample,
                    "corrupted {name} stream unexpectedly matched original payload"
                );
            }
        }

        // 2. Truncated RPM stream fails cleanly
        let mut bad_rpm = vec![0u8; 96];
        bad_rpm[0..4].copy_from_slice(&rpm::RPM_LEAD_MAGIC);
        bad_rpm[4] = 3;
        bad_rpm.extend_from_slice(&rpm::RPM_HEADER_MAGIC);
        bad_rpm.extend_from_slice(&[0u8; 4]);
        bad_rpm.extend_from_slice(&999u32.to_be_bytes());
        bad_rpm.extend_from_slice(&999u32.to_be_bytes());
        assert!(decode_all_auto(&bad_rpm, 13).is_err());

        // 3. Valid outer filter wrapping corrupt inner filter fails cleanly
        let corrupt_gzip = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xff\xff\xff\xff";
        let b64_of_bad_gzip = encode_with_filters(&["b64encode"], corrupt_gzip);
        assert!(decode_all_auto(&b64_of_bad_gzip, 11).is_err());

        let corrupt_xz = b"\xFD7zXZ\x00\x00\x01\xff\xff\xff\xff\xff\xff\xff\xff";
        let gzip_of_bad_xz = encode_with_filters(&["gzip"], corrupt_xz);
        assert!(decode_all_auto(&gzip_of_bad_xz, 11).is_err());

        let corrupt_zstd = b"\x28\xb5\x2f\xfd\xff\xff\xff\xff\xff\xff";
        let rpm_of_bad_zstd = build_synthetic_rpm(corrupt_zstd);
        assert!(decode_all_auto(&rpm_of_bad_zstd, 11).is_err());

        // 4. Valid outer filter wrapping unsupported lrzip / grzip fails with structured unsupported error
        let gzip_of_lrzip = encode_with_filters(&["gzip"], b"LRZI\x00\x06fake-lrzip-body");
        let lrzip_err = decode_all_auto(&gzip_of_lrzip, 13).unwrap_err();
        assert_eq!(lrzip_err.status(), ArchiveStatus::Failed);
        assert!(lrzip_err.message().contains("lrzip"));

        let mut grzip_inner = unsupported::GRZIP_MAGIC.to_vec();
        grzip_inner.extend_from_slice(b"fake-grzip-body");
        let b64_of_grzip = encode_with_filters(&["b64encode"], &grzip_inner);
        let grzip_err = decode_all_auto(&b64_of_grzip, 13).unwrap_err();
        assert_eq!(grzip_err.status(), ArchiveStatus::Failed);
        assert!(grzip_err.message().contains("grzip"));

        // 5. Real stacked gzip layers exceeding max_filter_layers are rejected
        let nested5 = encode_with_filters(&["gzip", "gzip", "gzip", "gzip", "gzip"], b"deep");
        let mut limited_builder =
            FilterChain::builder().with_limits(FilterLimits::default().with_max_filter_layers(3));
        limited_builder.support_filter_all().unwrap();
        let layer_err = match limited_builder.open_slice(&nested5) {
            Ok(_) => panic!("expected max_filter_layers error for 5 nested gzip layers"),
            Err(e) => e,
        };
        assert_eq!(
            layer_err.message(),
            "Input requires too many filters for decoding"
        );

        // 6. Real gzip decompression bomb caught by RatioGuard
        let bomb_wire = encode_with_filters(&["gzip"], &vec![0u8; 256 * 1024]);
        let bomb_limits = FilterLimits::default()
            .with_read_chunk_size(4096)
            .with_min_ratio_check_bytes(8192)
            .with_max_decompression_ratio(Some(10));
        let mut bomb_builder = FilterChain::builder().with_limits(bomb_limits);
        bomb_builder.support_filter_all().unwrap();
        let bomb_res = bomb_builder.open_slice(&bomb_wire).and_then(|mut c| {
            let mut tmp = Vec::new();
            c.read_to_end(&mut tmp).map_err(ArchiveError::from)?;
            Ok(tmp)
        });
        let bomb_err = bomb_res.unwrap_err();
        assert!(bomb_err
            .message()
            .contains("Decompression ratio limit exceeded"));

        // 7. Short/adversarial magic-prefix inputs never panic
        let adversarial: &[&[u8]] = &[
            b"",
            b"\x1f",
            b"\x1f\x8b",
            b"\x1f\x9d",
            b"BZh",
            b"\xFD7zXZ\x00",
            b"LZIP",
            b"\x28\xb5\x2f\xfd",
            b"\x04\x22\x4d\x18",
            b"\x89LZO\x00\x0d\x0a\x1a\x0a",
            b"\xed\xab\xee\xdb",
            b"begin 644 a\n",
            b"begin-base64 644 a\n",
            b"LRZI\x00\x06",
            &[0x00; 32],
            &[0xFF; 32],
        ];
        for &inp in adversarial {
            let _ = decode_all_auto(inp, 3);
        }
    }
}
