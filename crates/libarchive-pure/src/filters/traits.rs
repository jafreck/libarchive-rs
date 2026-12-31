//! Core streaming traits, security limits, and metadata types for
//! `libarchive-filters`.

use std::io;

use crate::core::codes::FilterCode;
use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use crate::core::options::OptionOutcome;

use crate::filters::chain::FilterNode;

/// Default maximum number of stacked read filters (`MAX_NUMBER_FILTERS` in `archive_read.c`).
pub const DEFAULT_MAX_FILTER_LAYERS: usize = 25;

/// Default maximum lookahead buffer size per filter node (16 MiB).
pub const DEFAULT_MAX_PEEK_BYTES: usize = 16 * 1024 * 1024;

/// Default read chunk size pulled from each filter layer (64 KiB).
pub const DEFAULT_READ_CHUNK_SIZE: usize = 64 * 1024;

/// Default minimum decompressed output bytes produced before enforcing the
/// decompression-ratio guard (64 MiB).
pub const DEFAULT_MIN_RATIO_CHECK_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum decompressed-to-raw-input ratio once
/// [`DEFAULT_MIN_RATIO_CHECK_BYTES`] has been emitted.
pub const DEFAULT_MAX_DECOMPRESSION_RATIO: u64 = 4096;

/// Default write blocking size matching `archive_write_new()` (`10240` bytes).
pub const DEFAULT_BYTES_PER_BLOCK: usize = 10_240;

/// Seek origin matching POSIX `SEEK_SET`, `SEEK_CUR`, and `SEEK_END`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeekWhence {
    /// Offset from the beginning of the stream (`SEEK_SET`).
    Start,
    /// Offset relative to the current logical stream position (`SEEK_CUR`).
    Current,
    /// Offset relative to the end of the stream (`SEEK_END`).
    End,
}

/// Optional header metadata discovered by a read filter layer (such as a gzip
/// member's `FNAME` and `MTIME`, or RPM lead/header metadata).
///
/// Consumed by downstream archive readers (e.g., `raw` format) without creating
/// a circular dependency on `libarchive-entry`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterHeaderMetadata {
    /// Original pathname bytes (if present in the filter header).
    pub pathname: Option<Vec<u8>>,
    /// Modification timestamp seconds since Unix epoch (if present).
    pub mtime: Option<i64>,
    /// Modification timestamp nanoseconds (`0..1_000_000_000`).
    pub mtime_nsec: i64,
    /// POSIX file type bits (`S_IFMT`), if supplied by the filter.
    pub filetype: Option<u32>,
    /// POSIX mode/permission bits, if supplied by the filter.
    pub mode: Option<u32>,
}

/// Resource and security bounds enforced by [`crate::filters::chain::FilterChain`] and
/// internal filter nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilterLimits {
    /// Maximum number of stacked read filters above the bottom `none` layer.
    pub max_filter_layers: usize,
    /// Maximum lookahead bytes allowed in a single `peek()` request.
    pub max_peek_bytes: usize,
    /// Chunk size used when pulling bytes from an underlying [`ReadFilter`].
    pub read_chunk_size: usize,
    /// Optional hard cap on total bytes emitted by a filter layer.
    pub max_output_bytes: Option<u64>,
    /// Optional maximum output-to-raw-input expansion ratio for decompressors.
    pub max_decompression_ratio: Option<u64>,
    /// Minimum bytes produced by a decompressor before `max_decompression_ratio` is checked.
    pub min_ratio_check_bytes: u64,
}

impl Default for FilterLimits {
    fn default() -> Self {
        Self {
            max_filter_layers: DEFAULT_MAX_FILTER_LAYERS,
            max_peek_bytes: DEFAULT_MAX_PEEK_BYTES,
            read_chunk_size: DEFAULT_READ_CHUNK_SIZE,
            max_output_bytes: None,
            max_decompression_ratio: Some(DEFAULT_MAX_DECOMPRESSION_RATIO),
            min_ratio_check_bytes: DEFAULT_MIN_RATIO_CHECK_BYTES,
        }
    }
}

impl FilterLimits {
    /// Create default limits with safe bounds enabled.
    #[inline]
    pub const fn new() -> Self {
        Self {
            max_filter_layers: DEFAULT_MAX_FILTER_LAYERS,
            max_peek_bytes: DEFAULT_MAX_PEEK_BYTES,
            read_chunk_size: DEFAULT_READ_CHUNK_SIZE,
            max_output_bytes: None,
            max_decompression_ratio: Some(DEFAULT_MAX_DECOMPRESSION_RATIO),
            min_ratio_check_bytes: DEFAULT_MIN_RATIO_CHECK_BYTES,
        }
    }

    /// Set the maximum number of stacked filters above `none`.
    #[inline]
    pub const fn with_max_filter_layers(mut self, max_filter_layers: usize) -> Self {
        self.max_filter_layers = max_filter_layers;
        self
    }

    /// Set the maximum lookahead buffer size per filter node.
    #[inline]
    pub const fn with_max_peek_bytes(mut self, max_peek_bytes: usize) -> Self {
        self.max_peek_bytes = max_peek_bytes;
        self
    }

    /// Set the chunk size pulled per `ReadFilter::read` call.
    #[inline]
    pub const fn with_read_chunk_size(mut self, read_chunk_size: usize) -> Self {
        self.read_chunk_size = if read_chunk_size == 0 {
            1
        } else {
            read_chunk_size
        };
        self
    }

    /// Set a hard upper bound on output bytes produced by any filter layer.
    #[inline]
    pub const fn with_max_output_bytes(mut self, max_output_bytes: Option<u64>) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    /// Set the maximum output-to-input expansion ratio for decompression layers.
    #[inline]
    pub const fn with_max_decompression_ratio(
        mut self,
        max_decompression_ratio: Option<u64>,
    ) -> Self {
        self.max_decompression_ratio = max_decompression_ratio;
        self
    }

    /// Set the grace threshold before ratio enforcement begins.
    #[inline]
    pub const fn with_min_ratio_check_bytes(mut self, min_ratio_check_bytes: u64) -> Self {
        self.min_ratio_check_bytes = min_ratio_check_bytes;
        self
    }
}

/// Bottom-level raw byte source feeding a read [`crate::filters::chain::FilterChain`].
pub trait ReadSource: Send {
    /// Read up to `buf.len()` raw bytes into `buf`. Returns `Ok(0)` on EOF.
    fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize>;

    /// Returns `true` if this source supports optimized forward skipping via [`Self::skip`].
    fn can_skip(&self) -> bool {
        false
    }

    /// Skip forward up to `request` bytes without returning data.
    ///
    /// Returns the actual number of bytes skipped (`<= request`), or `Ok(0)` if
    /// no bytes could be skipped (e.g., EOF or unsupported).
    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        let _ = request;
        Ok(0)
    }

    /// Returns `true` if this source supports random-access seeking via [`Self::seek`].
    fn can_seek(&self) -> bool {
        false
    }

    /// Seek to `offset` relative to `whence`, returning the new absolute offset.
    ///
    /// Non-seekable sources return `Err(ArchiveError::failed(...))`.
    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        let _ = (offset, whence);
        Err(ArchiveError::failed(
            ARCHIVE_ERRNO_MISC,
            "Seeking is not supported on this stream",
        ))
    }

    /// Close the underlying raw source.
    fn close(&mut self) -> ArchiveResult<()> {
        Ok(())
    }

    /// Optional zero-copy view of the remaining contiguous in-memory bytes
    /// starting at the current cursor (e.g., [`crate::filters::none::SliceReadSource`]).
    fn as_remaining_slice(&self) -> Option<&[u8]> {
        None
    }

    /// Optional zero-copy view of `[start..start + len]` within an in-memory
    /// source, used after advancing the cursor in `FilterNode::take_slice`.
    fn slice_at(&self, start: usize, len: usize) -> Option<&[u8]> {
        let _ = (start, len);
        None
    }
}

/// Streaming read interface supporting bounded lookahead, consumption,
/// skipping, and optional random-access seeking.
///
/// Mirrors libarchive's `__archive_read_filter_{ahead,consume,seek}` I/O model.
pub trait ReadStream: Send {
    /// Peek ahead so at least `min` bytes are buffered (unless EOF is reached
    /// first), without advancing [`Self::position`].
    ///
    /// Like `__archive_read_filter_ahead`, the returned slice may be longer
    /// than `min`, or shorter than `min` if EOF was encountered. A request of
    /// `0` behaves identically to `1`.
    fn peek(&mut self, min: usize) -> ArchiveResult<&[u8]>;

    /// Peek ahead and return `Ok(Some(slice))` if at least `exact` bytes are
    /// available, or `Ok(None)` if EOF is reached before `exact` bytes.
    fn peek_exact(&mut self, exact: usize) -> ArchiveResult<Option<&[u8]>> {
        let buf = self.peek(exact)?;
        if buf.len() >= exact {
            Ok(Some(buf))
        } else {
            Ok(None)
        }
    }

    /// Peek whatever bytes are immediately available (pulling one chunk if the
    /// buffer is currently empty). Returns an empty slice at EOF.
    fn peek_available(&mut self) -> ArchiveResult<&[u8]> {
        self.peek(1)
    }

    /// Advance the logical stream position by exactly `amount` bytes.
    ///
    /// Matches `__archive_read_filter_consume`: returns a fatal truncated-input
    /// error if EOF is reached before `amount` bytes can be consumed.
    fn consume(&mut self, amount: u64) -> ArchiveResult<u64>;

    /// Advance the logical stream position by up to `amount` bytes, returning
    /// the actual number of bytes skipped (which may be less than `amount` at EOF).
    fn skip(&mut self, amount: u64) -> ArchiveResult<u64>;

    /// Read up to `dst.len()` bytes directly into `dst`, advancing the logical
    /// stream position. Returns `Ok(0)` at EOF.
    fn read_into(&mut self, dst: &mut [u8]) -> ArchiveResult<usize>;

    /// Returns `true` if the current top filter supports optimized skipping.
    fn can_skip(&self) -> bool;

    /// Returns `true` if the current top filter supports random-access seeking.
    fn can_seek(&self) -> bool;

    /// Seek relative to `whence`, returning the new logical byte offset.
    ///
    /// Returns `Err(ArchiveError::failed(...))` if seeking is not supported.
    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64>;

    /// Current logical byte offset in this stream.
    fn position(&self) -> u64;

    /// Returns `true` if EOF has been observed and no buffered bytes remain.
    fn is_eof(&self) -> bool;
}

/// A single streaming decompression/decoding layer in a read filter pipeline.
pub trait ReadFilter: Send {
    /// Numeric filter code (`ARCHIVE_FILTER_*`).
    fn code(&self) -> FilterCode;

    /// Human-readable filter name (e.g., `"none"`, `"gzip"`, `"bzip2"`).
    fn name(&self) -> &str;

    /// Pull the next decompressed chunk into `dst`. Returns `Ok(0)` on EOF.
    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize>;

    /// Optional preferred output chunk size for [`crate::filters::chain::FilterNode`]
    /// when default filter limits are used (e.g., 128 KiB for Zstandard).
    fn preferred_chunk_size(&self) -> Option<usize> {
        None
    }

    /// Returns `true` if this filter supports optimized skipping.
    fn can_skip(&self) -> bool {
        false
    }

    /// Skip forward up to `request` bytes without producing output.
    fn skip(&mut self, request: u64) -> ArchiveResult<u64> {
        let _ = request;
        Ok(0)
    }

    /// Returns `true` if this filter supports random-access seeking.
    fn can_seek(&self) -> bool {
        false
    }

    /// Seek to `offset` relative to `whence`, returning the new absolute position.
    fn seek(&mut self, offset: i64, whence: SeekWhence) -> ArchiveResult<u64> {
        let _ = (offset, whence);
        Err(ArchiveError::failed(
            ARCHIVE_ERRNO_MISC,
            "Seeking is not supported by this filter",
        ))
    }

    /// Return optional metadata parsed from the filter's header (e.g. gzip filename/mtime).
    fn header_metadata(&self) -> Option<FilterHeaderMetadata> {
        None
    }

    /// Release resources and finalize stream verification (e.g., trailers/CRCs).
    fn close(&mut self) -> ArchiveResult<()> {
        Ok(())
    }

    /// Optional zero-copy view of the remaining contiguous in-memory bytes
    /// starting at the current cursor.
    fn as_remaining_slice(&self) -> Option<&[u8]> {
        None
    }

    /// Optional zero-copy view of `[start..start + len]` within an in-memory
    /// source or filter-owned output buffer.
    fn slice_at(&self, start: usize, len: usize) -> Option<&[u8]> {
        let _ = (start, len);
        None
    }

    /// Returns `true` if this filter maintains an internal decoded block buffer
    /// that [`crate::filters::chain::FilterNode`] can borrow directly without
    /// copying through `FilterNode::buf` (mirroring libarchive's
    /// `ssize_t (*read)(filter, const void **p)`).
    fn supports_borrowed_output(&self) -> bool {
        false
    }

    /// Borrow the unread portion of this filter's internal output buffer.
    fn buffered_slice(&self) -> &[u8] {
        &[]
    }

    /// Current start offset of [`Self::buffered_slice`] inside this filter's
    /// internal output buffer (passed to [`Self::slice_at`] after consumption).
    fn buffered_offset(&self) -> usize {
        0
    }

    /// Decode the next block into this filter's internal output buffer,
    /// returning the number of newly produced bytes (`0` at EOF).
    fn refill_buffered(&mut self) -> ArchiveResult<usize> {
        Ok(0)
    }

    /// Advance this filter's internal output buffer cursor by `n` bytes.
    fn consume_buffered(&mut self, n: usize) {
        let _ = n;
    }
}

/// Bidder and factory for a read filter layer.
///
/// Mirrors `struct archive_read_filter_bidder_vtable` in `archive_read_private.h`.
pub trait ReadFilterBidder: Send {
    /// Numeric filter code (`ARCHIVE_FILTER_*`).
    fn code(&self) -> FilterCode;

    /// Canonical read-side filter name.
    fn name(&self) -> &str;

    /// Inspect `upstream` via `peek()` without consuming bytes and return a
    /// confidence score (typically the number of verified magic/header bits).
    ///
    /// Return `Ok(0)` if this filter does not recognize the stream.
    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32>;

    /// Wrap `upstream` in a live streaming [`ReadFilter`].
    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>>;
}

/// Blocking and final-block padding configuration for [`crate::filters::chain::WriteFilterChain`].
///
/// Matches `bytes_per_block` and `bytes_in_last_block` in `archive_write.c`:
/// - `bytes_per_block == 0`: unbuffered pass-through (no blocking or padding).
/// - `bytes_per_block > 0` and `bytes_in_last_block <= 0`: zero-pad final partial
///   block to `bytes_per_block`.
/// - `bytes_per_block > 0` and `bytes_in_last_block > 0`: round final partial
///   block up to the next multiple of `bytes_in_last_block`, capped at
///   `bytes_per_block`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockConfig {
    /// Output block size in bytes (`0` disables output blocking).
    pub bytes_per_block: usize,
    /// Padding granularity for the final block (`-1` or `0` pads to full block; `1` disables padding).
    pub bytes_in_last_block: i32,
}

impl Default for BlockConfig {
    fn default() -> Self {
        Self {
            bytes_per_block: DEFAULT_BYTES_PER_BLOCK,
            bytes_in_last_block: -1,
        }
    }
}

impl BlockConfig {
    /// Create a block configuration with explicit `bytes_per_block` and `bytes_in_last_block`.
    #[inline]
    pub const fn new(bytes_per_block: usize, bytes_in_last_block: i32) -> Self {
        Self {
            bytes_per_block,
            bytes_in_last_block,
        }
    }

    /// Create an unbuffered configuration (`bytes_per_block = 0`, `bytes_in_last_block = 1`).
    #[inline]
    pub const fn unbuffered() -> Self {
        Self {
            bytes_per_block: 0,
            bytes_in_last_block: 1,
        }
    }
}

/// Downstream byte sink passed into [`WriteFilter`] stages.
pub trait WriteSink: Send {
    /// Write all bytes in `data` to the downstream stage or output target.
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()>;

    /// Flush buffered data to the downstream stage or output target.
    fn flush(&mut self) -> ArchiveResult<()> {
        Ok(())
    }

    /// Override final-block padding granularity (`bytes_in_last_block`) on the
    /// underlying blocking sink, if present (mirrors
    /// `archive_write_set_bytes_in_last_block`).
    fn set_bytes_in_last_block(&mut self, bytes_in_last_block: i32) {
        let _ = bytes_in_last_block;
    }

    /// Finalize and close the sink.
    fn close(&mut self) -> ArchiveResult<()> {
        self.flush()
    }
}

/// Adapter exposing a `&mut dyn WriteSink` as [`std::io::Write`].
pub struct WriteSinkIo<'a> {
    sink: &'a mut dyn WriteSink,
}

impl<'a> WriteSinkIo<'a> {
    /// Wrap a mutable [`WriteSink`] reference for use with `std::io::Write` codecs.
    #[inline]
    pub fn new(sink: &'a mut dyn WriteSink) -> Self {
        Self { sink }
    }
}

impl io::Write for WriteSinkIo<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sink.write_all(buf).map_err(io::Error::from)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush().map_err(io::Error::from)
    }
}

/// Lifecycle state of an individual write filter stage (`ARCHIVE_WRITE_FILTER_STATE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WriteFilterState {
    /// Filter has been registered but not yet opened.
    New,
    /// Filter is open and accepting writes.
    Open,
    /// Filter has been cleanly closed.
    Closed,
    /// Filter encountered a fatal error and cannot accept further operations.
    Fatal,
}

/// A single streaming compression/encoding layer in a write filter pipeline.
pub trait WriteFilter: Send {
    /// Numeric filter code (`ARCHIVE_FILTER_*`).
    fn code(&self) -> FilterCode;

    /// Canonical write-side filter name (e.g., `"gzip"`, `"bzip2"`, `"uuencode"`).
    fn name(&self) -> &str;

    /// Apply a filter-specific option `(key, value)`.
    ///
    /// Return `Ok(OptionOutcome::UnknownOption)` if `key` is unrecognized.
    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        let _ = (key, value);
        Ok(OptionOutcome::UnknownOption)
    }

    /// Initialize the filter, optionally emitting stream headers into `next`.
    fn open(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        let _ = next;
        Ok(())
    }

    /// Process `data` and write encoded/compressed bytes into `next`.
    fn write(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()>;

    /// Flush internal buffers at an entry boundary if supported by the codec.
    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        let _ = next;
        Ok(())
    }

    /// Finalize the filter stream, writing all remaining bytes and trailers into `next`.
    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()>;
}
