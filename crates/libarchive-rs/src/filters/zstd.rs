//! Pure-Rust streaming `zstd` (Zstandard, RFC 8878) read/write filters and
//! reusable streaming/one-shot Zstandard codec helpers for archive formats
//! (such as ZIP method 93 and 7zip).
//!
//! Mirrors `libarchive/archive_read_support_filter_zstd.c` and
//! `libarchive/archive_write_add_filter_zstd.c` using pure-Rust `ruzstd` with
//! `#![forbid(unsafe_code)]` and zero child-process spawning.

use std::io::{self, Cursor, Read, Write};

use crate::core::codes::FilterCode;
use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use crate::core::options::OptionOutcome;
use ruzstd::decoding::errors::{FrameDecoderError, ReadFrameHeaderError};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};
use ruzstd::encoding::{CompressionLevel, FrameCompressor, MatchGeneratorDriver};

use crate::filters::chain::FilterNode;
use crate::filters::traits::{ReadFilter, ReadFilterBidder, ReadStream, WriteFilter, WriteSink};

/// Standard Zstandard frame magic number (`0xFD2FB528`, little-endian).
pub const ZSTD_MAGIC: u32 = 0xFD2F_B528;

/// Standard Zstandard frame magic bytes (`[0x28, 0xB5, 0x2F, 0xFD]`).
pub const ZSTD_MAGIC_BYTES: [u8; 4] = ZSTD_MAGIC.to_le_bytes();

/// Base magic number for Zstandard skippable frames (`0x184D2A50..=0x184D2A5F`).
pub const ZSTD_SKIPPABLE_MAGIC_START: u32 = 0x184D_2A50;

/// Bitmask for matching Zstandard skippable frame magic numbers.
pub const ZSTD_SKIPPABLE_MAGIC_MASK: u32 = 0xFFFF_FFF0;

/// Default Zstandard compression level (`CLEVEL_DEFAULT = 3`).
pub const ZSTD_DEFAULT_COMPRESSION_LEVEL: i32 = 3;

/// Minimum accepted Zstandard compression level (matches `ZSTD_minCLevel()`).
pub const ZSTD_MIN_COMPRESSION_LEVEL: i32 = -131_072;

/// Maximum accepted Zstandard compression level (matches `ZSTD_maxCLevel()`).
pub const ZSTD_MAX_COMPRESSION_LEVEL: i32 = 22;

/// Default maximum Zstandard decoder window size (128 MiB, matching `ZSTD_WINDOWLOG_LIMIT_DEFAULT`).
pub const ZSTD_DEFAULT_MAX_WINDOW_SIZE: u64 = 128 * 1024 * 1024;

/// Minimum Zstandard frame size used during bidding (matches `min_zstd_frame_size`).
const MIN_ZSTD_FRAME_SIZE: usize = 8;

/// Maximum lookahead scanned when skipping leading skippable frames during bidding.
const BID_MAX_LOOKAHEAD: usize = 64 * 1024;

/// Default bounded frame input size for O(1)-memory streaming compression (1 MiB).
const DEFAULT_STREAM_FRAME_BYTES: usize = 1024 * 1024;

/// Hard upper bound on buffered uncompressed bytes per frame to preserve O(1) memory.
const MAX_BUFFERED_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Minimum allowed value for `max-frame-in` / `max-frame-size` / `max-frame-out`.
const MIN_CONFIGURED_MAX_FRAME_SIZE: usize = 1024;

/// Stack chunk size when skipping skippable frame payloads from a generic `Read`.
const SKIP_SCRATCH_SIZE: usize = 16 * 1024;

#[inline]
fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[inline]
const fn is_skippable_magic(magic: u32) -> bool {
    (magic & ZSTD_SKIPPABLE_MAGIC_MASK) == ZSTD_SKIPPABLE_MAGIC_START
}

/// Pure-Rust Zstandard block encoding mode for [`ZstdEncoderOptions`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ZstdCompressionMode {
    /// Compressed Zstandard blocks (LZ77 + FSE + Huffman, with automatic RLE/raw fallback).
    #[default]
    Fastest,
    /// Uncompressed raw Zstandard blocks wrapped in a valid Zstandard frame.
    Uncompressed,
}

impl ZstdCompressionMode {
    #[inline]
    const fn to_ruzstd_level(self) -> CompressionLevel {
        match self {
            Self::Fastest => CompressionLevel::Fastest,
            Self::Uncompressed => CompressionLevel::Uncompressed,
        }
    }
}

/// Configuration options for [`ZstdEncoder`] and [`compress_zstd_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdEncoderOptions {
    /// Compression level (`-131072..=22`, default `3`).
    pub level: i32,
    /// Emit a 32-bit xxHash64 content checksum trailer on every frame (default `true`).
    pub checksum: bool,
    /// Maximum uncompressed bytes buffered per Zstandard frame (bounded for O(1) memory).
    pub max_frame_size: usize,
    /// Underlying pure-Rust block encoding mode (`Fastest` or `Uncompressed`).
    pub mode: ZstdCompressionMode,
}

impl Default for ZstdEncoderOptions {
    fn default() -> Self {
        Self {
            level: ZSTD_DEFAULT_COMPRESSION_LEVEL,
            checksum: true,
            max_frame_size: DEFAULT_STREAM_FRAME_BYTES,
            mode: ZstdCompressionMode::Fastest,
        }
    }
}

impl ZstdEncoderOptions {
    /// Create default Zstandard encoder options (`level = 3`, `checksum = true`).
    #[inline]
    pub const fn new() -> Self {
        Self {
            level: ZSTD_DEFAULT_COMPRESSION_LEVEL,
            checksum: true,
            max_frame_size: DEFAULT_STREAM_FRAME_BYTES,
            mode: ZstdCompressionMode::Fastest,
        }
    }

    /// Set the compression level (validated when building/opening the encoder).
    #[inline]
    pub const fn with_level(mut self, level: i32) -> Self {
        self.level = level;
        self
    }

    /// Enable or disable per-frame 32-bit xxHash64 content checksums.
    #[inline]
    pub const fn with_checksum(mut self, checksum: bool) -> Self {
        self.checksum = checksum;
        self
    }

    /// Set the maximum uncompressed bytes per emitted frame.
    #[inline]
    pub const fn with_max_frame_size(mut self, max_frame_size: usize) -> Self {
        self.max_frame_size = max_frame_size;
        self
    }

    /// Select the pure-Rust block encoding mode.
    #[inline]
    pub const fn with_mode(mut self, mode: ZstdCompressionMode) -> Self {
        self.mode = mode;
        self
    }

    /// Validate option ranges.
    pub fn validate(&self) -> ArchiveResult<()> {
        if !(ZSTD_MIN_COMPRESSION_LEVEL..=ZSTD_MAX_COMPRESSION_LEVEL).contains(&self.level) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "compression-level out of range",
            ));
        }
        Ok(())
    }

    #[inline]
    fn effective_frame_bytes(&self) -> usize {
        self.max_frame_size.clamp(1, MAX_BUFFERED_FRAME_BYTES)
    }
}

/// Read exact bytes or return `Ok(false)` if clean EOF occurs before the first byte.
///
/// Returns a truncated-input error if EOF occurs mid-read.
fn read_exact_or_clean_eof<R: Read>(source: &mut R, buf: &mut [u8]) -> ArchiveResult<bool> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match source.read(&mut buf[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated zstd input",
                ));
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Zstd input read error: {err}"),
                ));
            }
        }
    }
    Ok(true)
}

fn read_exact_strict<R: Read>(source: &mut R, buf: &mut [u8]) -> ArchiveResult<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match source.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated zstd input",
                ));
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Zstd input read error: {err}"),
                ));
            }
        }
    }
    Ok(())
}

fn skip_exact_strict<R: Read>(source: &mut R, mut remaining: u64) -> ArchiveResult<()> {
    let mut scratch = [0u8; SKIP_SCRATCH_SIZE];
    while remaining > 0 {
        let want = (remaining as usize).min(scratch.len());
        match source.read(&mut scratch[..want]) {
            Ok(0) => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated zstd skippable frame",
                ));
            }
            Ok(n) => remaining -= n as u64,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Zstd input read error: {err}"),
                ));
            }
        }
    }
    Ok(())
}

fn map_frame_decoder_error(err: FrameDecoderError) -> ArchiveError {
    let is_eof = match &err {
        FrameDecoderError::ReadFrameHeaderError(
            ReadFrameHeaderError::MagicNumberReadError(e)
            | ReadFrameHeaderError::FrameDescriptorReadError(e)
            | ReadFrameHeaderError::WindowDescriptorReadError(e)
            | ReadFrameHeaderError::DictionaryIdReadError(e)
            | ReadFrameHeaderError::FrameContentSizeReadError(e),
        )
        | FrameDecoderError::FailedToReadChecksum(e)
        | FrameDecoderError::FailedToDrainDecodebuffer(e) => {
            e.kind() == io::ErrorKind::UnexpectedEof
        }
        FrameDecoderError::FailedToReadBlockHeader(e) => {
            matches!(
                e,
                ruzstd::decoding::errors::BlockHeaderReadError::ReadError(ioe)
                    if ioe.kind() == io::ErrorKind::UnexpectedEof
            )
        }
        FrameDecoderError::FailedToReadBlockBody(e) => {
            matches!(
                e,
                ruzstd::decoding::errors::DecodeBlockContentError::ReadError { source, .. }
                    if source.kind() == io::ErrorKind::UnexpectedEof
            )
        }
        _ => false,
    };

    if is_eof {
        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Truncated zstd input")
    } else {
        ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            format!("Zstd decompression failed: {err}"),
        )
    }
}

/// Reusable streaming multi-frame Zstandard decoder over any [`std::io::Read`].
///
/// Supports concatenated regular frames, skippable frames (`0x184D2A50..=0x184D2A5F`),
/// bounded window sizes, RFC 8878 reserved-bit validation, declared frame content
/// size verification, and per-frame xxHash64 content checksum verification.
///
/// Suitable both for [`ZstdReadFilter`] and for archive formats (ZIP method 93, 7zip).
pub struct ZstdDecoder<R: Read> {
    source: R,
    decoder: FrameDecoder,
    in_frame: bool,
    eof: bool,
    frame_has_fcs: bool,
    frame_decoded_bytes: u64,
}

impl<R: Read> ZstdDecoder<R> {
    /// Wrap `source` in a streaming Zstandard decoder with the default 128 MiB
    /// maximum window size.
    pub fn new(source: R) -> Self {
        Self::with_max_window_size(source, ZSTD_DEFAULT_MAX_WINDOW_SIZE)
    }

    /// Wrap `source` in a streaming Zstandard decoder with an explicit maximum
    /// window size bound.
    pub fn with_max_window_size(source: R, max_window_size: u64) -> Self {
        let mut decoder = FrameDecoder::new();
        decoder.set_max_window_size(max_window_size);
        Self {
            source,
            decoder,
            in_frame: false,
            eof: false,
            frame_has_fcs: false,
            frame_decoded_bytes: 0,
        }
    }

    /// Adjust the maximum accepted window size in bytes.
    #[inline]
    pub fn set_max_window_size(&mut self, max_window_size: u64) {
        self.decoder.set_max_window_size(max_window_size);
    }

    /// Return the current maximum accepted window size in bytes.
    #[inline]
    pub fn max_window_size(&self) -> u64 {
        self.decoder.max_window_size()
    }

    /// Borrow the underlying reader.
    #[inline]
    pub fn get_ref(&self) -> &R {
        &self.source
    }

    /// Mutably borrow the underlying reader.
    #[inline]
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.source
    }

    /// Consume the decoder and return the underlying reader.
    #[inline]
    pub fn into_inner(self) -> R {
        self.source
    }

    fn verify_completed_frame(&self) -> ArchiveResult<()> {
        if self.frame_has_fcs {
            let expected_size = self.decoder.content_size();
            if self.frame_decoded_bytes != expected_size {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "Zstd frame content size mismatch (expected {expected_size}, decoded {})",
                        self.frame_decoded_bytes
                    ),
                ));
            }
        }
        if let Some(expected_checksum) = self.decoder.get_checksum_from_data() {
            if let Some(actual_checksum) = self.decoder.get_calculated_checksum() {
                if expected_checksum != actual_checksum {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "Zstd frame checksum mismatch (expected {expected_checksum:#010x}, got {actual_checksum:#010x})"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Start the next regular Zstandard frame, skipping any skippable frames.
    ///
    /// Returns `Ok(true)` if a new regular frame was initialized, or `Ok(false)`
    /// on clean EOF between frames.
    fn begin_next_frame(&mut self) -> ArchiveResult<bool> {
        loop {
            let mut magic_buf = [0u8; 4];
            if !read_exact_or_clean_eof(&mut self.source, &mut magic_buf)? {
                self.eof = true;
                return Ok(false);
            }
            let magic = u32::from_le_bytes(magic_buf);
            if is_skippable_magic(magic) {
                let mut len_buf = [0u8; 4];
                read_exact_strict(&mut self.source, &mut len_buf)?;
                let skip_len = u64::from(u32::from_le_bytes(len_buf));
                skip_exact_strict(&mut self.source, skip_len)?;
                continue;
            }
            if magic != ZSTD_MAGIC {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Zstd decompression failed: unknown frame magic {magic:#010x}"),
                ));
            }

            let mut fhd_buf = [0u8; 1];
            read_exact_strict(&mut self.source, &mut fhd_buf)?;
            let fhd = fhd_buf[0];
            // RFC 8878 Section 3.1.1.1.1: Reserved_bit (bit 3) MUST be zero.
            if (fhd & 0x08) != 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Zstd decompression failed: reserved bit set in frame header descriptor",
                ));
            }

            let prefix = [magic_buf[0], magic_buf[1], magic_buf[2], magic_buf[3], fhd];
            let mut chained = (&prefix[..]).chain(&mut self.source);
            self.decoder
                .reset(&mut chained)
                .map_err(map_frame_decoder_error)?;

            self.frame_has_fcs = (fhd >> 6) != 0 || ((fhd >> 5) & 0x01) != 0;
            self.frame_decoded_bytes = 0;
            self.in_frame = true;
            return Ok(true);
        }
    }

    /// Read decompressed bytes into `dst`, returning `Ok(0)` at clean EOF.
    pub fn read_archive(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if dst.is_empty() || self.eof {
            return Ok(0);
        }

        loop {
            if !self.in_frame && !self.begin_next_frame()? {
                return Ok(0);
            }

            while self.decoder.can_collect() == 0 && !self.decoder.is_finished() {
                self.decoder
                    .decode_blocks(&mut self.source, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(map_frame_decoder_error)?;
            }

            if self.decoder.can_collect() > 0 {
                let n = self.decoder.read(dst).map_err(|err| {
                    ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!("Zstd decompression drain failed: {err}"),
                    )
                })?;
                self.frame_decoded_bytes = self.frame_decoded_bytes.saturating_add(n as u64);

                if self.decoder.is_finished() && self.decoder.can_collect() == 0 {
                    self.verify_completed_frame()?;
                    self.in_frame = false;
                }
                if n > 0 {
                    return Ok(n);
                }
            } else if self.decoder.is_finished() {
                // Empty frame (0 bytes of payload).
                self.verify_completed_frame()?;
                self.in_frame = false;
            }
        }
    }
}

impl<R: Read> Read for ZstdDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_archive(buf).map_err(io::Error::from)
    }
}

/// Helper that compresses `input` into a single RFC 8878 Zstandard frame using a
/// reusable [`FrameCompressor`], honoring the `checksum` flag.
fn compress_frame_with_reusable(
    compressor: &mut FrameCompressor<Cursor<Vec<u8>>, Vec<u8>, MatchGeneratorDriver>,
    input: &mut Vec<u8>,
    output: &mut Vec<u8>,
    mode: ZstdCompressionMode,
    checksum: bool,
) -> ArchiveResult<()> {
    compressor.set_compression_level(mode.to_ruzstd_level());
    output.clear();

    let src = std::mem::take(input);
    let dst = std::mem::take(output);
    compressor.set_source(Cursor::new(src));
    compressor.set_drain(dst);
    compressor.compress();

    if let Some(cursor) = compressor.take_source() {
        let mut reused_src = cursor.into_inner();
        reused_src.clear();
        *input = reused_src;
    }
    if let Some(mut compressed) = compressor.take_drain() {
        if !checksum && compressed.len() >= 10 && (compressed[4] & 0x04) != 0 {
            // Clear Content_Checksum_flag (bit 2 of FHD) and drop trailing 4-byte checksum.
            compressed[4] &= !0x04;
            compressed.truncate(compressed.len() - 4);
        }
        *output = compressed;
        Ok(())
    } else {
        Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "Internal error finalizing zstd frame",
        ))
    }
}

/// Reusable streaming Zstandard frame encoder over any [`std::io::Write`].
///
/// Emits complete RFC 8878 Zstandard frames in bounded chunks to guarantee O(1)
/// memory consumption even on multi-gigabyte streams. Suitable for ZIP method 93,
/// 7zip, and standalone compression.
pub struct ZstdEncoder<W: Write> {
    writer: Option<W>,
    options: ZstdEncoderOptions,
    compressor: FrameCompressor<Cursor<Vec<u8>>, Vec<u8>, MatchGeneratorDriver>,
    frame_input: Vec<u8>,
    compressed_scratch: Vec<u8>,
    wrote_any_frame: bool,
    finished: bool,
}

impl<W: Write> ZstdEncoder<W> {
    /// Create a streaming Zstandard encoder with default options (`level = 3`, `checksum = true`).
    pub fn new(writer: W) -> Self {
        let options = ZstdEncoderOptions::default();
        Self {
            writer: Some(writer),
            compressor: FrameCompressor::new(options.mode.to_ruzstd_level()),
            options,
            frame_input: Vec::new(),
            compressed_scratch: Vec::new(),
            wrote_any_frame: false,
            finished: false,
        }
    }

    /// Create a streaming Zstandard encoder with custom [`ZstdEncoderOptions`].
    pub fn with_options(writer: W, options: ZstdEncoderOptions) -> ArchiveResult<Self> {
        options.validate()?;
        Ok(Self {
            writer: Some(writer),
            compressor: FrameCompressor::new(options.mode.to_ruzstd_level()),
            options,
            frame_input: Vec::new(),
            compressed_scratch: Vec::new(),
            wrote_any_frame: false,
            finished: false,
        })
    }

    /// Borrow the underlying writer.
    #[inline]
    pub fn get_ref(&self) -> Option<&W> {
        self.writer.as_ref()
    }

    /// Mutably borrow the underlying writer.
    #[inline]
    pub fn get_mut(&mut self) -> Option<&mut W> {
        self.writer.as_mut()
    }

    fn emit_current_frame(&mut self) -> ArchiveResult<()> {
        compress_frame_with_reusable(
            &mut self.compressor,
            &mut self.frame_input,
            &mut self.compressed_scratch,
            self.options.mode,
            self.options.checksum,
        )?;
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| ArchiveError::programmer("ZstdEncoder already finished"))?;
        writer.write_all(&self.compressed_scratch).map_err(|err| {
            ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Zstd output write error: {err}"),
            )
        })?;
        self.compressed_scratch.clear();
        self.wrote_any_frame = true;
        Ok(())
    }

    /// Compress and flush any buffered data as a complete Zstandard frame.
    pub fn flush_frame(&mut self) -> ArchiveResult<()> {
        if self.finished {
            return Ok(());
        }
        if !self.frame_input.is_empty() {
            self.emit_current_frame()?;
        }
        if let Some(writer) = self.writer.as_mut() {
            writer.flush().map_err(|err| {
                ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("Zstd output flush error: {err}"),
                )
            })?;
        }
        Ok(())
    }

    /// Finalize the Zstandard stream, flushing any remaining bytes (or an empty
    /// valid frame if no bytes were written), and return the inner writer.
    pub fn finish(mut self) -> ArchiveResult<W> {
        if !self.finished {
            if !self.frame_input.is_empty() || !self.wrote_any_frame {
                self.emit_current_frame()?;
            }
            if let Some(writer) = self.writer.as_mut() {
                writer.flush().map_err(|err| {
                    ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!("Zstd output flush error: {err}"),
                    )
                })?;
            }
            self.finished = true;
        }
        self.writer
            .take()
            .ok_or_else(|| ArchiveError::programmer("ZstdEncoder already finished"))
    }
}

impl<W: Write> Write for ZstdEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.finished {
            return Err(io::Error::other("ZstdEncoder already finished"));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let limit = self.options.effective_frame_bytes();
        let mut remaining = buf;
        while !remaining.is_empty() {
            let space = limit.saturating_sub(self.frame_input.len());
            if space == 0 {
                self.emit_current_frame().map_err(io::Error::from)?;
                continue;
            }
            let take = remaining.len().min(space);
            self.frame_input.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];
            if self.frame_input.len() >= limit {
                self.emit_current_frame().map_err(io::Error::from)?;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(writer) = self.writer.as_mut() {
            writer.flush()
        } else {
            Ok(())
        }
    }
}

/// Compress a complete byte slice into a Zstandard frame with the given `level`
/// and `checksum` flag.
pub fn compress_zstd(input: &[u8], level: i32, checksum: bool) -> ArchiveResult<Vec<u8>> {
    compress_zstd_with_options(
        input,
        ZstdEncoderOptions::new()
            .with_level(level)
            .with_checksum(checksum),
    )
}

/// Compress a complete byte slice using custom [`ZstdEncoderOptions`].
pub fn compress_zstd_with_options(
    input: &[u8],
    options: ZstdEncoderOptions,
) -> ArchiveResult<Vec<u8>> {
    let mut encoder = ZstdEncoder::with_options(Vec::new(), options)?;
    encoder.write_all(input).map_err(|err| {
        ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            format!("Zstd compression failed: {err}"),
        )
    })?;
    encoder.finish()
}

/// Decompress a complete Zstandard stream (including concatenated and skippable
/// frames) into a [`Vec<u8>`].
pub fn decompress_zstd(input: &[u8]) -> ArchiveResult<Vec<u8>> {
    let mut decoder = ZstdDecoder::new(input);
    let mut out = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = decoder.read_archive(&mut chunk)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Decompress a Zstandard stream into a [`Vec<u8>`], failing cleanly if the
/// decompressed output exceeds `max_output_bytes`.
pub fn decompress_zstd_limited(input: &[u8], max_output_bytes: usize) -> ArchiveResult<Vec<u8>> {
    let mut decoder = ZstdDecoder::new(input);
    let mut out = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = decoder.read_archive(&mut chunk)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_output_bytes {
            return Err(ArchiveError::file_format(format!(
                "Zstd decompressed output exceeds limit ({max_output_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Read filter bidder for Zstandard streams (`archive_read_support_filter_zstd.c`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ZstdReadBidder;

impl ZstdReadBidder {
    /// Create a new `zstd` read filter bidder.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl ReadFilterBidder for ZstdReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Zstd
    }

    #[inline]
    fn name(&self) -> &str {
        "zstd"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        let Some(first) = upstream.peek_exact(MIN_ZSTD_FRAME_SIZE)? else {
            return Ok(0);
        };

        let mut offset = 0usize;
        let mut bits_checked: i32 = 0;
        let mut magic = le32(&first[..4]);

        while is_skippable_magic(magic) {
            bits_checked = bits_checked.saturating_add(28);
            let Some(len_offset) = offset.checked_add(4) else {
                return Ok(0);
            };
            let Some(need_len) = len_offset.checked_add(4) else {
                return Ok(0);
            };
            if need_len > BID_MAX_LOOKAHEAD {
                return Ok(0);
            }
            let Some(buf) = upstream.peek_exact(need_len)? else {
                return Ok(0);
            };
            let frame_data_size = le32(&buf[len_offset..need_len]) as usize;

            let Some(next_offset) = need_len.checked_add(frame_data_size) else {
                return Ok(0);
            };
            offset = next_offset;

            let Some(min_req) = offset.checked_add(MIN_ZSTD_FRAME_SIZE) else {
                return Ok(0);
            };
            if min_req > BID_MAX_LOOKAHEAD {
                return Ok(0);
            }
            let Some(buf2) = upstream.peek_exact(min_req)? else {
                return Ok(0);
            };
            magic = le32(&buf2[offset..offset + 4]);
        }

        if magic == ZSTD_MAGIC {
            Ok(bits_checked.saturating_add(32))
        } else {
            Ok(0)
        }
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(ZstdReadFilter::new(upstream)))
    }
}

/// Streaming Zstandard read filter layer (`ARCHIVE_FILTER_ZSTD`).
pub struct ZstdReadFilter<'a> {
    decoder: ZstdDecoder<Box<FilterNode<'a>>>,
}

impl<'a> ZstdReadFilter<'a> {
    /// Wrap an upstream [`FilterNode`] in a streaming Zstandard decompressor.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self {
            decoder: ZstdDecoder::new(upstream),
        }
    }

    /// Wrap an upstream [`FilterNode`] with an explicit maximum window size bound.
    pub fn with_max_window_size(upstream: Box<FilterNode<'a>>, max_window_size: u64) -> Self {
        Self {
            decoder: ZstdDecoder::with_max_window_size(upstream, max_window_size),
        }
    }
}

impl ReadFilter for ZstdReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Zstd
    }

    #[inline]
    fn name(&self) -> &str {
        "zstd"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        self.decoder.read_archive(dst)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.decoder.get_mut().close()
    }
}

/// Parse a signed integer option string matching `string_to_number()` in
/// `archive_write_add_filter_zstd.c`.
fn parse_signed_number(value: Option<&str>) -> Option<i64> {
    let s = value?;
    if s.is_empty() {
        return None;
    }
    s.parse::<i64>().ok()
}

/// Parse a byte size option string with optional `K`/`M`/`G` and optional `B`
/// suffix matching `string_to_size()` in `archive_write_add_filter_zstd.c`.
fn parse_size_option(value: Option<&str>) -> Option<usize> {
    let s = value?;
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == 0 {
        return None;
    }
    let number = s[..idx].parse::<u64>().ok()?;
    let mut shift = 0u32;
    if idx < bytes.len() {
        match bytes[idx] {
            b'K' | b'k' => {
                shift = 10;
                idx += 1;
            }
            b'M' | b'm' => {
                shift = 20;
                idx += 1;
            }
            b'G' | b'g' => {
                shift = 30;
                idx += 1;
            }
            _ => {}
        }
    }
    if idx < bytes.len() && matches!(bytes[idx], b'B' | b'b') {
        idx += 1;
    }
    if idx != bytes.len() {
        return None;
    }
    let max_unshifted = (usize::MAX as u64) >> shift;
    if number > max_unshifted {
        return None;
    }
    usize::try_from(number << shift).ok()
}

/// Streaming Zstandard write filter (`archive_write_add_filter_zstd.c`).
///
/// Supported options:
/// - `compression-level`: integer in `-131072..=22` (default `3`)
/// - `checksum`: boolean enabling per-frame xxHash64 checksum trailer (default `true`)
/// - `threads`: non-negative integer worker count (`0..=i32::MAX`, default `0`)
/// - `long`: window log distance (`10..=31` on 64-bit, `10..=30` on 32-bit)
/// - `frame-per-file`: finish the active frame on `flush()` when thresholds are met
/// - `min-frame-in`: minimum input bytes before `frame-per-file` splits
/// - `min-frame-out` / `min-frame-size`: minimum output bytes before `frame-per-file` splits
/// - `max-frame-in` / `max-frame-size`: maximum uncompressed bytes per frame (`>= 1024`)
/// - `max-frame-out`: target maximum compressed bytes per frame (`>= 1024`)
pub struct ZstdWriteFilter {
    compression_level: i32,
    checksum: bool,
    threads: i32,
    long_distance: i32,
    frame_per_file: bool,
    min_frame_in: usize,
    max_frame_in: usize,
    min_frame_out: usize,
    max_frame_out: usize,
    mode: ZstdCompressionMode,
    opened: bool,
    finished: bool,
    wrote_any_frame: bool,
    compressor: FrameCompressor<Cursor<Vec<u8>>, Vec<u8>, MatchGeneratorDriver>,
    frame_input: Vec<u8>,
    compressed_scratch: Vec<u8>,
}

impl Default for ZstdWriteFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl ZstdWriteFilter {
    /// Construct a new `zstd` write filter with libarchive defaults
    /// (`compression_level = 3`, `checksum = true`).
    pub fn new() -> Self {
        Self {
            compression_level: ZSTD_DEFAULT_COMPRESSION_LEVEL,
            checksum: true,
            threads: 0,
            long_distance: 0,
            frame_per_file: false,
            min_frame_in: 0,
            max_frame_in: usize::MAX,
            min_frame_out: 0,
            max_frame_out: usize::MAX,
            mode: ZstdCompressionMode::Fastest,
            opened: false,
            finished: false,
            wrote_any_frame: false,
            compressor: FrameCompressor::new(CompressionLevel::Fastest),
            frame_input: Vec::new(),
            compressed_scratch: Vec::new(),
        }
    }

    /// Return the configured compression level.
    #[inline]
    pub const fn compression_level(&self) -> i32 {
        self.compression_level
    }

    /// Return whether content checksum trailers are enabled.
    #[inline]
    pub const fn checksum(&self) -> bool {
        self.checksum
    }

    /// Return the configured thread count.
    #[inline]
    pub const fn threads(&self) -> i32 {
        self.threads
    }

    /// Return the configured long-distance window log (`0` if unset).
    #[inline]
    pub const fn long_distance(&self) -> i32 {
        self.long_distance
    }

    /// Return whether `frame-per-file` splitting is enabled.
    #[inline]
    pub const fn frame_per_file(&self) -> bool {
        self.frame_per_file
    }

    /// Effective per-frame uncompressed byte limit, bounded for O(1) memory.
    #[inline]
    fn effective_frame_input_limit(&self) -> usize {
        let base = if self.max_frame_in == usize::MAX {
            DEFAULT_STREAM_FRAME_BYTES
        } else {
            self.max_frame_in.min(MAX_BUFFERED_FRAME_BYTES)
        };
        let out_bound = if self.max_frame_out == usize::MAX {
            base
        } else {
            self.max_frame_out.min(MAX_BUFFERED_FRAME_BYTES)
        };
        base.min(out_bound).max(1)
    }

    fn emit_frame(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        compress_frame_with_reusable(
            &mut self.compressor,
            &mut self.frame_input,
            &mut self.compressed_scratch,
            self.mode,
            self.checksum,
        )?;
        next.write_all(&self.compressed_scratch)?;
        self.compressed_scratch.clear();
        self.wrote_any_frame = true;
        Ok(())
    }
}

impl WriteFilter for ZstdWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Zstd
    }

    #[inline]
    fn name(&self) -> &str {
        "zstd"
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "compression-level" => {
                let Some(level) = parse_signed_number(value) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "compression-level invalid",
                    ));
                };
                if level < i64::from(ZSTD_MIN_COMPRESSION_LEVEL)
                    || level > i64::from(ZSTD_MAX_COMPRESSION_LEVEL)
                {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "compression-level out of range",
                    ));
                }
                self.compression_level = level as i32;
                Ok(OptionOutcome::Ok)
            }
            "checksum" => {
                match value {
                    None => self.checksum = false,
                    Some("0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF") => {
                        self.checksum = false;
                    }
                    Some("1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON") => {
                        self.checksum = true;
                    }
                    Some(_) => {
                        return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "checksum invalid"));
                    }
                }
                Ok(OptionOutcome::Ok)
            }
            "threads" => {
                let Some(threads) = parse_signed_number(value) else {
                    return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "threads invalid"));
                };
                if threads < 0 || threads > i64::from(i32::MAX) {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "threads out of range",
                    ));
                }
                self.threads = threads as i32;
                Ok(OptionOutcome::Ok)
            }
            "frame-per-file" => {
                self.frame_per_file = value.is_some();
                Ok(OptionOutcome::Ok)
            }
            "min-frame-in" => {
                let Some(sz) = parse_size_option(value) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "min-frame-in invalid",
                    ));
                };
                self.min_frame_in = sz;
                Ok(OptionOutcome::Ok)
            }
            "min-frame-out" | "min-frame-size" => {
                let Some(sz) = parse_size_option(value) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "min-frame-out invalid",
                    ));
                };
                self.min_frame_out = sz;
                Ok(OptionOutcome::Ok)
            }
            "max-frame-in" | "max-frame-size" => {
                let Some(sz) = parse_size_option(value) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "max-frame-size invalid",
                    ));
                };
                if sz < MIN_CONFIGURED_MAX_FRAME_SIZE {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "max-frame-size invalid",
                    ));
                }
                self.max_frame_in = sz;
                Ok(OptionOutcome::Ok)
            }
            "max-frame-out" => {
                let Some(sz) = parse_size_option(value) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "max-frame-out invalid",
                    ));
                };
                if sz < MIN_CONFIGURED_MAX_FRAME_SIZE {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "max-frame-out invalid",
                    ));
                }
                self.max_frame_out = sz;
                Ok(OptionOutcome::Ok)
            }
            "long" => {
                let Some(long_distance) = parse_signed_number(value) else {
                    return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "long invalid"));
                };
                let max_distance: i64 = if usize::BITS == 32 { 30 } else { 31 };
                if !(10..=max_distance).contains(&long_distance) {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "long out of range",
                    ));
                }
                self.long_distance = long_distance as i32;
                Ok(OptionOutcome::Ok)
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn open(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        self.frame_input.clear();
        self.compressed_scratch.clear();
        self.wrote_any_frame = false;
        self.finished = false;
        self.opened = true;
        Ok(())
    }

    fn write(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened || self.finished {
            return Err(ArchiveError::programmer("zstd write filter is not open"));
        }
        if data.is_empty() {
            return Ok(());
        }

        let limit = self.effective_frame_input_limit();
        let mut remaining = data;
        while !remaining.is_empty() {
            let space = limit.saturating_sub(self.frame_input.len());
            if space == 0 {
                self.emit_frame(next)?;
                continue;
            }
            let take = remaining.len().min(space);
            self.frame_input.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];
            if self.frame_input.len() >= limit {
                self.emit_frame(next)?;
            }
        }
        Ok(())
    }

    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened || self.finished {
            return Ok(());
        }
        if self.frame_per_file && self.frame_input.len() > self.min_frame_in {
            if self.min_frame_out == 0 {
                self.emit_frame(next)?;
            } else {
                // Only split the frame if the compressed output exceeds min_frame_out.
                let mut probe_in = self.frame_input.clone();
                let mut probe_out = Vec::new();
                compress_frame_with_reusable(
                    &mut self.compressor,
                    &mut probe_in,
                    &mut probe_out,
                    self.mode,
                    self.checksum,
                )?;
                if probe_out.len() > self.min_frame_out {
                    self.frame_input.clear();
                    next.write_all(&probe_out)?;
                    self.wrote_any_frame = true;
                }
            }
        }
        next.flush()
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened {
            return Err(ArchiveError::programmer("zstd write filter was not opened"));
        }
        if !self.finished {
            if !self.frame_input.is_empty() || !self.wrote_any_frame {
                self.emit_frame(next)?;
            }
            self.finished = true;
        }
        Ok(())
    }
}

/// Construct a boxed `zstd` read filter bidder.
pub fn read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(ZstdReadBidder)
}

/// Construct a boxed `zstd` write filter.
pub fn write_filter() -> Box<dyn WriteFilter> {
    Box::new(ZstdWriteFilter::new())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use crate::core::codes::FilterCode;
    use crate::core::error::ArchiveStatus;
    use crate::core::options::OptionOutcome;

    use super::*;
    use crate::filters::chain::{FilterChain, WriteFilterChain};
    use crate::filters::none::{IoWriteSink, SliceReadSource};
    use crate::filters::traits::{BlockConfig, FilterLimits};

    fn make_skippable_frame(variant: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        let magic = ZSTD_SKIPPABLE_MAGIC_START | u32::from(variant & 0x0F);
        out.extend_from_slice(&magic.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn pseudo_random_bytes(len: usize, mut state: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state & 0xFF) as u8);
        }
        out
    }

    #[test]
    fn bidder_scores_regular_and_skippable_frames_and_rejects_invalid() {
        let bidder = ZstdReadBidder::new();
        assert_eq!(bidder.code(), FilterCode::Zstd);
        assert_eq!(bidder.name(), "zstd");

        // Regular zstd frame -> 32 bits
        let frame = compress_zstd(b"hello zstd world!", 3, true).unwrap();
        let mut chain = FilterChain::from_slice(&frame).unwrap();
        assert_eq!(bidder.bid(&mut chain).unwrap(), 32);

        // Single skippable frame followed by regular frame -> 28 + 32 = 60 bits
        let mut with_skip = make_skippable_frame(0x5, b"metadata");
        with_skip.extend_from_slice(&frame);
        let mut chain2 = FilterChain::from_slice(&with_skip).unwrap();
        assert_eq!(bidder.bid(&mut chain2).unwrap(), 60);

        // Two skippable frames followed by regular frame -> 28 + 28 + 32 = 88 bits
        let mut two_skips = make_skippable_frame(0x0, b"abc");
        two_skips.extend_from_slice(&make_skippable_frame(0xF, b"defgh"));
        two_skips.extend_from_slice(&frame);
        let mut chain3 = FilterChain::from_slice(&two_skips).unwrap();
        assert_eq!(bidder.bid(&mut chain3).unwrap(), 88);

        // Skippable frame followed by LZ4 magic must NOT bid as zstd
        let mut skip_then_lz4 = make_skippable_frame(0x1, b"skip");
        skip_then_lz4.extend_from_slice(&0x184D_2204u32.to_le_bytes());
        skip_then_lz4.extend_from_slice(&[0x64, 0x70, 0xB9, 0x00, 0x00, 0x00, 0x00]);
        let mut chain4 = FilterChain::from_slice(&skip_then_lz4).unwrap();
        assert_eq!(bidder.bid(&mut chain4).unwrap(), 0);

        // Short input (< 8 bytes) -> 0
        let mut short = FilterChain::from_slice(&ZSTD_MAGIC_BYTES).unwrap();
        assert_eq!(bidder.bid(&mut short).unwrap(), 0);

        // Skippable frame with overflowing u32::MAX payload -> 0 (no panic)
        let mut overflow = Vec::new();
        overflow.extend_from_slice(&ZSTD_SKIPPABLE_MAGIC_START.to_le_bytes());
        overflow.extend_from_slice(&u32::MAX.to_le_bytes());
        overflow.extend_from_slice(&[0u8; 16]);
        let mut chain5 = FilterChain::from_slice(&overflow).unwrap();
        assert_eq!(bidder.bid(&mut chain5).unwrap(), 0);

        // Skippable frame exceeding 64 KiB lookahead -> 0
        let mut too_far = make_skippable_frame(0x2, &vec![0u8; 64 * 1024]);
        too_far.extend_from_slice(&frame);
        let mut chain6 = FilterChain::from_slice(&too_far).unwrap();
        assert_eq!(bidder.bid(&mut chain6).unwrap(), 0);

        // Non-zstd plaintext -> 0
        let mut plain = FilterChain::from_slice(b"not a zstd stream at all").unwrap();
        assert_eq!(bidder.bid(&mut plain).unwrap(), 0);
    }

    #[test]
    fn filter_chain_roundtrip_varied_payloads_and_chunk_sizes() {
        let payloads: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"x".to_vec(),
            b"The quick brown fox jumps over the lazy dog. ".repeat(200),
            vec![0x00u8; 200_000], // uniform RLE across multiple 128 KiB blocks
            vec![0xABu8; 131_072], // exact 128 KiB block boundary
            pseudo_random_bytes(180_000, 0x1234_5678_9ABC_DEF0), // incompressible raw fallback
        ];

        for payload in payloads {
            let mut compressed = Vec::new();
            {
                let mut wchain = WriteFilterChain::new(Box::new(IoWriteSink::new(&mut compressed)))
                    .with_block_config(BlockConfig::unbuffered());
                assert_eq!(
                    wchain.add_filter_by_name("zstd").unwrap(),
                    ArchiveStatus::Ok
                );
                wchain.open().unwrap();
                for chunk in payload.chunks(4099) {
                    wchain.write(chunk).unwrap();
                }
                wchain.close().unwrap();
            }

            let mut builder = FilterChain::builder();
            builder.support_filter_by_code(FilterCode::Zstd).unwrap();
            let src = SliceReadSource::new(&compressed).with_chunk_size(19);
            let mut rchain = builder.open(Box::new(src)).unwrap();
            assert_eq!(rchain.active_filter_codes(), vec![FilterCode::Zstd]);
            assert_eq!(rchain.active_filter_names(), vec!["zstd"]);

            let mut decoded = Vec::new();
            rchain.read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, payload);
            rchain.close().unwrap();
        }
    }

    #[test]
    fn checksum_option_controls_trailer_and_detects_corruption() {
        let payload = b"checksum verification test payload ".repeat(100);

        // Default: checksum enabled (bit 2 set in frame header descriptor byte 4)
        let mut with_cksum = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut with_cksum)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Zstd).unwrap();
            wchain.open().unwrap();
            wchain.write(&payload).unwrap();
            wchain.close().unwrap();
        }
        assert_ne!(with_cksum[4] & 0x04, 0);
        assert_eq!(decompress_zstd(&with_cksum).unwrap(), payload);

        // Corrupt the final checksum byte -> must fail with checksum mismatch
        let mut corrupted = with_cksum.clone();
        *corrupted.last_mut().unwrap() ^= 0xFF;
        let err = decompress_zstd(&corrupted).unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("checksum mismatch"));

        // Disabled via `!checksum` (value = None)
        let mut without_cksum = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut without_cksum)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Zstd).unwrap();
            assert_eq!(
                wchain.set_option(Some("zstd"), "checksum", None).unwrap(),
                OptionOutcome::Ok
            );
            wchain.open().unwrap();
            wchain.write(&payload).unwrap();
            wchain.close().unwrap();
        }
        assert_eq!(without_cksum[4] & 0x04, 0);
        assert_eq!(without_cksum.len() + 4, with_cksum.len());
        assert_eq!(decompress_zstd(&without_cksum).unwrap(), payload);

        // Disabled via `checksum=0`
        let mut without_cksum_zero = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut without_cksum_zero)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Zstd).unwrap();
            assert_eq!(
                wchain
                    .set_option(Some("zstd"), "checksum", Some("0"))
                    .unwrap(),
                OptionOutcome::Ok
            );
            wchain.open().unwrap();
            wchain.write(&payload).unwrap();
            wchain.close().unwrap();
        }
        assert_eq!(without_cksum_zero, without_cksum);
    }

    #[test]
    fn concatenated_and_skippable_frames_decode_seamlessly() {
        let f1 = compress_zstd(b"first frame ", 3, true).unwrap();
        let f2 = compress_zstd(b"", 1, true).unwrap(); // empty middle frame
        let f3 = compress_zstd(b"third frame!", 19, false).unwrap();

        let mut stream = Vec::new();
        stream.extend_from_slice(&make_skippable_frame(0x0, b"lead-meta"));
        stream.extend_from_slice(&f1);
        stream.extend_from_slice(&make_skippable_frame(0x7, b"mid-meta-12345"));
        stream.extend_from_slice(&f2);
        stream.extend_from_slice(&f3);
        stream.extend_from_slice(&make_skippable_frame(0xF, b"trail-meta"));

        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Zstd).unwrap();
        let mut rchain = builder.open_slice(&stream).unwrap();
        let mut out = Vec::new();
        rchain.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"first frame third frame!");
    }

    #[test]
    fn frame_per_file_and_max_frame_options_emit_multiple_frames() {
        // max-frame-in=2K splits a 7 KiB write into multiple valid frames
        let payload = b"0123456789abcdef".repeat(450); // 7200 bytes
        let mut compressed = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut compressed)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Zstd).unwrap();
            assert_eq!(
                wchain
                    .set_option(Some("zstd"), "max-frame-in", Some("2K"))
                    .unwrap(),
                OptionOutcome::Ok
            );
            wchain.open().unwrap();
            wchain.write(&payload).unwrap();
            wchain.close().unwrap();
        }
        // Count occurrences of ZSTD_MAGIC_BYTES at frame boundaries: must be > 1
        let magic_hits = compressed
            .windows(4)
            .filter(|w| *w == ZSTD_MAGIC_BYTES)
            .count();
        assert!(magic_hits >= 4, "expected >= 4 frames, got {magic_hits}");
        assert_eq!(decompress_zstd(&compressed).unwrap(), payload);

        // frame-per-file splits on flush()
        let mut fpf_out = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut fpf_out)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Zstd).unwrap();
            wchain
                .set_option(Some("zstd"), "frame-per-file", Some("1"))
                .unwrap();
            wchain
                .set_option(Some("zstd"), "min-frame-in", Some("4"))
                .unwrap();
            wchain.open().unwrap();
            wchain.write(b"file-one-contents").unwrap();
            wchain.flush().unwrap();
            wchain.write(b"file-two-contents").unwrap();
            wchain.flush().unwrap();
            wchain.close().unwrap();
        }
        let fpf_magic_hits = fpf_out
            .windows(4)
            .filter(|w| *w == ZSTD_MAGIC_BYTES)
            .count();
        assert!(fpf_magic_hits >= 2);
        assert_eq!(
            decompress_zstd(&fpf_out).unwrap(),
            b"file-one-contentsfile-two-contents"
        );
    }

    #[test]
    fn write_filter_option_validation() {
        let mut f = ZstdWriteFilter::new();
        assert_eq!(f.compression_level(), 3);
        assert!(f.checksum());
        assert_eq!(f.threads(), 0);
        assert_eq!(f.long_distance(), 0);
        assert!(!f.frame_per_file());

        // Valid options
        assert_eq!(
            f.set_option("compression-level", Some("-5")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(f.compression_level(), -5);
        assert_eq!(
            f.set_option("compression-level", Some("22")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(f.compression_level(), 22);
        assert_eq!(
            f.set_option("threads", Some("4")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(f.threads(), 4);
        assert_eq!(f.set_option("long", Some("27")).unwrap(), OptionOutcome::Ok);
        assert_eq!(f.long_distance(), 27);
        assert_eq!(
            f.set_option("min-frame-in", Some("4KB")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            f.set_option("min-frame-size", Some("2K")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            f.set_option("max-frame-size", Some("1MB")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            f.set_option("max-frame-out", Some("2M")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            f.set_option("unknown-option", Some("1")).unwrap(),
            OptionOutcome::UnknownOption
        );

        // Invalid options
        assert!(f.set_option("compression-level", None).is_err());
        assert!(f.set_option("compression-level", Some("abc")).is_err());
        assert!(f.set_option("compression-level", Some("23")).is_err());
        assert!(f.set_option("compression-level", Some("-200000")).is_err());
        assert!(f.set_option("checksum", Some("maybe")).is_err());
        assert!(f.set_option("threads", Some("-1")).is_err());
        assert!(f.set_option("long", Some("9")).is_err());
        assert!(f.set_option("long", Some("32")).is_err());
        assert!(f.set_option("min-frame-in", Some("-10")).is_err());
        assert!(f.set_option("max-frame-in", Some("512")).is_err());
        assert!(f.set_option("max-frame-out", Some("1023")).is_err());
        assert!(f.set_option("max-frame-size", Some("12X")).is_err());
    }

    #[test]
    fn malformed_and_truncated_inputs_fail_cleanly_without_panicking() {
        let valid = compress_zstd(b"some test data for truncation checks", 3, true).unwrap();

        // Truncate at every prefix length > 0 and < valid.len()
        for len in 1..valid.len() {
            let res = decompress_zstd(&valid[..len]);
            assert!(
                res.is_err(),
                "expected error for truncated prefix len={len}"
            );
        }

        // Reserved bit (bit 3) set in Frame_Header_Descriptor
        let mut bad_reserved = valid.clone();
        bad_reserved[4] |= 0x08;
        let err = decompress_zstd(&bad_reserved).unwrap_err();
        assert!(err.message().contains("reserved bit"));

        // Trailing garbage after a valid frame
        let mut trailing_garbage = valid.clone();
        trailing_garbage.extend_from_slice(b"JUNK");
        let err = decompress_zstd(&trailing_garbage).unwrap_err();
        assert!(err.message().contains("unknown frame magic"));

        // Truncated skippable frame payload
        let mut bad_skip = Vec::new();
        bad_skip.extend_from_slice(&ZSTD_SKIPPABLE_MAGIC_START.to_le_bytes());
        bad_skip.extend_from_slice(&100u32.to_le_bytes());
        bad_skip.extend_from_slice(&[0u8; 10]);
        assert!(decompress_zstd(&bad_skip).is_err());

        // Window size limit enforcement
        let mut dec = ZstdDecoder::with_max_window_size(valid.as_slice(), 1024);
        let mut buf = [0u8; 64];
        assert!(dec.read_archive(&mut buf).is_err());

        // Output byte limit enforcement
        let big = compress_zstd(&vec![b'A'; 10_000], 3, true).unwrap();
        assert!(decompress_zstd_limited(&big, 5_000).is_err());
        assert_eq!(decompress_zstd_limited(&big, 10_000).unwrap().len(), 10_000);
    }

    #[test]
    fn reusable_codec_uncompressed_and_streaming_encoder_decoder() {
        let data = b"reusable zstd codec for zip and 7zip! ".repeat(500);

        // Streaming encoder + streaming decoder (Fastest mode)
        let mut enc = ZstdEncoder::with_options(
            Vec::new(),
            ZstdEncoderOptions::new()
                .with_level(5)
                .with_checksum(true)
                .with_max_frame_size(4096),
        )
        .unwrap();
        for chunk in data.chunks(333) {
            enc.write_all(chunk).unwrap();
        }
        let wire = enc.finish().unwrap();
        assert!(wire.len() < data.len());

        let mut dec = ZstdDecoder::new(wire.as_slice());
        let mut decoded = Vec::new();
        dec.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, data);

        // Uncompressed Zstd mode
        let raw_wire = compress_zstd_with_options(
            &data,
            ZstdEncoderOptions::new()
                .with_mode(ZstdCompressionMode::Uncompressed)
                .with_checksum(false),
        )
        .unwrap();
        assert_eq!(decompress_zstd(&raw_wire).unwrap(), data);
    }

    #[test]
    fn ratio_guard_catches_highly_compressible_zstd_bomb() {
        // 1 MiB of zeros compresses into a few dozen bytes via Zstd RLE blocks
        let zeros = vec![0u8; 1024 * 1024];
        let bomb = compress_zstd(&zeros, 3, true).unwrap();
        assert!(bomb.len() < 1024);

        let limits = FilterLimits::default()
            .with_min_ratio_check_bytes(64 * 1024)
            .with_max_decompression_ratio(Some(100));
        let mut builder = FilterChain::builder().with_limits(limits);
        builder.support_filter_by_code(FilterCode::Zstd).unwrap();

        let err_msg = match builder.open_slice(&bomb) {
            Err(err) => err.to_string(),
            Ok(mut chain) => {
                let mut out = Vec::new();
                chain.read_to_end(&mut out).unwrap_err().to_string()
            }
        };
        assert!(err_msg.contains("Decompression ratio limit exceeded"));
    }

    #[test]
    fn reference_zstd_cli_vectors_decode_and_bid_cleanly() {
        const REF_ZSTD_EMPTY: &[u8] = &[40, 181, 47, 253, 36, 0, 1, 0, 0, 153, 233, 216, 81];
        const REF_ZSTD_DEFAULT: &[u8] = &[
            40, 181, 47, 253, 4, 88, 197, 1, 0, 244, 2, 108, 105, 98, 97, 114, 99, 104, 105, 118,
            101, 45, 114, 115, 32, 105, 110, 116, 101, 114, 111, 112, 32, 116, 101, 115, 116, 32,
            112, 97, 121, 108, 111, 97, 100, 32, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 33, 32, 1,
            0, 87, 72, 74, 149, 1, 114, 117, 145, 73,
        ];
        const REF_ZSTD_NO_CHECK: &[u8] = &[
            40, 181, 47, 253, 0, 88, 197, 1, 0, 244, 2, 108, 105, 98, 97, 114, 99, 104, 105, 118,
            101, 45, 114, 115, 32, 105, 110, 116, 101, 114, 111, 112, 32, 116, 101, 115, 116, 32,
            112, 97, 121, 108, 111, 97, 100, 32, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 33, 32, 1,
            0, 87, 72, 74, 149, 1,
        ];

        let expected = b"libarchive-rs interop test payload 0123456789! ".repeat(4);

        assert_eq!(decompress_zstd(REF_ZSTD_EMPTY).unwrap(), b"");
        assert_eq!(decompress_zstd(REF_ZSTD_DEFAULT).unwrap(), expected);
        assert_eq!(decompress_zstd(REF_ZSTD_NO_CHECK).unwrap(), expected);

        let mut builder = FilterChain::builder();
        builder.support_filter_all().unwrap();
        let mut chain = builder.open_slice(REF_ZSTD_DEFAULT).unwrap();
        assert_eq!(chain.active_filter_codes(), vec![FilterCode::Zstd]);
        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, expected);
    }
}
