//! Pure-Rust streaming `zstd` (Zstandard, RFC 8878) read/write filters and
//! reusable streaming/one-shot Zstandard codec helpers for archive formats
//! (such as ZIP method 93 and 7zip).
//!
//! Mirrors `libarchive/archive_read_support_filter_zstd.c` and
//! `libarchive/archive_write_add_filter_zstd.c` using pure-Rust `zstdr` with
//! `#![forbid(unsafe_code)]` and zero child-process spawning.

use std::io::{self, Read, Write};

use crate::core::codes::FilterCode;
use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use crate::core::options::OptionOutcome;
use zstdr::xxhash::Xxh64;
use zstdr::{
    CodecError, DecodeStatus, Decoder, DecoderOptions, EncodeStatus, Encoder, EncoderOptions,
    EndDirective, ParameterSwitch, ResetDirective,
};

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

/// Internal streaming read buffer size (128 KiB, matching Zstandard max block size).
const STREAM_BUF_SIZE: usize = 128 * 1024;

/// Minimum remaining output space required for `zstdr` to write a full 128 KiB
/// block directly into `out_buf` (`compress_bound(128 KiB) = 131_584`, plus margin).
const MIN_DIRECT_OUT_SPACE: usize = RAW_BLOCK_MAX_SIZE + (RAW_BLOCK_MAX_SIZE >> 8) + 64;

/// Streaming write output buffer size (256 KiB, comfortably exceeding
/// `ZSTD_CStreamOutSize()` so `zstdr` stays on its direct-output fast path).
const STREAM_WRITE_BUF_SIZE: usize = 256 * 1024;

/// Maximum uncompressed bytes in a single raw Zstandard block (128 KiB).
const RAW_BLOCK_MAX_SIZE: usize = 128 * 1024;

/// Default bounded frame input size for `ZstdEncoderOptions` (1 MiB).
const DEFAULT_STREAM_FRAME_BYTES: usize = 1024 * 1024;

/// Hard upper bound on `ZstdEncoderOptions::max_frame_size`.
const MAX_BUFFERED_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Minimum allowed value for `max-frame-in` / `max-frame-size` / `max-frame-out`.
const MIN_CONFIGURED_MAX_FRAME_SIZE: usize = 1024;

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

fn map_zstdr_decode_error(err: CodecError) -> ArchiveError {
    match err {
        CodecError::ChecksumMismatch => {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Zstd frame checksum mismatch")
        }
        CodecError::UnknownPrefix => ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "Zstd decompression failed: unknown frame magic",
        ),
        CodecError::UnsupportedFrameParameter => ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "Zstd decompression failed: reserved bit set or unsupported frame parameter",
        ),
        CodecError::WindowTooLarge => ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "Zstd decompression failed: window size exceeds maximum limit",
        ),
        other => ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            format!("Zstd decompression failed: {other}"),
        ),
    }
}

fn map_zstdr_encode_error(err: CodecError) -> ArchiveError {
    ArchiveError::fatal(
        ARCHIVE_ERRNO_MISC,
        format!("Zstd compression failed: {err}"),
    )
}

fn make_zstdr_decoder(max_window_size: u64) -> Decoder {
    let clamped = usize::try_from(max_window_size)
        .unwrap_or(usize::MAX)
        .max(1024);
    let opts = DecoderOptions {
        max_window_size: Some(clamped),
        verify_checksum: true,
        ..DecoderOptions::default()
    };
    Decoder::new(opts)
        .unwrap_or_else(|_| Decoder::new(DecoderOptions::default()).expect("default zstdr decoder"))
}

fn make_zstdr_encoder(
    level: i32,
    checksum: bool,
    threads: i32,
    long_distance: i32,
) -> ArchiveResult<Encoder> {
    let mut opts = EncoderOptions {
        level,
        ..EncoderOptions::default()
    };
    opts.frame.write_checksum = checksum;
    if threads >= 1 {
        opts.workers.workers = (threads as usize).min(256);
    }
    if long_distance > 0 {
        opts.long_distance.mode = ParameterSwitch::Enable;
        opts.search.window_log = Some(long_distance as u32);
    }
    Encoder::new(opts).map_err(map_zstdr_encode_error)
}

/// Write a single RFC 8878 Zstandard frame composed exclusively of raw
/// uncompressed blocks (used for [`ZstdCompressionMode::Uncompressed`]).
fn write_uncompressed_zstd_frame<W: Write>(
    writer: &mut W,
    input: &[u8],
    checksum: bool,
) -> ArchiveResult<()> {
    let fhd = if checksum { 0x04u8 } else { 0x00u8 };
    let header = [
        ZSTD_MAGIC_BYTES[0],
        ZSTD_MAGIC_BYTES[1],
        ZSTD_MAGIC_BYTES[2],
        ZSTD_MAGIC_BYTES[3],
        fhd,
        0x38, // 128 KiB window descriptor
    ];
    let map_io = |err: io::Error| {
        ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            format!("Zstd output write error: {err}"),
        )
    };
    writer.write_all(&header).map_err(map_io)?;

    if input.is_empty() {
        writer.write_all(&[0x01, 0x00, 0x00]).map_err(map_io)?;
    } else {
        let mut offset = 0usize;
        while offset < input.len() {
            let end = (offset + RAW_BLOCK_MAX_SIZE).min(input.len());
            let chunk = &input[offset..end];
            let is_last = u32::from(end == input.len());
            let hdr_u24 = is_last | ((chunk.len() as u32) << 3);
            let bh = [
                (hdr_u24 & 0xFF) as u8,
                ((hdr_u24 >> 8) & 0xFF) as u8,
                ((hdr_u24 >> 16) & 0xFF) as u8,
            ];
            writer.write_all(&bh).map_err(map_io)?;
            writer.write_all(chunk).map_err(map_io)?;
            offset = end;
        }
    }

    if checksum {
        let mut hasher = Xxh64::new(0);
        hasher.update(input);
        let csum = (hasher.digest() as u32).to_le_bytes();
        writer.write_all(&csum).map_err(map_io)?;
    }
    Ok(())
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
    decoder: Decoder,
    max_window_size: u64,
    in_buf: Vec<u8>,
    in_pos: usize,
    in_len: usize,
    in_frame: bool,
    eof: bool,
    source_eof: bool,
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
        Self {
            source,
            decoder: make_zstdr_decoder(max_window_size),
            max_window_size,
            in_buf: vec![0u8; STREAM_BUF_SIZE],
            in_pos: 0,
            in_len: 0,
            in_frame: false,
            eof: false,
            source_eof: false,
        }
    }

    /// Adjust the maximum accepted window size in bytes.
    #[inline]
    pub fn set_max_window_size(&mut self, max_window_size: u64) {
        self.max_window_size = max_window_size;
        let clamped = usize::try_from(max_window_size)
            .unwrap_or(usize::MAX)
            .max(1024);
        let _ = self.decoder.set_max_window_size(clamped);
    }

    /// Return the current maximum accepted window size in bytes.
    #[inline]
    pub fn max_window_size(&self) -> u64 {
        self.max_window_size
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

    fn refill_input(&mut self) -> ArchiveResult<usize> {
        if self.in_pos > 0 && self.in_pos < self.in_len {
            self.in_buf.copy_within(self.in_pos..self.in_len, 0);
            self.in_len -= self.in_pos;
            self.in_pos = 0;
        } else if self.in_pos >= self.in_len {
            self.in_pos = 0;
            self.in_len = 0;
        }
        if self.in_len == self.in_buf.len() {
            return Ok(0);
        }
        loop {
            match self.source.read(&mut self.in_buf[self.in_len..]) {
                Ok(0) => {
                    self.source_eof = true;
                    return Ok(0);
                }
                Ok(n) => {
                    self.in_len += n;
                    return Ok(n);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        format!("Zstd input read error: {err}"),
                    ));
                }
            }
        }
    }

    /// Read decompressed bytes into `dst`, returning `Ok(0)` at clean EOF.
    pub fn read_archive(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if dst.is_empty() || self.eof {
            return Ok(0);
        }

        loop {
            if self.in_pos == self.in_len && !self.source_eof {
                self.refill_input()?;
            }

            let avail = &self.in_buf[self.in_pos..self.in_len];
            if avail.is_empty() {
                if !self.in_frame {
                    self.eof = true;
                    return Ok(0);
                }
                let step = self
                    .decoder
                    .decode_step(&[], dst)
                    .map_err(map_zstdr_decode_error)?;
                if step.status == DecodeStatus::FrameFinished {
                    self.in_frame = false;
                }
                if step.produced > 0 {
                    return Ok(step.produced);
                }
                if !self.in_frame {
                    self.eof = true;
                    return Ok(0);
                }
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Truncated zstd input",
                ));
            }

            let step = self
                .decoder
                .decode_step(avail, dst)
                .map_err(map_zstdr_decode_error)?;
            self.in_pos += step.consumed;

            match step.status {
                DecodeStatus::FrameFinished => {
                    self.in_frame = false;
                }
                DecodeStatus::InProgress { .. } => {
                    if step.consumed > 0 || step.produced > 0 {
                        self.in_frame = true;
                    }
                }
            }

            if step.produced > 0 {
                return Ok(step.produced);
            }

            if step.consumed == 0 && step.status != DecodeStatus::FrameFinished {
                if self.source_eof {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Truncated zstd input",
                    ));
                }
                let added = self.refill_input()?;
                if added == 0 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Truncated zstd input",
                    ));
                }
            }
        }
    }
}

impl<R: Read> Read for ZstdDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_archive(buf).map_err(io::Error::from)
    }
}

/// Reusable streaming Zstandard frame encoder over any [`std::io::Write`].
///
/// Emits complete RFC 8878 Zstandard frames in bounded O(1) memory even on
/// multi-gigabyte streams. Suitable for ZIP method 93, 7zip, and standalone
/// compression.
pub struct ZstdEncoder<W: Write> {
    writer: Option<W>,
    options: ZstdEncoderOptions,
    encoder: Option<Encoder>,
    out_buf: Vec<u8>,
    cur_frame_in: usize,
    raw_buf: Vec<u8>,
    wrote_any_frame: bool,
    finished: bool,
}

impl<W: Write> ZstdEncoder<W> {
    /// Create a streaming Zstandard encoder with default options (`level = 3`, `checksum = true`).
    pub fn new(writer: W) -> Self {
        let options = ZstdEncoderOptions::default();
        let encoder = make_zstdr_encoder(options.level, options.checksum, 0, 0)
            .expect("default zstdr encoder");
        Self {
            writer: Some(writer),
            options,
            encoder: Some(encoder),
            out_buf: vec![0u8; STREAM_WRITE_BUF_SIZE],
            cur_frame_in: 0,
            raw_buf: Vec::new(),
            wrote_any_frame: false,
            finished: false,
        }
    }

    /// Create a streaming Zstandard encoder with custom [`ZstdEncoderOptions`].
    pub fn with_options(writer: W, options: ZstdEncoderOptions) -> ArchiveResult<Self> {
        options.validate()?;
        let encoder = if options.mode == ZstdCompressionMode::Fastest {
            Some(make_zstdr_encoder(options.level, options.checksum, 0, 0)?)
        } else {
            None
        };
        Ok(Self {
            writer: Some(writer),
            options,
            encoder,
            out_buf: if options.mode == ZstdCompressionMode::Fastest {
                vec![0u8; STREAM_WRITE_BUF_SIZE]
            } else {
                Vec::new()
            },
            cur_frame_in: 0,
            raw_buf: Vec::new(),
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

    fn finish_active_frame(&mut self) -> ArchiveResult<()> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| ArchiveError::programmer("ZstdEncoder already finished"))?;

        if let Some(encoder) = self.encoder.as_mut() {
            loop {
                let step = encoder
                    .encode_step(&[], &mut self.out_buf, EndDirective::End)
                    .map_err(map_zstdr_encode_error)?;
                if step.produced > 0 {
                    writer
                        .write_all(&self.out_buf[..step.produced])
                        .map_err(|err| {
                            ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                format!("Zstd output write error: {err}"),
                            )
                        })?;
                }
                if step.status == EncodeStatus::FrameFinished {
                    break;
                }
            }
            encoder
                .reset(ResetDirective::Session)
                .map_err(map_zstdr_encode_error)?;
            self.cur_frame_in = 0;
            self.wrote_any_frame = true;
        } else {
            write_uncompressed_zstd_frame(writer, &self.raw_buf, self.options.checksum)?;
            self.raw_buf.clear();
            self.cur_frame_in = 0;
            self.wrote_any_frame = true;
        }
        Ok(())
    }

    fn feed_bytes(&mut self, mut data: &[u8]) -> ArchiveResult<()> {
        let limit = self.options.effective_frame_bytes();
        while !data.is_empty() {
            let space = limit.saturating_sub(self.cur_frame_in);
            if space == 0 {
                self.finish_active_frame()?;
                continue;
            }
            let take = data.len().min(space);
            let chunk = &data[..take];
            if let Some(encoder) = self.encoder.as_mut() {
                let writer = self
                    .writer
                    .as_mut()
                    .ok_or_else(|| ArchiveError::programmer("ZstdEncoder already finished"))?;
                let mut pos = 0usize;
                while pos < chunk.len() {
                    let step = encoder
                        .encode_step(&chunk[pos..], &mut self.out_buf, EndDirective::Continue)
                        .map_err(map_zstdr_encode_error)?;
                    pos += step.consumed;
                    if step.produced > 0 {
                        writer
                            .write_all(&self.out_buf[..step.produced])
                            .map_err(|err| {
                                ArchiveError::fatal(
                                    ARCHIVE_ERRNO_MISC,
                                    format!("Zstd output write error: {err}"),
                                )
                            })?;
                    }
                }
            } else {
                self.raw_buf.extend_from_slice(chunk);
            }
            self.cur_frame_in += take;
            data = &data[take..];
            if self.cur_frame_in >= limit {
                self.finish_active_frame()?;
            }
        }
        Ok(())
    }

    /// Compress and flush any buffered data as a complete Zstandard frame.
    pub fn flush_frame(&mut self) -> ArchiveResult<()> {
        if self.finished {
            return Ok(());
        }
        if self.cur_frame_in > 0 {
            self.finish_active_frame()?;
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
            if self.cur_frame_in > 0 || !self.wrote_any_frame {
                self.finish_active_frame()?;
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
        self.feed_bytes(buf).map_err(io::Error::from)?;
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
    upstream: Box<FilterNode<'a>>,
    decoder: Decoder,
    in_frame: bool,
    eof: bool,
}

impl<'a> ZstdReadFilter<'a> {
    /// Wrap an upstream [`FilterNode`] in a streaming Zstandard decompressor.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self::with_max_window_size(upstream, ZSTD_DEFAULT_MAX_WINDOW_SIZE)
    }

    /// Wrap an upstream [`FilterNode`] with an explicit maximum window size bound.
    pub fn with_max_window_size(upstream: Box<FilterNode<'a>>, max_window_size: u64) -> Self {
        Self {
            upstream,
            decoder: make_zstdr_decoder(max_window_size),
            in_frame: false,
            eof: false,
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

    #[inline]
    fn preferred_chunk_size(&self) -> Option<usize> {
        Some(STREAM_BUF_SIZE)
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if dst.is_empty() || self.eof {
            return Ok(0);
        }

        let mut written = 0usize;
        let mut min_peek = 1usize;

        while written < dst.len() && !self.eof {
            let avail = self.upstream.peek(min_peek)?;
            let avail_len = avail.len();
            let hit_upstream_eof = avail_len < min_peek;

            if avail.is_empty() {
                if !self.in_frame {
                    self.eof = true;
                    break;
                }
                let step = self
                    .decoder
                    .decode_step(&[], &mut dst[written..])
                    .map_err(map_zstdr_decode_error)?;
                written += step.produced;
                if step.status == DecodeStatus::FrameFinished {
                    self.in_frame = false;
                    self.eof = true;
                    break;
                }
                if step.produced == 0 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Truncated zstd input",
                    ));
                }
                continue;
            }

            let step = self
                .decoder
                .decode_step(avail, &mut dst[written..])
                .map_err(map_zstdr_decode_error)?;

            if step.consumed > 0 {
                self.upstream.consume(step.consumed as u64)?;
                min_peek = 1;
            }
            written += step.produced;

            match step.status {
                DecodeStatus::FrameFinished => {
                    self.in_frame = false;
                }
                DecodeStatus::InProgress { .. } => {
                    if step.consumed > 0 || step.produced > 0 {
                        self.in_frame = true;
                    } else if written > 0 {
                        break;
                    } else if hit_upstream_eof {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Truncated zstd input",
                        ));
                    } else {
                        min_peek = avail_len.saturating_add(1);
                    }
                }
            }
        }

        Ok(written)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.upstream.close()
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteState {
    Running,
    Finishing,
    Resetting,
}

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
    opened: bool,
    finished: bool,
    wrote_any_frame: bool,
    state: WriteState,
    cur_frame_in: usize,
    cur_frame_out: usize,
    encoder: Option<Encoder>,
    out_buf: Vec<u8>,
    out_pos: usize,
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
            opened: false,
            finished: false,
            wrote_any_frame: false,
            state: WriteState::Running,
            cur_frame_in: 0,
            cur_frame_out: 0,
            encoder: None,
            out_buf: Vec::new(),
            out_pos: 0,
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

    fn drive_compressor(
        &mut self,
        next: &mut dyn WriteSink,
        flush: bool,
        src: &[u8],
    ) -> ArchiveResult<()> {
        let mut in_pos = 0usize;
        let encoder = self
            .encoder
            .as_mut()
            .ok_or_else(|| ArchiveError::programmer("zstd write filter is not open"))?;

        loop {
            match self.state {
                WriteState::Running => {
                    if in_pos == src.len() {
                        if flush && self.out_pos > 0 {
                            next.write_all(&self.out_buf[..self.out_pos])?;
                            self.out_pos = 0;
                        }
                        return Ok(());
                    }
                    if self.out_pos > 0 && self.out_buf.len() - self.out_pos < MIN_DIRECT_OUT_SPACE
                    {
                        next.write_all(&self.out_buf[..self.out_pos])?;
                        self.out_pos = 0;
                    }
                    let slice = if self.max_frame_in < usize::MAX {
                        let rem = self.max_frame_in.saturating_sub(self.cur_frame_in);
                        let end = in_pos + (src.len() - in_pos).min(rem);
                        &src[in_pos..end]
                    } else {
                        &src[in_pos..]
                    };
                    let step = encoder
                        .encode_step(
                            slice,
                            &mut self.out_buf[self.out_pos..],
                            EndDirective::Continue,
                        )
                        .map_err(map_zstdr_encode_error)?;
                    in_pos += step.consumed;
                    self.out_pos += step.produced;
                    self.cur_frame_in = self.cur_frame_in.saturating_add(step.consumed);
                    self.cur_frame_out = self.cur_frame_out.saturating_add(step.produced);
                    if self.cur_frame_in >= self.max_frame_in
                        || self.cur_frame_out >= self.max_frame_out
                    {
                        self.state = WriteState::Finishing;
                    }
                }
                WriteState::Finishing => {
                    let step = encoder
                        .encode_step(&[], &mut self.out_buf[self.out_pos..], EndDirective::End)
                        .map_err(map_zstdr_encode_error)?;
                    self.out_pos += step.produced;
                    self.cur_frame_out = self.cur_frame_out.saturating_add(step.produced);
                    if step.status == EncodeStatus::FrameFinished {
                        self.wrote_any_frame = true;
                        self.state = WriteState::Resetting;
                    }
                }
                WriteState::Resetting => {
                    encoder
                        .reset(ResetDirective::Session)
                        .map_err(map_zstdr_encode_error)?;
                    self.cur_frame_in = 0;
                    self.cur_frame_out = 0;
                    self.state = WriteState::Running;
                }
            }

            if self.out_pos == self.out_buf.len() || (flush && self.out_pos > 0) {
                next.write_all(&self.out_buf[..self.out_pos])?;
                self.out_pos = 0;
            }
        }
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
        self.encoder = Some(make_zstdr_encoder(
            self.compression_level,
            self.checksum,
            self.threads,
            self.long_distance,
        )?);
        if self.out_buf.len() != STREAM_WRITE_BUF_SIZE {
            self.out_buf.resize(STREAM_WRITE_BUF_SIZE, 0);
        }
        self.out_pos = 0;
        self.cur_frame_in = 0;
        self.cur_frame_out = 0;
        self.state = WriteState::Running;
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
        self.drive_compressor(next, false, data)
    }

    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened || self.finished {
            return Ok(());
        }
        if self.frame_per_file
            && self.state == WriteState::Running
            && self.cur_frame_in > self.min_frame_in
            && (self.min_frame_out == 0 || self.cur_frame_out > self.min_frame_out)
        {
            self.state = WriteState::Finishing;
        }
        self.drive_compressor(next, true, &[])?;
        next.flush()
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened {
            return Err(ArchiveError::programmer("zstd write filter was not opened"));
        }
        if !self.finished {
            if self.state == WriteState::Running && (self.cur_frame_in > 0 || !self.wrote_any_frame)
            {
                self.state = WriteState::Finishing;
            }
            self.drive_compressor(next, true, &[])?;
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
