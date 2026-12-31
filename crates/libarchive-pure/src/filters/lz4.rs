//! Pure-Rust streaming `lz4` standard-frame and legacy-frame read/write filters
//! built on `lz4_flex` block compression and `libarchive-crypto` `xxHash32`.
//!
//! Mirrors `libarchive/archive_read_support_filter_lz4.c` and
//! `libarchive/archive_write_add_filter_lz4.c` with `#![forbid(unsafe_code)]`
//! and zero child-process spawning.

use std::io::{self, Read, Write};

use crate::core::codes::FilterCode;
use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use crate::core::options::OptionOutcome;
use crate::crypto::xxhash::{xxhash32, XxHash32};
use lz4_flex::block::{
    compress_into_with_dict, compress_into_with_table, decompress_into, decompress_into_with_dict,
    get_maximum_output_size, CompressTable,
};

use crate::filters::chain::FilterNode;
use crate::filters::traits::{ReadFilter, ReadFilterBidder, ReadStream, WriteFilter, WriteSink};

/// Standard LZ4 frame magic number (`0x184D2204`, little-endian).
pub const LZ4_MAGIC: u32 = 0x184D_2204;

/// Standard LZ4 frame magic bytes (`[0x04, 0x22, 0x4D, 0x18]`).
pub const LZ4_MAGIC_BYTES: [u8; 4] = LZ4_MAGIC.to_le_bytes();

/// Legacy LZ4 frame magic number (`0x184C2102`, little-endian).
pub const LZ4_LEGACY_MAGIC: u32 = 0x184C_2102;

/// Legacy LZ4 frame magic bytes (`[0x02, 0x21, 0x4C, 0x18]`).
pub const LZ4_LEGACY_MAGIC_BYTES: [u8; 4] = LZ4_LEGACY_MAGIC.to_le_bytes();

/// Base magic number for LZ4 skippable frames (`0x184D2A50..=0x184D2A5F`).
pub const LZ4_SKIPPABLE_MAGIC_START: u32 = 0x184D_2A50;

/// Bitmask for matching LZ4 skippable frame magic numbers.
pub const LZ4_SKIPPABLE_MAGIC_MASK: u32 = 0xFFFF_FFF0;

/// Maximum uncompressed block size for legacy LZ4 streams (8 MiB).
pub const LZ4_LEGACY_BLOCK_SIZE: usize = 8 * 1024 * 1024;

/// Exact `LZ4_COMPRESSBOUND(LZ4_LEGACY_BLOCK_SIZE)` matching `lz4.h`.
const LEGACY_MAX_COMPRESSED_SIZE: usize =
    LZ4_LEGACY_BLOCK_SIZE + (LZ4_LEGACY_BLOCK_SIZE / 255) + 16;

/// 64 KiB prefix window retained between linked (dependent) LZ4 blocks.
const LZ4_DICT_SIZE: usize = 64 * 1024;

/// Minimum LZ4 archive size inspected by the bidder (`min_lz4_archive_size`).
const MIN_LZ4_ARCHIVE_SIZE: usize = 11;

/// Minimum LZ4 frame size after skipping skippable frames (`min_lz4_frame_size`).
const MIN_LZ4_FRAME_SIZE: usize = 8;

/// Maximum lookahead scanned when skipping leading skippable frames during bidding.
const BID_MAX_LOOKAHEAD: usize = 64 * 1024;

/// Stack buffer size used when skipping skippable frame payloads from a generic `Read`.
const SKIP_SCRATCH_SIZE: usize = 16 * 1024;

#[inline]
fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[inline]
fn le64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

#[inline]
const fn is_skippable_magic(magic: u32) -> bool {
    (magic & LZ4_SKIPPABLE_MAGIC_MASK) == LZ4_SKIPPABLE_MAGIC_START
}

/// Update the 64 KiB sliding prefix dictionary used by linked/dependent LZ4 blocks.
fn update_prefix_dict(prefix: &mut Vec<u8>, block: &[u8]) {
    if block.is_empty() {
        return;
    }
    if block.len() >= LZ4_DICT_SIZE {
        prefix.clear();
        prefix.extend_from_slice(&block[block.len() - LZ4_DICT_SIZE..]);
    } else {
        let total = prefix.len().saturating_add(block.len());
        let overflow = total.saturating_sub(LZ4_DICT_SIZE);
        if overflow > 0 {
            prefix.drain(..overflow);
        }
        prefix.extend_from_slice(block);
    }
}

/// Standard LZ4 frame block maximum size identifiers (`BD` byte bits 6..4).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Lz4BlockSize {
    /// 64 KiB (`block-size=4`).
    Max64KB = 4,
    /// 256 KiB (`block-size=5`).
    Max256KB = 5,
    /// 1 MiB (`block-size=6`).
    Max1MB = 6,
    /// 4 MiB (`block-size=7`, libarchive default).
    #[default]
    Max4MB = 7,
}

impl Lz4BlockSize {
    /// Convert a BD block-size code (`4..=7`) into an [`Lz4BlockSize`].
    #[inline]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            4 => Some(Self::Max64KB),
            5 => Some(Self::Max256KB),
            6 => Some(Self::Max1MB),
            7 => Some(Self::Max4MB),
            _ => None,
        }
    }

    /// Return the numeric BD block-size identifier (`4..=7`).
    #[inline]
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Return the maximum uncompressed block size in bytes.
    #[inline]
    pub const fn bytes(self) -> usize {
        match self {
            Self::Max64KB => 64 * 1024,
            Self::Max256KB => 256 * 1024,
            Self::Max1MB => 1024 * 1024,
            Self::Max4MB => 4 * 1024 * 1024,
        }
    }
}

/// Configuration options for standard LZ4 frame encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lz4FrameOptions {
    /// Compression level (`1..=9`, default `1`).
    pub compression_level: u8,
    /// Block independence (`true` = independent blocks, `false` = linked/dependent blocks).
    pub block_independence: bool,
    /// Emit a 32-bit `xxHash32` checksum after each data block (default `false`).
    pub block_checksum: bool,
    /// Emit a 32-bit `xxHash32` content checksum after the EndMark (default `true`).
    pub stream_checksum: bool,
    /// Maximum uncompressed block size (`4..=7`, default 4 MiB).
    pub block_size: Lz4BlockSize,
}

impl Default for Lz4FrameOptions {
    fn default() -> Self {
        Self {
            compression_level: 1,
            block_independence: true,
            block_checksum: false,
            stream_checksum: true,
            block_size: Lz4BlockSize::Max4MB,
        }
    }
}

impl Lz4FrameOptions {
    /// Create default LZ4 frame options matching `archive_write_add_filter_lz4.c`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            compression_level: 1,
            block_independence: true,
            block_checksum: false,
            stream_checksum: true,
            block_size: Lz4BlockSize::Max4MB,
        }
    }

    /// Set the compression level (`1..=9`).
    #[inline]
    pub const fn with_compression_level(mut self, level: u8) -> Self {
        self.compression_level = level;
        self
    }

    /// Configure independent (`true`) vs linked/dependent (`false`) blocks.
    #[inline]
    pub const fn with_block_independence(mut self, independent: bool) -> Self {
        self.block_independence = independent;
        self
    }

    /// Enable or disable per-block `xxHash32` checksums.
    #[inline]
    pub const fn with_block_checksum(mut self, enabled: bool) -> Self {
        self.block_checksum = enabled;
        self
    }

    /// Enable or disable stream content `xxHash32` checksum.
    #[inline]
    pub const fn with_stream_checksum(mut self, enabled: bool) -> Self {
        self.stream_checksum = enabled;
        self
    }

    /// Configure the maximum uncompressed block size.
    #[inline]
    pub const fn with_block_size(mut self, block_size: Lz4BlockSize) -> Self {
        self.block_size = block_size;
        self
    }

    /// Build the 7-byte LZ4 frame descriptor header (`magic + FLG + BD + HC`).
    fn encode_header(&self) -> [u8; 7] {
        let mut hdr = [0u8; 7];
        hdr[..4].copy_from_slice(&LZ4_MAGIC_BYTES);
        // Version = 01 (bits 7..6), B.Indep (bit 5), B.Checksum (bit 4),
        // C.Size = 0 (bit 3), C.Checksum (bit 2), Reserved = 0 (bit 1), DictID = 0 (bit 0).
        hdr[4] = (1u8 << 6)
            | ((self.block_independence as u8) << 5)
            | ((self.block_checksum as u8) << 4)
            | ((self.stream_checksum as u8) << 2);
        hdr[5] = self.block_size.id() << 4;
        hdr[6] = ((xxhash32(&hdr[4..6], 0) >> 8) & 0xFF) as u8;
        hdr
    }
}

/// Read filter bidder for LZ4 standard and legacy streams
/// (`archive_read_support_filter_lz4.c`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Lz4ReadBidder;

impl Lz4ReadBidder {
    /// Create a new `lz4` read filter bidder.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl ReadFilterBidder for Lz4ReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lz4
    }

    #[inline]
    fn name(&self) -> &str {
        "lz4"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        // Minimal LZ4 archive is 11 bytes.
        let Some(first) = upstream.peek_exact(MIN_LZ4_ARCHIVE_SIZE)? else {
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

            let Some(min_req) = offset.checked_add(MIN_LZ4_FRAME_SIZE) else {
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

        if magic == LZ4_MAGIC {
            let Some(need_hdr) = offset.checked_add(6) else {
                return Ok(0);
            };
            let Some(buf) = upstream.peek_exact(need_hdr)? else {
                return Ok(0);
            };
            bits_checked = bits_checked.saturating_add(32);

            let flag = buf[offset + 4];
            // Version number must be "01".
            if ((flag & 0xC0) >> 6) != 1 {
                return Ok(0);
            }
            // Reserved bit must be 0.
            if (flag & 0x02) != 0 {
                return Ok(0);
            }
            bits_checked = bits_checked.saturating_add(8);

            let bd = buf[offset + 5];
            // Block maximum size id must be >= 4 (4..=7).
            if ((bd & 0x70) >> 4) < 4 {
                return Ok(0);
            }
            // Reserved bits in BD must be 0.
            if (bd & !0x70) != 0 {
                return Ok(0);
            }
            bits_checked = bits_checked.saturating_add(8);

            return Ok(bits_checked);
        }

        if magic == LZ4_LEGACY_MAGIC {
            return Ok(bits_checked.saturating_add(32));
        }

        Ok(0)
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(Lz4ReadFilter::new(upstream)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodeStage {
    SelectStream,
    DefaultBlock,
    LegacyStart,
    LegacyBlock,
}

#[derive(Debug, Default, Clone, Copy)]
struct FrameFlags {
    block_independence: bool,
    block_checksum: bool,
    stream_checksum: bool,
    expected_content_size: Option<u64>,
    block_maximum_size: usize,
}

/// Read exact bytes from `source`, handling `Interrupted` and returning
/// `Ok(got)` where `got < buf.len()` only on EOF.
fn read_some_exact<R: Read>(source: &mut R, buf: &mut [u8]) -> ArchiveResult<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match source.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!("lz4 input read error: {err}"),
                ));
            }
        }
    }
    Ok(filled)
}

/// Byte source abstraction allowing [`Lz4Decoder`] to borrow compressed blocks
/// zero-copy from a [`FilterNode`] while still supporting arbitrary [`Read`]ers.
trait Lz4BlockSource {
    fn read_some(&mut self, buf: &mut [u8]) -> ArchiveResult<usize>;
    fn read_exact_or_eof(&mut self, buf: &mut [u8]) -> ArchiveResult<()> {
        let got = self.read_some(buf)?;
        if got < buf.len() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "truncated lz4 input",
            ));
        }
        Ok(())
    }
    /// Optional zero-copy peek of `len` bytes. Returns `Ok(None)` when the
    /// source does not support zero-copy block peeking (falling back to `in_buf`).
    fn peek_block(&mut self, _len: usize) -> ArchiveResult<Option<&[u8]>> {
        Ok(None)
    }
    /// Consume `len` bytes previously borrowed via [`Self::peek_block`].
    fn consume_block(&mut self, _len: usize) -> ArchiveResult<()> {
        Ok(())
    }
    /// Skip `remaining` bytes without copying into a caller buffer.
    fn skip_exact(&mut self, mut remaining: u64) -> ArchiveResult<()> {
        let mut scratch = [0u8; SKIP_SCRATCH_SIZE];
        while remaining > 0 {
            let want = (remaining as usize).min(scratch.len());
            let got = self.read_some(&mut scratch[..want])?;
            if got < want {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed lz4 data",
                ));
            }
            remaining -= got as u64;
        }
        Ok(())
    }
}

struct ReadAdapter<R>(R);

impl<R: Read> Lz4BlockSource for ReadAdapter<R> {
    #[inline]
    fn read_some(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        read_some_exact(&mut self.0, buf)
    }
}

impl Lz4BlockSource for Box<FilterNode<'_>> {
    #[inline]
    fn read_some(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = self.read_into(&mut buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        Ok(filled)
    }

    #[inline]
    fn peek_block(&mut self, len: usize) -> ArchiveResult<Option<&[u8]>> {
        if len > self.max_peek_bytes() {
            return Ok(None);
        }
        match self.peek_exact(len)? {
            Some(slice) => Ok(Some(&slice[..len])),
            None => Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "truncated lz4 input",
            )),
        }
    }

    #[inline]
    fn consume_block(&mut self, len: usize) -> ArchiveResult<()> {
        self.consume(len as u64)?;
        Ok(())
    }

    #[inline]
    fn skip_exact(&mut self, remaining: u64) -> ArchiveResult<()> {
        let skipped = self.skip(remaining)?;
        if skipped < remaining {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed lz4 data",
            ));
        }
        Ok(())
    }
}

/// Core LZ4 frame decoder state shared between [`Lz4Decoder`] (over `Read`)
/// and zero-copy [`Lz4ReadFilter`] (over [`FilterNode`]).
struct Lz4DecoderCore<S> {
    source: S,
    stage: DecodeStage,
    flags: FrameFlags,
    eof: bool,
    pending_magic: Option<u32>,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
    out_pos: usize,
    out_len: usize,
    prefix_dict: Vec<u8>,
    xxh32: Option<XxHash32>,
    frame_decoded_bytes: u64,
}

impl<S: Lz4BlockSource> Lz4DecoderCore<S> {
    fn new(source: S) -> Self {
        Self {
            source,
            stage: DecodeStage::SelectStream,
            flags: FrameFlags::default(),
            eof: false,
            pending_magic: None,
            in_buf: Vec::new(),
            out_buf: Vec::new(),
            out_pos: 0,
            out_len: 0,
            prefix_dict: Vec::new(),
            xxh32: None,
            frame_decoded_bytes: 0,
        }
    }

    fn read_default_descriptor(&mut self) -> ArchiveResult<()> {
        let mut head = [0u8; 2];
        self.source.read_exact_or_eof(&mut head)?;

        let flag = head[0];
        if (flag & 0xC0) != (1 << 6) || (flag & 0x02) != 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "malformed lz4 data",
            ));
        }

        let block_independence = (flag & 0x20) != 0;
        let block_checksum = (flag & 0x10) != 0;
        let has_stream_size = (flag & 0x08) != 0;
        let stream_checksum = (flag & 0x04) != 0;
        let has_dict_id = (flag & 0x01) != 0;

        let bd = head[1];
        if (bd & 0x8F) != 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "malformed lz4 data",
            ));
        }
        let Some(block_size_enum) = Lz4BlockSize::from_id((bd >> 4) & 0x07) else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "malformed lz4 data",
            ));
        };
        let block_maximum_size = block_size_enum.bytes();

        let mut desc = [0u8; 15];
        desc[0] = flag;
        desc[1] = bd;
        let mut desc_len = 2usize;

        let expected_content_size = if has_stream_size {
            self.source
                .read_exact_or_eof(&mut desc[desc_len..desc_len + 8])?;
            let size = le64(&desc[desc_len..desc_len + 8]);
            desc_len += 8;
            Some(size)
        } else {
            None
        };

        if has_dict_id {
            self.source
                .read_exact_or_eof(&mut desc[desc_len..desc_len + 4])?;
            desc_len += 4;
        }

        let mut hc_buf = [0u8; 1];
        self.source.read_exact_or_eof(&mut hc_buf)?;
        let expected_hc = ((xxhash32(&desc[..desc_len], 0) >> 8) & 0xFF) as u8;
        if hc_buf[0] != expected_hc {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "malformed lz4 data",
            ));
        }

        self.flags = FrameFlags {
            block_independence,
            block_checksum,
            stream_checksum,
            expected_content_size,
            block_maximum_size,
        };
        self.prefix_dict.clear();
        self.xxh32 = if stream_checksum {
            Some(XxHash32::new(0))
        } else {
            None
        };
        self.frame_decoded_bytes = 0;
        self.stage = DecodeStage::DefaultBlock;
        Ok(())
    }

    fn decode_block_payload(
        &mut self,
        payload: &[u8],
        is_uncompressed: bool,
        expected_block_cksum: Option<u32>,
    ) -> ArchiveResult<bool> {
        let block_size = payload.len();
        if let Some(expected) = expected_block_cksum {
            let actual = xxhash32(payload, 0);
            if expected != actual {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "malformed lz4 data",
                ));
            }
        }

        if is_uncompressed {
            if self.out_buf.len() < block_size {
                self.out_buf.resize(block_size, 0);
            }
            self.out_buf[..block_size].copy_from_slice(payload);
            self.out_pos = 0;
            self.out_len = block_size;
            if !self.flags.block_independence {
                update_prefix_dict(&mut self.prefix_dict, &self.out_buf[..block_size]);
            }
        } else {
            let max_out = self.flags.block_maximum_size;
            if self.out_buf.len() < max_out {
                self.out_buf.resize(max_out, 0);
            }
            let decoded_len = if self.flags.block_independence {
                decompress_into(payload, &mut self.out_buf[..max_out])
            } else {
                decompress_into_with_dict(payload, &mut self.out_buf[..max_out], &self.prefix_dict)
            }
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "lz4 decompression failed"))?;

            if !self.flags.block_independence {
                update_prefix_dict(&mut self.prefix_dict, &self.out_buf[..decoded_len]);
            }
            self.out_pos = 0;
            self.out_len = decoded_len;
        }

        if let Some(ref mut hasher) = self.xxh32 {
            hasher.update(&self.out_buf[..self.out_len]);
        }
        self.frame_decoded_bytes = self.frame_decoded_bytes.saturating_add(self.out_len as u64);

        Ok(self.out_len > 0)
    }

    fn decode_default_block(&mut self) -> ArchiveResult<bool> {
        let mut hdr_buf = [0u8; 4];
        self.source.read_exact_or_eof(&mut hdr_buf)?;
        let raw_size = le32(&hdr_buf);

        if raw_size == 0 {
            if self.flags.stream_checksum {
                let mut sum_buf = [0u8; 4];
                self.source.read_exact_or_eof(&mut sum_buf)?;
                let expected = le32(&sum_buf);
                let actual = self.xxh32.take().map_or(0, XxHash32::finalize);
                if expected != actual {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "lz4 stream checksum error",
                    ));
                }
            }
            if let Some(expected_size) = self.flags.expected_content_size {
                if self.frame_decoded_bytes != expected_size {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "malformed lz4 data",
                    ));
                }
            }
            self.stage = DecodeStage::SelectStream;
            return Ok(false);
        }

        let is_uncompressed = (raw_size & 0x8000_0000) != 0;
        let block_size = (raw_size & 0x7FFF_FFFF) as usize;
        if block_size > self.flags.block_maximum_size {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "malformed lz4 data",
            ));
        }

        let total_peek = block_size + if self.flags.block_checksum { 4 } else { 0 };
        if let Some(peeked) = self.source.peek_block(total_peek)? {
            let payload = &peeked[..block_size];
            let expected_cksum = if self.flags.block_checksum {
                Some(le32(&peeked[block_size..block_size + 4]))
            } else {
                None
            };
            // Decode directly from the zero-copy peeked slice into `self.out_buf`.
            if let Some(expected) = expected_cksum {
                if xxhash32(payload, 0) != expected {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "malformed lz4 data",
                    ));
                }
            }
            let decoded_len = if is_uncompressed {
                if self.out_buf.len() < block_size {
                    self.out_buf.resize(block_size, 0);
                }
                self.out_buf[..block_size].copy_from_slice(payload);
                block_size
            } else {
                let max_out = self.flags.block_maximum_size;
                if self.out_buf.len() < max_out {
                    self.out_buf.resize(max_out, 0);
                }
                if self.flags.block_independence {
                    decompress_into(payload, &mut self.out_buf[..max_out])
                } else {
                    decompress_into_with_dict(
                        payload,
                        &mut self.out_buf[..max_out],
                        &self.prefix_dict,
                    )
                }
                .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "lz4 decompression failed"))?
            };
            self.source.consume_block(total_peek)?;
            if !self.flags.block_independence {
                update_prefix_dict(&mut self.prefix_dict, &self.out_buf[..decoded_len]);
            }
            self.out_pos = 0;
            self.out_len = decoded_len;
            if let Some(ref mut hasher) = self.xxh32 {
                hasher.update(&self.out_buf[..decoded_len]);
            }
            self.frame_decoded_bytes = self.frame_decoded_bytes.saturating_add(decoded_len as u64);
            return Ok(decoded_len > 0);
        }

        // Fallback for non-peekable `std::io::Read` sources.
        if self.in_buf.len() < block_size {
            self.in_buf.resize(block_size, 0);
        }
        self.source
            .read_exact_or_eof(&mut self.in_buf[..block_size])?;
        let expected_cksum = if self.flags.block_checksum {
            let mut cksum_buf = [0u8; 4];
            self.source.read_exact_or_eof(&mut cksum_buf)?;
            Some(le32(&cksum_buf))
        } else {
            None
        };
        let in_buf = std::mem::take(&mut self.in_buf);
        let res = self.decode_block_payload(&in_buf[..block_size], is_uncompressed, expected_cksum);
        self.in_buf = in_buf;
        res
    }

    fn decode_legacy_block(&mut self) -> ArchiveResult<bool> {
        let mut size_buf = [0u8; 4];
        let got = self.source.read_some(&mut size_buf)?;
        if got < 4 {
            if self.stage == DecodeStage::LegacyStart || got > 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "truncated lz4 input",
                ));
            }
            self.stage = DecodeStage::SelectStream;
            return Ok(false);
        }

        let compressed = le32(&size_buf) as usize;
        if compressed > LEGACY_MAX_COMPRESSED_SIZE {
            self.pending_magic = Some(le32(&size_buf));
            self.stage = DecodeStage::SelectStream;
            return Ok(false);
        }

        self.stage = DecodeStage::LegacyBlock;
        if compressed == 0 {
            self.out_pos = 0;
            self.out_len = 0;
            return Ok(false);
        }

        if self.out_buf.len() < LZ4_LEGACY_BLOCK_SIZE {
            self.out_buf.resize(LZ4_LEGACY_BLOCK_SIZE, 0);
        }
        let decoded_len = if let Some(peeked) = self.source.peek_block(compressed)? {
            let n = decompress_into(peeked, &mut self.out_buf[..LZ4_LEGACY_BLOCK_SIZE])
                .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "lz4 decompression failed"))?;
            self.source.consume_block(compressed)?;
            n
        } else {
            if self.in_buf.len() < compressed {
                self.in_buf.resize(compressed, 0);
            }
            self.source
                .read_exact_or_eof(&mut self.in_buf[..compressed])?;
            decompress_into(
                &self.in_buf[..compressed],
                &mut self.out_buf[..LZ4_LEGACY_BLOCK_SIZE],
            )
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "lz4 decompression failed"))?
        };

        self.out_pos = 0;
        self.out_len = decoded_len;
        Ok(decoded_len > 0)
    }

    fn select_next_stream(&mut self) -> ArchiveResult<bool> {
        loop {
            let magic = if let Some(m) = self.pending_magic.take() {
                m
            } else {
                let mut magic_buf = [0u8; 4];
                let got = self.source.read_some(&mut magic_buf)?;
                if got < 4 {
                    self.eof = true;
                    return Ok(false);
                }
                le32(&magic_buf)
            };

            if magic == LZ4_MAGIC {
                self.read_default_descriptor()?;
                return Ok(true);
            } else if magic == LZ4_LEGACY_MAGIC {
                self.stage = DecodeStage::LegacyStart;
                return Ok(true);
            } else if is_skippable_magic(magic) {
                let mut len_buf = [0u8; 4];
                let got = self.source.read_some(&mut len_buf)?;
                if got < 4 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed lz4 data",
                    ));
                }
                let skip_bytes = u64::from(le32(&len_buf));
                self.source.skip_exact(skip_bytes)?;
                continue;
            } else {
                self.eof = true;
                return Ok(false);
            }
        }
    }

    /// Decode the next non-empty block into `self.out_buf`, returning the
    /// number of newly available bytes (`0` at EOF).
    fn refill_block(&mut self) -> ArchiveResult<usize> {
        if self.eof {
            return Ok(0);
        }
        if self.out_pos < self.out_len {
            return Ok(self.out_len - self.out_pos);
        }
        loop {
            match self.stage {
                DecodeStage::SelectStream => {
                    if !self.select_next_stream()? {
                        return Ok(0);
                    }
                }
                DecodeStage::DefaultBlock => {
                    if self.decode_default_block()? {
                        return Ok(self.out_len);
                    }
                }
                DecodeStage::LegacyStart | DecodeStage::LegacyBlock => {
                    if self.decode_legacy_block()? {
                        return Ok(self.out_len);
                    }
                }
            }
        }
    }

    fn read_archive(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if dst.is_empty() || self.eof {
            return Ok(0);
        }
        if self.out_pos == self.out_len && self.refill_block()? == 0 {
            return Ok(0);
        }
        let avail = self.out_len - self.out_pos;
        let take = avail.min(dst.len());
        dst[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
        self.out_pos += take;
        Ok(take)
    }
}

/// Reusable streaming LZ4 decoder supporting standard frames (independent and
/// dependent blocks, block/content `xxHash32` checksums, content size), legacy
/// frames (`0x184C2102`), skippable frames (`0x184D2A50..=0x184D2A5F`), and
/// concatenated mixed streams over any [`std::io::Read`].
pub struct Lz4Decoder<R: Read> {
    core: Lz4DecoderCore<ReadAdapter<R>>,
}

impl<R: Read> Lz4Decoder<R> {
    /// Wrap `source` in a streaming LZ4 standard + legacy frame decoder.
    pub fn new(source: R) -> Self {
        Self {
            core: Lz4DecoderCore::new(ReadAdapter(source)),
        }
    }

    /// Borrow the underlying reader.
    #[inline]
    pub fn get_ref(&self) -> &R {
        &self.core.source.0
    }

    /// Mutably borrow the underlying reader.
    #[inline]
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.core.source.0
    }

    /// Consume the decoder and return the underlying reader.
    #[inline]
    pub fn into_inner(self) -> R {
        self.core.source.0
    }

    /// Read decompressed bytes into `dst`, returning `Ok(0)` at EOF.
    pub fn read_archive(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        self.core.read_archive(dst)
    }
}

impl<R: Read> Read for Lz4Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_archive(buf).map_err(io::Error::from)
    }
}

/// Streaming LZ4 read filter layer (`ARCHIVE_FILTER_LZ4`).
pub struct Lz4ReadFilter<'a> {
    core: Lz4DecoderCore<Box<FilterNode<'a>>>,
}

impl<'a> Lz4ReadFilter<'a> {
    /// Wrap an upstream [`FilterNode`] in a streaming LZ4 decompressor.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self {
            core: Lz4DecoderCore::new(upstream),
        }
    }
}

impl ReadFilter for Lz4ReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lz4
    }

    #[inline]
    fn name(&self) -> &str {
        "lz4"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        self.core.read_archive(dst)
    }

    #[inline]
    fn supports_borrowed_output(&self) -> bool {
        true
    }

    #[inline]
    fn buffered_slice(&self) -> &[u8] {
        &self.core.out_buf[self.core.out_pos..self.core.out_len]
    }

    #[inline]
    fn buffered_offset(&self) -> usize {
        self.core.out_pos
    }

    #[inline]
    fn slice_at(&self, start: usize, len: usize) -> Option<&[u8]> {
        self.core.out_buf.get(start..start.checked_add(len)?)
    }

    fn refill_buffered(&mut self) -> ArchiveResult<usize> {
        self.core.refill_block()
    }

    #[inline]
    fn consume_buffered(&mut self, n: usize) {
        self.core.out_pos += n;
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.core.source.close()
    }
}

/// Core reusable block-compression state shared by [`Lz4WriteFilter`] and
/// [`Lz4FrameEncoder`].
struct Lz4FrameCore {
    options: Lz4FrameOptions,
    opened: bool,
    finished: bool,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
    prefix_dict: Vec<u8>,
    compress_table: CompressTable,
    xxh32: Option<XxHash32>,
}

impl Lz4FrameCore {
    fn new(options: Lz4FrameOptions) -> Self {
        Self {
            options,
            opened: false,
            finished: false,
            in_buf: Vec::new(),
            out_buf: Vec::new(),
            prefix_dict: Vec::new(),
            compress_table: CompressTable::large(),
            xxh32: None,
        }
    }

    fn open_into(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        let header = self.options.encode_header();
        next.write_all(&header)?;
        self.in_buf.clear();
        self.prefix_dict.clear();
        self.xxh32 = if self.options.stream_checksum {
            Some(XxHash32::new(0))
        } else {
            None
        };
        self.opened = true;
        self.finished = false;
        Ok(())
    }

    fn emit_block(&mut self, block: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if block.is_empty() {
            return Ok(());
        }
        if let Some(ref mut hasher) = self.xxh32 {
            hasher.update(block);
        }

        let max_out = get_maximum_output_size(block.len());
        if self.out_buf.len() < max_out {
            self.out_buf.resize(max_out, 0);
        }

        let compressed_res = if self.options.block_independence || self.prefix_dict.len() < 4 {
            compress_into_with_table(
                block,
                &mut self.out_buf[..max_out],
                &mut self.compress_table,
            )
        } else {
            compress_into_with_dict(block, &mut self.out_buf[..max_out], &self.prefix_dict)
        };

        let store_compressed = match compressed_res {
            Ok(comp_len)
                if comp_len < block.len() && comp_len <= self.options.block_size.bytes() =>
            {
                Some(comp_len)
            }
            _ => None,
        };

        if let Some(comp_len) = store_compressed {
            next.write_all(&(comp_len as u32).to_le_bytes())?;
            next.write_all(&self.out_buf[..comp_len])?;
            if self.options.block_checksum {
                let cksum = xxhash32(&self.out_buf[..comp_len], 0);
                next.write_all(&cksum.to_le_bytes())?;
            }
        } else {
            // Incompressible block: store raw with high bit (bit 31) set.
            let raw_hdr = (block.len() as u32) | 0x8000_0000;
            next.write_all(&raw_hdr.to_le_bytes())?;
            next.write_all(block)?;
            if self.options.block_checksum {
                let cksum = xxhash32(block, 0);
                next.write_all(&cksum.to_le_bytes())?;
            }
        }

        if !self.options.block_independence {
            update_prefix_dict(&mut self.prefix_dict, block);
        }
        Ok(())
    }

    fn write_into(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened || self.finished {
            return Err(ArchiveError::programmer("lz4 frame encoder is not open"));
        }
        let block_size = self.options.block_size.bytes();
        let mut remaining = data;
        while !remaining.is_empty() {
            if self.in_buf.is_empty() && remaining.len() >= block_size {
                self.emit_block(&remaining[..block_size], next)?;
                remaining = &remaining[block_size..];
            } else {
                let space = block_size - self.in_buf.len();
                let take = remaining.len().min(space);
                self.in_buf.extend_from_slice(&remaining[..take]);
                remaining = &remaining[take..];
                if self.in_buf.len() == block_size {
                    let block = std::mem::take(&mut self.in_buf);
                    let res = self.emit_block(&block, next);
                    self.in_buf = block;
                    self.in_buf.clear();
                    res?;
                }
            }
        }
        Ok(())
    }

    fn finish_into(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened {
            return Err(ArchiveError::programmer("lz4 frame encoder was not opened"));
        }
        if !self.finished {
            if !self.in_buf.is_empty() {
                let block = std::mem::take(&mut self.in_buf);
                let res = self.emit_block(&block, next);
                self.in_buf = block;
                self.in_buf.clear();
                res?;
            }
            // Write 4-byte EndMark.
            next.write_all(&0u32.to_le_bytes())?;
            // Write optional 4-byte stream content xxHash32 checksum.
            if let Some(hasher) = self.xxh32.take() {
                next.write_all(&hasher.finalize().to_le_bytes())?;
            }
            self.finished = true;
        }
        Ok(())
    }
}

/// Core reusable legacy-block compression state (`0x184C2102`, up to 8 MiB blocks).
struct Lz4LegacyCore {
    block_size: usize,
    opened: bool,
    finished: bool,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
    compress_table: CompressTable,
}

impl Lz4LegacyCore {
    fn new(block_size: usize) -> Self {
        Self {
            block_size: block_size.clamp(1, LZ4_LEGACY_BLOCK_SIZE),
            opened: false,
            finished: false,
            in_buf: Vec::new(),
            out_buf: Vec::new(),
            compress_table: CompressTable::large(),
        }
    }

    fn open_into(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        next.write_all(&LZ4_LEGACY_MAGIC_BYTES)?;
        self.in_buf.clear();
        self.opened = true;
        self.finished = false;
        Ok(())
    }

    fn emit_block(&mut self, block: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if block.is_empty() {
            return Ok(());
        }
        let max_out = get_maximum_output_size(block.len());
        if self.out_buf.len() < max_out {
            self.out_buf.resize(max_out, 0);
        }
        let comp_len = compress_into_with_table(
            block,
            &mut self.out_buf[..max_out],
            &mut self.compress_table,
        )
        .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "lz4 compression failed"))?;
        next.write_all(&(comp_len as u32).to_le_bytes())?;
        next.write_all(&self.out_buf[..comp_len])?;
        Ok(())
    }

    fn write_into(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened || self.finished {
            return Err(ArchiveError::programmer("lz4 legacy encoder is not open"));
        }
        let block_size = self.block_size;
        let mut remaining = data;
        while !remaining.is_empty() {
            if self.in_buf.is_empty() && remaining.len() >= block_size {
                self.emit_block(&remaining[..block_size], next)?;
                remaining = &remaining[block_size..];
            } else {
                let space = block_size - self.in_buf.len();
                let take = remaining.len().min(space);
                self.in_buf.extend_from_slice(&remaining[..take]);
                remaining = &remaining[take..];
                if self.in_buf.len() == block_size {
                    let block = std::mem::take(&mut self.in_buf);
                    let res = self.emit_block(&block, next);
                    self.in_buf = block;
                    self.in_buf.clear();
                    res?;
                }
            }
        }
        Ok(())
    }

    fn finish_into(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened {
            return Err(ArchiveError::programmer(
                "lz4 legacy encoder was not opened",
            ));
        }
        if !self.finished {
            if !self.in_buf.is_empty() {
                let block = std::mem::take(&mut self.in_buf);
                let res = self.emit_block(&block, next);
                self.in_buf = block;
                self.in_buf.clear();
                res?;
            }
            self.finished = true;
        }
        Ok(())
    }
}

/// Adapter letting any `W: std::io::Write` be used as a [`WriteSink`].
struct StdWriteSink<'a, W: Write>(&'a mut W);

impl<W: Write + Send> WriteSink for StdWriteSink<'_, W> {
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        self.0.write_all(data).map_err(|err| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("lz4 output write error: {err}"))
        })
    }

    fn flush(&mut self) -> ArchiveResult<()> {
        self.0.flush().map_err(|err| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("lz4 output flush error: {err}"))
        })
    }
}

/// Reusable streaming standard LZ4 frame encoder over any [`std::io::Write`].
pub struct Lz4FrameEncoder<W: Write> {
    writer: Option<W>,
    core: Lz4FrameCore,
}

impl<W: Write + Send> Lz4FrameEncoder<W> {
    /// Create a streaming LZ4 frame encoder with default options.
    pub fn new(writer: W) -> Self {
        Self::with_options(writer, Lz4FrameOptions::default())
    }

    /// Create a streaming LZ4 frame encoder with custom [`Lz4FrameOptions`].
    pub fn with_options(writer: W, options: Lz4FrameOptions) -> Self {
        Self {
            writer: Some(writer),
            core: Lz4FrameCore::new(options),
        }
    }

    fn ensure_open(&mut self) -> ArchiveResult<()> {
        if !self.core.opened {
            let writer = self
                .writer
                .as_mut()
                .ok_or_else(|| ArchiveError::programmer("Lz4FrameEncoder already finished"))?;
            let mut sink = StdWriteSink(writer);
            self.core.open_into(&mut sink)?;
        }
        Ok(())
    }

    /// Finalize the LZ4 frame (writing any pending block, EndMark, and optional
    /// stream checksum) and return the inner writer.
    pub fn finish(mut self) -> ArchiveResult<W> {
        self.ensure_open()?;
        {
            let writer = self
                .writer
                .as_mut()
                .ok_or_else(|| ArchiveError::programmer("Lz4FrameEncoder already finished"))?;
            let mut sink = StdWriteSink(writer);
            self.core.finish_into(&mut sink)?;
            sink.flush()?;
        }
        self.writer
            .take()
            .ok_or_else(|| ArchiveError::programmer("Lz4FrameEncoder already finished"))
    }
}

impl<W: Write + Send> Write for Lz4FrameEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_open().map_err(io::Error::from)?;
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| io::Error::other("Lz4FrameEncoder already finished"))?;
        let mut sink = StdWriteSink(writer);
        self.core
            .write_into(buf, &mut sink)
            .map_err(io::Error::from)?;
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

/// Reusable streaming legacy LZ4 encoder (`0x184C2102`, up to 8 MiB blocks) over
/// any [`std::io::Write`].
pub struct Lz4LegacyEncoder<W: Write> {
    writer: Option<W>,
    core: Lz4LegacyCore,
}

impl<W: Write + Send> Lz4LegacyEncoder<W> {
    /// Create a streaming legacy LZ4 encoder with the standard 8 MiB block size.
    pub fn new(writer: W) -> Self {
        Self::with_block_size(writer, LZ4_LEGACY_BLOCK_SIZE)
    }

    /// Create a streaming legacy LZ4 encoder with a custom block size (clamped to `1..=8 MiB`).
    pub fn with_block_size(writer: W, block_size: usize) -> Self {
        Self {
            writer: Some(writer),
            core: Lz4LegacyCore::new(block_size),
        }
    }

    fn ensure_open(&mut self) -> ArchiveResult<()> {
        if !self.core.opened {
            let writer = self
                .writer
                .as_mut()
                .ok_or_else(|| ArchiveError::programmer("Lz4LegacyEncoder already finished"))?;
            let mut sink = StdWriteSink(writer);
            self.core.open_into(&mut sink)?;
        }
        Ok(())
    }

    /// Finalize the legacy LZ4 stream and return the inner writer.
    pub fn finish(mut self) -> ArchiveResult<W> {
        self.ensure_open()?;
        {
            let writer = self
                .writer
                .as_mut()
                .ok_or_else(|| ArchiveError::programmer("Lz4LegacyEncoder already finished"))?;
            let mut sink = StdWriteSink(writer);
            self.core.finish_into(&mut sink)?;
            sink.flush()?;
        }
        self.writer
            .take()
            .ok_or_else(|| ArchiveError::programmer("Lz4LegacyEncoder already finished"))
    }
}

impl<W: Write + Send> Write for Lz4LegacyEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.ensure_open().map_err(io::Error::from)?;
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| io::Error::other("Lz4LegacyEncoder already finished"))?;
        let mut sink = StdWriteSink(writer);
        self.core
            .write_into(buf, &mut sink)
            .map_err(io::Error::from)?;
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

/// Compress a complete byte slice into a standard LZ4 frame with default options.
pub fn compress_lz4_frame(input: &[u8]) -> ArchiveResult<Vec<u8>> {
    compress_lz4_frame_with_options(input, Lz4FrameOptions::default())
}

/// Compress a complete byte slice into a standard LZ4 frame with custom options.
pub fn compress_lz4_frame_with_options(
    input: &[u8],
    options: Lz4FrameOptions,
) -> ArchiveResult<Vec<u8>> {
    let mut enc = Lz4FrameEncoder::with_options(Vec::new(), options);
    enc.write_all(input).map_err(|err| {
        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("lz4 compression failed: {err}"))
    })?;
    enc.finish()
}

/// Compress a complete byte slice into a legacy LZ4 stream (`0x184C2102`).
pub fn compress_lz4_legacy(input: &[u8]) -> ArchiveResult<Vec<u8>> {
    let mut enc = Lz4LegacyEncoder::new(Vec::new());
    enc.write_all(input).map_err(|err| {
        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("lz4 compression failed: {err}"))
    })?;
    enc.finish()
}

/// Decompress a complete LZ4 stream (standard, legacy, skippable, or concatenated).
pub fn decompress_lz4(input: &[u8]) -> ArchiveResult<Vec<u8>> {
    let mut dec = Lz4Decoder::new(input);
    let mut out = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = dec.read_archive(&mut chunk)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Decompress an LZ4 stream into a [`Vec<u8>`], failing cleanly if the
/// decompressed output exceeds `max_output_bytes`.
pub fn decompress_lz4_limited(input: &[u8], max_output_bytes: usize) -> ArchiveResult<Vec<u8>> {
    let mut dec = Lz4Decoder::new(input);
    let mut out = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = dec.read_archive(&mut chunk)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_output_bytes {
            return Err(ArchiveError::file_format(format!(
                "LZ4 decompressed output exceeds limit ({max_output_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

#[inline]
fn parse_bool_option(value: Option<&str>) -> bool {
    match value {
        None => false,
        Some("0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF") => false,
        Some(_) => true,
    }
}

enum Lz4ActiveWriter {
    Frame(Lz4FrameCore),
    Legacy(Lz4LegacyCore),
}

/// Streaming LZ4 write filter (`archive_write_add_filter_lz4.c`).
///
/// Supported options:
/// - `compression-level`: `'1'..='9'` (default `1`)
/// - `stream-checksum`: enable/disable stream content `xxHash32` checksum (default `true`)
/// - `block-checksum`: enable/disable per-block `xxHash32` checksums (default `false`)
/// - `block-size`: `'4'` (64 KiB), `'5'` (256 KiB), `'6'` (1 MiB), `'7'` (4 MiB, default)
/// - `block-dependence`: enable linked/dependent blocks (`false` by default)
/// - `legacy`: emit LZ4 legacy format (`0x184C2102`) instead of standard frame format
pub struct Lz4WriteFilter {
    options: Lz4FrameOptions,
    legacy: bool,
    active: Option<Lz4ActiveWriter>,
}

impl Default for Lz4WriteFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl Lz4WriteFilter {
    /// Create a new `lz4` write filter with libarchive defaults
    /// (`compression_level = 1`, `block_independence = true`, `stream_checksum = true`,
    /// `block_checksum = false`, `block_size = 4 MiB`).
    pub fn new() -> Self {
        Self {
            options: Lz4FrameOptions::default(),
            legacy: false,
            active: None,
        }
    }

    /// Return the configured standard-frame options.
    #[inline]
    pub const fn options(&self) -> Lz4FrameOptions {
        self.options
    }

    /// Return whether legacy frame output mode is enabled.
    #[inline]
    pub const fn is_legacy(&self) -> bool {
        self.legacy
    }
}

impl WriteFilter for Lz4WriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lz4
    }

    #[inline]
    fn name(&self) -> &str {
        "lz4"
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "compression-level" => {
                let Some(s) = value else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "compression-level invalid",
                    ));
                };
                let bytes = s.as_bytes();
                if bytes.len() != 1 || !(b'1'..=b'9').contains(&bytes[0]) {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "compression-level invalid",
                    ));
                }
                self.options.compression_level = bytes[0] - b'0';
                Ok(OptionOutcome::Ok)
            }
            "stream-checksum" => {
                self.options.stream_checksum = parse_bool_option(value);
                Ok(OptionOutcome::Ok)
            }
            "block-checksum" => {
                self.options.block_checksum = parse_bool_option(value);
                Ok(OptionOutcome::Ok)
            }
            "block-size" => {
                let Some(s) = value else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "block-size invalid",
                    ));
                };
                let bytes = s.as_bytes();
                if bytes.len() != 1 || !(b'4'..=b'7').contains(&bytes[0]) {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "block-size invalid",
                    ));
                }
                if let Some(bs) = Lz4BlockSize::from_id(bytes[0] - b'0') {
                    self.options.block_size = bs;
                    Ok(OptionOutcome::Ok)
                } else {
                    Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "block-size invalid",
                    ))
                }
            }
            "block-dependence" => {
                self.options.block_independence = !parse_bool_option(value);
                Ok(OptionOutcome::Ok)
            }
            "legacy" => {
                self.legacy = parse_bool_option(value);
                Ok(OptionOutcome::Ok)
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn open(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.legacy {
            let mut core = Lz4LegacyCore::new(LZ4_LEGACY_BLOCK_SIZE);
            core.open_into(next)?;
            self.active = Some(Lz4ActiveWriter::Legacy(core));
        } else {
            let mut core = Lz4FrameCore::new(self.options);
            core.open_into(next)?;
            self.active = Some(Lz4ActiveWriter::Frame(core));
        }
        Ok(())
    }

    fn write(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        match self.active.as_mut() {
            Some(Lz4ActiveWriter::Frame(core)) => core.write_into(data, next),
            Some(Lz4ActiveWriter::Legacy(core)) => core.write_into(data, next),
            None => Err(ArchiveError::programmer("lz4 write filter is not open")),
        }
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        match self.active.as_mut() {
            Some(Lz4ActiveWriter::Frame(core)) => core.finish_into(next),
            Some(Lz4ActiveWriter::Legacy(core)) => core.finish_into(next),
            None => Err(ArchiveError::programmer("lz4 write filter was not opened")),
        }
    }
}

/// Construct a boxed `lz4` read filter bidder.
pub fn read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(Lz4ReadBidder)
}

/// Construct a boxed `lz4` write filter.
pub fn write_filter() -> Box<dyn WriteFilter> {
    Box::new(Lz4WriteFilter::new())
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
    use crate::filters::traits::BlockConfig;

    fn make_skippable_frame(variant: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        let magic = LZ4_SKIPPABLE_MAGIC_START | u32::from(variant & 0x0F);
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
    fn bidder_scores_standard_legacy_and_skippable_frames_and_rejects_invalid() {
        let bidder = Lz4ReadBidder::new();
        assert_eq!(bidder.code(), FilterCode::Lz4);
        assert_eq!(bidder.name(), "lz4");

        // Standard LZ4 frame -> 32 + 8 + 8 = 48 bits
        let std_frame = compress_lz4_frame(b"hello lz4 standard frame!").unwrap();
        let mut chain = FilterChain::from_slice(&std_frame).unwrap();
        assert_eq!(bidder.bid(&mut chain).unwrap(), 48);

        // Legacy LZ4 frame -> 32 bits
        let legacy_frame = compress_lz4_legacy(b"hello lz4 legacy frame!").unwrap();
        let mut chain_leg = FilterChain::from_slice(&legacy_frame).unwrap();
        assert_eq!(bidder.bid(&mut chain_leg).unwrap(), 32);

        // Skippable frame + standard frame -> 28 + 48 = 76 bits
        let mut skip_std = make_skippable_frame(0x3, b"skip-payload");
        skip_std.extend_from_slice(&std_frame);
        let mut chain_skip_std = FilterChain::from_slice(&skip_std).unwrap();
        assert_eq!(bidder.bid(&mut chain_skip_std).unwrap(), 76);

        // Skippable frame + legacy frame -> 28 + 32 = 60 bits
        let mut skip_leg = make_skippable_frame(0xA, b"skip-leg");
        skip_leg.extend_from_slice(&legacy_frame);
        let mut chain_skip_leg = FilterChain::from_slice(&skip_leg).unwrap();
        assert_eq!(bidder.bid(&mut chain_skip_leg).unwrap(), 60);

        // Skippable frame + Zstd frame must NOT bid as LZ4
        let zstd_frame = crate::filters::zstd::compress_zstd(b"zstd data", 3, true).unwrap();
        let mut skip_zstd = make_skippable_frame(0x0, b"shared-skip");
        skip_zstd.extend_from_slice(&zstd_frame);
        let mut chain_zstd = FilterChain::from_slice(&skip_zstd).unwrap();
        assert_eq!(bidder.bid(&mut chain_zstd).unwrap(), 0);

        // Invalid FLG version bits (version = 00 instead of 01) -> 0
        let mut bad_ver = std_frame.clone();
        bad_ver[4] &= !0xC0;
        assert_eq!(
            bidder
                .bid(&mut FilterChain::from_slice(&bad_ver).unwrap())
                .unwrap(),
            0
        );

        // Reserved bit 1 in FLG set -> 0
        let mut bad_flg_res = std_frame.clone();
        bad_flg_res[4] |= 0x02;
        assert_eq!(
            bidder
                .bid(&mut FilterChain::from_slice(&bad_flg_res).unwrap())
                .unwrap(),
            0
        );

        // BD block max size < 4 -> 0
        let mut bad_bd_size = std_frame.clone();
        bad_bd_size[5] = 3 << 4;
        assert_eq!(
            bidder
                .bid(&mut FilterChain::from_slice(&bad_bd_size).unwrap())
                .unwrap(),
            0
        );

        // Reserved bits in BD set -> 0
        let mut bad_bd_res = std_frame.clone();
        bad_bd_res[5] |= 0x01;
        assert_eq!(
            bidder
                .bid(&mut FilterChain::from_slice(&bad_bd_res).unwrap())
                .unwrap(),
            0
        );

        // Short input (< 11 bytes) -> 0
        assert_eq!(
            bidder
                .bid(&mut FilterChain::from_slice(&std_frame[..10]).unwrap())
                .unwrap(),
            0
        );

        // Overflowing skippable length -> 0
        let mut overflow = Vec::new();
        overflow.extend_from_slice(&LZ4_SKIPPABLE_MAGIC_START.to_le_bytes());
        overflow.extend_from_slice(&u32::MAX.to_le_bytes());
        overflow.extend_from_slice(&[0u8; 16]);
        assert_eq!(
            bidder
                .bid(&mut FilterChain::from_slice(&overflow).unwrap())
                .unwrap(),
            0
        );
    }

    #[test]
    fn filter_chain_roundtrip_all_block_sizes_and_incompressible_data() {
        let payloads: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"tiny".to_vec(),
            b"LZ4 repeating pattern 0123456789! ".repeat(4000), // ~136 KiB (> 64 KiB block)
            pseudo_random_bytes(140_000, 0xCAFE_BABE_1234_5678), // triggers raw uncompressed blocks
        ];

        for block_size in ["4", "5", "6", "7"] {
            for payload in &payloads {
                let mut compressed = Vec::new();
                {
                    let mut wchain =
                        WriteFilterChain::new(Box::new(IoWriteSink::new(&mut compressed)))
                            .with_block_config(BlockConfig::unbuffered());
                    assert_eq!(wchain.add_filter_by_name("lz4").unwrap(), ArchiveStatus::Ok);
                    wchain
                        .set_option(Some("lz4"), "block-size", Some(block_size))
                        .unwrap();
                    wchain
                        .set_option(Some("lz4"), "block-checksum", Some("1"))
                        .unwrap();
                    wchain.open().unwrap();
                    for chunk in payload.chunks(3571) {
                        wchain.write(chunk).unwrap();
                    }
                    wchain.close().unwrap();
                }

                let mut builder = FilterChain::builder();
                builder.support_filter_by_code(FilterCode::Lz4).unwrap();
                let src = SliceReadSource::new(&compressed).with_chunk_size(23);
                let mut rchain = builder.open(Box::new(src)).unwrap();
                assert_eq!(rchain.active_filter_codes(), vec![FilterCode::Lz4]);
                assert_eq!(rchain.active_filter_names(), vec!["lz4"]);

                let mut decoded = Vec::new();
                rchain.read_to_end(&mut decoded).unwrap();
                assert_eq!(&decoded, payload, "mismatch for block-size={block_size}");
                rchain.close().unwrap();
            }
        }
    }

    #[test]
    fn block_dependence_linked_blocks_roundtrip_and_mixed_raw_blocks() {
        // Construct a 3-block payload (with 64 KiB blocks):
        // Block 1: pseudo-random 64 KiB (stored raw/uncompressed!)
        // Block 2: slice from Block 1 within LZ4's 65535-byte max match offset
        // Block 3: tail of Block 1 + repetitive pattern
        let random_64k = pseudo_random_bytes(64 * 1024, 0xDEAD_BEEF_F00D_1234);
        let mut payload = Vec::with_capacity(64 * 1024 * 3);
        payload.extend_from_slice(&random_64k);
        payload.extend_from_slice(&random_64k[1024..]);
        payload.extend_from_slice(&random_64k[32 * 1024..]);
        payload.extend_from_slice(&b"linked-tail!".repeat(1000));

        // Linked (dependent) mode
        let mut linked_wire = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut linked_wire)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Lz4).unwrap();
            wchain
                .set_option(Some("lz4"), "block-size", Some("4"))
                .unwrap();
            wchain
                .set_option(Some("lz4"), "block-dependence", Some("1"))
                .unwrap();
            wchain
                .set_option(Some("lz4"), "block-checksum", Some("1"))
                .unwrap();
            wchain.open().unwrap();
            wchain.write(&payload).unwrap();
            wchain.close().unwrap();
        }
        // FLG byte bit 5 (B.Indep) must be 0
        assert_eq!(linked_wire[4] & 0x20, 0);

        // Independent mode for comparison
        let indep_wire = compress_lz4_frame_with_options(
            &payload,
            Lz4FrameOptions::new()
                .with_block_size(Lz4BlockSize::Max64KB)
                .with_block_independence(true)
                .with_block_checksum(true),
        )
        .unwrap();
        assert_ne!(indep_wire[4] & 0x20, 0);

        // Linked blocks must compress Block 2 significantly smaller than independent mode
        assert!(
            linked_wire.len() < indep_wire.len() - 50_000,
            "expected linked ({}) << independent ({})",
            linked_wire.len(),
            indep_wire.len()
        );

        // Both decompress identically to original payload
        assert_eq!(decompress_lz4(&linked_wire).unwrap(), payload);
        assert_eq!(decompress_lz4(&indep_wire).unwrap(), payload);
    }

    #[test]
    fn checksum_verification_header_block_and_stream() {
        let payload = b"LZ4 xxHash32 verification data ".repeat(200);
        let wire = compress_lz4_frame_with_options(
            &payload,
            Lz4FrameOptions::new()
                .with_block_checksum(true)
                .with_stream_checksum(true),
        )
        .unwrap();
        assert_eq!(decompress_lz4(&wire).unwrap(), payload);

        // Corrupt header checksum byte (index 6)
        let mut bad_hc = wire.clone();
        bad_hc[6] ^= 0x01;
        assert!(decompress_lz4(&bad_hc).is_err());

        // Corrupt block checksum (4 bytes before EndMark + 4-byte stream checksum)
        let mut bad_bc = wire.clone();
        let bc_idx = bad_bc.len() - 9;
        bad_bc[bc_idx] ^= 0xFF;
        assert!(decompress_lz4(&bad_bc).is_err());

        // Corrupt stream checksum (last byte)
        let mut bad_sc = wire.clone();
        *bad_sc.last_mut().unwrap() ^= 0x80;
        let err = decompress_lz4(&bad_sc).unwrap_err();
        assert!(err.message().contains("checksum"));

        // Stream checksum disabled via `!stream-checksum`
        let mut no_sc = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut no_sc)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Lz4).unwrap();
            wchain
                .set_option(Some("lz4"), "stream-checksum", None)
                .unwrap();
            wchain.open().unwrap();
            wchain.write(&payload).unwrap();
            wchain.close().unwrap();
        }
        assert_eq!(no_sc[4] & 0x04, 0);
        assert_eq!(decompress_lz4(&no_sc).unwrap(), payload);
    }

    #[test]
    fn legacy_frames_concatenated_streams_and_trailing_padding() {
        // Multi-block legacy stream via small custom block size
        let part1 = b"legacy block one ".repeat(500);
        let mut leg_enc = Lz4LegacyEncoder::with_block_size(Vec::new(), 2048);
        leg_enc.write_all(&part1).unwrap();
        let leg1 = leg_enc.finish().unwrap();

        // Standard frame
        let part2 = b"standard middle frame ".repeat(300);
        let std2 = compress_lz4_frame(&part2).unwrap();

        // Legacy frame via Lz4WriteFilter `legacy` option
        let part3 = b"legacy write filter part ".repeat(200);
        let mut leg3 = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut leg3)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Lz4).unwrap();
            wchain.set_option(Some("lz4"), "legacy", Some("1")).unwrap();
            wchain.open().unwrap();
            wchain.write(&part3).unwrap();
            wchain.close().unwrap();
        }

        // Concatenate: skippable + legacy + skippable + standard + legacy + zero padding (tar block pad)
        let mut combined = Vec::new();
        combined.extend_from_slice(&make_skippable_frame(0x1, b"lead"));
        combined.extend_from_slice(&leg1);
        combined.extend_from_slice(&make_skippable_frame(0x2, b"middle"));
        combined.extend_from_slice(&std2);
        combined.extend_from_slice(&leg3);
        combined.extend_from_slice(&[0u8; 512]); // trailing padding

        let mut expected = Vec::new();
        expected.extend_from_slice(&part1);
        expected.extend_from_slice(&part2);
        expected.extend_from_slice(&part3);

        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Lz4).unwrap();
        let mut rchain = builder.open_slice(&combined).unwrap();
        let mut decoded = Vec::new();
        rchain.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn frame_with_explicit_content_size_validated() {
        // Manually build a valid LZ4 frame with C.Size flag (bit 3) set
        let payload = b"content size checked!";
        let mut frame = Vec::new();
        frame.extend_from_slice(&LZ4_MAGIC_BYTES);
        // FLG: version=01, B.Indep=1, C.Size=1, C.Checksum=1 -> 0x6C
        let flg = 0x6Cu8;
        let bd = 0x40u8; // 64 KiB max block
        let mut desc = [0u8; 10];
        desc[0] = flg;
        desc[1] = bd;
        desc[2..10].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        let hc = ((xxhash32(&desc, 0) >> 8) & 0xFF) as u8;
        frame.extend_from_slice(&desc);
        frame.push(hc);
        // Uncompressed block
        frame.extend_from_slice(&((payload.len() as u32) | 0x8000_0000).to_le_bytes());
        frame.extend_from_slice(payload);
        // EndMark + content checksum
        frame.extend_from_slice(&0u32.to_le_bytes());
        frame.extend_from_slice(&xxhash32(payload, 0).to_le_bytes());

        assert_eq!(decompress_lz4(&frame).unwrap(), payload);

        // Wrong content size declared (with recomputed valid HC) -> must fail
        let mut bad = frame.clone();
        bad[6..14].copy_from_slice(&((payload.len() as u64) + 1).to_le_bytes());
        bad[14] = ((xxhash32(&bad[4..14], 0) >> 8) & 0xFF) as u8;
        assert!(decompress_lz4(&bad).is_err());
    }

    #[test]
    fn write_filter_option_validation() {
        let mut f = Lz4WriteFilter::new();
        assert_eq!(f.options().compression_level, 1);
        assert!(f.options().block_independence);
        assert!(f.options().stream_checksum);
        assert!(!f.options().block_checksum);
        assert_eq!(f.options().block_size, Lz4BlockSize::Max4MB);
        assert!(!f.is_legacy());

        assert_eq!(
            f.set_option("compression-level", Some("9")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(f.options().compression_level, 9);
        assert_eq!(
            f.set_option("block-size", Some("5")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(f.options().block_size, Lz4BlockSize::Max256KB);
        assert_eq!(
            f.set_option("block-dependence", Some("1")).unwrap(),
            OptionOutcome::Ok
        );
        assert!(!f.options().block_independence);
        assert_eq!(
            f.set_option("block-dependence", None).unwrap(),
            OptionOutcome::Ok
        );
        assert!(f.options().block_independence);
        assert_eq!(
            f.set_option("unknown", Some("1")).unwrap(),
            OptionOutcome::UnknownOption
        );

        // Invalid values
        assert!(f.set_option("compression-level", None).is_err());
        assert!(f.set_option("compression-level", Some("0")).is_err());
        assert!(f.set_option("compression-level", Some("10")).is_err());
        assert!(f.set_option("block-size", None).is_err());
        assert!(f.set_option("block-size", Some("3")).is_err());
        assert!(f.set_option("block-size", Some("8")).is_err());
        assert!(f.set_option("block-size", Some("40")).is_err());
    }

    #[test]
    fn malformed_and_truncated_lz4_inputs_fail_cleanly() {
        let valid = compress_lz4_frame(b"lz4 truncation and error test payload").unwrap();

        // Every truncated prefix from 4..valid.len() (after magic) must fail
        for len in 5..valid.len() {
            assert!(
                decompress_lz4(&valid[..len]).is_err(),
                "expected error for truncated standard frame len={len}"
            );
        }

        // Block size larger than declared block_maximum_size (64 KiB)
        let mut oversized_block = Vec::new();
        oversized_block.extend_from_slice(&LZ4_MAGIC_BYTES);
        let desc = [0x60u8, 0x40u8]; // B.Indep=1, no stream checksum, 64 KiB max
        let hc = ((xxhash32(&desc, 0) >> 8) & 0xFF) as u8;
        oversized_block.extend_from_slice(&desc);
        oversized_block.push(hc);
        oversized_block.extend_from_slice(&(128u32 * 1024).to_le_bytes()); // 128 KiB > 64 KiB!
        assert!(decompress_lz4(&oversized_block).is_err());

        // Truncated legacy stream (magic only, no block)
        assert!(decompress_lz4(&LZ4_LEGACY_MAGIC_BYTES).is_err());

        // Truncated skippable frame
        let mut bad_skip = Vec::new();
        bad_skip.extend_from_slice(&LZ4_SKIPPABLE_MAGIC_START.to_le_bytes());
        bad_skip.extend_from_slice(&50u32.to_le_bytes());
        bad_skip.extend_from_slice(&[0u8; 5]);
        assert!(decompress_lz4(&bad_skip).is_err());

        // Output byte limit enforcement
        let big = compress_lz4_frame(&vec![b'Z'; 10_000]).unwrap();
        assert!(decompress_lz4_limited(&big, 5_000).is_err());
        assert_eq!(decompress_lz4_limited(&big, 10_000).unwrap().len(), 10_000);
    }

    #[test]
    fn multi_layer_zstd_and_lz4_chain_auto_detection() {
        let payload = b"multi-layer zstd + lz4 streaming archive payload! ".repeat(250);

        // Compress with inner Zstd then outer LZ4 (WriteFilterChain runs added filters in order)
        let mut layered = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut layered)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Zstd).unwrap();
            wchain.add_filter_by_code(FilterCode::Lz4).unwrap();
            wchain.open().unwrap();
            wchain.write(&payload).unwrap();
            wchain.close().unwrap();
        }

        // Auto-detect both layers using support_filter_all()
        let mut builder = FilterChain::builder();
        builder.support_filter_all().unwrap();
        let mut rchain = builder.open_slice(&layered).unwrap();

        // Top-to-bottom active layers: inner (zstd) on top of outer (lz4)
        assert_eq!(
            rchain.active_filter_codes(),
            vec![FilterCode::Zstd, FilterCode::Lz4]
        );
        let mut decoded = Vec::new();
        rchain.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn reference_lz4_cli_vectors_decode_and_bid_cleanly() {
        const REF_LZ4_DEFAULT: &[u8] = &[
            4, 34, 77, 24, 100, 64, 167, 58, 0, 0, 0, 255, 32, 108, 105, 98, 97, 114, 99, 104, 105,
            118, 101, 45, 114, 115, 32, 105, 110, 116, 101, 114, 111, 112, 32, 116, 101, 115, 116,
            32, 112, 97, 121, 108, 111, 97, 100, 32, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 33,
            32, 47, 0, 117, 80, 55, 56, 57, 33, 32, 0, 0, 0, 0, 0, 138, 206, 204,
        ];
        const REF_LZ4_BX_BD: &[u8] = &[
            4, 34, 77, 24, 116, 64, 189, 58, 0, 0, 0, 255, 32, 108, 105, 98, 97, 114, 99, 104, 105,
            118, 101, 45, 114, 115, 32, 105, 110, 116, 101, 114, 111, 112, 32, 116, 101, 115, 116,
            32, 112, 97, 121, 108, 111, 97, 100, 32, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 33,
            32, 47, 0, 117, 80, 55, 56, 57, 33, 32, 47, 121, 41, 67, 0, 0, 0, 0, 0, 138, 206, 204,
        ];
        const REF_LZ4_LEGACY: &[u8] = &[
            2, 33, 76, 24, 58, 0, 0, 0, 255, 32, 108, 105, 98, 97, 114, 99, 104, 105, 118, 101, 45,
            114, 115, 32, 105, 110, 116, 101, 114, 111, 112, 32, 116, 101, 115, 116, 32, 112, 97,
            121, 108, 111, 97, 100, 32, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 33, 32, 47, 0, 117,
            80, 55, 56, 57, 33, 32,
        ];

        let expected = b"libarchive-rs interop test payload 0123456789! ".repeat(4);

        for wire in [REF_LZ4_DEFAULT, REF_LZ4_BX_BD, REF_LZ4_LEGACY] {
            assert_eq!(decompress_lz4(wire).unwrap(), expected);

            let mut builder = FilterChain::builder();
            builder.support_filter_all().unwrap();
            let mut chain = builder.open_slice(wire).unwrap();
            assert_eq!(chain.active_filter_codes(), vec![FilterCode::Lz4]);
            let mut out = Vec::new();
            chain.read_to_end(&mut out).unwrap();
            assert_eq!(out, expected);
        }
    }
}
