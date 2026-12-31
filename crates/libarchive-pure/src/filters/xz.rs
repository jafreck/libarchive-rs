//! Pure-Rust streaming `xz`, raw `lzma` (LZMA_Alone), and `lzip` read/write
//! filters, plus reusable raw LZMA1 and LZMA2 codec helpers for archive formats
//! (such as ZIP method 14 and 7zip).
//!
//! Mirrors `libarchive/archive_read_support_filter_xz.c` and
//! `libarchive/archive_write_add_filter_xz.c` without any `unsafe` code, FFI,
//! or external child processes.

use std::io::{self, Read, Write};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use crate::core::codes::FilterCode;
use crate::core::error::{ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_MISC};
use crate::core::options::OptionOutcome;
use crate::crypto::Crc32;
use lzma_rust2::{
    lzma2_get_memory_usage, lzma_get_memory_usage, lzma_get_memory_usage_by_props, Action,
    CheckType, FilterConfig, FilterType, LzipOptions, LzipWriter, Lzma2Options, Lzma2Reader,
    Lzma2Writer, LzmaOptions, LzmaReader, LzmaStream, LzmaWriter, Status, XzOptions, XzReader,
    XzWriter, DICT_SIZE_MAX, DICT_SIZE_MIN,
};

use crate::filters::chain::FilterNode;
use crate::filters::traits::{ReadFilter, ReadFilterBidder, ReadStream, WriteFilter, WriteSink};

/// 6-byte XZ stream header magic (`\xFD7zXZ\x00`).
pub const XZ_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];

/// 2-byte XZ stream footer magic (`YZ`).
pub const XZ_FOOTER_MAGIC: [u8; 2] = *b"YZ";

/// 4-byte LZIP member header magic (`LZIP`).
pub const LZIP_MAGIC: [u8; 4] = *b"LZIP";

/// Default decoder memory limit in KiB (1 GiB, matching `LZMA_MEMLIMIT = 1U << 30`).
pub const DEFAULT_LZMA_MEMLIMIT_KB: u32 = 1024 * 1024;

/// Default compression level preset (`LZMA_PRESET_DEFAULT = 6`).
pub const DEFAULT_COMPRESSION_LEVEL: u32 = 6;

/// Size in bytes of raw LZMA1 properties (`lc/lp/pb` byte + 4-byte LE dict size).
pub const LZMA1_PROPS_LEN: usize = 5;

/// Size in bytes of the legacy `.lzma` (LZMA_Alone) file header.
pub const LZMA_ALONE_HEADER_LEN: usize = 13;

/// Size in bytes of an LZIP member header.
pub const LZIP_HEADER_LEN: usize = 6;

/// Size in bytes of an LZIP version 0 member trailer (`crc32` + `data_size`).
pub const LZIP_V0_TRAILER_LEN: usize = 12;

/// Size in bytes of an LZIP version 1 member trailer (`crc32` + `data_size` + `member_size`).
pub const LZIP_V1_TRAILER_LEN: usize = 20;

/// Maximum valid value of the packed LZMA1 `lc/lp/pb` properties byte: `(4 * 5 + 4) * 9 + 8 = 224`.
const MAX_LZMA_PROPS_BYTE: u8 = (4 * 5 + 4) * 9 + 8;

/// Chunk size used to feed streaming write encoders while keeping buffer memory O(1).
const STREAM_WRITE_CHUNK_SIZE: usize = 64 * 1024;

/// Minimum LZIP dictionary size (4 KiB, `2^12`).
const LZIP_MIN_DICT_SIZE: u32 = 1 << 12;

/// Maximum LZIP dictionary size (512 MiB, `2^29`).
const LZIP_MAX_DICT_SIZE: u32 = 1 << 29;

/// Supported integrity check types in the XZ container format.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XzCheckType {
    /// No block checksum (`0x00`).
    None,
    /// CRC-32 (`0x01`, 4 bytes).
    Crc32,
    /// CRC-64 (`0x04`, 8 bytes; default in libarchive and XZ Utils).
    #[default]
    Crc64,
    /// SHA-256 (`0x0A`, 32 bytes).
    Sha256,
}

impl XzCheckType {
    /// Convert to the XZ stream flags check ID byte.
    #[inline]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::None => 0x00,
            Self::Crc32 => 0x01,
            Self::Crc64 => 0x04,
            Self::Sha256 => 0x0A,
        }
    }

    /// Parse an XZ stream flags check ID byte.
    pub fn from_byte(byte: u8) -> ArchiveResult<Self> {
        match byte {
            0x00 => Ok(Self::None),
            0x01 => Ok(Self::Crc32),
            0x04 => Ok(Self::Crc64),
            0x0A => Ok(Self::Sha256),
            _ => Err(ArchiveError::unsupported(format!(
                "Unsupported XZ check type: 0x{byte:02x}"
            ))),
        }
    }

    /// Size in bytes of the block checksum for this check type.
    #[inline]
    pub const fn checksum_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Crc32 => 4,
            Self::Crc64 => 8,
            Self::Sha256 => 32,
        }
    }

    #[inline]
    const fn to_lzma_check(self) -> CheckType {
        match self {
            Self::None => CheckType::None,
            Self::Crc32 => CheckType::Crc32,
            Self::Crc64 => CheckType::Crc64,
            Self::Sha256 => CheckType::Sha256,
        }
    }
}

/// Optional pre-filter stage that can precede LZMA2 inside an XZ block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XzPreFilter {
    /// Byte-delta filter with distance in `1..=256`.
    Delta(u32),
    /// BCJ x86 executable filter with start offset.
    BcjX86(u32),
    /// BCJ PowerPC executable filter with 4-byte aligned start offset.
    BcjPpc(u32),
    /// BCJ IA-64 executable filter with 16-byte aligned start offset.
    BcjIa64(u32),
    /// BCJ ARM executable filter with 4-byte aligned start offset.
    BcjArm(u32),
    /// BCJ ARM-Thumb executable filter with 2-byte aligned start offset.
    BcjArmThumb(u32),
    /// BCJ SPARC executable filter with 4-byte aligned start offset.
    BcjSparc(u32),
    /// BCJ ARM64 executable filter with 4-byte aligned start offset.
    BcjArm64(u32),
    /// BCJ RISC-V executable filter with 2-byte aligned start offset.
    BcjRiscv(u32),
}

impl XzPreFilter {
    fn to_filter_config(self) -> ArchiveResult<(FilterType, u32)> {
        match self {
            Self::Delta(distance) => {
                if !(1..=256).contains(&distance) {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        format!("Invalid XZ Delta filter distance: {distance}"),
                    ));
                }
                Ok((FilterType::Delta, distance))
            }
            Self::BcjX86(off) => Ok((FilterType::BcjX86, off)),
            Self::BcjPpc(off) => {
                validate_bcj_alignment(off, 4, "PowerPC")?;
                Ok((FilterType::BcjPpc, off))
            }
            Self::BcjIa64(off) => {
                validate_bcj_alignment(off, 16, "IA-64")?;
                Ok((FilterType::BcjIa64, off))
            }
            Self::BcjArm(off) => {
                validate_bcj_alignment(off, 4, "ARM")?;
                Ok((FilterType::BcjArm, off))
            }
            Self::BcjArmThumb(off) => {
                validate_bcj_alignment(off, 2, "ARM-Thumb")?;
                Ok((FilterType::BcjArmThumb, off))
            }
            Self::BcjSparc(off) => {
                validate_bcj_alignment(off, 4, "SPARC")?;
                Ok((FilterType::BcjSparc, off))
            }
            Self::BcjArm64(off) => {
                validate_bcj_alignment(off, 4, "ARM64")?;
                Ok((FilterType::BcjArm64, off))
            }
            Self::BcjRiscv(off) => {
                validate_bcj_alignment(off, 2, "RISC-V")?;
                Ok((FilterType::BcjRiscv, off))
            }
        }
    }
}

fn validate_bcj_alignment(offset: u32, align: u32, name: &str) -> ArchiveResult<()> {
    if !offset.is_multiple_of(align) {
        return Err(ArchiveError::failed(
            ARCHIVE_ERRNO_MISC,
            format!("XZ BCJ {name} start offset {offset} is not aligned to {align} bytes"),
        ));
    }
    Ok(())
}

/// Decoded 5-byte raw LZMA1 properties (`lc`, `lp`, `pb`, and dictionary size).
///
/// Used directly by ZIP (method 14), 7zip (`0x030101`), LZIP, and `.lzma` headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Lzma1Props {
    /// Literal context bits (`0..=8`, default `3`).
    pub lc: u32,
    /// Literal position bits (`0..=4`, default `0`).
    pub lp: u32,
    /// Position bits (`0..=4`, default `2`).
    pub pb: u32,
    /// Dictionary size in bytes.
    pub dict_size: u32,
}

impl Lzma1Props {
    /// Construct and validate LZMA1 properties.
    pub fn new(lc: u32, lp: u32, pb: u32, dict_size: u32) -> ArchiveResult<Self> {
        if lc > 8 || lp > 4 || pb > 4 {
            return Err(ArchiveError::file_format(format!(
                "Invalid LZMA1 properties (lc={lc}, lp={lp}, pb={pb})"
            )));
        }
        if dict_size > DICT_SIZE_MAX {
            return Err(ArchiveError::file_format(format!(
                "LZMA1 dictionary size exceeds maximum: {dict_size}"
            )));
        }
        Ok(Self {
            lc,
            lp,
            pb,
            dict_size,
        })
    }

    /// Decode `lc`, `lp`, and `pb` from a single packed properties byte plus `dict_size`.
    pub fn from_props_byte(props_byte: u8, dict_size: u32) -> ArchiveResult<Self> {
        if props_byte > MAX_LZMA_PROPS_BYTE {
            return Err(ArchiveError::file_format(format!(
                "Invalid LZMA1 properties byte: 0x{props_byte:02x}"
            )));
        }
        let pb = u32::from(props_byte / (9 * 5));
        let rem = u32::from(props_byte) - pb * 45;
        let lp = rem / 9;
        let lc = rem - lp * 9;
        Self::new(lc, lp, pb, dict_size)
    }

    /// Decode standard 5-byte LZMA1 properties (`[props_byte, dict_size_le32]`).
    pub fn decode(bytes: &[u8]) -> ArchiveResult<Self> {
        if bytes.len() != LZMA1_PROPS_LEN {
            return Err(ArchiveError::file_format(format!(
                "Invalid LZMA1 properties length: expected {LZMA1_PROPS_LEN}, got {}",
                bytes.len()
            )));
        }
        let dict_size = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        Self::from_props_byte(bytes[0], dict_size)
    }

    /// Pack `(lc, lp, pb)` into the standard LZMA1 properties byte.
    #[inline]
    pub const fn props_byte(&self) -> u8 {
        ((self.pb * 5 + self.lp) * 9 + self.lc) as u8
    }

    /// Encode into the standard 5-byte LZMA1 properties representation.
    #[inline]
    pub const fn encode(&self) -> [u8; LZMA1_PROPS_LEN] {
        let d = self.dict_size.to_le_bytes();
        [self.props_byte(), d[0], d[1], d[2], d[3]]
    }

    /// Estimate decoder memory usage in KiB for these LZMA1 properties.
    pub fn decoder_memory_usage_kb(&self) -> ArchiveResult<u32> {
        lzma_get_memory_usage(self.dict_size, self.lc, self.lp).map_err(map_lzma_io_error)
    }
}

/// Decode a 1-byte LZMA2 dictionary size property (`0..=40`) into bytes.
///
/// Matches the XZ and 7zip LZMA2 property encoding specification.
pub fn decode_lzma2_dict_size(prop: u8) -> ArchiveResult<u32> {
    if prop > 40 {
        return Err(ArchiveError::file_format(format!(
            "Invalid LZMA2 dictionary size property: {prop}"
        )));
    }
    if prop == 40 {
        Ok(u32::MAX)
    } else {
        let base = 2u32 | u32::from(prop & 1);
        Ok(base << (u32::from(prop / 2) + 11))
    }
}

/// Encode a dictionary size in bytes into the smallest 1-byte LZMA2 property (`0..=40`)
/// whose decoded dictionary size is at least `dict_size`.
pub fn encode_lzma2_dict_prop(dict_size: u32) -> ArchiveResult<u8> {
    for prop in 0..=40u8 {
        if decode_lzma2_dict_size(prop)? >= dict_size {
            return Ok(prop);
        }
    }
    Err(ArchiveError::failed(
        ARCHIVE_ERRNO_MISC,
        format!("Invalid LZMA2 dictionary size: {dict_size}"),
    ))
}

/// Estimate LZMA2 decoder memory usage in KiB for `dict_size`.
#[inline]
pub fn lzma2_decoder_memory_usage_kb(dict_size: u32) -> u32 {
    lzma2_get_memory_usage(dict_size)
}

/// Decode the 1-byte LZIP coded dictionary size (header byte 5).
///
/// Matches `lzip_init()` in `archive_read_support_filter_xz.c`:
/// - low 5 bits: `log2dic` in `12..=29`
/// - high 3 bits: fraction `0..=7` subtracted as `(dicsize / 16) * fraction` when `log2dic > 12`.
pub fn decode_lzip_dict_size(encoded: u8) -> ArchiveResult<u32> {
    let log2dic = u32::from(encoded & 0x1f);
    if !(12..=29).contains(&log2dic) {
        return Err(ArchiveError::file_format(format!(
            "Invalid LZIP dictionary size code: 0x{encoded:02x}"
        )));
    }
    let mut dict_size = 1u32 << log2dic;
    if log2dic > 12 {
        let fraction = u32::from(encoded >> 5);
        dict_size -= (dict_size / 16) * fraction;
    }
    if !(LZIP_MIN_DICT_SIZE..=LZIP_MAX_DICT_SIZE).contains(&dict_size) {
        return Err(ArchiveError::file_format(format!(
            "LZIP dictionary size out of range: {dict_size}"
        )));
    }
    Ok(dict_size)
}

/// Encode a dictionary size (`4 KiB..=512 MiB`) into the 1-byte LZIP header field.
///
/// Matches `archive_compressor_xz_init_stream()` in `archive_write_add_filter_xz.c`.
pub fn encode_lzip_dict_size(dict_size: u32) -> ArchiveResult<u8> {
    if !(LZIP_MIN_DICT_SIZE..=LZIP_MAX_DICT_SIZE).contains(&dict_size) {
        return Err(ArchiveError::failed(
            ARCHIVE_ERRNO_MISC,
            format!("Unacceptable dictionary size for lzip: {dict_size}"),
        ));
    }
    let mut log2dic = 29u32;
    while log2dic >= 12 {
        if (dict_size & (1u32 << log2dic)) != 0 {
            break;
        }
        log2dic -= 1;
    }
    let wedges = if dict_size > (1u32 << log2dic) {
        log2dic += 1;
        ((1u32 << log2dic) - dict_size) / (1u32 << (log2dic - 4))
    } else {
        0
    };
    Ok((((wedges << 5) & 0xe0) | (log2dic & 0x1f)) as u8)
}

/// Map an `io::Error` produced by `lzma-rust2` or an upstream [`FilterNode`]
/// into a structured [`ArchiveError`], preserving any nested upstream error.
fn map_lzma_io_error(err: io::Error) -> ArchiveError {
    if let Some(archive_err) = err.get_ref().and_then(|e| e.downcast_ref::<ArchiveError>()) {
        return archive_err.clone();
    }
    match err.kind() {
        io::ErrorKind::OutOfMemory => ArchiveError::from_io_with_context(
            ArchiveStatus::Fatal,
            "Lzma library error: Out of memory",
            &err,
        ),
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
            ArchiveError::file_format(format!("Lzma library error: Corrupted input data ({err})"))
        }
        io::ErrorKind::UnexpectedEof => ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            format!("Lzma library error: truncated input ({err})"),
        ),
        io::ErrorKind::Unsupported => ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            format!("Lzma library error: Unsupported stream feature ({err})"),
        ),
        _ => ArchiveError::from_io_with_context(
            ArchiveStatus::Fatal,
            "Lzma decompression failed",
            &err,
        ),
    }
}

fn map_lzma_write_error(err: io::Error) -> ArchiveError {
    if let Some(archive_err) = err.get_ref().and_then(|e| e.downcast_ref::<ArchiveError>()) {
        return archive_err.clone();
    }
    ArchiveError::from_io_with_context(ArchiveStatus::Fatal, "Lzma compression failed", &err)
}

/// Small internal write buffer drained to `next: &mut dyn WriteSink` after each
/// streaming chunk so encoders run in O(1) memory.
#[derive(Debug, Default)]
struct ChunkBuffer {
    buf: Vec<u8>,
}

impl ChunkBuffer {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    fn drain_to(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.buf.is_empty() {
            let res = next.write_all(&self.buf);
            self.buf.clear();
            res?;
        }
        Ok(())
    }
}

impl Write for ChunkBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Parse libarchive's shared `compression-level` and `threads` options for
/// `xz`, `lzma`, and `lzip` write filters (`archive_compressor_xz_options`).
fn parse_common_write_option(
    compression_level: &mut u32,
    threads: &mut u32,
    key: &str,
    value: Option<&str>,
) -> ArchiveResult<OptionOutcome> {
    if key == "compression-level" {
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
        *compression_level = u32::from(bytes[0] - b'0');
        return Ok(OptionOutcome::Ok);
    }

    if key == "threads" {
        let Some(val) = value else {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "threads option requires an argument",
            ));
        };
        if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
            *threads = 1;
            return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "threads invalid"));
        }
        let parsed = match val.parse::<u32>() {
            Ok(n) if n <= i32::MAX as u32 => n,
            _ => {
                *threads = 1;
                return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "threads invalid"));
            }
        };
        *threads = if parsed == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get().min(i32::MAX as usize) as u32)
                .unwrap_or(1)
        } else {
            parsed
        };
        return Ok(OptionOutcome::Ok);
    }

    Ok(OptionOutcome::UnknownOption)
}

// ============================================================================
// XZ Read Filter & Bidder
// ============================================================================

/// Read filter bidder for `xz` streams (`\xFD7zXZ\x00`).
#[derive(Debug, Clone, Copy)]
pub struct XzReadBidder {
    mem_limit_kb: u32,
}

impl Default for XzReadBidder {
    fn default() -> Self {
        Self::new()
    }
}

impl XzReadBidder {
    /// Create a new `xz` bidder with the default 1 GiB decoder memory limit.
    #[inline]
    pub const fn new() -> Self {
        Self {
            mem_limit_kb: DEFAULT_LZMA_MEMLIMIT_KB,
        }
    }

    /// Override the decoder memory limit in KiB.
    #[inline]
    pub const fn with_mem_limit_kb(mut self, mem_limit_kb: u32) -> Self {
        self.mem_limit_kb = mem_limit_kb;
        self
    }
}

impl ReadFilterBidder for XzReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Xz
    }

    #[inline]
    fn name(&self) -> &str {
        "xz"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        // Matches xz_bidder_bid(): verify exact 6-byte XZ magic -> 48 bits.
        let Some(buf) = upstream.peek_exact(XZ_MAGIC.len())? else {
            return Ok(0);
        };
        if buf[..XZ_MAGIC.len()] == XZ_MAGIC {
            Ok(48)
        } else {
            Ok(0)
        }
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(XzReadFilter::with_mem_limit_kb(
            upstream,
            self.mem_limit_kb,
        )))
    }
}

/// Streaming pure-Rust `xz` read filter supporting concatenated streams,
/// stream padding, BCJ/Delta pre-filters, and None/CRC32/CRC64/SHA256 checks.
pub struct XzReadFilter<'a> {
    reader: XzReader<Box<FilterNode<'a>>>,
    eof: bool,
    failed: bool,
}

impl<'a> XzReadFilter<'a> {
    /// Wrap `upstream` in a streaming `xz` decompressor with the default memory limit.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self::with_mem_limit_kb(upstream, DEFAULT_LZMA_MEMLIMIT_KB)
    }

    /// Wrap `upstream` in a streaming `xz` decompressor with an explicit memory limit in KiB.
    pub fn with_mem_limit_kb(upstream: Box<FilterNode<'a>>, mem_limit_kb: u32) -> Self {
        Self {
            reader: XzReader::new_mem_limit(upstream, true, mem_limit_kb),
            eof: false,
            failed: false,
        }
    }
}

impl ReadFilter for XzReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Xz
    }

    #[inline]
    fn name(&self) -> &str {
        "xz"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if self.failed {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "xz read filter is in fatal state",
            ));
        }
        if self.eof || dst.is_empty() {
            return Ok(0);
        }
        // Fill `dst` until full or true stream EOF, matching `xz_filter_read()`
        // in `archive_read_support_filter_xz.c`, so truncated XZ stream footers
        // and trailing CRC/index errors are detected even when the logical
        // payload fits within a single output block.
        let mut written = 0usize;
        while written < dst.len() && !self.eof {
            match self.reader.read(&mut dst[written..]) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(n) => {
                    written += n;
                }
                Err(err) => {
                    self.failed = true;
                    return Err(map_lzma_io_error(err));
                }
            }
        }
        Ok(written)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.reader.inner_mut().close()
    }
}

// ============================================================================
// Raw LZMA1 (.lzma / LZMA_Alone) Read Filter & Bidder
// ============================================================================

/// Read filter bidder for legacy `.lzma` (LZMA_Alone) streams.
#[derive(Debug, Clone, Copy)]
pub struct LzmaReadBidder {
    mem_limit_kb: u32,
}

impl Default for LzmaReadBidder {
    fn default() -> Self {
        Self::new()
    }
}

impl LzmaReadBidder {
    /// Create a new `lzma` bidder with the default 1 GiB decoder memory limit.
    #[inline]
    pub const fn new() -> Self {
        Self {
            mem_limit_kb: DEFAULT_LZMA_MEMLIMIT_KB,
        }
    }

    /// Override the decoder memory limit in KiB.
    #[inline]
    pub const fn with_mem_limit_kb(mut self, mem_limit_kb: u32) -> Self {
        self.mem_limit_kb = mem_limit_kb;
        self
    }
}

impl ReadFilterBidder for LzmaReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lzma
    }

    #[inline]
    fn name(&self) -> &str {
        "lzma"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        // Matches lzma_bidder_bid() in archive_read_support_filter_xz.c.
        let Some(buffer) = upstream.peek_exact(14)? else {
            return Ok(0);
        };
        if buffer[0] > MAX_LZMA_PROPS_BYTE {
            return Ok(0);
        }
        let mut bits_checked = 0i32;
        if buffer[0] == 0x5d || buffer[0] == 0x5e {
            bits_checked += 8;
        }
        let uncompressed_size = u64::from_le_bytes([
            buffer[5], buffer[6], buffer[7], buffer[8], buffer[9], buffer[10], buffer[11],
            buffer[12],
        ]);
        if uncompressed_size == u64::MAX {
            bits_checked += 64;
        }
        let dicsize = u32::from_le_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]);
        let valid_pow2 =
            dicsize.is_power_of_two() && (0x0000_1000..=0x0800_0000).contains(&dicsize);
        let valid_1mib_fallback = (0x0030_0000..=0x03F0_0000).contains(&dicsize)
            && (dicsize & ((1 << 20) - 1)) == 0
            && bits_checked == 8 + 64;
        if valid_pow2 || valid_1mib_fallback {
            bits_checked += 32;
        } else {
            return Ok(0);
        }
        Ok(bits_checked)
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(LzmaReadFilter::with_mem_limit_kb(
            upstream,
            self.mem_limit_kb,
        )))
    }
}

struct SharedUpstream<'a>(Arc<Mutex<Box<FilterNode<'a>>>>);

impl Read for SharedUpstream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).read(buf)
    }
}

enum LzmaReadState<'a> {
    Uninit,
    Active(Box<LzmaReader<SharedUpstream<'a>>>),
    Eof,
    Failed,
}

/// Streaming pure-Rust `.lzma` (LZMA_Alone) read filter.
pub struct LzmaReadFilter<'a> {
    upstream: Arc<Mutex<Box<FilterNode<'a>>>>,
    state: LzmaReadState<'a>,
    mem_limit_kb: u32,
}

impl<'a> LzmaReadFilter<'a> {
    /// Wrap `upstream` in a streaming `.lzma` decompressor with the default memory limit.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self::with_mem_limit_kb(upstream, DEFAULT_LZMA_MEMLIMIT_KB)
    }

    /// Wrap `upstream` in a streaming `.lzma` decompressor with an explicit memory limit in KiB.
    pub fn with_mem_limit_kb(upstream: Box<FilterNode<'a>>, mem_limit_kb: u32) -> Self {
        Self {
            upstream: Arc::new(Mutex::new(upstream)),
            state: LzmaReadState::Uninit,
            mem_limit_kb,
        }
    }
}

impl ReadFilter for LzmaReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lzma
    }

    #[inline]
    fn name(&self) -> &str {
        "lzma"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if matches!(self.state, LzmaReadState::Failed) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "lzma read filter is in fatal state",
            ));
        }
        if matches!(self.state, LzmaReadState::Eof) || dst.is_empty() {
            return Ok(0);
        }

        if matches!(self.state, LzmaReadState::Uninit) {
            let reader_src = SharedUpstream(Arc::clone(&self.upstream));
            match LzmaReader::new_mem_limit(reader_src, self.mem_limit_kb, None) {
                Ok(reader) => {
                    self.state = LzmaReadState::Active(Box::new(reader));
                }
                Err(err) => {
                    self.state = LzmaReadState::Failed;
                    return Err(map_lzma_io_error(err));
                }
            }
        }

        if let LzmaReadState::Active(ref mut reader) = self.state {
            let mut written = 0usize;
            while written < dst.len() {
                match reader.read(&mut dst[written..]) {
                    Ok(0) => {
                        self.state = LzmaReadState::Eof;
                        break;
                    }
                    Ok(n) => {
                        written += n;
                    }
                    Err(err) => {
                        self.state = LzmaReadState::Failed;
                        return Err(map_lzma_io_error(err));
                    }
                }
            }
            Ok(written)
        } else {
            Ok(0)
        }
    }

    fn close(&mut self) -> ArchiveResult<()> {
        if matches!(self.state, LzmaReadState::Uninit | LzmaReadState::Active(_)) {
            self.state = LzmaReadState::Eof;
        }
        self.upstream
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .close()
    }
}

// ============================================================================
// LZIP Read Filter & Bidder (v0 and v1, multi-member concatenated streams)
// ============================================================================

/// Validate a 6-byte LZIP header and return the libarchive bid score (`48` or `0`).
fn lzip_header_bid(buf: &[u8]) -> i32 {
    if buf.len() < LZIP_HEADER_LEN {
        return 0;
    }
    if buf[..4] != LZIP_MAGIC {
        return 0;
    }
    if buf[4] != 0 && buf[4] != 1 {
        return 0;
    }
    let log2dic = buf[5] & 0x1f;
    if !(12..=29).contains(&log2dic) {
        return 0;
    }
    48
}

/// Read filter bidder for `lzip` streams (versions 0 and 1).
#[derive(Debug, Clone, Copy)]
pub struct LzipReadBidder {
    mem_limit_kb: u32,
}

impl Default for LzipReadBidder {
    fn default() -> Self {
        Self::new()
    }
}

impl LzipReadBidder {
    /// Create a new `lzip` bidder with the default 1 GiB decoder memory limit.
    #[inline]
    pub const fn new() -> Self {
        Self {
            mem_limit_kb: DEFAULT_LZMA_MEMLIMIT_KB,
        }
    }

    /// Override the decoder memory limit in KiB.
    #[inline]
    pub const fn with_mem_limit_kb(mut self, mem_limit_kb: u32) -> Self {
        self.mem_limit_kb = mem_limit_kb;
        self
    }
}

impl ReadFilterBidder for LzipReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lzip
    }

    #[inline]
    fn name(&self) -> &str {
        "lzip"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        let Some(buf) = upstream.peek_exact(LZIP_HEADER_LEN)? else {
            return Ok(0);
        };
        Ok(lzip_header_bid(buf))
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(LzipReadFilter::with_mem_limit_kb(
            upstream,
            self.mem_limit_kb,
        )))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LzipReadState {
    MemberHeader { first_member: bool },
    Payload,
    Eof,
    Failed,
}

/// Streaming pure-Rust `lzip` read filter supporting version 0 (12-byte trailer),
/// version 1 (20-byte trailer), concatenated multi-member streams, and CRC32 /
/// data-size / member-size verification.
pub struct LzipReadFilter<'a> {
    upstream: Box<FilterNode<'a>>,
    pending: Vec<u8>,
    pending_pos: usize,
    state: LzipReadState,
    lzma: Option<LzmaStream>,
    version: u8,
    crc32: Crc32,
    member_in: u64,
    member_out: u64,
    mem_limit_kb: u32,
}

impl<'a> LzipReadFilter<'a> {
    /// Wrap `upstream` in a streaming `lzip` decompressor with the default memory limit.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self::with_mem_limit_kb(upstream, DEFAULT_LZMA_MEMLIMIT_KB)
    }

    /// Wrap `upstream` in a streaming `lzip` decompressor with an explicit memory limit in KiB.
    pub fn with_mem_limit_kb(upstream: Box<FilterNode<'a>>, mem_limit_kb: u32) -> Self {
        Self {
            upstream,
            pending: Vec::new(),
            pending_pos: 0,
            state: LzipReadState::MemberHeader { first_member: true },
            lzma: None,
            version: 1,
            crc32: Crc32::new(),
            member_in: 0,
            member_out: 0,
            mem_limit_kb,
        }
    }

    /// Peek up to `out.len()` bytes across `self.pending` followed by `self.upstream`
    /// without consuming any bytes.
    fn peek_small(&mut self, out: &mut [u8]) -> ArchiveResult<usize> {
        let pend_avail = self.pending.len() - self.pending_pos;
        let from_pend = pend_avail.min(out.len());
        if from_pend > 0 {
            out[..from_pend]
                .copy_from_slice(&self.pending[self.pending_pos..self.pending_pos + from_pend]);
        }
        let rem = out.len() - from_pend;
        if rem == 0 {
            return Ok(from_pend);
        }
        let up = self.upstream.peek(rem)?;
        let from_up = up.len().min(rem);
        out[from_pend..from_pend + from_up].copy_from_slice(&up[..from_up]);
        Ok(from_pend + from_up)
    }

    /// Consume exactly `amount` bytes from `self.pending` followed by `self.upstream`.
    fn consume_bytes(&mut self, mut amount: usize) -> ArchiveResult<()> {
        let pend_avail = self.pending.len() - self.pending_pos;
        let from_pend = pend_avail.min(amount);
        self.pending_pos += from_pend;
        if self.pending_pos == self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
        }
        amount -= from_pend;
        if amount > 0 {
            self.upstream.consume(amount as u64)?;
        }
        Ok(())
    }

    /// Prepend bytes handed back by `LzmaStream::unused_input()` ahead of any
    /// remaining buffered `self.pending` bytes.
    fn prepend_pending(&mut self, unused: &[u8]) {
        if unused.is_empty() {
            return;
        }
        let tail_len = self.pending.len() - self.pending_pos;
        let mut combined = Vec::with_capacity(unused.len() + tail_len);
        combined.extend_from_slice(unused);
        combined.extend_from_slice(&self.pending[self.pending_pos..]);
        self.pending = combined;
        self.pending_pos = 0;
    }

    fn start_member(&mut self, first_member: bool) -> ArchiveResult<bool> {
        let mut hdr = [0u8; LZIP_HEADER_LEN];
        let got = self.peek_small(&mut hdr)?;
        if got < LZIP_HEADER_LEN || lzip_header_bid(&hdr) == 0 {
            if first_member {
                self.state = LzipReadState::Failed;
                return Err(ArchiveError::file_format(
                    "Lzip: Invalid or truncated member header",
                ));
            }
            self.state = LzipReadState::Eof;
            return Ok(false);
        }

        let version = hdr[4];
        let dict_size = match decode_lzip_dict_size(hdr[5]) {
            Ok(d) => d,
            Err(err) => {
                self.state = LzipReadState::Failed;
                return Err(err);
            }
        };

        let need_mem = match lzma_get_memory_usage(dict_size, 3, 0) {
            Ok(kb) => kb,
            Err(err) => {
                self.state = LzipReadState::Failed;
                return Err(map_lzma_io_error(err));
            }
        };
        if need_mem > self.mem_limit_kb {
            self.state = LzipReadState::Failed;
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Lzma library error: Out of memory (lzip dictionary requires {need_mem} KiB, limit {} KiB)",
                    self.mem_limit_kb
                ),
            ));
        }

        self.consume_bytes(LZIP_HEADER_LEN)?;

        let lzma = match LzmaStream::new(u64::MAX, 3, 0, 2, dict_size, None) {
            Ok(s) => s,
            Err(err) => {
                self.state = LzipReadState::Failed;
                return Err(map_lzma_io_error(err));
            }
        };

        self.version = version;
        self.crc32 = Crc32::new();
        self.member_in = LZIP_HEADER_LEN as u64;
        self.member_out = 0;
        self.lzma = Some(lzma);
        self.state = LzipReadState::Payload;
        Ok(true)
    }

    fn verify_trailer(&mut self) -> ArchiveResult<()> {
        let tail_len = if self.version == 0 {
            LZIP_V0_TRAILER_LEN
        } else {
            LZIP_V1_TRAILER_LEN
        };
        let mut tail = [0u8; LZIP_V1_TRAILER_LEN];
        let got = self.peek_small(&mut tail[..tail_len])?;
        if got < tail_len {
            self.state = LzipReadState::Failed;
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Lzip: Remaining data is less bytes",
            ));
        }

        let expected_crc = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]);
        let actual_crc = self.crc32.clone().finalize();
        if actual_crc != expected_crc {
            self.state = LzipReadState::Failed;
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Lzip: CRC32 error",
            ));
        }

        let expected_out = u64::from_le_bytes([
            tail[4], tail[5], tail[6], tail[7], tail[8], tail[9], tail[10], tail[11],
        ]);
        if self.member_out != expected_out {
            self.state = LzipReadState::Failed;
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Lzip: Uncompressed size error",
            ));
        }

        if self.version == 1 {
            let expected_member_size = u64::from_le_bytes([
                tail[12], tail[13], tail[14], tail[15], tail[16], tail[17], tail[18], tail[19],
            ]);
            let actual_member_size =
                self.member_in.checked_add(tail_len as u64).ok_or_else(|| {
                    self.state = LzipReadState::Failed;
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Lzip: Member size overflow")
                })?;
            if actual_member_size != expected_member_size {
                self.state = LzipReadState::Failed;
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Lzip: Member size error",
                ));
            }
        }

        self.consume_bytes(tail_len)?;

        // Check whether another concatenated LZIP member follows immediately.
        let mut next_hdr = [0u8; LZIP_HEADER_LEN];
        let next_got = self.peek_small(&mut next_hdr)?;
        if next_got == LZIP_HEADER_LEN && lzip_header_bid(&next_hdr) != 0 {
            self.state = LzipReadState::MemberHeader {
                first_member: false,
            };
        } else {
            self.state = LzipReadState::Eof;
        }
        Ok(())
    }
}

impl ReadFilter for LzipReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lzip
    }

    #[inline]
    fn name(&self) -> &str {
        "lzip"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if self.state == LzipReadState::Failed {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "lzip read filter is in fatal state",
            ));
        }
        if self.state == LzipReadState::Eof || dst.is_empty() {
            return Ok(0);
        }

        let mut min_peek: usize = 1;

        loop {
            match self.state {
                LzipReadState::Eof => return Ok(0),
                LzipReadState::Failed => {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "lzip read filter is in fatal state",
                    ));
                }
                LzipReadState::MemberHeader { first_member } => {
                    if !self.start_member(first_member)? {
                        return Ok(0);
                    }
                    min_peek = 1;
                }
                LzipReadState::Payload => {
                    let from_pending = self.pending_pos < self.pending.len();
                    let (action, avail_len, hit_upstream_eof, result) = if from_pending {
                        let lzma = self.lzma.as_mut().ok_or_else(|| {
                            self.state = LzipReadState::Failed;
                            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Lzip decoder missing")
                        })?;
                        let input = &self.pending[self.pending_pos..];
                        let res = lzma.process(input, dst, Action::Run);
                        (Action::Run, input.len(), false, res)
                    } else {
                        let up = match self.upstream.peek(min_peek) {
                            Ok(s) => s,
                            Err(err) => {
                                self.state = LzipReadState::Failed;
                                return Err(err);
                            }
                        };
                        let avail_len = up.len();
                        let hit_upstream_eof = avail_len < min_peek;
                        let action = if hit_upstream_eof {
                            Action::Finish
                        } else {
                            Action::Run
                        };
                        let lzma = self.lzma.as_mut().ok_or_else(|| {
                            self.state = LzipReadState::Failed;
                            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Lzip decoder missing")
                        })?;
                        let res = lzma.process(up, dst, action);
                        (action, avail_len, hit_upstream_eof, res)
                    };

                    let step = match result {
                        Ok(r) => r,
                        Err(err) => {
                            self.state = LzipReadState::Failed;
                            return Err(map_lzma_io_error(err));
                        }
                    };

                    if from_pending {
                        self.pending_pos += step.bytes_consumed;
                        if self.pending_pos == self.pending.len() {
                            self.pending.clear();
                            self.pending_pos = 0;
                        }
                    } else if step.bytes_consumed > 0 {
                        if let Err(err) = self.upstream.consume(step.bytes_consumed as u64) {
                            self.state = LzipReadState::Failed;
                            return Err(err);
                        }
                        min_peek = 1;
                    }

                    if step.bytes_produced > 0 {
                        self.crc32.update(&dst[..step.bytes_produced]);
                        self.member_out = self
                            .member_out
                            .checked_add(step.bytes_produced as u64)
                            .ok_or_else(|| {
                            self.state = LzipReadState::Failed;
                            ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "Lzip: Uncompressed size overflow",
                            )
                        })?;
                    }

                    if step.status == Status::StreamEnd {
                        let lzma = self.lzma.take().ok_or_else(|| {
                            self.state = LzipReadState::Failed;
                            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Lzip decoder missing")
                        })?;
                        let unused = lzma.unused_input();
                        let compressed_payload =
                            lzma.total_in().saturating_sub(unused.len() as u64);
                        self.member_in = (LZIP_HEADER_LEN as u64)
                            .checked_add(compressed_payload)
                            .ok_or_else(|| {
                            self.state = LzipReadState::Failed;
                            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Lzip: Member size overflow")
                        })?;
                        self.prepend_pending(unused);

                        // Verify trailer immediately on member completion, matching C libarchive.
                        self.verify_trailer()?;
                        min_peek = 1;
                        if step.bytes_produced > 0 {
                            return Ok(step.bytes_produced);
                        }
                        continue;
                    }

                    if step.bytes_produced > 0 {
                        return Ok(step.bytes_produced);
                    }

                    if step.bytes_consumed == 0 {
                        if from_pending {
                            // Pending slice alone wasn't enough to make progress; top it up
                            // from upstream so the decoder can see contiguous bytes.
                            let up = match self.upstream.peek(1) {
                                Ok(s) => s,
                                Err(err) => {
                                    self.state = LzipReadState::Failed;
                                    return Err(err);
                                }
                            };
                            if up.is_empty() {
                                // Feed remaining pending bytes with Action::Finish.
                                let lzma = self.lzma.as_mut().ok_or_else(|| {
                                    self.state = LzipReadState::Failed;
                                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Lzip decoder missing")
                                })?;
                                let fin = match lzma.process(
                                    &self.pending[self.pending_pos..],
                                    dst,
                                    Action::Finish,
                                ) {
                                    Ok(r) => r,
                                    Err(err) => {
                                        self.state = LzipReadState::Failed;
                                        return Err(map_lzma_io_error(err));
                                    }
                                };
                                self.pending_pos += fin.bytes_consumed;
                                if self.pending_pos == self.pending.len() {
                                    self.pending.clear();
                                    self.pending_pos = 0;
                                }
                                if fin.bytes_produced > 0 {
                                    self.crc32.update(&dst[..fin.bytes_produced]);
                                    self.member_out = self
                                        .member_out
                                        .checked_add(fin.bytes_produced as u64)
                                        .ok_or_else(|| {
                                            self.state = LzipReadState::Failed;
                                            ArchiveError::fatal(
                                                ARCHIVE_ERRNO_MISC,
                                                "Lzip: Uncompressed size overflow",
                                            )
                                        })?;
                                }
                                if fin.status == Status::StreamEnd {
                                    let lzma = self.lzma.take().ok_or_else(|| {
                                        self.state = LzipReadState::Failed;
                                        ArchiveError::fatal(
                                            ARCHIVE_ERRNO_MISC,
                                            "Lzip decoder missing",
                                        )
                                    })?;
                                    let unused = lzma.unused_input();
                                    let compressed_payload =
                                        lzma.total_in().saturating_sub(unused.len() as u64);
                                    self.member_in = (LZIP_HEADER_LEN as u64)
                                        .checked_add(compressed_payload)
                                        .ok_or_else(|| {
                                            self.state = LzipReadState::Failed;
                                            ArchiveError::fatal(
                                                ARCHIVE_ERRNO_MISC,
                                                "Lzip: Member size overflow",
                                            )
                                        })?;
                                    self.prepend_pending(unused);
                                    self.verify_trailer()?;
                                    min_peek = 1;
                                    if fin.bytes_produced > 0 {
                                        return Ok(fin.bytes_produced);
                                    }
                                    continue;
                                }
                                if fin.bytes_produced > 0 {
                                    return Ok(fin.bytes_produced);
                                }
                                if fin.bytes_consumed > 0 {
                                    continue;
                                }
                                self.state = LzipReadState::Failed;
                                return Err(ArchiveError::fatal(
                                    ARCHIVE_ERRNO_MISC,
                                    "Lzip: truncated input",
                                ));
                            } else {
                                if self.pending_pos > 0 {
                                    self.pending.drain(..self.pending_pos);
                                    self.pending_pos = 0;
                                }
                                let take = up.len().min(64);
                                let chunk = up[..take].to_vec();
                                self.upstream.consume(take as u64)?;
                                self.pending.extend_from_slice(&chunk);
                                continue;
                            }
                        }

                        if hit_upstream_eof || action == Action::Finish {
                            self.state = LzipReadState::Failed;
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "Lzip: truncated input",
                            ));
                        }
                        min_peek = avail_len.saturating_add(1);
                    }
                }
            }
        }
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.lzma = None;
        self.upstream.close()
    }
}

// ============================================================================
// XZ Write Filter
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteStageState {
    New,
    Open,
    Finished,
    Fatal,
}

/// Streaming pure-Rust `xz` write filter (`archive_write_add_filter_xz`).
pub struct XzWriteFilter {
    compression_level: u32,
    threads: u32,
    check_type: XzCheckType,
    block_size: Option<NonZeroU64>,
    pre_filters: Vec<XzPreFilter>,
    writer: Option<XzWriter<ChunkBuffer>>,
    state: WriteStageState,
}

impl Default for XzWriteFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl XzWriteFilter {
    /// Create a new `xz` write filter with preset 6 and CRC64 integrity check.
    pub const fn new() -> Self {
        Self {
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            threads: 1,
            check_type: XzCheckType::Crc64,
            block_size: None,
            pre_filters: Vec::new(),
            writer: None,
            state: WriteStageState::New,
        }
    }

    /// Set the compression preset (`0..=9`).
    #[inline]
    pub fn with_compression_level(mut self, level: u32) -> Self {
        self.compression_level = level.min(9);
        self
    }

    /// Set the XZ block integrity check type (default [`XzCheckType::Crc64`]).
    #[inline]
    pub const fn with_check_type(mut self, check_type: XzCheckType) -> Self {
        self.check_type = check_type;
        self
    }

    /// Set an optional maximum uncompressed XZ block size.
    #[inline]
    pub const fn with_block_size(mut self, block_size: Option<NonZeroU64>) -> Self {
        self.block_size = block_size;
        self
    }

    /// Append a pre-filter (Delta or BCJ) ahead of LZMA2 (at most 3 pre-filters).
    pub fn with_pre_filter(mut self, filter: XzPreFilter) -> Self {
        self.pre_filters.push(filter);
        self
    }

    /// Return the configured compression level (`0..=9`).
    #[inline]
    pub const fn compression_level(&self) -> u32 {
        self.compression_level
    }

    /// Return the configured thread count.
    #[inline]
    pub const fn threads(&self) -> u32 {
        self.threads
    }

    /// Return the configured XZ integrity check type.
    #[inline]
    pub const fn check_type(&self) -> XzCheckType {
        self.check_type
    }
}

impl WriteFilter for XzWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Xz
    }

    #[inline]
    fn name(&self) -> &str {
        "xz"
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        parse_common_write_option(&mut self.compression_level, &mut self.threads, key, value)
    }

    fn open(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state != WriteStageState::New {
            return Err(ArchiveError::programmer("xz write filter already opened"));
        }
        if self.pre_filters.len() > 3 {
            self.state = WriteStageState::Fatal;
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "XZ allows at most 3 pre-filters before LZMA2",
            ));
        }

        let mut opts = XzOptions::with_preset(self.compression_level);
        opts.set_check_sum_type(self.check_type.to_lzma_check());
        opts.set_block_size(self.block_size);
        for &pf in &self.pre_filters {
            let (filter_type, property) = pf.to_filter_config()?;
            opts.filters.push(FilterConfig {
                filter_type,
                property,
            });
        }

        let mut writer = XzWriter::new(ChunkBuffer::with_capacity(STREAM_WRITE_CHUNK_SIZE), opts)
            .map_err(|err| {
            self.state = WriteStageState::Fatal;
            map_lzma_write_error(err)
        })?;
        writer.inner_mut().drain_to(next)?;
        self.writer = Some(writer);
        self.state = WriteStageState::Open;
        Ok(())
    }

    fn write(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state != WriteStageState::Open {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "xz write filter is not open",
            ));
        }
        let Some(writer) = self.writer.as_mut() else {
            self.state = WriteStageState::Fatal;
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "xz encoder missing",
            ));
        };

        for chunk in data.chunks(STREAM_WRITE_CHUNK_SIZE) {
            if let Err(err) = writer.write_all(chunk) {
                self.state = WriteStageState::Fatal;
                return Err(map_lzma_write_error(err));
            }
            if let Err(err) = writer.inner_mut().drain_to(next) {
                self.state = WriteStageState::Fatal;
                return Err(err);
            }
        }
        Ok(())
    }

    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state != WriteStageState::Open {
            return Ok(());
        }
        if let Some(writer) = self.writer.as_mut() {
            if let Err(err) = writer.flush() {
                self.state = WriteStageState::Fatal;
                return Err(map_lzma_write_error(err));
            }
            if let Err(err) = writer.inner_mut().drain_to(next) {
                self.state = WriteStageState::Fatal;
                return Err(err);
            }
        }
        next.flush()
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state == WriteStageState::Finished {
            return Ok(());
        }
        if self.state != WriteStageState::Open {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "xz write filter is not open",
            ));
        }
        let Some(writer) = self.writer.take() else {
            self.state = WriteStageState::Fatal;
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "xz encoder missing",
            ));
        };
        let mut buf = match writer.finish() {
            Ok(b) => b,
            Err(err) => {
                self.state = WriteStageState::Fatal;
                return Err(map_lzma_write_error(err));
            }
        };
        if let Err(err) = buf.drain_to(next) {
            self.state = WriteStageState::Fatal;
            return Err(err);
        }
        self.state = WriteStageState::Finished;
        Ok(())
    }
}

// ============================================================================
// Raw LZMA1 (.lzma / LZMA_Alone) Write Filter
// ============================================================================

/// Streaming pure-Rust `.lzma` (LZMA_Alone) write filter (`archive_write_add_filter_lzma`).
pub struct LzmaWriteFilter {
    compression_level: u32,
    threads: u32,
    writer: Option<LzmaWriter<ChunkBuffer>>,
    state: WriteStageState,
}

impl Default for LzmaWriteFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl LzmaWriteFilter {
    /// Create a new `lzma` write filter with default preset 6.
    pub const fn new() -> Self {
        Self {
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            threads: 1,
            writer: None,
            state: WriteStageState::New,
        }
    }

    /// Set the compression preset (`0..=9`).
    #[inline]
    pub fn with_compression_level(mut self, level: u32) -> Self {
        self.compression_level = level.min(9);
        self
    }

    /// Return the configured compression level (`0..=9`).
    #[inline]
    pub const fn compression_level(&self) -> u32 {
        self.compression_level
    }

    /// Return the configured thread count.
    #[inline]
    pub const fn threads(&self) -> u32 {
        self.threads
    }
}

impl WriteFilter for LzmaWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lzma
    }

    #[inline]
    fn name(&self) -> &str {
        "lzma"
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        parse_common_write_option(&mut self.compression_level, &mut self.threads, key, value)
    }

    fn open(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state != WriteStageState::New {
            return Err(ArchiveError::programmer("lzma write filter already opened"));
        }
        let opts = LzmaOptions::with_preset(self.compression_level);
        let mut writer = LzmaWriter::new_use_header(
            ChunkBuffer::with_capacity(STREAM_WRITE_CHUNK_SIZE),
            &opts,
            None,
        )
        .map_err(|err| {
            self.state = WriteStageState::Fatal;
            map_lzma_write_error(err)
        })?;
        // Flush the 13-byte `.lzma` header written during initialization.
        writer.inner_mut().drain_to(next)?;
        self.writer = Some(writer);
        self.state = WriteStageState::Open;
        Ok(())
    }

    fn write(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state != WriteStageState::Open {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "lzma write filter is not open",
            ));
        }
        let Some(writer) = self.writer.as_mut() else {
            self.state = WriteStageState::Fatal;
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "lzma encoder missing",
            ));
        };

        for chunk in data.chunks(STREAM_WRITE_CHUNK_SIZE) {
            if let Err(err) = writer.write_all(chunk) {
                self.state = WriteStageState::Fatal;
                return Err(map_lzma_write_error(err));
            }
            if let Err(err) = writer.inner_mut().drain_to(next) {
                self.state = WriteStageState::Fatal;
                return Err(err);
            }
        }
        Ok(())
    }

    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state != WriteStageState::Open {
            return Ok(());
        }
        if let Some(writer) = self.writer.as_mut() {
            if let Err(err) = writer.inner_mut().drain_to(next) {
                self.state = WriteStageState::Fatal;
                return Err(err);
            }
        }
        next.flush()
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state == WriteStageState::Finished {
            return Ok(());
        }
        if self.state != WriteStageState::Open {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "lzma write filter is not open",
            ));
        }
        let Some(writer) = self.writer.take() else {
            self.state = WriteStageState::Fatal;
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "lzma encoder missing",
            ));
        };
        let mut buf = match writer.finish() {
            Ok(b) => b,
            Err(err) => {
                self.state = WriteStageState::Fatal;
                return Err(map_lzma_write_error(err));
            }
        };
        if let Err(err) = buf.drain_to(next) {
            self.state = WriteStageState::Fatal;
            return Err(err);
        }
        self.state = WriteStageState::Finished;
        Ok(())
    }
}

// ============================================================================
// LZIP Write Filter
// ============================================================================

/// Streaming pure-Rust `lzip` (version 1) write filter (`archive_write_add_filter_lzip`).
pub struct LzipWriteFilter {
    compression_level: u32,
    threads: u32,
    member_size: Option<NonZeroU64>,
    writer: Option<LzipWriter<ChunkBuffer>>,
    state: WriteStageState,
}

impl Default for LzipWriteFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl LzipWriteFilter {
    /// Create a new `lzip` write filter with default preset 6.
    pub const fn new() -> Self {
        Self {
            compression_level: DEFAULT_COMPRESSION_LEVEL,
            threads: 1,
            member_size: None,
            writer: None,
            state: WriteStageState::New,
        }
    }

    /// Set the compression preset (`0..=9`).
    #[inline]
    pub fn with_compression_level(mut self, level: u32) -> Self {
        self.compression_level = level.min(9);
        self
    }

    /// Set an optional maximum uncompressed size per LZIP member (for multi-member output).
    #[inline]
    pub const fn with_member_size(mut self, member_size: Option<NonZeroU64>) -> Self {
        self.member_size = member_size;
        self
    }

    /// Return the configured compression level (`0..=9`).
    #[inline]
    pub const fn compression_level(&self) -> u32 {
        self.compression_level
    }

    /// Return the configured thread count.
    #[inline]
    pub const fn threads(&self) -> u32 {
        self.threads
    }
}

impl WriteFilter for LzipWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lzip
    }

    #[inline]
    fn name(&self) -> &str {
        "lzip"
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        parse_common_write_option(&mut self.compression_level, &mut self.threads, key, value)
    }

    fn open(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state != WriteStageState::New {
            return Err(ArchiveError::programmer("lzip write filter already opened"));
        }
        let mut opts = LzipOptions::with_preset(self.compression_level);
        opts.set_member_size(self.member_size);
        let mut writer = LzipWriter::new(ChunkBuffer::with_capacity(STREAM_WRITE_CHUNK_SIZE), opts);
        writer.inner_mut().drain_to(next)?;
        self.writer = Some(writer);
        self.state = WriteStageState::Open;
        Ok(())
    }

    fn write(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state != WriteStageState::Open {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "lzip write filter is not open",
            ));
        }
        let Some(writer) = self.writer.as_mut() else {
            self.state = WriteStageState::Fatal;
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "lzip encoder missing",
            ));
        };

        for chunk in data.chunks(STREAM_WRITE_CHUNK_SIZE) {
            if let Err(err) = writer.write_all(chunk) {
                self.state = WriteStageState::Fatal;
                return Err(map_lzma_write_error(err));
            }
            if let Err(err) = writer.inner_mut().drain_to(next) {
                self.state = WriteStageState::Fatal;
                return Err(err);
            }
        }
        Ok(())
    }

    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state != WriteStageState::Open {
            return Ok(());
        }
        if let Some(writer) = self.writer.as_mut() {
            if let Err(err) = writer.inner_mut().drain_to(next) {
                self.state = WriteStageState::Fatal;
                return Err(err);
            }
        }
        next.flush()
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.state == WriteStageState::Finished {
            return Ok(());
        }
        if self.state != WriteStageState::Open {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "lzip write filter is not open",
            ));
        }
        let Some(writer) = self.writer.take() else {
            self.state = WriteStageState::Fatal;
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "lzip encoder missing",
            ));
        };
        let mut buf = match writer.finish() {
            Ok(b) => b,
            Err(err) => {
                self.state = WriteStageState::Fatal;
                return Err(map_lzma_write_error(err));
            }
        };
        if let Err(err) = buf.drain_to(next) {
            self.state = WriteStageState::Fatal;
            return Err(err);
        }
        self.state = WriteStageState::Finished;
        Ok(())
    }
}

// ============================================================================
// Reusable Raw LZMA1 / LZMA2 Codec Helpers (for ZIP method 14 & 7zip)
// ============================================================================

/// Streaming raw LZMA1 decoder (without `.lzma` container header), suitable for
/// ZIP method 14 and 7zip (`0x030101`).
pub struct RawLzma1Decoder<R> {
    reader: LzmaReader<R>,
}

impl<R: Read> RawLzma1Decoder<R> {
    /// Construct a raw LZMA1 decoder from parsed [`Lzma1Props`].
    ///
    /// Pass `uncompressed_size = None` when the stream is terminated by an LZMA
    /// end-of-payload marker (`u64::MAX`), or `Some(len)` when the exact
    /// uncompressed size is known.
    ///
    /// Enforces `mem_limit_kb` before allocating the LZMA dictionary.
    pub fn new(
        inner: R,
        props: Lzma1Props,
        uncompressed_size: Option<u64>,
        mem_limit_kb: u32,
    ) -> ArchiveResult<Self> {
        let props_byte = props.props_byte();
        let need_mem = lzma_get_memory_usage_by_props(props.dict_size, props_byte)
            .map_err(map_lzma_io_error)?;
        if need_mem > mem_limit_kb {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Lzma library error: Out of memory (LZMA1 requires {need_mem} KiB, limit {mem_limit_kb} KiB)"
                ),
            ));
        }
        let uncomp = uncompressed_size.unwrap_or(u64::MAX);
        let reader = LzmaReader::new_with_props(inner, uncomp, props_byte, props.dict_size, None)
            .map_err(map_lzma_io_error)?;
        Ok(Self { reader })
    }

    /// Construct a raw LZMA1 decoder directly from the standard 5-byte property block.
    pub fn from_props_bytes(
        inner: R,
        props_bytes: &[u8],
        uncompressed_size: Option<u64>,
        mem_limit_kb: u32,
    ) -> ArchiveResult<Self> {
        let props = Lzma1Props::decode(props_bytes)?;
        Self::new(inner, props, uncompressed_size, mem_limit_kb)
    }

    /// Control whether known-size raw LZMA1 streams allow stopping without
    /// strict range-coder terminal validation (defaults to `true`).
    #[inline]
    pub fn set_relaxed_end_condition(&mut self, relaxed: bool) {
        self.reader.set_relaxed_end_condition(relaxed);
    }

    /// Consume the decoder and return the underlying reader.
    #[inline]
    pub fn into_inner(self) -> R {
        self.reader.into_inner()
    }
}

impl<R: Read> Read for RawLzma1Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buf)
    }
}

/// Streaming raw LZMA1 encoder (without `.lzma` container header), suitable for
/// ZIP method 14 and 7zip (`0x030101`).
pub struct RawLzma1Encoder<W: Write> {
    writer: LzmaWriter<W>,
    props: Lzma1Props,
}

impl<W: Write> RawLzma1Encoder<W> {
    /// Construct a raw LZMA1 encoder for preset `level` (`0..=9`).
    pub fn new(inner: W, level: u32, use_end_marker: bool) -> ArchiveResult<Self> {
        let opts = LzmaOptions::with_preset(level.min(9));
        Self::from_lzma_options(inner, &opts, use_end_marker)
    }

    /// Construct a raw LZMA1 encoder for preset `level` (`0..=9`) with an
    /// explicit dictionary size (clamped to `[DICT_SIZE_MIN, DICT_SIZE_MAX]`).
    pub fn with_dict_size(
        inner: W,
        level: u32,
        dict_size: u32,
        use_end_marker: bool,
    ) -> ArchiveResult<Self> {
        let mut opts = LzmaOptions::with_preset(level.min(9));
        opts.dict_size = dict_size.clamp(DICT_SIZE_MIN, DICT_SIZE_MAX);
        Self::from_lzma_options(inner, &opts, use_end_marker)
    }

    fn from_lzma_options(
        inner: W,
        opts: &LzmaOptions,
        use_end_marker: bool,
    ) -> ArchiveResult<Self> {
        let props = Lzma1Props::new(opts.lc, opts.lp, opts.pb, opts.dict_size)?;
        let writer =
            LzmaWriter::new_no_header(inner, opts, use_end_marker).map_err(map_lzma_write_error)?;
        Ok(Self { writer, props })
    }

    /// Return the decoded [`Lzma1Props`] for this encoder.
    #[inline]
    pub const fn props(&self) -> Lzma1Props {
        self.props
    }

    /// Return the 5-byte raw LZMA1 properties header (`[props_byte, dict_size_le32]`).
    #[inline]
    pub const fn props_bytes(&self) -> [u8; LZMA1_PROPS_LEN] {
        self.props.encode()
    }

    /// Finish encoding, flush the range coder (and optional end marker), and
    /// return the inner writer.
    pub fn finish(self) -> ArchiveResult<W> {
        self.writer.finish().map_err(map_lzma_write_error)
    }
}

impl<W: Write> Write for RawLzma1Encoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// Streaming raw LZMA2 decoder (without XZ container framing), suitable for
/// 7zip (`0x21`).
pub struct RawLzma2Decoder<R> {
    reader: Lzma2Reader<R>,
}

impl<R: Read> RawLzma2Decoder<R> {
    /// Construct a raw LZMA2 decoder with an explicit dictionary size and memory limit.
    pub fn new(inner: R, dict_size: u32, mem_limit_kb: u32) -> ArchiveResult<Self> {
        let reader = Lzma2Reader::new_mem_limit(inner, dict_size, mem_limit_kb, None)
            .map_err(map_lzma_io_error)?;
        Ok(Self { reader })
    }

    /// Construct a raw LZMA2 decoder from a 1-byte LZMA2 dictionary size property (`0..=40`).
    pub fn from_prop_byte(inner: R, dict_prop: u8, mem_limit_kb: u32) -> ArchiveResult<Self> {
        let dict_size = decode_lzma2_dict_size(dict_prop)?;
        Self::new(inner, dict_size, mem_limit_kb)
    }

    /// Consume the decoder and return the underlying reader.
    #[inline]
    pub fn into_inner(self) -> R {
        self.reader.into_inner()
    }
}

impl<R: Read> Read for RawLzma2Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buf)
    }
}

/// Streaming raw LZMA2 encoder (without XZ container framing), suitable for
/// 7zip (`0x21`).
pub struct RawLzma2Encoder<W: Write> {
    writer: Lzma2Writer<W>,
    dict_size: u32,
    dict_prop: u8,
}

impl<W: Write> RawLzma2Encoder<W> {
    /// Construct a raw LZMA2 encoder for preset `level` (`0..=9`).
    pub fn new(inner: W, level: u32) -> ArchiveResult<Self> {
        let opts = Lzma2Options::with_preset(level.min(9));
        Self::from_lzma2_options(inner, opts)
    }

    /// Construct a raw LZMA2 encoder for preset `level` (`0..=9`) with an
    /// explicit dictionary size.
    pub fn with_dict_size(inner: W, level: u32, dict_size: u32) -> ArchiveResult<Self> {
        let mut opts = Lzma2Options::with_preset(level.min(9));
        opts.lzma_options.dict_size = dict_size.clamp(DICT_SIZE_MIN, DICT_SIZE_MAX);
        Self::from_lzma2_options(inner, opts)
    }

    fn from_lzma2_options(inner: W, opts: Lzma2Options) -> ArchiveResult<Self> {
        let dict_size = opts.lzma_options.dict_size;
        let dict_prop = encode_lzma2_dict_prop(dict_size)?;
        let writer = Lzma2Writer::new(inner, opts);
        Ok(Self {
            writer,
            dict_size,
            dict_prop,
        })
    }

    /// Dictionary size in bytes used by this encoder.
    #[inline]
    pub const fn dict_size(&self) -> u32 {
        self.dict_size
    }

    /// Encoded 1-byte LZMA2 dictionary size property (`0..=40`).
    #[inline]
    pub const fn dict_prop(&self) -> u8 {
        self.dict_prop
    }

    /// Finish encoding, emit the `0x00` LZMA2 end marker, and return the inner writer.
    pub fn finish(self) -> ArchiveResult<W> {
        self.writer.finish().map_err(map_lzma_write_error)
    }
}

impl<W: Write> Write for RawLzma2Encoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// Compress `data` into a raw LZMA1 stream and return `(compressed_bytes, props_5bytes)`.
pub fn compress_raw_lzma1(
    data: &[u8],
    level: u32,
    use_end_marker: bool,
) -> ArchiveResult<(Vec<u8>, [u8; LZMA1_PROPS_LEN])> {
    let mut enc = RawLzma1Encoder::new(Vec::new(), level, use_end_marker)?;
    let props = enc.props_bytes();
    enc.write_all(data).map_err(map_lzma_write_error)?;
    let out = enc.finish()?;
    Ok((out, props))
}

/// Decompress a raw LZMA1 stream using its 5-byte properties block.
pub fn decompress_raw_lzma1(
    data: &[u8],
    props_bytes: &[u8],
    uncompressed_size: Option<u64>,
    mem_limit_kb: u32,
) -> ArchiveResult<Vec<u8>> {
    let mut dec =
        RawLzma1Decoder::from_props_bytes(data, props_bytes, uncompressed_size, mem_limit_kb)?;
    let mut out = Vec::new();
    dec.read_to_end(&mut out).map_err(map_lzma_io_error)?;
    Ok(out)
}

/// Compress `data` into a raw LZMA2 stream and return `(compressed_bytes, dict_prop_byte)`.
pub fn compress_raw_lzma2(data: &[u8], level: u32) -> ArchiveResult<(Vec<u8>, u8)> {
    let mut enc = RawLzma2Encoder::new(Vec::new(), level)?;
    let dict_prop = enc.dict_prop();
    enc.write_all(data).map_err(map_lzma_write_error)?;
    let out = enc.finish()?;
    Ok((out, dict_prop))
}

/// Decompress a raw LZMA2 stream using its 1-byte dictionary size property.
pub fn decompress_raw_lzma2(
    data: &[u8],
    dict_prop: u8,
    mem_limit_kb: u32,
) -> ArchiveResult<Vec<u8>> {
    let mut dec = RawLzma2Decoder::from_prop_byte(data, dict_prop, mem_limit_kb)?;
    let mut out = Vec::new();
    dec.read_to_end(&mut out).map_err(map_lzma_io_error)?;
    Ok(out)
}

// ============================================================================
// Boxed Factory Functions (used by FilterChain / WriteFilterChain)
// ============================================================================

/// Construct a boxed `xz` read filter bidder.
pub fn xz_read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(XzReadBidder::new())
}

/// Construct a boxed `lzma` read filter bidder.
pub fn lzma_read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(LzmaReadBidder::new())
}

/// Construct a boxed `lzip` read filter bidder.
pub fn lzip_read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(LzipReadBidder::new())
}

/// Construct a boxed `xz` write filter.
pub fn xz_write_filter() -> Box<dyn WriteFilter> {
    Box::new(XzWriteFilter::new())
}

/// Construct a boxed `lzma` write filter.
pub fn lzma_write_filter() -> Box<dyn WriteFilter> {
    Box::new(LzmaWriteFilter::new())
}

/// Construct a boxed `lzip` write filter.
pub fn lzip_write_filter() -> Box<dyn WriteFilter> {
    Box::new(LzipWriteFilter::new())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::num::NonZeroU64;

    use crate::core::codes::FilterCode;
    use crate::core::error::ArchiveStatus;
    use crate::core::options::OptionOutcome;
    use crate::crypto::Crc32;

    use super::*;
    use crate::filters::chain::{FilterChain, FilterNode, WriteFilterChain};
    use crate::filters::none::{SliceReadSource, VecWriteSink};
    use crate::filters::traits::{
        BlockConfig, FilterLimits, ReadFilter, ReadFilterBidder, WriteFilter,
    };

    /// Deterministic pseudo-random payload mixing compressible runs and high-entropy bytes.
    fn mixed_payload(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let pattern = b"libarchive-rs streaming xz/lzma/lzip compression test block! ";
        while out.len() < len {
            let chunk_mode = (out.len() / 256) % 3;
            if chunk_mode == 0 {
                let take = pattern.len().min(len - out.len());
                out.extend_from_slice(&pattern[..take]);
            } else if chunk_mode == 1 {
                let take = 128usize.min(len - out.len());
                out.resize(out.len() + take, b'A');
            } else {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                out.push((state >> 56) as u8);
            }
        }
        out
    }

    /// Run a single `WriteFilter` directly into a `VecWriteSink`, writing in `chunk_size` slices.
    fn run_write_filter(
        mut filter: Box<dyn WriteFilter>,
        input: &[u8],
        chunk_size: usize,
    ) -> ArchiveResult<Vec<u8>> {
        let mut sink = VecWriteSink::new();
        filter.open(&mut sink)?;
        if chunk_size == 0 || input.is_empty() {
            filter.write(input, &mut sink)?;
        } else {
            for chunk in input.chunks(chunk_size) {
                filter.write(chunk, &mut sink)?;
            }
        }
        filter.finish(&mut sink)?;
        Ok(sink.into_inner())
    }

    /// Decompress bytes through `FilterChain` with auto-bidding, reading in `read_chunk` increments.
    fn decompress_via_chain(
        compressed: &[u8],
        code: FilterCode,
        read_chunk: usize,
    ) -> ArchiveResult<(Vec<u8>, Vec<FilterCode>)> {
        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(code)?;
        let mut chain = builder.open_slice(compressed)?;
        let codes: Vec<FilterCode> = (0..chain.filter_count())
            .filter_map(|i| chain.filter_code(i as i32))
            .collect();
        let mut out = Vec::new();
        let mut buf = vec![0u8; read_chunk.max(1)];
        loop {
            let n = chain.read_into(&mut buf)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        chain.close()?;
        Ok((out, codes))
    }

    /// Build a synthetic LZIP v0 member (6-byte header + raw LZMA1 EOS payload + 12-byte trailer).
    fn build_lzip_v0_member(payload: &[u8]) -> Vec<u8> {
        let dict_size: u32 = 64 * 1024; // 2^16 -> ds = 16
        let mut enc = RawLzma1Encoder::with_dict_size(Vec::new(), 0, dict_size, true).unwrap();
        enc.write_all(payload).unwrap();
        let compressed = enc.finish().unwrap();

        let mut crc = Crc32::new();
        crc.update(payload);
        let crc_val = crc.finalize();

        let mut out = Vec::new();
        out.extend_from_slice(&LZIP_MAGIC);
        out.push(0); // LZIP version 0
        out.push(encode_lzip_dict_size(dict_size).unwrap());
        out.extend_from_slice(&compressed);
        out.extend_from_slice(&crc_val.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        out
    }

    // ------------------------------------------------------------------------
    // XZ tests
    // ------------------------------------------------------------------------

    #[test]
    fn xz_bidder_validates_exact_magic() {
        let bidder = XzReadBidder::new();
        let mut node_ok = FilterNode::from_source(
            Box::new(SliceReadSource::new(&[
                0xFD, b'7', b'z', b'X', b'Z', 0x00, 0x00,
            ])),
            FilterLimits::default(),
        );
        assert_eq!(bidder.bid(&mut node_ok).unwrap(), 48);

        let mut node_short = FilterNode::from_source(
            Box::new(SliceReadSource::new(&[0xFD, b'7', b'z', b'X', b'Z'])),
            FilterLimits::default(),
        );
        assert_eq!(bidder.bid(&mut node_short).unwrap(), 0);

        let mut node_bad = FilterNode::from_source(
            Box::new(SliceReadSource::new(b"not an xz stream")),
            FilterLimits::default(),
        );
        assert_eq!(bidder.bid(&mut node_bad).unwrap(), 0);
    }

    #[test]
    fn xz_roundtrip_empty_small_and_streaming_large() {
        for (name, data, chunk) in [
            ("empty", Vec::new(), 1),
            ("small", b"Hello, XZ world!".to_vec(), 5),
            ("large", mixed_payload(200_000), 137),
        ] {
            let compressed = run_write_filter(
                Box::new(XzWriteFilter::new().with_compression_level(0)),
                &data,
                4096,
            )
            .unwrap();
            assert_eq!(&compressed[..6], &XZ_MAGIC, "{name}");
            let (decoded, codes) =
                decompress_via_chain(&compressed, FilterCode::Xz, chunk).unwrap();
            assert_eq!(decoded, data, "{name}");
            assert_eq!(codes, vec![FilterCode::Xz, FilterCode::None], "{name}");
        }
    }

    #[test]
    fn xz_all_check_types_and_corruption_detection() {
        let payload = b"Verify CRC32, CRC64, SHA256, and None integrity checks in XZ!".repeat(64);
        for check in [
            XzCheckType::None,
            XzCheckType::Crc32,
            XzCheckType::Crc64,
            XzCheckType::Sha256,
        ] {
            let filter = XzWriteFilter::new()
                .with_compression_level(0)
                .with_check_type(check);
            let mut compressed = run_write_filter(Box::new(filter), &payload, 1024).unwrap();
            // Stream header byte 7 encodes the check type.
            assert_eq!(compressed[7], check.as_byte());
            let (decoded, _) = decompress_via_chain(&compressed, FilterCode::Xz, 512).unwrap();
            assert_eq!(decoded, payload);

            // Corrupt the stream header CRC -> must always fail.
            let mut bad_hdr = compressed.clone();
            bad_hdr[8] ^= 0xFF;
            assert!(decompress_via_chain(&bad_hdr, FilterCode::Xz, 512).is_err());

            // Corrupt the stream footer magic -> must always fail.
            let mut bad_ftr = compressed.clone();
            let last = bad_ftr.len() - 1;
            bad_ftr[last] ^= 0x01;
            assert!(decompress_via_chain(&bad_ftr, FilterCode::Xz, 512).is_err());

            // Corrupt a byte inside the block checksum for non-None checks.
            if check != XzCheckType::None {
                // Footer is 12 bytes, index for 1 block is at least 12 bytes; flip near end of block.
                // Easier: corrupt a byte in the compressed payload or checksum -> always fails.
                let mid = compressed.len() / 2;
                compressed[mid] ^= 0x5A;
                assert!(
                    decompress_via_chain(&compressed, FilterCode::Xz, 512).is_err(),
                    "corrupted {check:?} stream must fail"
                );
            }
        }
    }

    #[test]
    fn xz_concatenated_streams_and_padding() {
        let s1 = run_write_filter(
            Box::new(
                XzWriteFilter::new()
                    .with_compression_level(0)
                    .with_check_type(XzCheckType::Crc32),
            ),
            b"first-stream-",
            64,
        )
        .unwrap();
        let s_empty = run_write_filter(
            Box::new(
                XzWriteFilter::new()
                    .with_compression_level(0)
                    .with_check_type(XzCheckType::None),
            ),
            b"",
            64,
        )
        .unwrap();
        let s2 = run_write_filter(
            Box::new(
                XzWriteFilter::new()
                    .with_compression_level(0)
                    .with_check_type(XzCheckType::Sha256),
            ),
            b"second-stream!",
            64,
        )
        .unwrap();

        let mut concat = Vec::new();
        concat.extend_from_slice(&s_empty);
        concat.extend_from_slice(&[0u8; 4]); // valid 4-byte stream padding
        concat.extend_from_slice(&s1);
        concat.extend_from_slice(&[0u8; 8]); // valid 8-byte stream padding
        concat.extend_from_slice(&s2);
        concat.extend_from_slice(&[0u8; 4]); // valid trailing 4-byte stream padding

        let (decoded, _) = decompress_via_chain(&concat, FilterCode::Xz, 7).unwrap();
        assert_eq!(decoded, b"first-stream-second-stream!");

        // Invalid trailing stream padding (not a multiple of 4 bytes) must fail.
        let mut bad_pad = concat.clone();
        bad_pad.extend_from_slice(&[0u8; 2]);
        assert!(decompress_via_chain(&bad_pad, FilterCode::Xz, 64).is_err());

        // Trailing non-XZ garbage must fail.
        let mut bad_tail = concat;
        bad_tail.extend_from_slice(b"junk");
        assert!(decompress_via_chain(&bad_tail, FilterCode::Xz, 64).is_err());
    }

    #[test]
    fn xz_multiblock_and_prefilters_delta_and_bcj() {
        let payload = mixed_payload(300_000);
        let filter = XzWriteFilter::new()
            .with_compression_level(0)
            .with_block_size(Some(NonZeroU64::new(262_144).unwrap()))
            .with_pre_filter(XzPreFilter::Delta(4));
        let compressed = run_write_filter(Box::new(filter), &payload, 8192).unwrap();
        let (decoded, _) = decompress_via_chain(&compressed, FilterCode::Xz, 4096).unwrap();
        assert_eq!(decoded, payload);

        let filter_bcj = XzWriteFilter::new()
            .with_compression_level(0)
            .with_pre_filter(XzPreFilter::BcjX86(0));
        let compressed_bcj =
            run_write_filter(Box::new(filter_bcj), &payload[..32_768], 4096).unwrap();
        let (decoded_bcj, _) = decompress_via_chain(&compressed_bcj, FilterCode::Xz, 1024).unwrap();
        assert_eq!(decoded_bcj, &payload[..32_768]);
    }

    #[test]
    fn xz_enforces_memory_limit_before_allocating() {
        let compressed = run_write_filter(
            Box::new(XzWriteFilter::new().with_compression_level(1)), // 1 MiB dict
            b"memory limit test",
            64,
        )
        .unwrap();

        let node = FilterNode::from_source(
            Box::new(SliceReadSource::new(&compressed)),
            FilterLimits::default(),
        );
        let mut filter = XzReadFilter::with_mem_limit_kb(Box::new(node), 64); // 64 KiB limit
        let mut buf = [0u8; 64];
        let err = filter.read(&mut buf).unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Out of memory"));
    }

    // ------------------------------------------------------------------------
    // Raw LZMA1 (.lzma / LZMA_Alone) tests
    // ------------------------------------------------------------------------

    #[test]
    fn lzma_bidder_scores_match_libarchive_rules() {
        let bidder = LzmaReadBidder::new();

        // Standard unknown-size 8 MiB dict with props=0x5d -> 8 + 64 + 32 = 104
        let mut hdr = [0u8; 14];
        hdr[0] = 0x5d;
        hdr[1..5].copy_from_slice(&0x0080_0000u32.to_le_bytes());
        hdr[5..13].copy_from_slice(&u64::MAX.to_le_bytes());
        {
            let mut node = FilterNode::from_source(
                Box::new(SliceReadSource::new(&hdr)),
                FilterLimits::default(),
            );
            assert_eq!(bidder.bid(&mut node).unwrap(), 104);
        }

        // Known size (42) with props=0x5d and 64 KiB dict -> 8 + 0 + 32 = 40
        hdr[1..5].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        hdr[5..13].copy_from_slice(&42u64.to_le_bytes());
        {
            let mut node2 = FilterNode::from_source(
                Box::new(SliceReadSource::new(&hdr)),
                FilterLimits::default(),
            );
            assert_eq!(bidder.bid(&mut node2).unwrap(), 40);
        }

        // Non-pow2 1 MiB multiple (3 MiB) allowed when props in {0x5d,0x5e} & size == -1
        hdr[0] = 0x5e;
        hdr[1..5].copy_from_slice(&0x0030_0000u32.to_le_bytes());
        hdr[5..13].copy_from_slice(&u64::MAX.to_le_bytes());
        {
            let mut node3 = FilterNode::from_source(
                Box::new(SliceReadSource::new(&hdr)),
                FilterLimits::default(),
            );
            assert_eq!(bidder.bid(&mut node3).unwrap(), 104);
        }

        // Invalid props (> 224) -> 0
        hdr[0] = 225;
        {
            let mut node4 = FilterNode::from_source(
                Box::new(SliceReadSource::new(&hdr)),
                FilterLimits::default(),
            );
            assert_eq!(bidder.bid(&mut node4).unwrap(), 0);
        }

        // Plain ASCII text -> 0
        let mut node5 = FilterNode::from_source(
            Box::new(SliceReadSource::new(b"plain-archive-bytes-not-lzma")),
            FilterLimits::default(),
        );
        assert_eq!(bidder.bid(&mut node5).unwrap(), 0);
    }

    #[test]
    fn lzma_roundtrip_empty_small_large_and_known_size() {
        for (name, data, chunk) in [
            ("empty", Vec::new(), 1),
            ("small", b"Hello, raw LZMA1!".to_vec(), 3),
            ("large", mixed_payload(150_000), 113),
        ] {
            let compressed = run_write_filter(
                Box::new(LzmaWriteFilter::new().with_compression_level(0)),
                &data,
                4096,
            )
            .unwrap();
            assert!(compressed.len() >= LZMA_ALONE_HEADER_LEN, "{name}");
            let (decoded, codes) =
                decompress_via_chain(&compressed, FilterCode::Lzma, chunk).unwrap();
            assert_eq!(decoded, data, "{name}");
            assert_eq!(codes, vec![FilterCode::Lzma, FilterCode::None], "{name}");
        }

        // Known uncompressed size `.lzma` stream (non-empty and empty).
        for payload in [&b""[..], &b"Known-size LZMA alone payload!"[..]] {
            let opts = LzmaOptions::with_preset(0);
            let mut enc =
                LzmaWriter::new_use_header(Vec::new(), &opts, Some(payload.len() as u64)).unwrap();
            enc.write_all(payload).unwrap();
            let compressed = enc.finish().unwrap();
            let (decoded, _) = decompress_via_chain(&compressed, FilterCode::Lzma, 9).unwrap();
            assert_eq!(decoded, payload);
        }
    }

    #[test]
    fn lzma_enforces_memory_limit_and_rejects_truncation() {
        let compressed = run_write_filter(
            Box::new(LzmaWriteFilter::new().with_compression_level(1)), // 1 MiB dict
            b"lzma memlimit test",
            64,
        )
        .unwrap();

        let node = FilterNode::from_source(
            Box::new(SliceReadSource::new(&compressed)),
            FilterLimits::default(),
        );
        let mut filter = LzmaReadFilter::with_mem_limit_kb(Box::new(node), 64);
        let mut buf = [0u8; 64];
        let err = filter.read(&mut buf).unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Out of memory"));

        // Truncated `.lzma` stream must fail.
        let truncated = &compressed[..compressed.len() - 4];
        assert!(decompress_via_chain(truncated, FilterCode::Lzma, 64).is_err());
    }

    // ------------------------------------------------------------------------
    // LZIP tests (v0, v1, concatenated members, error checks)
    // ------------------------------------------------------------------------

    #[test]
    fn lzip_bidder_and_dict_size_encoding() {
        let bidder = LzipReadBidder::new();
        for (hdr, expected) in [
            (&b"LZIP\x00\x10"[..], 48), // v0, 64 KiB
            (&b"LZIP\x01\x17"[..], 48), // v1, 8 MiB
            (&b"LZIP\x02\x17"[..], 0),  // invalid version 2
            (&b"LZIP\x01\x0B"[..], 0),  // log2dic = 11 (< 12)
            (&b"LZIP\x01\x1E"[..], 0),  // log2dic = 30 (> 29)
            (&b"LZIP\x01"[..], 0),      // too short
            (&b"NOPE\x01\x10"[..], 0),  // bad magic
        ] {
            let mut node = FilterNode::from_source(
                Box::new(SliceReadSource::new(hdr)),
                FilterLimits::default(),
            );
            assert_eq!(bidder.bid(&mut node).unwrap(), expected);
        }

        // Exact dictionary size encode/decode checks.
        assert_eq!(decode_lzip_dict_size(0x0C).unwrap(), 4 * 1024);
        assert_eq!(decode_lzip_dict_size(0xD3).unwrap(), 320 * 1024);
        assert_eq!(decode_lzip_dict_size(0x1D).unwrap(), 512 * 1024 * 1024);
        assert_eq!(encode_lzip_dict_size(4 * 1024).unwrap(), 0x0C);
        assert_eq!(encode_lzip_dict_size(320 * 1024).unwrap(), 0xD3);
        assert_eq!(encode_lzip_dict_size(512 * 1024 * 1024).unwrap(), 0x1D);
        assert!(encode_lzip_dict_size(1024).is_err());
        assert!(encode_lzip_dict_size(1024 * 1024 * 1024).is_err());
    }

    #[test]
    fn lzip_v1_roundtrip_empty_small_and_streaming_large() {
        for (name, data, chunk) in [
            ("empty", Vec::new(), 1),
            ("small", b"Hello, LZIP v1 world!".to_vec(), 1),
            ("large", mixed_payload(160_000), 97),
        ] {
            let compressed = run_write_filter(
                Box::new(LzipWriteFilter::new().with_compression_level(0)),
                &data,
                4096,
            )
            .unwrap();
            assert_eq!(&compressed[..4], &LZIP_MAGIC, "{name}");
            assert_eq!(compressed[4], 1, "{name}");
            let (decoded, codes) =
                decompress_via_chain(&compressed, FilterCode::Lzip, chunk).unwrap();
            assert_eq!(decoded, data, "{name}");
            assert_eq!(codes, vec![FilterCode::Lzip, FilterCode::None], "{name}");
        }
    }

    #[test]
    fn lzip_concatenated_mixed_v0_v1_empty_and_trailing_data() {
        let m_empty = run_write_filter(
            Box::new(LzipWriteFilter::new().with_compression_level(0)),
            b"",
            64,
        )
        .unwrap();
        let m_v0 = build_lzip_v0_member(b"version-zero-");
        let m_v1 = run_write_filter(
            Box::new(LzipWriteFilter::new().with_compression_level(0)),
            b"version-one!",
            64,
        )
        .unwrap();

        let mut combined = Vec::new();
        combined.extend_from_slice(&m_empty);
        combined.extend_from_slice(&m_v0);
        combined.extend_from_slice(&m_v1);
        // Trailing non-LZIP bytes after valid members are ignored cleanly, matching libarchive.
        combined.extend_from_slice(b"trailing-non-lzip");

        // Test with 1-byte and 64-byte read buffers to stress pending-buffer handoffs.
        for chunk in [1usize, 7, 64] {
            let (decoded, _) = decompress_via_chain(&combined, FilterCode::Lzip, chunk).unwrap();
            assert_eq!(decoded, b"version-zero-version-one!", "chunk={chunk}");
        }
    }

    #[test]
    fn lzip_detects_crc_size_member_size_truncation_and_memlimit() {
        let compressed = run_write_filter(
            Box::new(LzipWriteFilter::new().with_compression_level(1)), // 1 MiB dict
            b"Lzip trailer integrity check payload",
            64,
        )
        .unwrap();
        let len = compressed.len();

        // Corrupt CRC32 (trailer bytes 0..4)
        let mut bad_crc = compressed.clone();
        bad_crc[len - 20] ^= 0xFF;
        let err = decompress_via_chain(&bad_crc, FilterCode::Lzip, 64).unwrap_err();
        assert!(err.message().contains("CRC32"));

        // Corrupt uncompressed data size (trailer bytes 4..12)
        let mut bad_out = compressed.clone();
        bad_out[len - 16] ^= 0x01;
        let err = decompress_via_chain(&bad_out, FilterCode::Lzip, 64).unwrap_err();
        assert!(err.message().contains("Uncompressed size"));

        // Corrupt member size (trailer bytes 12..20)
        let mut bad_mem = compressed.clone();
        bad_mem[len - 8] ^= 0x01;
        let err = decompress_via_chain(&bad_mem, FilterCode::Lzip, 64).unwrap_err();
        assert!(err.message().contains("Member size"));

        // Truncated trailer
        let trunc = &compressed[..len - 5];
        let err = decompress_via_chain(trunc, FilterCode::Lzip, 64).unwrap_err();
        assert!(err.message().contains("Remaining data"));

        // Memory limit check before dictionary allocation
        let node = FilterNode::from_source(
            Box::new(SliceReadSource::new(&compressed)),
            FilterLimits::default(),
        );
        let mut filter = LzipReadFilter::with_mem_limit_kb(Box::new(node), 64);
        let mut buf = [0u8; 64];
        let err = filter.read(&mut buf).unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Out of memory"));
    }

    // ------------------------------------------------------------------------
    // Multi-layer filter chaining & write options
    // ------------------------------------------------------------------------

    #[test]
    fn multi_layer_xz_over_lzip_auto_bidding() {
        let payload = b"Nested xz(lzip(payload)) multi-layer streaming test!".repeat(20);
        let inner_lzip = run_write_filter(
            Box::new(LzipWriteFilter::new().with_compression_level(0)),
            &payload,
            256,
        )
        .unwrap();
        let outer_xz = run_write_filter(
            Box::new(XzWriteFilter::new().with_compression_level(0)),
            &inner_lzip,
            256,
        )
        .unwrap();

        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Xz).unwrap();
        builder.support_filter_by_code(FilterCode::Lzip).unwrap();
        let mut chain = builder.open_slice(&outer_xz).unwrap();
        let mut decoded = Vec::new();
        chain.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(chain.filter_count(), 3);
        assert_eq!(chain.filter_code(0), Some(FilterCode::Lzip));
        assert_eq!(chain.filter_code(1), Some(FilterCode::Xz));
        assert_eq!(chain.filter_code(2), Some(FilterCode::None));
    }

    #[test]
    fn write_filter_options_compression_level_and_threads() {
        let mut xz = XzWriteFilter::new();
        assert_eq!(xz.compression_level(), DEFAULT_COMPRESSION_LEVEL);
        assert_eq!(
            xz.set_option("compression-level", Some("0")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(xz.compression_level(), 0);
        assert_eq!(
            xz.set_option("compression-level", Some("9")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(xz.compression_level(), 9);
        for bad in [None, Some(""), Some("10"), Some("-1"), Some("x")] {
            assert_eq!(
                xz.set_option("compression-level", bad)
                    .unwrap_err()
                    .status(),
                ArchiveStatus::Failed
            );
        }

        assert_eq!(
            xz.set_option("threads", Some("4")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(xz.threads(), 4);
        assert_eq!(
            xz.set_option("threads", Some("0")).unwrap(),
            OptionOutcome::Ok
        );
        assert!(xz.threads() >= 1);
        for bad in [
            None,
            Some(""),
            Some("-2"),
            Some("abc"),
            Some("999999999999"),
        ] {
            assert_eq!(
                xz.set_option("threads", bad).unwrap_err().status(),
                ArchiveStatus::Failed
            );
        }
        assert_eq!(
            xz.set_option("unknown-opt", Some("1")).unwrap(),
            OptionOutcome::UnknownOption
        );

        // Verify WriteFilterChain dispatches options and round-trips cleanly.
        let mut lzma = LzmaWriteFilter::new();
        assert_eq!(
            lzma.set_option("compression-level", Some("1")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(lzma.compression_level(), 1);

        let mut lzip = LzipWriteFilter::new();
        assert_eq!(
            lzip.set_option("compression-level", Some("2")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(lzip.compression_level(), 2);

        // Exercise WriteFilterChain end-to-end with options.
        let mut wchain = WriteFilterChain::new(Box::new(VecWriteSink::new()))
            .with_block_config(BlockConfig::unbuffered());
        wchain.add_filter_by_name("xz").unwrap();
        assert_eq!(
            wchain
                .set_option(Some("xz"), "compression-level", Some("0"))
                .unwrap(),
            OptionOutcome::Ok
        );
        wchain.open().unwrap();
        wchain.write(b"write-chain-ok").unwrap();
        wchain.flush().unwrap();
        wchain.close().unwrap();
    }

    // ------------------------------------------------------------------------
    // Reusable raw LZMA1 / LZMA2 codec helper tests (ZIP / 7zip)
    // ------------------------------------------------------------------------

    #[test]
    fn lzma1_props_and_lzma2_dict_prop_helpers() {
        let p = Lzma1Props::new(3, 0, 2, 8 << 20).unwrap();
        assert_eq!(p.props_byte(), 0x5d);
        let encoded = p.encode();
        assert_eq!(Lzma1Props::decode(&encoded).unwrap(), p);
        assert!(p.decoder_memory_usage_kb().unwrap() >= 8 * 1024);

        assert!(Lzma1Props::decode(&[0x5d, 0, 0]).is_err());
        assert!(Lzma1Props::from_props_byte(225, 4096).is_err());

        for prop in 0..=40u8 {
            let size = decode_lzma2_dict_size(prop).unwrap();
            assert_eq!(encode_lzma2_dict_prop(size).unwrap(), prop);
        }
        assert!(decode_lzma2_dict_size(41).is_err());
        assert_eq!(decode_lzma2_dict_size(0).unwrap(), 4096);
        assert_eq!(decode_lzma2_dict_size(40).unwrap(), u32::MAX);
        assert!(lzma2_decoder_memory_usage_kb(64 * 1024) >= 64);
    }

    #[test]
    fn raw_lzma1_codec_roundtrip_eos_and_known_size() {
        for payload in [
            Vec::new(),
            b"ZIP method 14 & 7zip raw LZMA1 test payload!".to_vec(),
            mixed_payload(90_000),
        ] {
            // EOS-terminated (ZIP streaming / unknown size)
            let (comp_eos, props) = compress_raw_lzma1(&payload, 0, true).unwrap();
            let dec_eos =
                decompress_raw_lzma1(&comp_eos, &props, None, DEFAULT_LZMA_MEMLIMIT_KB).unwrap();
            assert_eq!(dec_eos, payload);

            // Known-size without EOS marker (7zip / ZIP known size)
            let (comp_sized, props2) = compress_raw_lzma1(&payload, 0, false).unwrap();
            let dec_sized = decompress_raw_lzma1(
                &comp_sized,
                &props2,
                Some(payload.len() as u64),
                DEFAULT_LZMA_MEMLIMIT_KB,
            )
            .unwrap();
            assert_eq!(dec_sized, payload);
        }

        // Memory limit rejection on raw LZMA1 decoder
        let (comp, props) = compress_raw_lzma1(b"memlimit", 1, true).unwrap();
        let err = decompress_raw_lzma1(&comp, &props, None, 64).unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Out of memory"));
    }

    #[test]
    fn raw_lzma2_codec_roundtrip_and_memlimit() {
        for payload in [
            Vec::new(),
            b"7zip raw LZMA2 stream payload".to_vec(),
            mixed_payload(120_000),
        ] {
            let (comp, prop) = compress_raw_lzma2(&payload, 0).unwrap();
            let dec = decompress_raw_lzma2(&comp, prop, DEFAULT_LZMA_MEMLIMIT_KB).unwrap();
            assert_eq!(dec, payload);
        }

        // Memory limit rejection on raw LZMA2 decoder
        let (comp, prop) = compress_raw_lzma2(b"memlimit", 1).unwrap();
        let err = decompress_raw_lzma2(&comp, prop, 64).unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Out of memory"));
    }

    #[test]
    fn default_10240_blocked_write_chain_roundtrips_all_three_filters() {
        let payload = mixed_payload(24_000);
        for (name, code) in [
            ("xz", FilterCode::Xz),
            ("lzma", FilterCode::Lzma),
            ("lzip", FilterCode::Lzip),
        ] {
            let mut out = Vec::new();
            {
                let mut wchain = WriteFilterChain::new(Box::new(
                    crate::filters::none::IoWriteSink::new(&mut out),
                ))
                .with_block_config(BlockConfig::default()); // 10240-byte zero-padded blocks
                wchain.add_filter_by_name(name).unwrap();
                wchain
                    .set_option(Some(name), "compression-level", Some("0"))
                    .unwrap();
                wchain.open().unwrap();
                wchain.write(&payload).unwrap();
                wchain.close().unwrap();
            }
            assert_eq!(out.len() % 10_240, 0, "{name} output must be 10240-padded");
            let (decoded, codes) = decompress_via_chain(&out, code, 257).unwrap();
            assert_eq!(decoded, payload, "{name} blocked roundtrip mismatch");
            assert_eq!(codes, vec![code, FilterCode::None], "{name}");
        }
    }

    #[test]
    fn lzip_write_filter_multi_member_size_roundtrip() {
        let payload = mixed_payload(300_000);
        let filter = LzipWriteFilter::new()
            .with_compression_level(0)
            .with_member_size(Some(NonZeroU64::new(262_144).unwrap()));
        let compressed = run_write_filter(Box::new(filter), &payload, 8192).unwrap();
        // Verify at least two LZIP headers exist in the output.
        let header_count = compressed.windows(4).filter(|w| *w == LZIP_MAGIC).count();
        assert!(header_count >= 2, "expected multi-member lzip stream");
        let (decoded, _) = decompress_via_chain(&compressed, FilterCode::Lzip, 73).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn unused_helper_smoke_check() {
        // Ensure zero-length read into empty buffer returns Ok(0) cleanly on all 3 read filters.
        let xz_data = run_write_filter(
            Box::new(XzWriteFilter::new().with_compression_level(0)),
            b"abc",
            16,
        )
        .unwrap();
        let mut xz_f = XzReadFilter::new(Box::new(FilterNode::from_source(
            Box::new(SliceReadSource::new(&xz_data)),
            FilterLimits::default(),
        )));
        assert_eq!(xz_f.read(&mut []).unwrap(), 0);
        let mut out = [0u8; 8];
        assert_eq!(xz_f.read(&mut out).unwrap(), 3);
        assert_eq!(&out[..3], b"abc");

        let lzma_data = run_write_filter(
            Box::new(LzmaWriteFilter::new().with_compression_level(0)),
            b"def",
            16,
        )
        .unwrap();
        let mut lzma_f = LzmaReadFilter::new(Box::new(FilterNode::from_source(
            Box::new(SliceReadSource::new(&lzma_data)),
            FilterLimits::default(),
        )));
        assert_eq!(lzma_f.read(&mut []).unwrap(), 0);
        assert_eq!(lzma_f.read(&mut out).unwrap(), 3);
        assert_eq!(&out[..3], b"def");

        let lzip_data = run_write_filter(
            Box::new(LzipWriteFilter::new().with_compression_level(0)),
            b"ghi",
            16,
        )
        .unwrap();
        let mut lzip_f = LzipReadFilter::new(Box::new(FilterNode::from_source(
            Box::new(SliceReadSource::new(&lzip_data)),
            FilterLimits::default(),
        )));
        assert_eq!(lzip_f.read(&mut []).unwrap(), 0);
        assert_eq!(lzip_f.read(&mut out).unwrap(), 3);
        assert_eq!(&out[..3], b"ghi");
        lzip_f.close().unwrap();
    }

    struct TrackingReadSource<'a> {
        inner: SliceReadSource<'a>,
        closes: Arc<std::sync::atomic::AtomicUsize>,
        close_error: Option<&'static str>,
    }

    impl crate::filters::traits::ReadSource for TrackingReadSource<'_> {
        fn read(&mut self, buf: &mut [u8]) -> ArchiveResult<usize> {
            self.inner.read(buf)
        }

        fn close(&mut self) -> ArchiveResult<()> {
            self.closes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(msg) = self.close_error {
                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
            }
            self.inner.close()
        }
    }

    #[test]
    fn xz_lzma_lzip_propagate_close_and_close_errors_across_all_states() {
        let payload = b"close propagation verification payload".repeat(8);
        let xz_wire = run_write_filter(
            Box::new(XzWriteFilter::new().with_compression_level(0)),
            &payload,
            64,
        )
        .unwrap();
        let lzma_wire = run_write_filter(
            Box::new(LzmaWriteFilter::new().with_compression_level(0)),
            &payload,
            64,
        )
        .unwrap();
        let lzip_wire = run_write_filter(
            Box::new(LzipWriteFilter::new().with_compression_level(0)),
            &payload,
            64,
        )
        .unwrap();

        for (name, code, wire) in [
            ("xz", FilterCode::Xz, &xz_wire),
            ("lzma", FilterCode::Lzma, &lzma_wire),
            ("lzip", FilterCode::Lzip, &lzip_wire),
        ] {
            use std::sync::atomic::{AtomicUsize, Ordering};
            // 1. Normal full read to EOF followed by close() propagates close() + close error.
            let closes = Arc::new(AtomicUsize::new(0));
            let src = TrackingReadSource {
                inner: SliceReadSource::new(wire),
                closes: Arc::clone(&closes),
                close_error: Some("close-time boom"),
            };
            let mut builder = FilterChain::builder();
            builder.support_filter_by_code(code).unwrap();
            let mut chain = builder.open(Box::new(src)).unwrap();
            let mut decoded = Vec::new();
            chain.read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, payload, "{name} normal read");
            assert_eq!(closes.load(Ordering::Relaxed), 0, "{name} not yet closed");
            let err = chain.close().unwrap_err();
            assert!(
                err.message().contains("close-time boom"),
                "{name} close error lost: {err}"
            );
            assert_eq!(
                closes.load(Ordering::Relaxed),
                1,
                "{name} close must run once"
            );
            // Idempotent second close
            chain.close().unwrap();
            assert_eq!(
                closes.load(Ordering::Relaxed),
                1,
                "{name} second close must be no-op"
            );

            // 2. Early close before draining stream propagates close().
            let closes_early = Arc::new(AtomicUsize::new(0));
            let src_early = TrackingReadSource {
                inner: SliceReadSource::new(wire),
                closes: Arc::clone(&closes_early),
                close_error: None,
            };
            let mut builder_early = FilterChain::builder();
            builder_early.support_filter_by_code(code).unwrap();
            let mut chain_early = builder_early.open(Box::new(src_early)).unwrap();
            chain_early.close().unwrap();
            assert_eq!(
                closes_early.load(Ordering::Relaxed),
                1,
                "{name} early close"
            );

            // 3. Truncated/failed stream followed by close() still closes upstream.
            let trunc = &wire[..wire.len() / 2];
            let closes_err = Arc::new(AtomicUsize::new(0));
            let src_err = TrackingReadSource {
                inner: SliceReadSource::new(trunc),
                closes: Arc::clone(&closes_err),
                close_error: Some("post-error close"),
            };
            let mut builder_err = FilterChain::builder();
            builder_err.append_filter_by_code(code).unwrap();
            let mut chain_err = builder_err.open(Box::new(src_err)).unwrap();
            let mut tmp = Vec::new();
            assert!(chain_err.read_to_end(&mut tmp).is_err(), "{name} truncated");
            let close_err = chain_err.close().unwrap_err();
            assert!(close_err.message().contains("post-error close"));
            assert_eq!(
                closes_err.load(Ordering::Relaxed),
                1,
                "{name} close after error"
            );
        }

        // 4. LzmaReadFilter init failure (e.g. OOM in LzmaReader::new_mem_limit)
        //    must still preserve upstream and close it cleanly.
        let lzma_lvl1 = run_write_filter(
            Box::new(LzmaWriteFilter::new().with_compression_level(1)),
            b"oom close test",
            64,
        )
        .unwrap();
        let closes_oom = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let src_oom = TrackingReadSource {
            inner: SliceReadSource::new(&lzma_lvl1),
            closes: Arc::clone(&closes_oom),
            close_error: Some("oom upstream close"),
        };
        let node = FilterNode::from_source(Box::new(src_oom), FilterLimits::default());
        let mut lzma_filter = LzmaReadFilter::with_mem_limit_kb(Box::new(node), 64);
        let mut buf = [0u8; 32];
        assert!(lzma_filter.read(&mut buf).is_err());
        let err = lzma_filter.close().unwrap_err();
        assert!(err.message().contains("oom upstream close"));
        assert_eq!(closes_oom.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn lzip_one_byte_upstream_chunks_and_truncation_do_not_spin() {
        let payload = mixed_payload(8192);
        let m1 = run_write_filter(
            Box::new(LzipWriteFilter::new().with_compression_level(0)),
            &payload,
            256,
        )
        .unwrap();
        let m2 = build_lzip_v0_member(b"-second-member-v0");

        let mut multi = Vec::new();
        multi.extend_from_slice(&m1);
        multi.extend_from_slice(&m2);

        let limits = FilterLimits::default().with_read_chunk_size(1);

        // Single-member and multi-member with 1-byte upstream source chunks & 1-byte node reads.
        for (label, wire, expected) in [
            ("single", &m1[..], payload.as_slice()),
            (
                "multi",
                &multi[..],
                &[payload.as_slice(), b"-second-member-v0"].concat()[..],
            ),
        ] {
            let mut builder = FilterChain::builder().with_limits(limits);
            builder.support_filter_by_code(FilterCode::Lzip).unwrap();
            let mut chain = builder
                .open(Box::new(SliceReadSource::new(wire).with_chunk_size(1)))
                .unwrap();
            let mut out = Vec::new();
            let mut dst = [0u8; 17];
            loop {
                let n = chain.read_into(&mut dst).unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&dst[..n]);
            }
            chain.close().unwrap();
            assert_eq!(out, expected, "1-byte chunk lzip decode failed for {label}");
        }

        // Truncated LZIP payload cut at every interesting short prefix length with 1-byte chunks
        // must fail cleanly without spinning.
        for trunc_len in [
            LZIP_HEADER_LEN,
            LZIP_HEADER_LEN + 1,
            LZIP_HEADER_LEN + 5,
            LZIP_HEADER_LEN + 7,
            m1.len() / 2,
            m1.len() - LZIP_V1_TRAILER_LEN,
            m1.len() - 1,
        ] {
            let mut builder = FilterChain::builder().with_limits(limits);
            builder.append_filter_by_code(FilterCode::Lzip).unwrap();
            let mut chain = builder
                .open(Box::new(
                    SliceReadSource::new(&m1[..trunc_len]).with_chunk_size(1),
                ))
                .unwrap();
            let mut out = Vec::new();
            let res = chain.read_to_end(&mut out);
            assert!(
                res.is_err(),
                "truncated lzip (len={trunc_len}) should fail with 1-byte chunks"
            );
            chain.close().unwrap();
        }
    }
}
