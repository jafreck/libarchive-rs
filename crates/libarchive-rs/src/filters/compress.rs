//! Pure-Rust streaming Unix `compress` (LZW `.Z`) read and write filters.
//!
//! Mirrors `libarchive/archive_read_support_filter_compress.c` and
//! `libarchive/archive_write_add_filter_compress.c` with `#![forbid(unsafe_code)]`,
//! O(1)-memory streaming, and strict bounds checking against malformed bitstreams.

use crate::core::codes::FilterCode;
use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};

use crate::filters::chain::FilterNode;
use crate::filters::traits::{ReadFilter, ReadFilterBidder, ReadStream, WriteFilter, WriteSink};

/// 2-byte magic prefix for Unix `compress` (`.Z`) streams.
pub const COMPRESS_MAGIC: [u8; 2] = [0x1f, 0x9d];

/// Header flag bit indicating block mode (dictionary reset via code 256).
const BLOCK_MODE_MASK: u8 = 0x80;

/// Reserved header flag bits that must be zero in valid `.Z` headers.
const RESERVED_BITS_MASK: u8 = 0x60;

/// Mask for the maximum code bit width (`maxbits`) stored in header byte 2.
const MAXBITS_MASK: u8 = 0x1f;

/// Maximum supported LZW code bit width in `.Z` streams.
const MAX_CODE_BITS: u32 = 16;

/// Initial LZW code bit width in `.Z` streams.
const INIT_CODE_BITS: u32 = 9;

/// Maximum dictionary capacity (`1 << 16`).
const MAX_DICT_SIZE: usize = 65_536;

/// Table-clear (dictionary reset) code in block mode.
const CLEAR_CODE: usize = 256;

/// First dynamically assigned code in block mode.
const FIRST_FREE_BLOCK_MODE: usize = 257;

/// Hash table size matching `archive_write_add_filter_compress.c` (`HSIZE = 69001`, prime, ~95% max occupancy).
const HSIZE: usize = 69_001;

/// Primary hash shift matching `archive_write_add_filter_compress.c`.
const HSHIFT: usize = 8;

/// Input byte interval between compression-ratio checks once the dictionary is full.
const CHECK_GAP: u64 = 10_000;

/// Internal read/write chunk buffer sizes.
const READ_IN_BUF_SIZE: usize = 4096;
const WRITE_OUT_BUF_SIZE: usize = 65_536;

/// Bit masks for extracting the low `0..=8` bits when packing LZW codes.
const RMASK: [u8; 9] = [0x00, 0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff];

#[inline]
const fn maxcode(bits: u32) -> usize {
    (1usize << bits) - 1
}

/// Bidder for Unix `compress (.Z)` LZW decompression.
///
/// Mirrors `compress_bidder_bid` in `archive_read_support_filter_compress.c`:
/// checks the 2-byte magic (`0x1F 0x9D`) and that reserved bits `0x20` and
/// `0x40` of the third byte are zero, returning `18` verified bits.
#[derive(Debug, Default, Clone, Copy)]
pub struct CompressReadBidder;

impl CompressReadBidder {
    /// Construct a new `compress` read filter bidder.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl ReadFilterBidder for CompressReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Compress
    }

    #[inline]
    fn name(&self) -> &str {
        "compress (.Z)"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        let Some(buf) = upstream.peek_exact(3)? else {
            return Ok(0);
        };
        if buf[0] != COMPRESS_MAGIC[0] || buf[1] != COMPRESS_MAGIC[1] {
            return Ok(0);
        }
        if (buf[2] & RESERVED_BITS_MASK) != 0 {
            return Ok(0);
        }
        Ok(18)
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(CompressReadFilter::new(upstream)))
    }
}

/// Streaming Unix `compress (.Z)` LZW decompressor.
pub struct CompressReadFilter<'a> {
    upstream: Box<FilterNode<'a>>,
    in_buf: Vec<u8>,
    in_pos: usize,
    in_len: usize,
    bit_buffer: u32,
    bits_avail: u32,
    bytes_in_section: usize,

    initialized: bool,
    use_reset_code: bool,
    end_of_stream: bool,
    maxcode: usize,
    maxcode_bits: u32,
    section_end_code: usize,
    bits: u32,
    oldcode: i32,
    finbyte: u8,

    free_ent: usize,
    suffix: Vec<u8>,
    prefix: Vec<u16>,
    stack: Vec<u8>,
}

impl<'a> CompressReadFilter<'a> {
    /// Wrap `upstream` in a streaming `.Z` decompressor.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self {
            upstream,
            in_buf: vec![0u8; READ_IN_BUF_SIZE],
            in_pos: 0,
            in_len: 0,
            bit_buffer: 0,
            bits_avail: 0,
            bytes_in_section: 0,
            initialized: false,
            use_reset_code: false,
            end_of_stream: false,
            maxcode: 0,
            maxcode_bits: 0,
            section_end_code: 0,
            bits: INIT_CODE_BITS,
            oldcode: -1,
            finbyte: 0,
            free_ent: 256,
            suffix: Vec::new(),
            prefix: Vec::new(),
            stack: Vec::new(),
        }
    }

    /// Pull the next `n` bits (`1..=16`) LSB-first from the upstream stream.
    /// Returns `Ok(None)` when EOF is reached before `n` bits are available.
    fn getbits(&mut self, n: u32) -> ArchiveResult<Option<usize>> {
        while self.bits_avail < n {
            if self.in_pos >= self.in_len {
                let read = self.upstream.read_into(&mut self.in_buf)?;
                if read == 0 {
                    return Ok(None);
                }
                self.in_pos = 0;
                self.in_len = read;
            }
            let byte = self.in_buf[self.in_pos];
            self.in_pos += 1;
            self.bit_buffer |= u32::from(byte) << self.bits_avail;
            self.bits_avail += 8;
            self.bytes_in_section = self.bytes_in_section.wrapping_add(1);
        }

        let mask = (1u32 << n) - 1;
        let code = (self.bit_buffer & mask) as usize;
        self.bit_buffer >>= n;
        self.bits_avail -= n;
        Ok(Some(code))
    }

    /// Parse the 3-byte `.Z` header and initialize the LZW dictionary.
    fn init_stream(&mut self) -> ArchiveResult<()> {
        self.initialized = true;

        let b0 = self.getbits(8)?;
        let b1 = self.getbits(8)?;
        let b2 = self.getbits(8)?;
        let (Some(b0), Some(b1), Some(b2)) = (b0, b1, b2) else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Invalid compressed data",
            ));
        };

        let flags = b2 as u8;
        let maxbits = u32::from(flags & MAXBITS_MASK);
        if b0 as u8 != COMPRESS_MAGIC[0]
            || b1 as u8 != COMPRESS_MAGIC[1]
            || (flags & RESERVED_BITS_MASK) != 0
            || maxbits > MAX_CODE_BITS
        {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Invalid compressed data",
            ));
        }

        // Section byte counting starts immediately after the 3-byte header.
        self.bytes_in_section = 0;
        self.maxcode_bits = maxbits;
        self.maxcode = 1usize << maxbits;
        self.use_reset_code = (flags & BLOCK_MODE_MASK) != 0;

        self.free_ent = if self.use_reset_code {
            FIRST_FREE_BLOCK_MODE
        } else {
            256
        };
        self.bits = INIT_CODE_BITS;
        self.section_end_code = if self.maxcode_bits <= INIT_CODE_BITS {
            self.maxcode
        } else {
            maxcode(self.bits)
        };
        self.oldcode = -1;
        self.finbyte = 0;

        self.suffix.resize(MAX_DICT_SIZE, 0);
        self.prefix.resize(MAX_DICT_SIZE, 0);
        for code in 0..256usize {
            self.prefix[code] = 0;
            self.suffix[code] = code as u8;
        }
        self.stack.clear();

        Ok(())
    }

    /// Decode the next LZW code onto `self.stack` (in reverse order).
    /// Returns `Ok(true)` if bytes were pushed, or `Ok(false)` at clean EOF.
    fn next_code(&mut self) -> ArchiveResult<bool> {
        loop {
            let Some(mut code) = self.getbits(self.bits)? else {
                return Ok(false);
            };
            let newcode = code;

            if code == CLEAR_CODE && self.use_reset_code {
                // Skip padding bytes remaining in the current `bits`-byte group.
                let bits_usize = self.bits as usize;
                let skip_bytes = (bits_usize - (self.bytes_in_section % bits_usize)) % bits_usize;
                self.bits_avail = 0;
                self.bit_buffer = 0;
                for _ in 0..skip_bytes {
                    if self.getbits(8)?.is_none() {
                        return Ok(false);
                    }
                }
                self.bytes_in_section = 0;
                self.bits = INIT_CODE_BITS;
                self.section_end_code = if self.maxcode_bits <= INIT_CODE_BITS {
                    self.maxcode
                } else {
                    maxcode(self.bits)
                };
                self.free_ent = FIRST_FREE_BLOCK_MODE;
                self.oldcode = -1;
                continue;
            }

            if code > self.free_ent || (code == self.free_ent && self.oldcode < 0) {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Invalid compressed data",
                ));
            }

            // Special KwKwK case: code == free_ent.
            if code >= self.free_ent {
                self.stack.push(self.finbyte);
                code = self.oldcode as usize;
            }

            // Walk prefix chain to emit string in reverse onto `self.stack`.
            let mut steps = 0usize;
            while code >= 256 {
                steps += 1;
                if steps > MAX_DICT_SIZE || code >= MAX_DICT_SIZE {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Invalid compressed data",
                    ));
                }
                self.stack.push(self.suffix[code]);
                code = usize::from(self.prefix[code]);
            }
            self.finbyte = code as u8;
            self.stack.push(self.finbyte);

            // Insert new dictionary entry (oldcode + finbyte) if space remains.
            let ent = self.free_ent;
            if ent < self.maxcode && self.oldcode >= 0 {
                self.prefix[ent] = self.oldcode as u16;
                self.suffix[ent] = self.finbyte;
                self.free_ent += 1;
            }
            if self.free_ent > self.section_end_code && self.bits < self.maxcode_bits {
                self.bits += 1;
                self.bytes_in_section = 0;
                if self.bits == self.maxcode_bits {
                    self.section_end_code = self.maxcode;
                } else {
                    self.section_end_code = maxcode(self.bits);
                }
            }

            self.oldcode = newcode as i32;
            return Ok(true);
        }
    }
}

impl ReadFilter for CompressReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Compress
    }

    #[inline]
    fn name(&self) -> &str {
        "compress (.Z)"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if !self.initialized {
            self.init_stream()?;
        }
        if self.end_of_stream {
            return Ok(0);
        }

        let mut written = 0usize;
        while written < dst.len() && !self.end_of_stream {
            if let Some(byte) = self.stack.pop() {
                dst[written] = byte;
                written += 1;
            } else if !self.next_code()? {
                self.end_of_stream = true;
            }
        }
        Ok(written)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.upstream.close()
    }
}

/// Streaming Unix `compress` (`.Z`, block mode, 16-bit max) write filter.
///
/// Mirrors `libarchive/archive_write_add_filter_compress.c`.
#[derive(Debug)]
pub struct CompressWriteFilter {
    in_count: u64,
    out_count: u64,
    checkpoint: u64,

    code_len: u32,
    cur_maxcode: usize,
    max_maxcode: usize,
    hashtab: Vec<i32>,
    codetab: Vec<u16>,
    first_free: usize,
    compress_ratio: i64,

    cur_code: i32,

    bit_offset: usize,
    bit_buf: u8,

    compressed: Vec<u8>,
    compressed_offset: usize,
}

impl Default for CompressWriteFilter {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl CompressWriteFilter {
    /// Construct a new Unix `compress` write filter.
    pub fn new() -> Self {
        Self {
            in_count: 0,
            out_count: 0,
            checkpoint: CHECK_GAP,
            code_len: INIT_CODE_BITS,
            cur_maxcode: maxcode(INIT_CODE_BITS),
            max_maxcode: MAX_DICT_SIZE,
            hashtab: Vec::new(),
            codetab: Vec::new(),
            first_free: FIRST_FREE_BLOCK_MODE,
            compress_ratio: 0,
            cur_code: 0,
            bit_offset: 0,
            bit_buf: 0,
            compressed: Vec::new(),
            compressed_offset: 0,
        }
    }

    fn output_byte(&mut self, c: u8, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        self.compressed[self.compressed_offset] = c;
        self.compressed_offset += 1;
        self.out_count = self.out_count.saturating_add(1);

        if self.compressed_offset == self.compressed.len() {
            let res = next.write_all(&self.compressed);
            // Always reset offset even on error (matches C safety comment).
            self.compressed_offset = 0;
            res?;
        }
        Ok(())
    }

    fn output_code(&mut self, ocode: i32, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        let clear_flg = ocode == CLEAR_CODE as i32;
        let bit_offset = self.bit_offset % 8;

        self.bit_buf |= ((ocode << bit_offset) & 0xff) as u8;
        self.output_byte(self.bit_buf, next)?;

        let mut bits = (self.code_len as usize) - (8 - bit_offset);
        let mut code = (ocode as u32) >> (8 - bit_offset);

        if bits >= 8 {
            self.output_byte((code & 0xff) as u8, next)?;
            code >>= 8;
            bits -= 8;
        }

        self.bit_offset += self.code_len as usize;
        self.bit_buf = (code as u8) & RMASK[bits];
        if self.bit_offset == (self.code_len as usize) * 8 {
            self.bit_offset = 0;
        }

        if clear_flg || self.first_free > self.cur_maxcode {
            if self.bit_offset > 0 {
                while self.bit_offset < (self.code_len as usize) * 8 {
                    self.output_byte(self.bit_buf, next)?;
                    self.bit_offset += 8;
                    self.bit_buf = 0;
                }
            }
            self.bit_buf = 0;
            self.bit_offset = 0;

            if clear_flg {
                self.code_len = INIT_CODE_BITS;
                self.cur_maxcode = maxcode(self.code_len);
            } else {
                self.code_len += 1;
                if self.code_len == MAX_CODE_BITS {
                    self.cur_maxcode = self.max_maxcode;
                } else {
                    self.cur_maxcode = maxcode(self.code_len);
                }
            }
        }

        Ok(())
    }

    fn output_flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.bit_offset.is_multiple_of(8) {
            self.output_byte(self.bit_buf, next)?;
            self.bit_buf = 0;
            self.bit_offset = 0;
        }
        Ok(())
    }
}

impl WriteFilter for CompressWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Compress
    }

    #[inline]
    fn name(&self) -> &str {
        "compress"
    }

    fn open(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        self.max_maxcode = MAX_DICT_SIZE;
        self.in_count = 0;
        self.bit_buf = 0;
        self.bit_offset = 0;
        self.out_count = 3;
        self.compress_ratio = 0;
        self.checkpoint = CHECK_GAP;
        self.code_len = INIT_CODE_BITS;
        self.cur_maxcode = maxcode(self.code_len);
        self.first_free = FIRST_FREE_BLOCK_MODE;
        self.cur_code = 0;

        self.hashtab.resize(HSIZE, -1);
        self.hashtab.fill(-1);
        self.codetab.resize(HSIZE, 0);
        self.codetab.fill(0);

        self.compressed.resize(WRITE_OUT_BUF_SIZE, 0);
        // Prime output buffer with the 3-byte Unix compress header (block mode, 16-bit max).
        self.compressed[0] = COMPRESS_MAGIC[0];
        self.compressed[1] = COMPRESS_MAGIC[1];
        self.compressed[2] = BLOCK_MODE_MASK | (MAX_CODE_BITS as u8);
        self.compressed_offset = 3;

        Ok(())
    }

    fn write(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if data.is_empty() {
            return Ok(());
        }

        let mut slice = data;
        if self.in_count == 0 {
            self.cur_code = i32::from(slice[0]);
            self.in_count = 1;
            slice = &slice[1..];
        }

        for &byte in slice {
            let c = i32::from(byte);
            self.in_count = self.in_count.saturating_add(1);
            let cur_fcode = (c << 16) | self.cur_code;
            let mut idx = ((byte as usize) << HSHIFT) ^ (self.cur_code as usize);

            if self.hashtab[idx] == cur_fcode {
                self.cur_code = i32::from(self.codetab[idx]);
                continue;
            }

            if self.hashtab[idx] >= 0 {
                let disp = if idx == 0 { 1 } else { HSIZE - idx };
                let mut matched = false;
                loop {
                    idx = if idx >= disp {
                        idx - disp
                    } else {
                        idx + HSIZE - disp
                    };
                    if self.hashtab[idx] == cur_fcode {
                        self.cur_code = i32::from(self.codetab[idx]);
                        matched = true;
                        break;
                    }
                    if self.hashtab[idx] < 0 {
                        break;
                    }
                }
                if matched {
                    continue;
                }
            }

            // No match in dictionary: emit current code and insert new entry if room.
            self.output_code(self.cur_code, next)?;
            self.cur_code = c;

            if self.first_free < self.max_maxcode {
                self.codetab[idx] = self.first_free as u16;
                self.first_free += 1;
                self.hashtab[idx] = cur_fcode;
                continue;
            }

            if self.in_count < self.checkpoint {
                continue;
            }
            self.checkpoint = self.in_count.saturating_add(CHECK_GAP);

            let ratio: i64 = if self.in_count <= 0x007f_ffff {
                self.in_count
                    .saturating_mul(256)
                    .checked_div(self.out_count)
                    .map_or_else(|| i64::from(i32::MAX), |q| q.min(i64::MAX as u64) as i64)
            } else {
                self.in_count
                    .checked_div(self.out_count / 256)
                    .map_or_else(|| i64::from(i32::MAX), |q| q.min(i64::MAX as u64) as i64)
            };

            if ratio > self.compress_ratio {
                self.compress_ratio = ratio;
            } else {
                self.compress_ratio = 0;
                self.hashtab.fill(-1);
                self.first_free = FIRST_FREE_BLOCK_MODE;
                self.output_code(CLEAR_CODE as i32, next)?;
            }
        }

        Ok(())
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.in_count != 0 {
            self.output_code(self.cur_code, next)?;
        }
        self.output_flush(next)?;
        if self.compressed_offset > 0 {
            next.write_all(&self.compressed[..self.compressed_offset])?;
            self.compressed_offset = 0;
        }
        Ok(())
    }
}

/// Construct a boxed `compress` read filter bidder.
pub fn read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(CompressReadBidder)
}

/// Construct a boxed `compress` write filter.
pub fn write_filter() -> Box<dyn WriteFilter> {
    Box::new(CompressWriteFilter::new())
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use crate::filters::chain::{FilterChain, WriteFilterChain};
    use crate::filters::traits::{BlockConfig, FilterLimits};

    use super::*;

    fn compress_bytes(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut chain = WriteFilterChain::from_writer(&mut out)
                .with_block_config(BlockConfig::unbuffered());
            chain.add_filter_by_code(FilterCode::Compress).unwrap();
            chain.open().unwrap();
            chain.write(input).unwrap();
            chain.close().unwrap();
        }
        out
    }

    fn decompress_bytes(compressed: &[u8]) -> ArchiveResult<Vec<u8>> {
        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Compress)?;
        let mut chain = builder.open_slice(compressed)?;
        assert_eq!(chain.active_filter_codes(), vec![FilterCode::Compress]);
        assert_eq!(chain.filter_name(0), Some("compress (.Z)"));
        let mut out = Vec::new();
        chain
            .read_to_end(&mut out)
            .map_err(|e| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, e.to_string()))?;
        chain.close()?;
        Ok(out)
    }

    #[test]
    fn bidder_validates_magic_and_reserved_bits() {
        let bidder = CompressReadBidder::new();
        assert_eq!(bidder.code(), FilterCode::Compress);
        assert_eq!(bidder.name(), "compress (.Z)");

        // Valid 3-byte headers (block mode & non-block mode, 9..16 bits).
        for flags in [0x90u8, 0x89, 0x8c, 0x10, 0x09] {
            let wire = [0x1f, 0x9d, flags];
            let mut chain = FilterChain::from_slice(&wire).unwrap();
            assert_eq!(bidder.bid(&mut chain).unwrap(), 18);
        }

        // Too short (< 3 bytes).
        let mut short = FilterChain::from_slice(&[0x1f, 0x9d]).unwrap();
        assert_eq!(bidder.bid(&mut short).unwrap(), 0);

        // Wrong magic.
        let mut wrong = FilterChain::from_slice(&[0x1f, 0x8b, 0x08]).unwrap();
        assert_eq!(bidder.bid(&mut wrong).unwrap(), 0);

        // Reserved bit 0x20 or 0x40 set.
        for bad_flags in [0x20u8, 0x40, 0x60, 0xb0, 0xd0] {
            let wire = [0x1f, 0x9d, bad_flags];
            let mut chain = FilterChain::from_slice(&wire).unwrap();
            assert_eq!(bidder.bid(&mut chain).unwrap(), 0);
        }
    }

    #[test]
    fn known_answer_vector_exact_wire_bytes() {
        // Hand-verified Unix .Z encoding of "AAAA" in 16-bit block mode:
        // Header: 1f 9d 90
        // 9-bit LSB codes: 0x041 ('A'), 0x101 (257 = "AA"), 0x041 ('A')
        // Packed: 41 02 06 01
        let expected_wire = [0x1f, 0x9d, 0x90, 0x41, 0x02, 0x06, 0x01];

        let encoded = compress_bytes(b"AAAA");
        assert_eq!(encoded, expected_wire);

        let decoded = decompress_bytes(&expected_wire).unwrap();
        assert_eq!(decoded, b"AAAA");
    }

    #[test]
    fn roundtrip_empty_single_and_kwkwk_cases() {
        // Empty input -> 3-byte header only.
        let empty_z = compress_bytes(b"");
        assert_eq!(empty_z, [0x1f, 0x9d, 0x90]);
        assert_eq!(decompress_bytes(&empty_z).unwrap(), b"");

        // Single byte.
        let one_z = compress_bytes(b"X");
        assert_eq!(decompress_bytes(&one_z).unwrap(), b"X");

        // Repeated bytes triggering KwKwK (code == free_ent) heavily.
        let zeros = vec![0u8; 100_000];
        let zeros_z = compress_bytes(&zeros);
        assert!(zeros_z.len() < 2_000);
        assert_eq!(decompress_bytes(&zeros_z).unwrap(), zeros);

        // Alternating pattern also exercises KwKwK.
        let alt: Vec<u8> = b"abababababababababababababab".repeat(500);
        let alt_z = compress_bytes(&alt);
        assert_eq!(decompress_bytes(&alt_z).unwrap(), alt);
    }

    #[test]
    fn roundtrip_bit_width_transitions_and_dictionary_clear_reset() {
        // First build ~180 KiB of structured data to fill all 65,536 dictionary
        // entries across 9 -> 10 -> 11 -> 12 -> 13 -> 14 -> 15 -> 16 bits, then
        // switch to high-entropy pseudo-random bytes so the compression ratio
        // drops and triggers CLEAR (code 256) with padding skip + reset to 9 bits!
        let mut payload = Vec::with_capacity(420_000);
        let mut state: u64 = 0x1234_5678_9abc_def0;

        // Phase 1: high-variety 2-byte/3-byte pairs to quickly exhaust 65,536 codes.
        for i in 0u32..110_000 {
            let a = (i & 0xff) as u8;
            let b = ((i >> 8) ^ (i.wrapping_mul(37) >> 4)) as u8;
            payload.push(a);
            payload.push(b);
        }

        // Phase 2: incompressible PRNG bytes to force ratio drop -> CLEAR code.
        for _ in 0..120_000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            payload.push((state >> 33) as u8);
        }

        // Phase 3: compressible tail after dictionary reset.
        for i in 0..80_000 {
            payload.push(b"libarchive-compress-reset-test\n"[i % 31]);
        }

        // Write in small irregular chunks to verify streaming write state.
        let mut encoded = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut encoded)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Compress).unwrap();
            wchain.open().unwrap();
            for chunk in payload.chunks(137) {
                wchain.write(chunk).unwrap();
            }
            wchain.close().unwrap();
        }

        // Read back with small read chunks to verify streaming read state.
        let mut builder = FilterChain::builder().with_limits(
            FilterLimits::default()
                .with_read_chunk_size(113)
                .with_max_decompression_ratio(None),
        );
        builder
            .support_filter_by_code(FilterCode::Compress)
            .unwrap();
        let mut rchain = builder.open_slice(&encoded).unwrap();
        let mut decoded = Vec::new();
        let mut buf = [0u8; 97];
        loop {
            let n = rchain.read_into(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            decoded.extend_from_slice(&buf[..n]);
        }
        assert_eq!(decoded, payload);
    }

    #[test]
    fn decode_non_block_mode_and_9bit_maxcode() {
        // Non-block mode (flags = 0x09 -> maxbits = 9, use_reset_code = false).
        // Codes: 0x041 ('A'), 0x100 (256 = "AA"), 0x042 ('B').
        // 9-bit LSB packing:
        // code 0: 0x041 -> bits 0..9   = 0_0100_0001
        // code 1: 0x100 -> bits 9..18  = 1_0000_0000
        // code 2: 0x042 -> bits 18..27 = 0_0100_0010
        // byte0 = 0x41
        // byte1 = (0x100 << 1) | 0 = 0x00
        // byte2 = (0x042 << 2) | (0x100 >> 7) = 0x08 | 0x02 = 0x0a
        // byte3 = 0x042 >> 6 = 0x01
        let wire = [0x1f, 0x9d, 0x09, 0x41, 0x00, 0x0a, 0x01];
        assert_eq!(decompress_bytes(&wire).unwrap(), b"AAAB");

        // 9-bit block mode stream with > 256 distinct codes so free_ent hits 512 (maxcode)
        // and must stay at 9 bits rather than jumping to 10 bits.
        let mut wire9 = vec![0x1f, 0x9d, 0x89];
        let mut bit_buf: u32 = 0;
        let mut bits_in_buf: u32 = 0;
        let mut expected = Vec::new();
        for i in 0..400u16 {
            let b = (i % 251) as u8;
            expected.push(b);
            bit_buf |= u32::from(b) << bits_in_buf;
            bits_in_buf += 9;
            while bits_in_buf >= 8 {
                wire9.push((bit_buf & 0xff) as u8);
                bit_buf >>= 8;
                bits_in_buf -= 8;
            }
        }
        if bits_in_buf > 0 {
            wire9.push((bit_buf & 0xff) as u8);
        }
        assert_eq!(decompress_bytes(&wire9).unwrap(), expected);
    }

    #[test]
    fn malformed_compress_streams_return_errors_without_panicking() {
        // maxbits > 16 (0x91 = block mode + 17 bits).
        let bad_maxbits = [0x1f, 0x9d, 0x91, 0x41, 0x00];
        let mut builder = FilterChain::builder();
        builder
            .support_filter_by_code(FilterCode::Compress)
            .unwrap();
        assert!(builder.open_slice(&bad_maxbits).is_err());

        // First code == free_ent (257) when oldcode < 0.
        // 9-bit code 257 = 0x101 -> bytes [0x01, 0x01].
        let bad_first = [0x1f, 0x9d, 0x90, 0x01, 0x01];
        let mut builder2 = FilterChain::builder();
        builder2
            .support_filter_by_code(FilterCode::Compress)
            .unwrap();
        assert!(builder2.open_slice(&bad_first).is_err());

        // Out-of-range code (> free_ent): code 400 (0x190) after 'A'.
        // code 0 = 0x041, code 1 = 0x190 -> byte0 = 0x41, byte1 = (0x190 << 1) & 0xff = 0x20, byte2 = 0x190 >> 7 = 0x03
        let bad_code = [0x1f, 0x9d, 0x90, 0x41, 0x20, 0x03];
        let mut builder3 = FilterChain::builder();
        builder3
            .support_filter_by_code(FilterCode::Compress)
            .unwrap();
        assert!(builder3.open_slice(&bad_code).is_err());

        // Truncated header explicitly appended without bidding.
        let mut builder4 = FilterChain::builder();
        builder4
            .append_filter_by_code(FilterCode::Compress)
            .unwrap();
        let mut chain4 = builder4.open_slice(&[0x1f, 0x9d]).unwrap();
        let mut sink = [0u8; 16];
        assert!(chain4.read_into(&mut sink).is_err());
    }

    #[test]
    fn compress_bomb_stopped_by_filter_limits() {
        // Compress 1 MiB of zeros into a few KiB, then enforce a strict max_output_bytes limit.
        let zeros = vec![0u8; 1024 * 1024];
        let tiny_z = compress_bytes(&zeros);
        assert!(tiny_z.len() < 8192);

        let limits = FilterLimits::default()
            .with_read_chunk_size(4096)
            .with_max_output_bytes(Some(16 * 1024))
            .with_max_decompression_ratio(None);
        let mut builder = FilterChain::builder().with_limits(limits);
        builder
            .support_filter_by_code(FilterCode::Compress)
            .unwrap();
        let mut chain = builder.open_slice(&tiny_z).unwrap();
        let mut out = Vec::new();
        let err = chain.read_to_end(&mut out).unwrap_err();
        assert!(err
            .to_string()
            .contains("Decompressed output limit exceeded"));
    }
}
