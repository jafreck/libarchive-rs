//! Pure-Rust streaming `lzop` container and LZO1X compression/decompression
//! filters with Adler32 and CRC32 header and block checksums.
//!
//! Mirrors `libarchive/archive_read_support_filter_lzop.c` and
//! `libarchive/archive_write_add_filter_lzop.c` with `#![forbid(unsafe_code)]`,
//! O(1)-memory block streaming, and full bounds checking against malformed
//! headers and LZO1X bitstreams.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::codes::FilterCode;
use crate::core::endian::{be16dec, be32dec, be32enc};
use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use crate::core::options::OptionOutcome;
use crate::crypto::crc32::crc32;

use crate::filters::chain::FilterNode;
use crate::filters::traits::{ReadFilter, ReadFilterBidder, ReadStream, WriteFilter, WriteSink};

/// 9-byte magic header for `lzop` streams (`\x89LZO\x00\r\n\x1a\n`).
pub const LZOP_HEADER_MAGIC: [u8; 9] = [0x89, 0x4c, 0x5a, 0x4f, 0x00, 0x0d, 0x0a, 0x1a, 0x0a];

/// Maximum uncompressed block size accepted when reading (`64 MiB`, matching `archive_read_support_filter_lzop.c`).
pub const LZOP_MAX_BLOCK_SIZE: usize = 64 * 1024 * 1024;

/// Default block size emitted by `LzopWriteFilter` (`256 KiB`, matching `archive_write_add_filter_lzop.c`).
pub const LZOP_WRITE_BLOCK_SIZE: usize = 256 * 1024;

// LZOP header flags matching `archive_read_support_filter_lzop.c`.
const FLAG_ADLER32_UNCOMPRESSED: u32 = 0x0001;
const FLAG_ADLER32_COMPRESSED: u32 = 0x0002;
const FLAG_EXTRA_FIELD: u32 = 0x0040;
const FLAG_CRC32_UNCOMPRESSED: u32 = 0x0100;
const FLAG_CRC32_COMPRESSED: u32 = 0x0200;
const FLAG_FILTER: u32 = 0x0800;
const FLAG_CRC32_HEADER: u32 = 0x1000;

/// Default flags written by `LzopWriteFilter`:
/// OS Unix (`0x0300_0000`) | Stdout (`0x08`) | Stdin (`0x04`) | Adler32 uncompressed (`0x01`).
const DEFAULT_WRITE_FLAGS: u32 = 0x0300_000d;

/// Size of the standard 38-byte LZOP header written by `LzopWriteFilter`.
const WRITE_HEADER_LEN: usize = 38;

/// Chunk increment used when reading untrusted block payloads so truncated
/// headers claiming huge block sizes never trigger large allocations upfront.
const READ_ALLOC_STEP: usize = 256 * 1024;

// LZO1X constants.
const M2_MAX_OFFSET: usize = 0x0800; // 2048
const M3_MAX_OFFSET: usize = 0x4000; // 16384
const M4_MAX_OFFSET: usize = 0xbfff; // 49151
const M2_MAX_LEN: usize = 8;
const M3_MAX_LEN: usize = 33;
const M4_MAX_LEN: usize = 9;

/// Hash table size for LZO1X-1 compression (`1 << 14 = 16384` entries).
const LZO_HASH_BITS: usize = 14;
const LZO_HASH_SIZE: usize = 1 << LZO_HASH_BITS;
const LZO_HASH_MULT: u32 = 0x1824_429d;

/// LZO compression method identifiers stored in the LZOP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum LzoMethod {
    Lzo1x1 = 1,
    Lzo1x1_15 = 2,
    Lzo1x999 = 3,
}

/// Compute the standard Adler-32 checksum (initial value `1`, matching zlib and `lzo_adler32`).
#[must_use]
pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    // Largest chunk length where `s2` cannot overflow `u32` even if every byte is 0xFF.
    const NMAX: usize = 5552;

    let mut s1: u32 = 1;
    let mut s2: u32 = 0;

    for chunk in data.chunks(NMAX) {
        for &b in chunk {
            s1 += u32::from(b);
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }

    (s2 << 16) | s1
}

/// Structured error returned by raw [`lzo1x_decompress_safe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzoError {
    /// Compressed input ended prematurely.
    InputUnderrun,
    /// Trailing unconsumed bytes remained after the LZO1X EOF marker.
    InputNotConsumed,
    /// Decompressed output would exceed the destination buffer.
    OutputOverrun,
    /// Match back-reference pointed before the start of the output buffer.
    LookbehindUnderrun,
    /// Malformed control byte or invalid EOF marker.
    CorruptedData,
}

impl LzoError {
    fn description(self) -> &'static str {
        match self {
            Self::InputUnderrun => "lzop decompression failed: input underrun",
            Self::InputNotConsumed => "lzop decompression failed: trailing unconsumed input",
            Self::OutputOverrun => "lzop decompression failed: output overrun",
            Self::LookbehindUnderrun => "lzop decompression failed: lookbehind underrun",
            Self::CorruptedData => "lzop decompression failed: corrupted data",
        }
    }
}

#[inline]
fn read_byte(input: &[u8], ip: &mut usize) -> Result<u8, LzoError> {
    let b = *input.get(*ip).ok_or(LzoError::InputUnderrun)?;
    *ip += 1;
    Ok(b)
}

#[inline]
fn read_zero_ext(
    input: &[u8],
    ip: &mut usize,
    base: usize,
    max_len: usize,
) -> Result<usize, LzoError> {
    let mut total = base;
    loop {
        let b = read_byte(input, ip)?;
        if b != 0 {
            total = total
                .checked_add(usize::from(b))
                .ok_or(LzoError::OutputOverrun)?;
            if total > max_len {
                return Err(LzoError::OutputOverrun);
            }
            return Ok(total);
        }
        total = total.checked_add(255).ok_or(LzoError::OutputOverrun)?;
        if total > max_len {
            return Err(LzoError::OutputOverrun);
        }
    }
}

#[inline]
fn copy_literals(
    input: &[u8],
    ip: &mut usize,
    out: &mut [u8],
    op: &mut usize,
    count: usize,
) -> Result<(), LzoError> {
    let in_end = ip.checked_add(count).ok_or(LzoError::InputUnderrun)?;
    let out_end = op.checked_add(count).ok_or(LzoError::OutputOverrun)?;
    let src = input.get(*ip..in_end).ok_or(LzoError::InputUnderrun)?;
    let dst = out.get_mut(*op..out_end).ok_or(LzoError::OutputOverrun)?;
    dst.copy_from_slice(src);
    *ip = in_end;
    *op = out_end;
    Ok(())
}

#[inline]
fn copy_match(
    out: &mut [u8],
    op: &mut usize,
    distance: usize,
    length: usize,
) -> Result<(), LzoError> {
    if distance == 0 || distance > *op {
        return Err(LzoError::LookbehindUnderrun);
    }
    let out_end = op.checked_add(length).ok_or(LzoError::OutputOverrun)?;
    if out_end > out.len() {
        return Err(LzoError::OutputOverrun);
    }
    let src_start = *op - distance;
    if distance >= length {
        out.copy_within(src_start..src_start + length, *op);
    } else {
        for i in 0..length {
            let b = out[src_start + i];
            out[*op + i] = b;
        }
    }
    *op = out_end;
    Ok(())
}

/// Pure-Rust, bounds-checked LZO1X decompressor matching `lzo1x_decompress_safe`.
///
/// Decodes `input` into `out` and returns the number of decompressed bytes
/// written. Fails cleanly with [`LzoError`] on any truncation, trailing bytes,
/// lookbehind underrun, or output overrun without panicking.
pub fn lzo1x_decompress_safe(input: &[u8], out: &mut [u8]) -> Result<usize, LzoError> {
    #[derive(Clone, Copy)]
    enum State {
        Top,
        AfterLongLiterals,
        Match(u8),
    }

    if input.is_empty() {
        return Err(LzoError::InputUnderrun);
    }

    let mut ip: usize = 0;
    let mut op: usize = 0;
    let max_out = out.len();

    // Handle initial literal-run shortcut (`first_byte > 17`).
    let mut state = if input[0] > 17 {
        let lit = usize::from(input[0] - 17);
        ip = 1;
        copy_literals(input, &mut ip, out, &mut op, lit)?;
        if lit < 4 {
            let t = read_byte(input, &mut ip)?;
            State::Match(t)
        } else {
            State::AfterLongLiterals
        }
    } else {
        State::Top
    };

    loop {
        match state {
            State::Top => {
                let t = read_byte(input, &mut ip)?;
                if t >= 16 {
                    state = State::Match(t);
                    continue;
                }
                let lit_base = if t == 0 {
                    read_zero_ext(input, &mut ip, 15, max_out)?
                } else {
                    usize::from(t)
                };
                let lit_len = lit_base.checked_add(3).ok_or(LzoError::OutputOverrun)?;
                copy_literals(input, &mut ip, out, &mut op, lit_len)?;
                state = State::AfterLongLiterals;
            }
            State::AfterLongLiterals => {
                let t = read_byte(input, &mut ip)?;
                if t >= 16 {
                    state = State::Match(t);
                    continue;
                }
                // Long-distance 3-byte M1 match after >= 4 literals.
                let next = read_byte(input, &mut ip)?;
                let distance = 1 + M2_MAX_OFFSET + usize::from(t >> 2) + (usize::from(next) << 2);
                copy_match(out, &mut op, distance, 3)?;
                let trailing = usize::from(t & 3);
                if trailing == 0 {
                    state = State::Top;
                } else {
                    copy_literals(input, &mut ip, out, &mut op, trailing)?;
                    let next_t = read_byte(input, &mut ip)?;
                    state = State::Match(next_t);
                }
            }
            State::Match(t) => {
                let (distance, match_len, trailing) = if t >= 64 {
                    // M2 match: length 3..=8, distance 1..=2048.
                    let next = read_byte(input, &mut ip)?;
                    let dist = 1 + usize::from((t >> 2) & 7) + (usize::from(next) << 3);
                    let len = usize::from(t >> 5) + 1;
                    (dist, len, usize::from(t & 3))
                } else if t >= 32 {
                    // M3 match: length >= 3, distance 1..=16384.
                    let base = usize::from(t & 31);
                    let len_minus_2 = if base == 0 {
                        read_zero_ext(input, &mut ip, 31, max_out)?
                    } else {
                        base
                    };
                    let b0 = read_byte(input, &mut ip)?;
                    let b1 = read_byte(input, &mut ip)?;
                    let dist = 1 + usize::from(b0 >> 2) + (usize::from(b1) << 6);
                    let len = len_minus_2.checked_add(2).ok_or(LzoError::OutputOverrun)?;
                    (dist, len, usize::from(b0 & 3))
                } else if t >= 16 {
                    // M4 match (length >= 3, distance 16385..=49151) or EOF marker.
                    let high_dist = usize::from(t & 8) << 11;
                    let base = usize::from(t & 7);
                    let len_minus_2 = if base == 0 {
                        read_zero_ext(input, &mut ip, 7, max_out)?
                    } else {
                        base
                    };
                    let b0 = read_byte(input, &mut ip)?;
                    let b1 = read_byte(input, &mut ip)?;
                    let low_dist = usize::from(b0 >> 2) + (usize::from(b1) << 6);
                    let raw_dist = high_dist + low_dist;
                    if raw_dist == 0 {
                        // EOF marker must have base == 1 (`17, 0, 0`) and consume all input.
                        if len_minus_2 != 1 {
                            return Err(LzoError::CorruptedData);
                        }
                        if ip < input.len() {
                            return Err(LzoError::InputNotConsumed);
                        }
                        return Ok(op);
                    }
                    let dist = raw_dist + M3_MAX_OFFSET;
                    let len = len_minus_2.checked_add(2).ok_or(LzoError::OutputOverrun)?;
                    (dist, len, usize::from(b0 & 3))
                } else {
                    // M1 short 2-byte match: length 2, distance 1..=1024.
                    let next = read_byte(input, &mut ip)?;
                    let dist = 1 + usize::from(t >> 2) + (usize::from(next) << 2);
                    (dist, 2, usize::from(t & 3))
                };

                copy_match(out, &mut op, distance, match_len)?;
                if trailing == 0 {
                    state = State::Top;
                } else {
                    copy_literals(input, &mut ip, out, &mut op, trailing)?;
                    let next_t = read_byte(input, &mut ip)?;
                    state = State::Match(next_t);
                }
            }
        }
    }
}

#[inline]
fn lzo_hash4(data: &[u8], pos: usize) -> usize {
    let v = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
    (v.wrapping_mul(LZO_HASH_MULT) >> (32 - LZO_HASH_BITS)) as usize
}

#[inline]
fn push_zero_ext(out: &mut Vec<u8>, mut rem: usize) {
    while rem > 255 {
        out.push(0);
        rem -= 255;
    }
    out.push(rem as u8);
}

#[inline]
fn emit_top_literal_run(out: &mut Vec<u8>, literals: &[u8]) {
    let t = literals.len();
    debug_assert!(t >= 4);
    if t <= 18 {
        out.push((t - 3) as u8);
    } else {
        out.push(0);
        push_zero_ext(out, t - 18);
    }
    out.extend_from_slice(literals);
}

#[inline]
fn emit_pending_literals(out: &mut Vec<u8>, literals: &[u8], last_trailing_idx: Option<usize>) {
    let t = literals.len();
    if t == 0 {
        return;
    }
    match last_trailing_idx {
        None => {
            // Very start of LZO1X block.
            if t <= 238 {
                out.push((t + 17) as u8);
                out.extend_from_slice(literals);
            } else {
                emit_top_literal_run(out, literals);
            }
        }
        Some(idx) => {
            if t <= 3 {
                out[idx] |= t as u8;
                out.extend_from_slice(literals);
            } else {
                emit_top_literal_run(out, literals);
            }
        }
    }
}

#[inline]
fn emit_match(out: &mut Vec<u8>, distance: usize, match_len: usize) -> usize {
    debug_assert!((3..=usize::MAX).contains(&match_len));
    debug_assert!((1..=M4_MAX_OFFSET).contains(&distance));

    if distance <= M2_MAX_OFFSET && match_len <= M2_MAX_LEN {
        // M2: 2 bytes (`byte0` holds length + low 3 offset bits + 2 trailing-lit bits).
        let d = distance - 1;
        let b0 = (((match_len - 1) << 5) | ((d & 7) << 2)) as u8;
        let b1 = (d >> 3) as u8;
        let trailing_idx = out.len();
        out.push(b0);
        out.push(b1);
        trailing_idx
    } else if distance <= M3_MAX_OFFSET {
        // M3: opcode (`32..=63`) + optional zero-ext + 2 offset bytes (`b0` holds trailing bits).
        let len_enc = match_len - 2;
        if match_len <= M3_MAX_LEN {
            out.push((32 | len_enc) as u8);
        } else {
            out.push(32);
            push_zero_ext(out, len_enc - 31);
        }
        let d = distance - 1;
        let b0 = ((d & 63) << 2) as u8;
        let b1 = (d >> 6) as u8;
        let trailing_idx = out.len();
        out.push(b0);
        out.push(b1);
        trailing_idx
    } else {
        // M4: opcode (`16..=31`) + optional zero-ext + 2 offset bytes (`b0` holds trailing bits).
        let d = distance - M3_MAX_OFFSET;
        let h_bit = ((d & 0x4000) >> 11) as u8;
        let len_enc = match_len - 2;
        if match_len <= M4_MAX_LEN {
            out.push(16 | h_bit | (len_enc as u8));
        } else {
            out.push(16 | h_bit);
            push_zero_ext(out, len_enc - 7);
        }
        let b0 = ((d & 63) << 2) as u8;
        let b1 = ((d >> 6) & 0xff) as u8;
        let trailing_idx = out.len();
        out.push(b0);
        out.push(b1);
        trailing_idx
    }
}

/// Reusable workspace for pure-Rust LZO1X compression.
#[derive(Debug, Default)]
struct LzoCompressorWork {
    /// Single-slot hash table (levels 1..=6) or head of hash chain (levels 7..=9).
    head: Vec<u32>,
    /// Previous-position chain links for higher compression levels (7..=9).
    prev: Vec<u32>,
}

impl LzoCompressorWork {
    fn reset(&mut self, input_len: usize, use_chains: bool) {
        self.head.resize(LZO_HASH_SIZE, u32::MAX);
        self.head.fill(u32::MAX);
        if use_chains {
            self.prev.resize(input_len, u32::MAX);
            self.prev.fill(u32::MAX);
        }
    }
}

fn lzo1x_compress_with_work(
    input: &[u8],
    out: &mut Vec<u8>,
    level: u8,
    work: &mut LzoCompressorWork,
) {
    out.clear();
    let len = input.len();
    if len == 0 {
        out.extend_from_slice(&[17, 0, 0]);
        return;
    }

    let use_chains = level >= 7 && len <= u32::MAX as usize;
    work.reset(len, use_chains);

    let max_chain: usize = match level {
        7 => 8,
        8 => 16,
        9 => 32,
        _ => 1,
    };

    let mut ii: usize = 0;
    let mut ip: usize = 0;
    let mut last_trailing_idx: Option<usize> = None;

    if !use_chains {
        // Fast single-slot LZO1X-1 style hash compressor.
        let accel_shift: u32 = if level <= 1 { 4 } else { 5 };
        while ip + 4 <= len {
            let h = lzo_hash4(input, ip);
            let cand = work.head[h];
            work.head[h] = ip as u32;

            if cand != u32::MAX {
                let cand = cand as usize;
                let dist = ip - cand;
                if dist <= M4_MAX_OFFSET && input[cand..cand + 4] == input[ip..ip + 4] {
                    let mut mlen = 4usize;
                    while ip + mlen < len && input[cand + mlen] == input[ip + mlen] {
                        mlen += 1;
                    }
                    emit_pending_literals(out, &input[ii..ip], last_trailing_idx);
                    last_trailing_idx = Some(emit_match(out, dist, mlen));
                    ip += mlen;
                    ii = ip;
                    continue;
                }
            }

            let step = 1 + ((ip - ii) >> accel_shift);
            ip += step;
        }
    } else {
        // Deeper hash-chain search (levels 7..=9) with lazy evaluation.
        while ip + 4 <= len {
            let h = lzo_hash4(input, ip);
            let mut cand = work.head[h];
            work.prev[ip] = cand;
            work.head[h] = ip as u32;

            let mut best_len = 3usize;
            let mut best_dist = 0usize;
            let mut probes = 0usize;

            while cand != u32::MAX && probes < max_chain {
                probes += 1;
                let c = cand as usize;
                let dist = ip - c;
                if dist > M4_MAX_OFFSET {
                    break;
                }
                if input[c..c + 4] == input[ip..ip + 4] {
                    let mut mlen = 4usize;
                    while ip + mlen < len && input[c + mlen] == input[ip + mlen] {
                        mlen += 1;
                    }
                    if mlen > best_len {
                        best_len = mlen;
                        best_dist = dist;
                        if ip + mlen == len || mlen >= 128 {
                            break;
                        }
                    }
                }
                cand = work.prev[c];
            }

            if best_dist != 0 {
                emit_pending_literals(out, &input[ii..ip], last_trailing_idx);
                last_trailing_idx = Some(emit_match(out, best_dist, best_len));

                // Index skipped positions (up to a small cap) for stronger ratio.
                let index_end = (ip + best_len).min(len.saturating_sub(3));
                let index_cap = (ip + 16).min(index_end);
                for pos in (ip + 1)..index_cap {
                    let hp = lzo_hash4(input, pos);
                    work.prev[pos] = work.head[hp];
                    work.head[hp] = pos as u32;
                }

                ip += best_len;
                ii = ip;
            } else {
                ip += 1;
            }
        }
    }

    // Emit any remaining trailing literals and the 3-byte LZO1X EOF marker.
    emit_pending_literals(out, &input[ii..], last_trailing_idx);
    out.extend_from_slice(&[17, 0, 0]);
}

/// Compress a raw byte slice using standard LZO1X encoding at `level` (`1..=9`).
#[must_use]
pub fn lzo1x_compress(input: &[u8], level: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + (input.len() >> 4) + 64);
    let mut work = LzoCompressorWork::default();
    lzo1x_compress_with_work(input, &mut out, level.clamp(1, 9), &mut work);
    out
}

/// Bidder for `lzop` decompression.
///
/// Mirrors `lzop_bidder_bid` in `archive_read_support_filter_lzop.c`:
/// verifies the exact 9-byte LZOP magic and returns `72` verified bits.
#[derive(Debug, Default, Clone, Copy)]
pub struct LzopReadBidder;

impl LzopReadBidder {
    /// Construct a new `lzop` read filter bidder.
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl ReadFilterBidder for LzopReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lzop
    }

    #[inline]
    fn name(&self) -> &str {
        "lzop"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        let Some(buf) = upstream.peek_exact(LZOP_HEADER_MAGIC.len())? else {
            return Ok(0);
        };
        if &buf[..LZOP_HEADER_MAGIC.len()] != LZOP_HEADER_MAGIC.as_slice() {
            return Ok(0);
        }
        Ok((LZOP_HEADER_MAGIC.len() * 8) as i32)
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(LzopReadFilter::new(upstream)))
    }
}

/// Streaming `lzop` decompressor supporting concatenated streams, LZO1X
/// blocks, stored blocks, extra fields, and Adler32/CRC32 verification.
pub struct LzopReadFilter<'a> {
    upstream: Box<FilterNode<'a>>,
    flags: u32,
    in_stream: bool,
    eof: bool,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
    out_pos: usize,
    out_len: usize,
}

impl<'a> LzopReadFilter<'a> {
    /// Wrap `upstream` in a streaming `lzop` decompressor.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self {
            upstream,
            flags: 0,
            in_stream: false,
            eof: false,
            in_buf: Vec::new(),
            out_buf: Vec::new(),
            out_pos: 0,
            out_len: 0,
        }
    }

    fn read_exact_bytes(&mut self, dst: &mut [u8]) -> ArchiveResult<()> {
        let mut offset = 0usize;
        while offset < dst.len() {
            let n = self.upstream.read_into(&mut dst[offset..])?;
            if n == 0 {
                return Err(ArchiveError::file_format_failed("Truncated lzop data"));
            }
            offset += n;
        }
        Ok(())
    }

    fn read_exact_be32(&mut self) -> ArchiveResult<u32> {
        let mut buf = [0u8; 4];
        self.read_exact_bytes(&mut buf)?;
        Ok(u32::from_be_bytes(buf))
    }

    /// Read `total` bytes into `self.in_buf` incrementally so a truncated
    /// header claiming a large `compressed_size` cannot cause a huge upfront
    /// allocation.
    fn read_block_payload(&mut self, total: usize) -> ArchiveResult<()> {
        self.in_buf.clear();
        let mut read_total = 0usize;
        while read_total < total {
            let step = (total - read_total).min(READ_ALLOC_STEP);
            let old_len = self.in_buf.len();
            self.in_buf.resize(old_len + step, 0);
            let mut filled = 0usize;
            while filled < step {
                let n = self
                    .upstream
                    .read_into(&mut self.in_buf[old_len + filled..old_len + step])?;
                if n == 0 {
                    return Err(ArchiveError::file_format("Truncated lzop data"));
                }
                filled += n;
            }
            read_total += step;
        }
        Ok(())
    }

    /// Parse and verify the next LZOP stream header.
    /// Returns `Ok(true)` if a valid stream header was consumed, or `Ok(false)`
    /// if EOF or non-LZOP trailing bytes were reached between streams.
    fn consume_header(&mut self) -> ArchiveResult<bool> {
        let Some(magic) = self.upstream.peek_exact(LZOP_HEADER_MAGIC.len())? else {
            return Ok(false);
        };
        if &magic[..LZOP_HEADER_MAGIC.len()] != LZOP_HEADER_MAGIC.as_slice() {
            return Ok(false);
        }
        self.upstream.consume(LZOP_HEADER_MAGIC.len() as u64)?;

        // Peek version (2 bytes) first so we know exact pre-flags layout.
        let version = {
            let Some(p) = self.upstream.peek_exact(2)? else {
                return Err(ArchiveError::file_format_failed("Truncated lzop data"));
            };
            be16dec(p).ok_or_else(|| ArchiveError::file_format_failed("Truncated lzop data"))?
        };

        let prefix_to_flags = if version >= 0x0940 { 12usize } else { 9usize };
        let (flags, fixed_len) = {
            let Some(p) = self.upstream.peek_exact(prefix_to_flags)? else {
                return Err(ArchiveError::file_format_failed("Truncated lzop data"));
            };
            let mut off = 4usize; // version (2) + lib_version (2)
            if version >= 0x0940 {
                let req_version = be16dec(&p[off..]).unwrap_or(0);
                off += 2;
                if req_version < 0x0900 {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Invalid required version",
                    ));
                }
            }
            let method = p[off];
            off += 1;
            if !(1..=3).contains(&method) {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Unsupported method",
                ));
            }
            if version >= 0x0940 {
                let level = p[off];
                off += 1;
                if level > 9 {
                    return Err(ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Invalid level"));
                }
            }
            let flags = be32dec(&p[off..]).unwrap_or(0);
            off += 4;
            if (flags & FLAG_FILTER) != 0 {
                off += 4;
            }
            off += 4; // mode
            off += if version >= 0x0940 { 8 } else { 4 }; // mtime
            off += 1; // filename_len byte
            (flags, off)
        };

        let name_len = {
            let Some(p) = self.upstream.peek_exact(fixed_len)? else {
                return Err(ArchiveError::file_format_failed("Truncated lzop data"));
            };
            usize::from(p[fixed_len - 1])
        };

        let checksum_data_len = fixed_len + name_len;
        let total_header_len = checksum_data_len + 4;
        {
            let Some(p) = self.upstream.peek_exact(total_header_len)? else {
                return Err(ArchiveError::file_format_failed("Truncated lzop data"));
            };
            let computed = if (flags & FLAG_CRC32_HEADER) != 0 {
                crc32(&p[..checksum_data_len])
            } else {
                adler32(&p[..checksum_data_len])
            };
            let stored = be32dec(&p[checksum_data_len..total_header_len])
                .ok_or_else(|| ArchiveError::file_format_failed("Truncated lzop data"))?;
            if stored != computed {
                return Err(ArchiveError::file_format_failed("Corrupted lzop header"));
            }
        }
        self.upstream.consume(total_header_len as u64)?;

        if (flags & FLAG_EXTRA_FIELD) != 0 {
            let extra_len = self.read_exact_be32()?;
            // Skip `extra_len` payload bytes plus its 4-byte checksum.
            let skip = u64::from(extra_len)
                .checked_add(4)
                .ok_or_else(|| ArchiveError::file_format_failed("Corrupted lzop header"))?;
            self.upstream
                .consume(skip)
                .map_err(|_| ArchiveError::file_format_failed("Truncated lzop data"))?;
        }

        self.flags = flags;
        self.in_stream = true;
        Ok(true)
    }

    /// Decode the next non-empty LZOP block into `self.out_buf`.
    /// Returns `Ok(true)` if a block was decoded, or `Ok(false)` at clean EOF.
    fn fill_next_block(&mut self) -> ArchiveResult<bool> {
        loop {
            if !self.in_stream && !self.consume_header()? {
                self.eof = true;
                return Ok(false);
            }

            let uncompressed_size = self.read_exact_be32()? as usize;
            if uncompressed_size == 0 {
                // Endmark of current LZOP stream; check for concatenated streams next.
                self.in_stream = false;
                continue;
            }
            if uncompressed_size > LZOP_MAX_BLOCK_SIZE {
                return Err(ArchiveError::file_format_failed("Corrupted lzop header"));
            }

            let compressed_size = self.read_exact_be32()? as usize;
            if compressed_size > uncompressed_size {
                return Err(ArchiveError::file_format_failed("Corrupted lzop header"));
            }

            let d_adler32 = if (self.flags & FLAG_ADLER32_UNCOMPRESSED) != 0 {
                Some(self.read_exact_be32()?)
            } else {
                None
            };
            let d_crc32 = if (self.flags & FLAG_CRC32_UNCOMPRESSED) != 0 {
                Some(self.read_exact_be32()?)
            } else {
                None
            };

            let (c_adler32, c_crc32) = if compressed_size < uncompressed_size {
                let ca = if (self.flags & FLAG_ADLER32_COMPRESSED) != 0 {
                    Some(self.read_exact_be32()?)
                } else {
                    None
                };
                let cc = if (self.flags & FLAG_CRC32_COMPRESSED) != 0 {
                    Some(self.read_exact_be32()?)
                } else {
                    None
                };
                (ca, cc)
            } else {
                (None, None)
            };

            // Compressed LZO1X blocks always require at least the 3-byte EOF marker.
            if compressed_size < uncompressed_size && compressed_size < 3 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "lzop decompression failed: corrupted block size",
                ));
            }

            self.read_block_payload(compressed_size)?;

            if compressed_size == uncompressed_size {
                // Stored (uncompressed) block: verify uncompressed checksums directly.
                if let Some(expected) = d_adler32 {
                    if adler32(&self.in_buf) != expected {
                        return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Corrupted data"));
                    }
                }
                if let Some(expected) = d_crc32 {
                    if crc32(&self.in_buf) != expected {
                        return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Corrupted data"));
                    }
                }
                std::mem::swap(&mut self.out_buf, &mut self.in_buf);
                self.out_pos = 0;
                self.out_len = uncompressed_size;
                return Ok(true);
            }

            // Verify compressed block checksums before decompressing.
            if let Some(expected) = c_adler32 {
                if adler32(&self.in_buf) != expected {
                    return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Corrupted data"));
                }
            }
            if let Some(expected) = c_crc32 {
                if crc32(&self.in_buf) != expected {
                    return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Corrupted data"));
                }
            }

            self.out_buf.resize(uncompressed_size, 0);
            let decoded_len =
                lzo1x_decompress_safe(&self.in_buf, &mut self.out_buf[..uncompressed_size])
                    .map_err(|err| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, err.description()))?;
            if decoded_len != uncompressed_size {
                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Corrupted data"));
            }

            // Verify decompressed block checksums.
            if let Some(expected) = d_adler32 {
                if adler32(&self.out_buf[..uncompressed_size]) != expected {
                    return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Corrupted data"));
                }
            }
            if let Some(expected) = d_crc32 {
                if crc32(&self.out_buf[..uncompressed_size]) != expected {
                    return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Corrupted data"));
                }
            }

            self.out_pos = 0;
            self.out_len = uncompressed_size;
            return Ok(true);
        }
    }
}

impl ReadFilter for LzopReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lzop
    }

    #[inline]
    fn name(&self) -> &str {
        "lzop"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if dst.is_empty() || self.eof {
            return Ok(0);
        }

        if self.out_pos >= self.out_len && !self.fill_next_block()? {
            return Ok(0);
        }

        let avail = self.out_len - self.out_pos;
        let take = avail.min(dst.len());
        dst[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
        self.out_pos += take;
        Ok(take)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.upstream.close()
    }
}

/// Streaming `lzop` (LZO1X) write filter.
///
/// Mirrors `libarchive/archive_write_add_filter_lzop.c`, supporting the
/// `compression-level` (`1..=9`, default `5`) option, 256 KiB blocks with
/// automatic raw fallback for incompressible blocks, Adler32 header and block
/// checksums, and clean stream termination.
#[derive(Debug)]
pub struct LzopWriteFilter {
    compression_level: u8,
    method: LzoMethod,
    level: u8,
    uncompressed: Vec<u8>,
    compressed: Vec<u8>,
    work: LzoCompressorWork,
    header_written: bool,
}

impl Default for LzopWriteFilter {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl LzopWriteFilter {
    /// Construct a new `lzop` write filter with default compression level `5`.
    pub fn new() -> Self {
        Self {
            compression_level: 5,
            method: LzoMethod::Lzo1x1,
            level: 5,
            uncompressed: Vec::new(),
            compressed: Vec::new(),
            work: LzoCompressorWork::default(),
            header_written: false,
        }
    }

    /// Return the configured compression level (`1..=9`).
    #[inline]
    pub const fn compression_level(&self) -> u8 {
        self.compression_level
    }

    fn build_header(&self) -> [u8; WRITE_HEADER_LEN] {
        let mut hdr = [0u8; WRITE_HEADER_LEN];
        hdr[0..9].copy_from_slice(&LZOP_HEADER_MAGIC);
        // LZOP utility version (0x1030)
        hdr[9] = 0x10;
        hdr[10] = 0x30;
        // LZO library version (0x20a0 = 2.10)
        hdr[11] = 0x20;
        hdr[12] = 0xa0;
        // Minimum required LZO library version (0x0940)
        hdr[13] = 0x09;
        hdr[14] = 0x40;
        // Method & level
        hdr[15] = self.method as u8;
        hdr[16] = self.level;
        // Flags: Unix OS + Stdin + Stdout + Adler32 uncompressed
        let _ = be32enc(&mut hdr[17..21], DEFAULT_WRITE_FLAGS);
        // Mode: AE_IFREG | 0644
        let _ = be32enc(&mut hdr[21..25], 0x0000_81a4);
        // Mtime (low 32 bits then high 32 bits, matching archive_write_add_filter_lzop.c)
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u64, |d| d.as_secs());
        let _ = be32enc(&mut hdr[25..29], (now_secs & 0xffff_ffff) as u32);
        let _ = be32enc(&mut hdr[29..33], ((now_secs >> 32) & 0xffff_ffff) as u32);
        // Filename length = 0
        hdr[33] = 0;
        // Header checksum = Adler32 of bytes 9..34
        let cksum = adler32(&hdr[9..34]);
        let _ = be32enc(&mut hdr[34..38], cksum);
        hdr
    }

    fn emit_header_if_needed(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.header_written {
            let hdr = self.build_header();
            next.write_all(&hdr)?;
            self.header_written = true;
        }
        Ok(())
    }

    fn drive_compressor(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.uncompressed.is_empty() {
            return Ok(());
        }

        self.emit_header_if_needed(next)?;

        let usize_len = self.uncompressed.len();
        lzo1x_compress_with_work(
            &self.uncompressed,
            &mut self.compressed,
            self.level,
            &mut self.work,
        );
        let csize_len = self.compressed.len();
        let checksum = adler32(&self.uncompressed);

        let mut block_info = [0u8; 12];
        let _ = be32enc(&mut block_info[0..4], usize_len as u32);
        let _ = be32enc(&mut block_info[8..12], checksum);

        if csize_len < usize_len {
            let _ = be32enc(&mut block_info[4..8], csize_len as u32);
            next.write_all(&block_info)?;
            next.write_all(&self.compressed)?;
        } else {
            // Incompressible block: store raw uncompressed bytes.
            let _ = be32enc(&mut block_info[4..8], usize_len as u32);
            next.write_all(&block_info)?;
            next.write_all(&self.uncompressed)?;
        }

        self.uncompressed.clear();
        Ok(())
    }
}

impl WriteFilter for LzopWriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Lzop
    }

    #[inline]
    fn name(&self) -> &str {
        "lzop"
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        if key == "compression-level" {
            let Some(val) = value else {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "compression-level invalid",
                ));
            };
            let bytes = val.as_bytes();
            if bytes.len() != 1 || !(b'1'..=b'9').contains(&bytes[0]) {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "compression-level invalid",
                ));
            }
            self.compression_level = bytes[0] - b'0';
            return Ok(OptionOutcome::Ok);
        }
        Ok(OptionOutcome::UnknownOption)
    }

    fn open(&mut self, _next: &mut dyn WriteSink) -> ArchiveResult<()> {
        let (method, level) = match self.compression_level {
            1 => (LzoMethod::Lzo1x1_15, 1),
            2..=6 => (LzoMethod::Lzo1x1, 5),
            7 => (LzoMethod::Lzo1x999, 7),
            8 => (LzoMethod::Lzo1x999, 8),
            9 => (LzoMethod::Lzo1x999, 9),
            _ => (LzoMethod::Lzo1x1, 5),
        };
        self.method = method;
        self.level = level;
        self.header_written = false;
        self.uncompressed.clear();
        if self.uncompressed.capacity() < LZOP_WRITE_BLOCK_SIZE {
            self.uncompressed.reserve(LZOP_WRITE_BLOCK_SIZE);
        }
        self.compressed.clear();
        Ok(())
    }

    fn write(&mut self, mut data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        while !data.is_empty() {
            let space = LZOP_WRITE_BLOCK_SIZE - self.uncompressed.len();
            if data.len() < space {
                self.uncompressed.extend_from_slice(data);
                return Ok(());
            }
            self.uncompressed.extend_from_slice(&data[..space]);
            data = &data[space..];
            self.drive_compressor(next)?;
        }
        Ok(())
    }

    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.uncompressed.is_empty() {
            self.drive_compressor(next)?;
        }
        Ok(())
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.uncompressed.is_empty() {
            self.drive_compressor(next)?;
        }
        self.emit_header_if_needed(next)?;
        // Write 4-byte zero uncompressed-size endmark.
        next.write_all(&[0u8; 4])
    }
}

/// Construct a boxed `lzop` read filter bidder.
pub fn read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(LzopReadBidder)
}

/// Construct a boxed `lzop` write filter.
pub fn write_filter() -> Box<dyn WriteFilter> {
    Box::new(LzopWriteFilter::new())
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use crate::filters::chain::{FilterChain, WriteFilterChain};
    use crate::filters::traits::{BlockConfig, FilterLimits};

    use super::*;

    fn lzop_compress_with_level(input: &[u8], level: Option<&str>) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut chain = WriteFilterChain::from_writer(&mut out)
                .with_block_config(BlockConfig::unbuffered());
            chain.add_filter_by_code(FilterCode::Lzop).unwrap();
            if let Some(lvl) = level {
                assert_eq!(
                    chain
                        .set_option(Some("lzop"), "compression-level", Some(lvl))
                        .unwrap(),
                    OptionOutcome::Ok
                );
            }
            chain.open().unwrap();
            chain.write(input).unwrap();
            chain.close().unwrap();
        }
        out
    }

    fn lzop_decompress(wire: &[u8]) -> ArchiveResult<Vec<u8>> {
        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Lzop)?;
        let mut chain = builder.open_slice(wire)?;
        assert_eq!(chain.active_filter_codes(), vec![FilterCode::Lzop]);
        assert_eq!(chain.filter_name(0), Some("lzop"));
        let mut out = Vec::new();
        chain
            .read_to_end(&mut out)
            .map_err(|e| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, e.to_string()))?;
        chain.close()?;
        Ok(out)
    }

    /// Build a custom LZOP container for testing header/block flag combinations.
    fn build_custom_lzop(
        version: u16,
        flags: u32,
        filename: &[u8],
        extra: Option<&[u8]>,
        blocks: &[(&[u8], bool)], // (uncompressed_data, compress_flag)
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&LZOP_HEADER_MAGIC);

        let hdr_start = out.len();
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(&0x20a0u16.to_be_bytes()); // lib_version
        if version >= 0x0940 {
            out.extend_from_slice(&0x0940u16.to_be_bytes()); // req_version
        }
        out.push(1); // method = LZO1X_1
        if version >= 0x0940 {
            out.push(5); // level
        }
        out.extend_from_slice(&flags.to_be_bytes());
        if (flags & FLAG_FILTER) != 0 {
            out.extend_from_slice(&0u32.to_be_bytes());
        }
        out.extend_from_slice(&0x0000_81a4u32.to_be_bytes()); // mode
        if version >= 0x0940 {
            out.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // mtime_low
            out.extend_from_slice(&0u32.to_be_bytes()); // mtime_high
        } else {
            out.extend_from_slice(&1_700_000_000u32.to_be_bytes()); // mtime
        }
        out.push(filename.len() as u8);
        out.extend_from_slice(filename);

        let hdr_cksum = if (flags & FLAG_CRC32_HEADER) != 0 {
            crc32(&out[hdr_start..])
        } else {
            adler32(&out[hdr_start..])
        };
        out.extend_from_slice(&hdr_cksum.to_be_bytes());

        if let Some(ext) = extra {
            out.extend_from_slice(&(ext.len() as u32).to_be_bytes());
            out.extend_from_slice(ext);
            let ext_cksum = if (flags & FLAG_CRC32_HEADER) != 0 {
                crc32(ext)
            } else {
                adler32(ext)
            };
            out.extend_from_slice(&ext_cksum.to_be_bytes());
        }

        for &(raw, try_compress) in blocks {
            let compressed = if try_compress {
                let c = lzo1x_compress(raw, 5);
                if c.len() < raw.len() {
                    Some(c)
                } else {
                    None
                }
            } else {
                None
            };
            let payload = compressed.as_deref().unwrap_or(raw);
            out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_be_bytes());

            if (flags & FLAG_ADLER32_UNCOMPRESSED) != 0 {
                out.extend_from_slice(&adler32(raw).to_be_bytes());
            }
            if (flags & FLAG_CRC32_UNCOMPRESSED) != 0 {
                out.extend_from_slice(&crc32(raw).to_be_bytes());
            }
            if payload.len() < raw.len() {
                if (flags & FLAG_ADLER32_COMPRESSED) != 0 {
                    out.extend_from_slice(&adler32(payload).to_be_bytes());
                }
                if (flags & FLAG_CRC32_COMPRESSED) != 0 {
                    out.extend_from_slice(&crc32(payload).to_be_bytes());
                }
            }
            out.extend_from_slice(payload);
        }

        // Endmark
        out.extend_from_slice(&0u32.to_be_bytes());
        out
    }

    #[test]
    fn adler32_known_answer_vectors() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        assert_eq!(adler32(b"123456789"), 0x091e_01de);
        // Exercise multi-chunk NMAX (> 5552 bytes) path.
        let big = vec![0xffu8; 20_000];
        let mut s1 = 1u32;
        let mut s2 = 0u32;
        for &b in &big {
            s1 = (s1 + u32::from(b)) % 65_521;
            s2 = (s2 + s1) % 65_521;
        }
        assert_eq!(adler32(&big), (s2 << 16) | s1);
    }

    #[test]
    fn bidder_validates_exact_9_byte_magic() {
        let bidder = LzopReadBidder::new();
        assert_eq!(bidder.code(), FilterCode::Lzop);
        assert_eq!(bidder.name(), "lzop");

        let mut valid = FilterChain::from_slice(&LZOP_HEADER_MAGIC).unwrap();
        assert_eq!(bidder.bid(&mut valid).unwrap(), 72);

        let mut short = FilterChain::from_slice(&LZOP_HEADER_MAGIC[..8]).unwrap();
        assert_eq!(bidder.bid(&mut short).unwrap(), 0);

        let mut bad = LZOP_HEADER_MAGIC;
        bad[8] = 0x0b;
        let mut bad_chain = FilterChain::from_slice(&bad).unwrap();
        assert_eq!(bidder.bid(&mut bad_chain).unwrap(), 0);
    }

    #[test]
    fn lzo1x_decoder_covers_all_opcodes_m1_m2_m3_m4_and_long_literals() {
        // 1. Empty LZO1X block `[17, 0, 0]`.
        let mut out = [0u8; 4];
        assert_eq!(lzo1x_decompress_safe(&[17, 0, 0], &mut out).unwrap(), 0);

        // 2. Short initial literal (< 4) followed by M1 2-byte match (`t < 16` in Match state).
        // Initial lit = 2 (`t = 19`): "AB"
        // M1 match: distance = 2 (`d = 1 = (t >> 2) + (next << 2)` => t = 4 | trailing=1 = 5, next = 0)
        // Copies 2 bytes ("AB"), then 1 trailing literal ('C'), then EOF `[17, 0, 0]`.
        let m1_stream = [19u8, b'A', b'B', 0x05, 0x00, b'C', 17, 0, 0];
        let mut m1_out = [0u8; 5];
        assert_eq!(lzo1x_decompress_safe(&m1_stream, &mut m1_out).unwrap(), 5);
        assert_eq!(&m1_out, b"ABABC");

        // 3. Long literal run (>= 4) followed by AfterLongLiterals long-distance 3-byte match (dist = 2049).
        let mut long_lit = vec![0u8]; // Top literal run > 18 bytes
        let lit_len = 2100usize;
        push_zero_ext(&mut long_lit, lit_len - 18);
        let mut expected = Vec::with_capacity(lit_len + 3);
        for i in 0..lit_len {
            let b = ((i * 7 + 13) & 0xff) as u8;
            long_lit.push(b);
            expected.push(b);
        }
        // Long-distance M1 match: t = 0, next = 0 => dist = 1 + 2048 + 0 + 0 = 2049, len = 3, trailing = 0.
        long_lit.extend_from_slice(&[0x00, 0x00, 17, 0, 0]);
        let start = lit_len - 2049;
        for i in 0..3 {
            expected.push(expected[start + i]);
        }
        let mut long_out = vec![0u8; expected.len()];
        assert_eq!(
            lzo1x_decompress_safe(&long_lit, &mut long_out).unwrap(),
            expected.len()
        );
        assert_eq!(long_out, expected);

        // 4. Overlapping M2 RLE (distance = 1, length = 8) + M3 long zero-extended match (length = 300)
        //    + M4 high-bit match (distance = 40_000, length = 15).
        let mut big_input = Vec::with_capacity(50_000);
        big_input.extend_from_slice(b"UNIQUE_PREFIX_FOR_M4_MATCH_0123456789");
        // Fill ~40,000 pseudo-random bytes so distance to prefix is ~40,000 (> 32768 -> M4 with h_bit=8).
        let mut st = 0xdead_beef_u64;
        for _ in 0..39_963 {
            st = st.wrapping_mul(6364136223846793005).wrapping_add(1);
            big_input.push((st >> 33) as u8);
        }
        big_input.extend_from_slice(b"UNIQUE_PREFIX_FOR_M4_MATCH_0123456789");
        big_input.extend(std::iter::repeat_n(b'Z', 400));

        for level in [1u8, 5, 7, 9] {
            let comp = lzo1x_compress(&big_input, level);
            let mut decomp = vec![0u8; big_input.len()];
            let n = lzo1x_decompress_safe(&comp, &mut decomp).unwrap();
            assert_eq!(n, big_input.len());
            assert_eq!(decomp, big_input);
        }
    }

    #[test]
    fn lzo1x_decoder_rejects_malformed_and_adversarial_inputs() {
        let mut out = [0u8; 64];
        assert_eq!(
            lzo1x_decompress_safe(&[], &mut out),
            Err(LzoError::InputUnderrun)
        );
        assert_eq!(
            lzo1x_decompress_safe(&[17, 0, 0, 99], &mut out),
            Err(LzoError::InputNotConsumed)
        );
        // Bad EOF marker (`t = 18` -> base = 2, raw_dist = 0).
        assert_eq!(
            lzo1x_decompress_safe(&[18, b'a', 18, 0, 0], &mut out),
            Err(LzoError::CorruptedData)
        );
        // Lookbehind underrun:
        // - 1 literal ('a') followed by M2 match with distance 2 (> op == 1).
        assert_eq!(
            lzo1x_decompress_safe(&[18, b'a', 0x44, 0x00, 17, 0, 0], &mut out),
            Err(LzoError::LookbehindUnderrun)
        );
        // - M4 match right at start of stream (op == 0).
        assert_eq!(
            lzo1x_decompress_safe(&[17, 0x04, 0x00, 17, 0, 0], &mut out),
            Err(LzoError::LookbehindUnderrun)
        );
        // Output overrun.
        let mut tiny = [0u8; 2];
        assert_eq!(
            lzo1x_decompress_safe(&[22, b'a', b'b', b'c', b'd', b'e', 17, 0, 0], &mut tiny),
            Err(LzoError::OutputOverrun)
        );
        // Zero-extension bomb: many zero bytes must hit OutputOverrun cleanly.
        let zeros = vec![0u8; 1024];
        assert_eq!(
            lzo1x_decompress_safe(&zeros, &mut out),
            Err(LzoError::OutputOverrun)
        );
    }

    #[test]
    fn lzop_roundtrip_all_levels_empty_incompressible_and_multiblock() {
        // Empty stream produces valid 42-byte LZOP file (38-byte header + 4-byte endmark).
        let empty_lzo = lzop_compress_with_level(b"", None);
        assert_eq!(empty_lzo.len(), 42);
        assert_eq!(&empty_lzo[..9], &LZOP_HEADER_MAGIC);
        assert_eq!(lzop_decompress(&empty_lzo).unwrap(), b"");

        // All compression levels 1..=9 on structured data.
        let sample = b"The quick brown fox jumps over the lazy dog. ".repeat(500);
        for level in 1..=9 {
            let lvl_str = level.to_string();
            let wire = lzop_compress_with_level(&sample, Some(&lvl_str));
            assert!(wire.len() < sample.len() / 5);
            assert_eq!(lzop_decompress(&wire).unwrap(), sample);
        }

        // Incompressible pseudo-random data (> 2 blocks = > 512 KiB) triggers raw stored blocks.
        let mut rng_data = Vec::with_capacity(600_000);
        let mut s = 0xfeed_face_cafe_babe_u64;
        for _ in 0..600_000 {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            rng_data.push((s >> 33) as u8);
        }
        let wire_rng = lzop_compress_with_level(&rng_data, Some("5"));
        assert_eq!(lzop_decompress(&wire_rng).unwrap(), rng_data);

        // Multi-block compressible data (> 2 * 256 KiB) streamed in small chunks.
        let multi = b"libarchive-lzop-multiblock-streaming-payload-0123456789\n".repeat(12_000);
        let mut wire_multi = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut wire_multi)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_code(FilterCode::Lzop).unwrap();
            wchain.open().unwrap();
            for chunk in multi.chunks(7919) {
                wchain.write(chunk).unwrap();
            }
            wchain.flush().unwrap();
            wchain.close().unwrap();
        }
        let mut builder =
            FilterChain::builder().with_limits(FilterLimits::default().with_read_chunk_size(1024));
        builder.support_filter_by_code(FilterCode::Lzop).unwrap();
        let mut rchain = builder.open_slice(&wire_multi).unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 511];
        loop {
            let n = rchain.read_into(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, multi);
    }

    #[test]
    fn lzop_header_variants_crc32_extra_field_and_concatenated_streams() {
        let block1 = b"alpha alpha alpha alpha alpha alpha alpha alpha";
        let block2 = b"uncompressed-stored-block-12345";

        // 1. CRC32 header + CRC32 uncompressed + CRC32 compressed + FILTER + EXTRA_FIELD + filename.
        let flags_crc = FLAG_CRC32_HEADER
            | FLAG_CRC32_UNCOMPRESSED
            | FLAG_CRC32_COMPRESSED
            | FLAG_FILTER
            | FLAG_EXTRA_FIELD;
        let stream1 = build_custom_lzop(
            0x1030,
            flags_crc,
            b"archive.tar",
            Some(b"extra-meta"),
            &[(block1, true), (block2, false)],
        );

        // 2. Legacy version < 0x0940 (4-byte mtime, no req_version/level) + Adler32 compressed & uncompressed.
        let flags_legacy = FLAG_ADLER32_UNCOMPRESSED | FLAG_ADLER32_COMPRESSED;
        let stream2 = build_custom_lzop(
            0x0930,
            flags_legacy,
            b"old.tar",
            None,
            &[(b"legacy-stream-data-legacy-stream-data-legacy", true)],
        );

        // Concatenate both streams plus trailing zero-block padding (as in blocked tar output).
        let mut combined = Vec::new();
        combined.extend_from_slice(&stream1);
        combined.extend_from_slice(&stream2);
        combined.extend_from_slice(&[0u8; 512]);

        let mut expected = Vec::new();
        expected.extend_from_slice(block1);
        expected.extend_from_slice(block2);
        expected.extend_from_slice(b"legacy-stream-data-legacy-stream-data-legacy");

        assert_eq!(lzop_decompress(&combined).unwrap(), expected);
    }

    #[test]
    fn lzop_detects_corrupted_checksums_and_invalid_headers() {
        let base = build_custom_lzop(
            0x1030,
            FLAG_CRC32_HEADER | FLAG_CRC32_UNCOMPRESSED | FLAG_CRC32_COMPRESSED,
            b"test",
            None,
            &[(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true)],
        );
        assert_eq!(
            lzop_decompress(&base).unwrap(),
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );

        // Corrupt header checksum byte.
        let mut bad_hdr = base.clone();
        bad_hdr[38] ^= 0xff;
        assert!(lzop_decompress(&bad_hdr).is_err());

        // Corrupt compressed payload byte (triggers compressed CRC32 check).
        let mut bad_payload = base.clone();
        let last_data_idx = bad_payload.len() - 5;
        bad_payload[last_data_idx] ^= 0x01;
        assert!(lzop_decompress(&bad_payload).is_err());

        // Corrupt stored block checksum.
        let stored = build_custom_lzop(
            0x1030,
            FLAG_ADLER32_UNCOMPRESSED,
            b"",
            None,
            &[(b"raw-block-bytes", false)],
        );
        let mut bad_stored = stored.clone();
        let idx = bad_stored.len() - 6;
        bad_stored[idx] ^= 0x80;
        assert!(lzop_decompress(&bad_stored).is_err());

        // Claim uncompressed_size > MAX_BLOCK_SIZE (64 MiB) -> rejected immediately without OOM.
        let mut huge_block = lzop_compress_with_level(b"", None);
        let endmark_pos = huge_block.len() - 4;
        huge_block[endmark_pos..]
            .copy_from_slice(&((LZOP_MAX_BLOCK_SIZE as u32) + 1).to_be_bytes());
        assert!(lzop_decompress(&huge_block).is_err());

        // Claim compressed_size > uncompressed_size -> rejected.
        let mut bad_csize = lzop_compress_with_level(b"", None);
        bad_csize.truncate(bad_csize.len() - 4);
        bad_csize.extend_from_slice(&100u32.to_be_bytes());
        bad_csize.extend_from_slice(&200u32.to_be_bytes());
        assert!(lzop_decompress(&bad_csize).is_err());

        // Truncated claim of 10 MiB compressed payload on a short stream -> fails cleanly without OOM.
        let mut trunc_huge = lzop_compress_with_level(b"", None);
        trunc_huge.truncate(trunc_huge.len() - 4);
        trunc_huge.extend_from_slice(&(10 * 1024 * 1024u32).to_be_bytes());
        trunc_huge.extend_from_slice(&(10 * 1024 * 1024u32).to_be_bytes());
        trunc_huge.extend_from_slice(&1u32.to_be_bytes()); // dummy adler32
        trunc_huge.extend_from_slice(b"short");
        assert!(lzop_decompress(&trunc_huge).is_err());
    }

    #[test]
    fn lzop_write_options_validation() {
        let mut filter = LzopWriteFilter::new();
        assert_eq!(filter.compression_level(), 5);
        assert_eq!(
            filter.set_option("unknown", Some("1")).unwrap(),
            OptionOutcome::UnknownOption
        );
        for invalid in [None, Some(""), Some("0"), Some("10"), Some("a")] {
            assert!(filter.set_option("compression-level", invalid).is_err());
        }
        assert_eq!(
            filter.set_option("compression-level", Some("9")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(filter.compression_level(), 9);
    }

    #[test]
    fn multi_layer_compress_and_lzop_pipeline_roundtrip() {
        let payload = b"multi-layer-filter-pipeline-compress-over-lzop-test\n".repeat(400);

        let mut encoded = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut encoded)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_name("compress").unwrap();
            wchain.add_filter_by_name("lzop").unwrap();
            wchain.open().unwrap();
            wchain.write(&payload).unwrap();
            wchain.close().unwrap();
        }

        let mut builder = FilterChain::builder();
        builder.support_filter_all().unwrap();
        let mut rchain = builder.open_slice(&encoded).unwrap();
        // Top/innermost filter is Compress, outer filter is Lzop.
        assert_eq!(
            rchain.active_filter_codes(),
            vec![FilterCode::Compress, FilterCode::Lzop]
        );
        let mut decoded = Vec::new();
        rchain.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, payload);
    }
}
