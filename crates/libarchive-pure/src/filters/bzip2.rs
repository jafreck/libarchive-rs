//! Pure-Rust streaming `bzip2` read/write filters and reusable bzip2 codec
//! helpers.
//!
//! Mirrors `libarchive/archive_read_support_filter_bzip2.c` and
//! `libarchive/archive_write_add_filter_bzip2.c` in 100% safe Rust
//! (`#![forbid(unsafe_code)]`):
//!
//! - **Read side**: From-scratch streaming pure-Rust bzip2 decoder (bit reader,
//!   canonical Huffman tables with fast prefix lookup, MTF/RLE2 with checked
//!   bounds, inverse Burrows-Wheeler transform, incremental RLE1 streaming into
//!   caller buffers, per-block CRC-32/BZIP2 and combined stream CRC
//!   verification). Supports concatenated multi-stream `.bz2` archives and
//!   cleanly stops at trailing non-bzip2 padding (such as 10240-byte tape
//!   blocks) without over-consuming upstream bytes.
//! - **Write side**: Streaming pure-Rust bzip2 encoder backed by `crabz2`
//!   (RLE1 -> SA-IS BWT -> MTF/RLE2 -> grouped canonical Huffman), flushing
//!   compressed blocks incrementally with `compression-level` (`0`..=`9`,
//!   mapping `0` -> `1`, default `9`).
//! - **Reusable codecs**: [`Bzip2Decoder`], [`Bzip2Encoder`],
//!   [`bzip2_compress`], and bounded [`bzip2_decompress`] for ZIP, 7-Zip, and
//!   XAR archive formats.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use crate::core::codes::FilterCode;
use crate::core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};
use crate::core::options::OptionOutcome;
use crabz2::{Crabz2Writer, Level};

use crate::filters::chain::FilterNode;
use crate::filters::traits::{ReadFilter, ReadFilterBidder, ReadStream, WriteFilter, WriteSink};

/// 3-byte bzip2 stream magic prefix (`"BZh"`).
pub const BZIP2_MAGIC: [u8; 3] = *b"BZh";
/// 6-byte bzip2 compressed-block magic (`0x314159265359`, digits of pi).
pub const BZIP2_BLOCK_MAGIC_BYTES: [u8; 6] = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
/// 6-byte bzip2 end-of-stream magic (`0x177245385090`, digits of sqrt(pi)).
pub const BZIP2_EOS_MAGIC_BYTES: [u8; 6] = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const EOS_MAGIC: u64 = 0x1772_4538_5090;

/// Minimum length of a valid bzip2 stream in bytes (`BZh[1-9]` + 6-byte EOS + 4-byte CRC).
const MIN_BZIP2_STREAM_LEN: usize = 14;
/// Maximum number of Huffman selector entries stored per block (`2 + 900_000 / 50`).
const MAX_SELECTORS: usize = 18_002;
/// Maximum Huffman alphabet size (`256 + 2` for `RUNA`, `RUNB`, `EOB`).
const MAX_ALPHA_SIZE: usize = 258;
/// Maximum Huffman code length allowed by bzip2.
const MAX_CODE_LEN: usize = 20;
/// Fast prefix lookup width in bits (1024-entry table per Huffman group).
const FAST_BITS: usize = 10;
/// Number of symbols encoded per Huffman selector group.
const GROUP_SIZE: usize = 50;

// ---------------------------------------------------------------------------
// Bzip2 CRC-32 (MSB-first polynomial 0x04C11DB7)
// ---------------------------------------------------------------------------

const fn build_bz2_crc_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut j = 0;
        while j < 8 {
            if (c & 0x8000_0000) != 0 {
                c = (c << 1) ^ 0x04C1_1DB7;
            } else {
                c <<= 1;
            }
            j += 1;
        }
        tables[0][i] = c;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut k = 0usize;
        while k < 256 {
            let prev = tables[t - 1][k];
            tables[t][k] = (prev << 8) ^ tables[0][(prev >> 24) as usize];
            k += 1;
        }
        t += 1;
    }
    tables
}

static BZ2_CRC_TABLES: [[u32; 256]; 8] = build_bz2_crc_tables();

#[derive(Debug, Clone, Copy)]
struct Bz2Crc32 {
    state: u32,
}

impl Bz2Crc32 {
    #[inline]
    const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        let mut s = self.state;
        let (chunks, rem) = data.as_chunks::<8>();
        for c in chunks {
            let hi = u32::from_be_bytes([c[0], c[1], c[2], c[3]]) ^ s;
            let lo = u32::from_be_bytes([c[4], c[5], c[6], c[7]]);
            s = BZ2_CRC_TABLES[7][(hi >> 24) as usize]
                ^ BZ2_CRC_TABLES[6][((hi >> 16) & 0xff) as usize]
                ^ BZ2_CRC_TABLES[5][((hi >> 8) & 0xff) as usize]
                ^ BZ2_CRC_TABLES[4][(hi & 0xff) as usize]
                ^ BZ2_CRC_TABLES[3][(lo >> 24) as usize]
                ^ BZ2_CRC_TABLES[2][((lo >> 16) & 0xff) as usize]
                ^ BZ2_CRC_TABLES[1][((lo >> 8) & 0xff) as usize]
                ^ BZ2_CRC_TABLES[0][(lo & 0xff) as usize];
        }
        for &b in rem {
            let idx = ((s >> 24) as u8 ^ b) as usize;
            s = (s << 8) ^ BZ2_CRC_TABLES[0][idx];
        }
        self.state = s;
    }

    #[inline]
    const fn finalize(self) -> u32 {
        !self.state
    }
}

// ---------------------------------------------------------------------------
// Canonical Huffman Decode Table
// ---------------------------------------------------------------------------

struct HuffTable {
    min_len: usize,
    max_len: usize,
    first_code: [u32; MAX_CODE_LEN + 1],
    limit_excl: [u32; MAX_CODE_LEN + 1],
    first_sym: [u16; MAX_CODE_LEN + 1],
    perm: Vec<u16>,
    /// Fast lookup for codes of length `1..=FAST_BITS`.
    /// Non-zero entry packs `(symbol as u16) | ((len as u16) << 9)`.
    fast: [u16; 1 << FAST_BITS],
}

impl HuffTable {
    fn build(lens: &[u8]) -> ArchiveResult<Self> {
        let mut count = [0u32; MAX_CODE_LEN + 1];
        let mut min_len = MAX_CODE_LEN;
        let mut max_len = 0usize;

        for &len in lens {
            let l = usize::from(len);
            if !(1..=MAX_CODE_LEN).contains(&l) {
                return Err(ArchiveError::file_format(
                    "Invalid bzip2 Huffman code length",
                ));
            }
            count[l] += 1;
            if l < min_len {
                min_len = l;
            }
            if l > max_len {
                max_len = l;
            }
        }

        if max_len == 0 {
            return Err(ArchiveError::file_format("Empty bzip2 Huffman table"));
        }

        let mut perm = Vec::with_capacity(lens.len());
        let mut first_sym = [0u16; MAX_CODE_LEN + 1];
        for (len, slot) in first_sym
            .iter_mut()
            .enumerate()
            .take(max_len + 1)
            .skip(min_len)
        {
            *slot = perm.len() as u16;
            for (sym, &l) in lens.iter().enumerate() {
                if usize::from(l) == len {
                    perm.push(sym as u16);
                }
            }
        }

        let mut first_code = [0u32; MAX_CODE_LEN + 1];
        let mut limit_excl = [0u32; MAX_CODE_LEN + 1];
        let mut fast = [0u16; 1 << FAST_BITS];
        let mut code: u32 = 0;

        for len in min_len..=max_len {
            let cnt = count[len];
            first_code[len] = code;
            let max_possible = 1u32 << len;
            let next_code = code
                .checked_add(cnt)
                .ok_or_else(|| ArchiveError::file_format("Invalid bzip2 Huffman table overflow"))?;
            if next_code > max_possible {
                return Err(ArchiveError::file_format(
                    "Invalid bzip2 Huffman table (oversubscribed)",
                ));
            }
            limit_excl[len] = next_code;

            if len <= FAST_BITS {
                let shift = FAST_BITS - len;
                let base_idx = usize::from(first_sym[len]);
                for i in 0..(cnt as usize) {
                    let sym = perm[base_idx + i];
                    let c = code + (i as u32);
                    let packed = sym | ((len as u16) << 9);
                    let start = (c << shift) as usize;
                    let end = ((c + 1) << shift) as usize;
                    fast[start..end].fill(packed);
                }
            }

            code = next_code << 1;
        }

        Ok(Self {
            min_len,
            max_len,
            first_code,
            limit_excl,
            first_sym,
            perm,
            fast,
        })
    }
}

// ---------------------------------------------------------------------------
// Exact-Consumption MSB-First Streaming Bit Reader
// ---------------------------------------------------------------------------

/// Trait abstracting byte pulling for the streaming bzip2 bit reader so the
/// exact same decoder serves both [`Bzip2ReadFilter`] (over [`FilterNode`])
/// and reusable [`Bzip2Decoder`] (over any [`std::io::Read`]).
trait BitSource {
    /// Peek at least `min` bytes without consuming them (may return fewer at EOF).
    fn peek_bytes(&mut self, min: usize) -> ArchiveResult<&[u8]>;
    /// Consume `n` previously peeked bytes.
    fn consume_bytes(&mut self, n: usize) -> ArchiveResult<()>;
}

impl BitSource for FilterNode<'_> {
    #[inline]
    fn peek_bytes(&mut self, min: usize) -> ArchiveResult<&[u8]> {
        self.peek(min)
    }

    #[inline]
    fn consume_bytes(&mut self, n: usize) -> ArchiveResult<()> {
        if n > 0 {
            self.consume(n as u64)?;
        }
        Ok(())
    }
}

/// Buffered `std::io::Read` adapter implementing [`BitSource`] without
/// over-consuming bytes beyond what the decoder explicitly consumes.
struct BufferedReadSource<R> {
    inner: R,
    buf: Vec<u8>,
    head: usize,
    tail: usize,
    eof: bool,
}

impl<R: Read> BufferedReadSource<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            buf: vec![0u8; 16 * 1024],
            head: 0,
            tail: 0,
            eof: false,
        }
    }

    fn into_inner(self) -> R {
        self.inner
    }

    fn get_ref(&self) -> &R {
        &self.inner
    }

    fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }
}

impl<R: Read> BitSource for BufferedReadSource<R> {
    fn peek_bytes(&mut self, min: usize) -> ArchiveResult<&[u8]> {
        let req = min.max(1);
        while (self.tail - self.head) < req && !self.eof {
            if self.head > 0 {
                let rem = self.tail - self.head;
                self.buf.copy_within(self.head..self.tail, 0);
                self.head = 0;
                self.tail = rem;
            }
            if self.buf.len() - self.tail < req {
                let new_cap = self.buf.len().max(req + self.tail).next_power_of_two();
                self.buf.resize(new_cap, 0);
            }
            match self.inner.read(&mut self.buf[self.tail..]) {
                Ok(0) => {
                    self.eof = true;
                }
                Ok(n) => {
                    self.tail += n;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(ArchiveError::from(e)),
            }
        }
        Ok(&self.buf[self.head..self.tail])
    }

    fn consume_bytes(&mut self, n: usize) -> ArchiveResult<()> {
        let avail = self.tail - self.head;
        if n > avail {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "truncated bzip2 input",
            ));
        }
        self.head += n;
        if self.head == self.tail {
            self.head = 0;
            self.tail = 0;
        }
        Ok(())
    }
}

/// MSB-first bit reader maintaining the invariant `nbits < 8` outside fast
/// block-decoding loops, guaranteeing zero over-consumption past `EOS_MAGIC + CRC`.
#[derive(Debug, Default, Clone, Copy)]
struct BitReaderState {
    buf: u64,
    nbits: u32,
}

impl BitReaderState {
    #[inline]
    const fn new() -> Self {
        Self { buf: 0, nbits: 0 }
    }

    /// Discard remaining `0..7` bits in the current byte to align to the next
    /// whole byte boundary.
    #[inline]
    fn align_to_byte(&mut self) {
        let drop_bits = self.nbits % 8;
        self.nbits -= drop_bits;
        if self.nbits == 0 {
            self.buf = 0;
        } else {
            self.buf &= (1u64 << self.nbits) - 1;
        }
    }

    /// Read `n` bits (`1..=32`) MSB-first, pulling only the exact number of
    /// whole bytes required (`ceil((n - nbits) / 8)`), keeping `nbits < 8`.
    #[inline]
    fn read_bits<S: BitSource>(&mut self, src: &mut S, n: u32) -> ArchiveResult<u32> {
        debug_assert!((1..=32).contains(&n));
        if self.nbits < n {
            let need_bytes = (n - self.nbits).div_ceil(8) as usize;
            let slice = src.peek_bytes(need_bytes)?;
            if slice.len() < need_bytes {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "truncated bzip2 input",
                ));
            }
            for &b in &slice[..need_bytes] {
                self.buf = (self.buf << 8) | u64::from(b);
                self.nbits += 8;
            }
            src.consume_bytes(need_bytes)?;
        }
        self.nbits -= n;
        let mask = if n == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << n) - 1
        };
        Ok(((self.buf >> self.nbits) & mask) as u32)
    }

    #[inline]
    fn read_bit<S: BitSource>(&mut self, src: &mut S) -> ArchiveResult<u32> {
        self.read_bits(src, 1)
    }

    #[inline]
    fn read_magic48<S: BitSource>(&mut self, src: &mut S) -> ArchiveResult<u64> {
        let hi = u64::from(self.read_bits(src, 24)?);
        let lo = u64::from(self.read_bits(src, 24)?);
        Ok((hi << 24) | lo)
    }

    /// Decode one Huffman symbol using exact byte-on-demand reads (fallback path
    /// near end-of-slice or when fewer than 8 bytes remain in the peek buffer).
    fn decode_huff_exact<S: BitSource>(
        &mut self,
        src: &mut S,
        table: &HuffTable,
    ) -> ArchiveResult<usize> {
        let mut len = table.min_len;
        let mut code = self.read_bits(src, len as u32)?;
        loop {
            if code < table.limit_excl[len] {
                let idx =
                    usize::from(table.first_sym[len]) + (code - table.first_code[len]) as usize;
                return Ok(usize::from(table.perm[idx]));
            }
            len += 1;
            if len > table.max_len {
                return Err(ArchiveError::file_format("Invalid bzip2 Huffman code"));
            }
            code = (code << 1) | self.read_bit(src)?;
        }
    }
}

/// Fast slice-backed bit cursor used inside the inner Huffman/MTF/RLE2 symbol
/// loop. Rewinds all unread whole bytes back to `BitSource` upon exit so the
/// outer `BitReaderState` retains `nbits < 8` and zero bytes are over-consumed.
struct FastBitCursor<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    nbits: u32,
}

impl<'a> FastBitCursor<'a> {
    #[inline]
    fn new(data: &'a [u8], state: BitReaderState) -> Self {
        debug_assert!(state.nbits < 8);
        let mask = if state.nbits == 0 {
            0
        } else {
            (1u64 << state.nbits) - 1
        };
        Self {
            data,
            pos: 0,
            buf: state.buf & mask,
            nbits: state.nbits,
        }
    }

    #[inline]
    fn refill(&mut self) {
        if self.nbits <= 32 && self.pos + 4 <= self.data.len() {
            let word = u32::from_be_bytes([
                self.data[self.pos],
                self.data[self.pos + 1],
                self.data[self.pos + 2],
                self.data[self.pos + 3],
            ]);
            self.buf = (self.buf << 32) | u64::from(word);
            self.pos += 4;
            self.nbits += 32;
        }
        while self.nbits <= 56 && self.pos < self.data.len() {
            self.buf = (self.buf << 8) | u64::from(self.data[self.pos]);
            self.pos += 1;
            self.nbits += 8;
        }
    }

    /// Attempt to decode one Huffman symbol without needing more bytes from
    /// `BitSource`. Returns `Ok(Some(sym))` on success, `Ok(None)` if the slice
    /// needs refilling (cursor state untouched), or `Err(...)` on invalid code.
    #[inline]
    fn try_decode_huff(&mut self, table: &HuffTable) -> ArchiveResult<Option<usize>> {
        self.refill();
        if self.nbits >= FAST_BITS as u32 {
            let idx = ((self.buf >> (self.nbits - FAST_BITS as u32)) & ((1u64 << FAST_BITS) - 1))
                as usize;
            let entry = table.fast[idx];
            if entry != 0 {
                let len = u32::from(entry >> 9);
                self.nbits -= len;
                return Ok(Some(usize::from(entry & 0x1ff)));
            }
        }

        if self.nbits < table.min_len as u32 {
            return Ok(None);
        }
        let mut len = table.min_len;
        let mut code = ((self.buf >> (self.nbits - len as u32)) & ((1u64 << len) - 1)) as u32;
        loop {
            if code < table.limit_excl[len] {
                self.nbits -= len as u32;
                let idx =
                    usize::from(table.first_sym[len]) + (code - table.first_code[len]) as usize;
                return Ok(Some(usize::from(table.perm[idx])));
            }
            len += 1;
            if len > table.max_len {
                return Err(ArchiveError::file_format("Invalid bzip2 Huffman code"));
            }
            if self.nbits < len as u32 {
                return Ok(None);
            }
            let bit = ((self.buf >> (self.nbits - len as u32)) & 1) as u32;
            code = (code << 1) | bit;
        }
    }

    /// Rewind any whole unread bytes in `self.buf` and return
    /// `(bytes_consumed_from_slice, restored_state_with_nbits_lt_8)`.
    #[inline]
    fn finish(self) -> (usize, BitReaderState) {
        let whole_unread = (self.nbits / 8) as usize;
        let rem_bits = self.nbits % 8;
        let shifted = self.buf >> (whole_unread * 8);
        let mask = if rem_bits == 0 {
            0
        } else {
            (1u64 << rem_bits) - 1
        };
        let consumed = self.pos - whole_unread;
        (
            consumed,
            BitReaderState {
                buf: shifted & mask,
                nbits: rem_bits,
            },
        )
    }
}

// ---------------------------------------------------------------------------
// Core Pure-Rust Streaming Bzip2 Decoder Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderPhase {
    /// Positioned at a stream boundary (before `BZh[1-9]`).
    StreamStart,
    /// Inside a stream, ready to read the next 48-bit block or EOS magic.
    BlockHeader,
    /// Actively streaming RLE1-decoded bytes out of the current inverted BWT block.
    StreamingBlock,
    /// Clean end-of-stream reached.
    Eof,
}

/// Pure-Rust streaming bzip2 decompression state machine.
struct Bzip2Core {
    bits: BitReaderState,
    phase: DecoderPhase,
    multi_stream: bool,
    seen_stream: bool,
    block_size: usize,
    combined_crc: u32,
    expected_block_crc: u32,
    block_crc: Bz2Crc32,
    /// Inverse BWT transformation vector (`(next_idx << 8) | byte`), bounded to `block_size`.
    tt: Vec<u32>,
    t_pos: u32,
    bwt_used: usize,
    /// RLE1 streaming state.
    last_byte: u8,
    same_count: u8,
    repeat_byte: u8,
    repeat_pending: u16,
}

impl Bzip2Core {
    fn new(multi_stream: bool) -> Self {
        Self {
            bits: BitReaderState::new(),
            phase: DecoderPhase::StreamStart,
            multi_stream,
            seen_stream: false,
            block_size: 0,
            combined_crc: 0,
            expected_block_crc: 0,
            block_crc: Bz2Crc32::new(),
            tt: Vec::new(),
            t_pos: 0,
            bwt_used: 0,
            last_byte: 0,
            same_count: 0,
            repeat_byte: 0,
            repeat_pending: 0,
        }
    }

    /// Check whether `slice` begins with a valid 14-byte bzip2 stream header
    /// (`BZh[1-9]` followed by `BLOCK_MAGIC` or `EOS_MAGIC`), matching
    /// `bzip2_reader_bid` in `archive_read_support_filter_bzip2.c`.
    fn bid_slice(slice: &[u8]) -> i32 {
        if slice.len() < MIN_BZIP2_STREAM_LEN {
            return 0;
        }
        if slice[0..3] != BZIP2_MAGIC {
            return 0;
        }
        if !(b'1'..=b'9').contains(&slice[3]) {
            return 0;
        }
        if slice[4..10] == BZIP2_BLOCK_MAGIC_BYTES || slice[4..10] == BZIP2_EOS_MAGIC_BYTES {
            24 + 5 + 48
        } else {
            0
        }
    }

    /// Start the next bzip2 stream, or transition to `Eof` if no valid stream
    /// follows (trailing zero padding or EOF after a completed stream).
    fn start_stream<S: BitSource>(&mut self, src: &mut S) -> ArchiveResult<()> {
        self.bits.align_to_byte();
        if self.seen_stream && !self.multi_stream {
            self.phase = DecoderPhase::Eof;
            return Ok(());
        }

        let peek = src.peek_bytes(MIN_BZIP2_STREAM_LEN)?;
        if Self::bid_slice(peek) == 0 {
            if !self.seen_stream && !peek.is_empty() {
                return Err(ArchiveError::file_format("Invalid bzip2 stream header"));
            }
            self.phase = DecoderPhase::Eof;
            return Ok(());
        }

        let level = peek[3] - b'0';
        src.consume_bytes(4)?;
        self.block_size = usize::from(level) * 100_000;
        self.combined_crc = 0;
        self.seen_stream = true;
        self.phase = DecoderPhase::BlockHeader;
        Ok(())
    }

    /// Read the next 48-bit magic: either decode a block into `self.tt` and
    /// prepare RLE1 streaming, or verify `EOS_MAGIC` + combined stream CRC.
    fn read_next_block_or_eos<S: BitSource>(&mut self, src: &mut S) -> ArchiveResult<()> {
        let magic = self.bits.read_magic48(src)?;
        if magic == EOS_MAGIC {
            let stored_crc = self.bits.read_bits(src, 32)?;
            if stored_crc != self.combined_crc {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "bzip2 combined CRC mismatch",
                ));
            }
            self.bits.align_to_byte();
            self.phase = DecoderPhase::StreamStart;
            return Ok(());
        }
        if magic != BLOCK_MAGIC {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "bzip2 decompression failed: bad block magic",
            ));
        }

        self.decode_block_into_bwt(src)?;
        self.phase = DecoderPhase::StreamingBlock;
        Ok(())
    }

    /// Decode one compressed bzip2 block: header, symbol map, selectors,
    /// Huffman tables, MTF/RLE2 symbols, and inverse BWT threading.
    fn decode_block_into_bwt<S: BitSource>(&mut self, src: &mut S) -> ArchiveResult<()> {
        self.expected_block_crc = self.bits.read_bits(src, 32)?;
        let randomised = self.bits.read_bit(src)?;
        if randomised != 0 {
            return Err(ArchiveError::file_format(
                "bzip2 randomized blocks are not supported",
            ));
        }
        let orig_ptr = self.bits.read_bits(src, 24)? as usize;

        // Symbol map (in-use byte table).
        let in_use16 = self.bits.read_bits(src, 16)?;
        let mut mtf_list = [0u8; 256];
        let mut n_in_use = 0usize;
        for i in 0..16usize {
            if (in_use16 & (1u32 << (15 - i))) != 0 {
                let bits16 = self.bits.read_bits(src, 16)?;
                for j in 0..16usize {
                    if (bits16 & (1u32 << (15 - j))) != 0 {
                        mtf_list[n_in_use] = (i * 16 + j) as u8;
                        n_in_use += 1;
                    }
                }
            }
        }
        if n_in_use == 0 {
            return Err(ArchiveError::file_format(
                "bzip2 block has empty symbol map",
            ));
        }
        let alpha_size = n_in_use + 2;
        debug_assert!(alpha_size <= MAX_ALPHA_SIZE);
        let eob = alpha_size - 1;

        // Huffman groups and MTF-encoded selectors.
        let n_groups = self.bits.read_bits(src, 3)? as usize;
        if !(2..=6).contains(&n_groups) {
            return Err(ArchiveError::file_format(
                "Invalid bzip2 Huffman group count",
            ));
        }
        let n_selectors = self.bits.read_bits(src, 15)? as usize;
        if n_selectors == 0 {
            return Err(ArchiveError::file_format("bzip2 block has zero selectors"));
        }

        let stored_selectors = n_selectors.min(MAX_SELECTORS);
        let mut selectors = Vec::with_capacity(stored_selectors);
        let mut group_mtf = [0u8, 1, 2, 3, 4, 5];
        for i in 0..n_selectors {
            let mut j = 0usize;
            while self.bits.read_bit(src)? == 1 {
                j += 1;
                if j >= n_groups {
                    return Err(ArchiveError::file_format(
                        "Invalid bzip2 selector MTF index",
                    ));
                }
            }
            if i < MAX_SELECTORS {
                let v = group_mtf[j];
                group_mtf.copy_within(0..j, 1);
                group_mtf[0] = v;
                selectors.push(v);
            }
        }

        // Delta-coded Huffman code lengths for each group.
        let mut tables = Vec::with_capacity(n_groups);
        let mut lens = vec![0u8; alpha_size];
        for _ in 0..n_groups {
            let mut curr = self.bits.read_bits(src, 5)? as i32;
            for slot in &mut lens {
                loop {
                    if !(1..=(MAX_CODE_LEN as i32)).contains(&curr) {
                        return Err(ArchiveError::file_format(
                            "bzip2 Huffman code length out of range",
                        ));
                    }
                    if self.bits.read_bit(src)? == 0 {
                        break;
                    }
                    if self.bits.read_bit(src)? == 0 {
                        curr += 1;
                    } else {
                        curr -= 1;
                    }
                }
                *slot = curr as u8;
            }
            tables.push(HuffTable::build(&lens)?);
        }

        // Decode Huffman + RLE2 + MTF into pre-sized `self.tt` (low 8 bits = byte).
        if self.tt.len() < self.block_size {
            self.tt.resize(self.block_size, 0);
        }
        let mut tt_len = 0usize;
        let mut unzftab = [0u32; 256];
        let mut group_no = 0usize;
        let mut group_pos = 0usize;
        let mut cur_table = 0usize;
        let mut run_len: usize = 0;
        let mut run_shift: u32 = 0;
        let mut done = false;

        let apply_symbol = |sym: usize,
                            tt: &mut [u32],
                            tt_len: &mut usize,
                            mtf_list: &mut [u8; 256],
                            unzftab: &mut [u32; 256],
                            run_len: &mut usize,
                            run_shift: &mut u32,
                            block_size: usize|
         -> ArchiveResult<bool> {
            if sym <= 1 {
                // RUNA (0) = 1 << k, RUNB (1) = 2 << k (bijective base-2 run length).
                if *run_shift >= 24 {
                    return Err(ArchiveError::file_format("bzip2 RLE2 run length overflow"));
                }
                let add = (sym + 1) << *run_shift;
                *run_len = run_len
                    .checked_add(add)
                    .ok_or_else(|| ArchiveError::file_format("bzip2 RLE2 run length overflow"))?;
                if tt_len.saturating_add(*run_len) > block_size {
                    return Err(ArchiveError::file_format(
                        "bzip2 block exceeds declared block size",
                    ));
                }
                *run_shift += 1;
                return Ok(false);
            }

            if *run_len > 0 {
                let ch = mtf_list[0];
                let count = *run_len;
                unzftab[usize::from(ch)] += count as u32;
                let end = *tt_len + count;
                tt[*tt_len..end].fill(u32::from(ch));
                *tt_len = end;
                *run_len = 0;
                *run_shift = 0;
            }

            if sym == eob {
                return Ok(true);
            }

            let idx = sym - 1;
            if idx >= n_in_use {
                return Err(ArchiveError::file_format("bzip2 MTF symbol out of range"));
            }
            if *tt_len >= block_size {
                return Err(ArchiveError::file_format(
                    "bzip2 block exceeds declared block size",
                ));
            }
            let ch = mtf_list[idx];
            match idx {
                1 => {
                    mtf_list[1] = mtf_list[0];
                    mtf_list[0] = ch;
                }
                2 => {
                    mtf_list[2] = mtf_list[1];
                    mtf_list[1] = mtf_list[0];
                    mtf_list[0] = ch;
                }
                3 => {
                    mtf_list[3] = mtf_list[2];
                    mtf_list[2] = mtf_list[1];
                    mtf_list[1] = mtf_list[0];
                    mtf_list[0] = ch;
                }
                4 => {
                    mtf_list[4] = mtf_list[3];
                    mtf_list[3] = mtf_list[2];
                    mtf_list[2] = mtf_list[1];
                    mtf_list[1] = mtf_list[0];
                    mtf_list[0] = ch;
                }
                _ => {
                    mtf_list.copy_within(0..idx, 1);
                    mtf_list[0] = ch;
                }
            }
            unzftab[usize::from(ch)] += 1;
            tt[*tt_len] = u32::from(ch);
            *tt_len += 1;
            Ok(false)
        };

        while !done {
            let slice = src.peek_bytes(1)?;
            if slice.is_empty() {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "truncated bzip2 input",
                ));
            }

            let mut cursor = FastBitCursor::new(slice, self.bits);
            let mut need_exact = false;

            loop {
                if group_pos == 0 {
                    if group_no >= selectors.len() {
                        let (consumed, state) = cursor.finish();
                        self.bits = state;
                        src.consume_bytes(consumed)?;
                        return Err(ArchiveError::file_format(
                            "bzip2 selector index out of range",
                        ));
                    }
                    cur_table = usize::from(selectors[group_no]);
                    group_no += 1;
                    group_pos = GROUP_SIZE;
                }

                match cursor.try_decode_huff(&tables[cur_table])? {
                    Some(sym) => {
                        group_pos -= 1;
                        if apply_symbol(
                            sym,
                            &mut self.tt,
                            &mut tt_len,
                            &mut mtf_list,
                            &mut unzftab,
                            &mut run_len,
                            &mut run_shift,
                            self.block_size,
                        )? {
                            done = true;
                            break;
                        }
                    }
                    None => {
                        need_exact = true;
                        break;
                    }
                }
            }

            let (consumed, state) = cursor.finish();
            self.bits = state;
            src.consume_bytes(consumed)?;

            if !done && need_exact && consumed == 0 {
                // Fewer bits remained in the peeked slice than needed for this
                // symbol; decode one symbol using exact byte-on-demand reads.
                let sym = self.bits.decode_huff_exact(src, &tables[cur_table])?;
                group_pos -= 1;
                if apply_symbol(
                    sym,
                    &mut self.tt,
                    &mut tt_len,
                    &mut mtf_list,
                    &mut unzftab,
                    &mut run_len,
                    &mut run_shift,
                    self.block_size,
                )? {
                    done = true;
                }
            }
        }
        self.tt.truncate(tt_len);

        // Validate orig_ptr and build the inverse BWT successor table in `self.tt`.
        if orig_ptr >= self.tt.len() {
            return Err(ArchiveError::file_format(
                "bzip2 block orig_ptr out of range",
            ));
        }

        let mut cftab = [0u32; 256];
        let mut sum = 0u32;
        for i in 0..256 {
            cftab[i] = sum;
            sum += unzftab[i];
        }

        for i in 0..self.tt.len() {
            let ch = (self.tt[i] & 0xff) as usize;
            let pos = cftab[ch] as usize;
            cftab[ch] += 1;
            self.tt[pos] |= (i as u32) << 8;
        }

        // Initialize incremental BWT walk + RLE1 output state.
        self.t_pos = self.tt[orig_ptr] >> 8;
        self.bwt_used = 0;
        self.block_crc = Bz2Crc32::new();
        self.last_byte = 0;
        self.same_count = 0;
        self.repeat_byte = 0;
        self.repeat_pending = 0;
        Ok(())
    }

    /// Pull up to `dst.len()` uncompressed bytes from the current inverted BWT
    /// block using incremental RLE1 decoding. Returns `Ok((written, block_done))`.
    fn drain_current_block(&mut self, dst: &mut [u8]) -> ArchiveResult<(usize, bool)> {
        let mut written = 0usize;
        let tt = self.tt.as_slice();
        let tt_len = tt.len();
        let mut t_pos = self.t_pos;
        let mut bwt_used = self.bwt_used;
        let mut last_byte = self.last_byte;
        let mut same_count = self.same_count;
        let mut repeat_byte = self.repeat_byte;
        let mut repeat_pending = self.repeat_pending;
        let mut block_done = false;

        while written < dst.len() {
            if repeat_pending > 0 {
                let take = (dst.len() - written).min(usize::from(repeat_pending));
                dst[written..written + take].fill(repeat_byte);
                written += take;
                repeat_pending -= take as u16;
                continue;
            }

            if bwt_used >= tt_len {
                block_done = true;
                break;
            }

            let entry = tt[t_pos as usize];
            let b = (entry & 0xff) as u8;
            t_pos = entry >> 8;
            bwt_used += 1;

            if same_count == 4 {
                repeat_byte = last_byte;
                repeat_pending = u16::from(b);
                same_count = 0;
                continue;
            }

            if same_count > 0 && b == last_byte {
                same_count += 1;
            } else {
                last_byte = b;
                same_count = 1;
            }

            dst[written] = b;
            written += 1;
        }

        self.t_pos = t_pos;
        self.bwt_used = bwt_used;
        self.last_byte = last_byte;
        self.same_count = same_count;
        self.repeat_byte = repeat_byte;
        self.repeat_pending = repeat_pending;

        if written > 0 {
            self.block_crc.update(&dst[..written]);
        }

        if block_done {
            let computed = self.block_crc.finalize();
            if computed != self.expected_block_crc {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "bzip2 block CRC mismatch",
                ));
            }
            self.combined_crc = self.combined_crc.rotate_left(1) ^ computed;
            self.phase = DecoderPhase::BlockHeader;
            return Ok((written, true));
        }

        Ok((written, false))
    }

    /// Read decompressed bytes into `dst`. Returns `Ok(0)` on clean EOF.
    fn read<S: BitSource>(&mut self, src: &mut S, dst: &mut [u8]) -> ArchiveResult<usize> {
        if dst.is_empty() || self.phase == DecoderPhase::Eof {
            return Ok(0);
        }

        let mut total = 0usize;
        while total < dst.len() {
            match self.phase {
                DecoderPhase::Eof => break,
                DecoderPhase::StreamStart => {
                    self.start_stream(src)?;
                }
                DecoderPhase::BlockHeader => {
                    self.read_next_block_or_eos(src)?;
                }
                DecoderPhase::StreamingBlock => {
                    let (n, _block_done) = self.drain_current_block(&mut dst[total..])?;
                    total += n;
                }
            }
        }

        Ok(total)
    }
}

// ---------------------------------------------------------------------------
// ReadFilterBidder and ReadFilter
// ---------------------------------------------------------------------------

/// Bidder for `bzip2` decompression (`archive_read_support_filter_bzip2.c`).
#[derive(Debug, Default, Clone, Copy)]
pub struct Bzip2ReadBidder;

impl ReadFilterBidder for Bzip2ReadBidder {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Bzip2
    }

    #[inline]
    fn name(&self) -> &str {
        "bzip2"
    }

    fn bid(&self, upstream: &mut dyn ReadStream) -> ArchiveResult<i32> {
        let peek = upstream.peek(MIN_BZIP2_STREAM_LEN)?;
        Ok(Bzip2Core::bid_slice(peek))
    }

    fn init<'a>(&self, upstream: Box<FilterNode<'a>>) -> ArchiveResult<Box<dyn ReadFilter + 'a>> {
        Ok(Box::new(Bzip2ReadFilter::new(upstream)))
    }
}

/// Streaming pure-Rust `bzip2` decompression filter supporting concatenated
/// multi-stream `.bz2` inputs and trailing zero padding.
pub struct Bzip2ReadFilter<'a> {
    upstream: Box<FilterNode<'a>>,
    core: Bzip2Core,
}

impl<'a> Bzip2ReadFilter<'a> {
    /// Wrap an upstream [`FilterNode`] in a streaming bzip2 decompressor.
    pub fn new(upstream: Box<FilterNode<'a>>) -> Self {
        Self {
            upstream,
            core: Bzip2Core::new(true),
        }
    }
}

impl ReadFilter for Bzip2ReadFilter<'_> {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Bzip2
    }

    #[inline]
    fn name(&self) -> &str {
        "bzip2"
    }

    fn read(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        self.core.read(&mut *self.upstream, dst)
    }

    fn close(&mut self) -> ArchiveResult<()> {
        self.upstream.close()
    }
}

// ---------------------------------------------------------------------------
// WriteFilter (backed by pure-Rust crabz2::Crabz2Writer)
// ---------------------------------------------------------------------------

/// Shared staging buffer bridging `crabz2::Crabz2Writer` to `WriteSink`
/// without holding more than one compressed block in memory at a time.
#[derive(Clone, Default)]
struct SharedOutBuf {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl SharedOutBuf {
    fn drain_into(&self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        let mut guard = self.buf.lock().map_err(|_| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "bzip2 output buffer mutex poisoned")
        })?;
        if !guard.is_empty() {
            next.write_all(&guard)?;
            guard.clear();
        }
        Ok(())
    }
}

impl Write for SharedOutBuf {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .buf
            .lock()
            .map_err(|_| io::Error::other("bzip2 output buffer mutex poisoned"))?;
        guard.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Pure-Rust streaming `bzip2` compression filter (`archive_write_add_filter_bzip2.c`).
pub struct Bzip2WriteFilter {
    compression_level: u8,
    writer: Option<Crabz2Writer<SharedOutBuf>>,
    staging: SharedOutBuf,
    opened: bool,
    finished: bool,
}

impl Default for Bzip2WriteFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl Bzip2WriteFilter {
    /// Create a new `bzip2` write filter with default compression level `9`.
    pub fn new() -> Self {
        Self {
            compression_level: 9,
            writer: None,
            staging: SharedOutBuf::default(),
            opened: false,
            finished: false,
        }
    }

    /// Configure compression level (`0..=9`, where `0` maps to `1` per libarchive).
    #[inline]
    pub fn with_compression_level(mut self, level: u8) -> Self {
        self.compression_level = level.clamp(1, 9);
        self
    }
}

impl WriteFilter for Bzip2WriteFilter {
    #[inline]
    fn code(&self) -> FilterCode {
        FilterCode::Bzip2
    }

    #[inline]
    fn name(&self) -> &str {
        "bzip2"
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
                let lvl = bytes[0] - b'0';
                // Match archive_write_add_filter_bzip2.c: '0' is a synonym for '1'.
                self.compression_level = lvl.max(1);
                Ok(OptionOutcome::Ok)
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn open(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if self.opened {
            return Err(ArchiveError::programmer(
                "Bzip2 write filter already opened",
            ));
        }
        let level = Level::new(self.compression_level).unwrap_or(Level::DEFAULT);
        self.staging = SharedOutBuf::default();
        let mut writer = Crabz2Writer::new(self.staging.clone(), level);
        writer.flush().map_err(|err| {
            ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Failed to initialize bzip2 compressor: {err}"),
            )
        })?;
        self.staging.drain_into(next)?;
        self.writer = Some(writer);
        self.opened = true;
        self.finished = false;
        Ok(())
    }

    fn write(&mut self, data: &[u8], next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened || self.finished {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Cannot write to bzip2 filter in current state",
            ));
        }
        if data.is_empty() {
            return Ok(());
        }
        let writer = self.writer.as_mut().ok_or_else(|| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Bzip2 compressor not initialized")
        })?;
        writer.write_all(data).map_err(|err| {
            ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Bzip2 compression failed: {err}"),
            )
        })?;
        self.staging.drain_into(next)
    }

    fn flush(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if let Some(writer) = self.writer.as_mut() {
            writer.flush().map_err(|err| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("Bzip2 flush failed: {err}"))
            })?;
            self.staging.drain_into(next)?;
        }
        Ok(())
    }

    fn finish(&mut self, next: &mut dyn WriteSink) -> ArchiveResult<()> {
        if !self.opened || self.finished {
            return Ok(());
        }
        self.finished = true;
        if let Some(writer) = self.writer.take() {
            writer.finish().map_err(|err| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("Bzip2 finish failed: {err}"))
            })?;
            self.staging.drain_into(next)?;
        }
        Ok(())
    }
}

/// Construct a boxed `bzip2` read filter bidder.
pub fn read_bidder() -> Box<dyn ReadFilterBidder> {
    Box::new(Bzip2ReadBidder)
}

/// Construct a boxed `bzip2` write filter.
pub fn write_filter() -> Box<dyn WriteFilter> {
    Box::new(Bzip2WriteFilter::new())
}

// ---------------------------------------------------------------------------
// Reusable Pure-Rust Bzip2 Codec Helpers (for ZIP, 7-Zip, XAR)
// ---------------------------------------------------------------------------

/// Streaming pure-Rust bzip2 decoder implementing [`std::io::Read`] for reuse
/// by archive formats (ZIP method 12, 7-Zip, XAR).
pub struct Bzip2Decoder<R> {
    source: BufferedReadSource<R>,
    core: Bzip2Core,
}

impl<R: Read> Bzip2Decoder<R> {
    /// Wrap `reader` in a streaming multi-stream bzip2 decoder.
    pub fn new(reader: R) -> Self {
        Self {
            source: BufferedReadSource::new(reader),
            core: Bzip2Core::new(true),
        }
    }

    /// Wrap `reader` in a single-stream bzip2 decoder that stops immediately
    /// after the first end-of-stream marker without inspecting following bytes.
    pub fn new_single_stream(reader: R) -> Self {
        Self {
            source: BufferedReadSource::new(reader),
            core: Bzip2Core::new(false),
        }
    }

    /// Borrow the underlying reader.
    #[inline]
    pub fn get_ref(&self) -> &R {
        self.source.get_ref()
    }

    /// Mutably borrow the underlying reader.
    #[inline]
    pub fn get_mut(&mut self) -> &mut R {
        self.source.get_mut()
    }

    /// Consume the decoder and return the underlying reader.
    #[inline]
    pub fn into_inner(self) -> R {
        self.source.into_inner()
    }
}

impl<R: Read> Read for Bzip2Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.core
            .read(&mut self.source, buf)
            .map_err(io::Error::from)
    }
}

/// Streaming pure-Rust bzip2 encoder implementing [`std::io::Write`] for reuse
/// by archive formats (ZIP method 12, 7-Zip, XAR).
pub struct Bzip2Encoder<W: Write> {
    inner: Crabz2Writer<W>,
}

impl<W: Write> Bzip2Encoder<W> {
    /// Wrap `writer` in a streaming bzip2 encoder with compression level `1..=9`
    /// (`0` maps to `1`, values `> 9` clamp to `9`).
    pub fn new(writer: W, level: u8) -> Self {
        let lvl = Level::new(level.clamp(1, 9)).unwrap_or(Level::DEFAULT);
        Self {
            inner: Crabz2Writer::new(writer, lvl),
        }
    }

    /// Finalize the bzip2 stream (writing remaining block, EOS marker, and
    /// combined CRC) and return the underlying writer.
    pub fn finish(self) -> ArchiveResult<W> {
        self.inner.finish().map_err(|err| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("Bzip2 finish failed: {err}"))
        })
    }
}

impl<W: Write> Write for Bzip2Encoder<W> {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Compress `input` into a `.bz2` byte vector at `level` (`0..=9`, with `0` -> `1`).
pub fn bzip2_compress(input: &[u8], level: u8) -> ArchiveResult<Vec<u8>> {
    let mut enc = Bzip2Encoder::new(Vec::new(), level);
    enc.write_all(input).map_err(|err| {
        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, format!("Bzip2 write failed: {err}"))
    })?;
    enc.finish()
}

/// Decompress a `.bz2` buffer, optionally enforcing `max_output` to bound memory
/// against decompression bombs.
pub fn bzip2_decompress(input: &[u8], max_output: Option<usize>) -> ArchiveResult<Vec<u8>> {
    let mut dec = Bzip2Decoder::new(input);
    let mut out = Vec::new();
    let mut chunk = [0u8; 16 * 1024];

    loop {
        let n = dec.read(&mut chunk).map_err(|err| {
            ArchiveError::file_format(format!("Bzip2 decompression failed: {err}"))
        })?;
        if n == 0 {
            return Ok(out);
        }
        if let Some(limit) = max_output {
            if out.len().saturating_add(n) > limit {
                return Err(ArchiveError::file_format(format!(
                    "Decompressed bzip2 output exceeds maximum allowed size ({limit} bytes)"
                )));
            }
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use crate::core::error::ArchiveStatus;

    use super::*;
    use crate::filters::chain::{FilterChain, WriteFilterChain};
    use crate::filters::none::{SliceReadSource, VecWriteSink};
    use crate::filters::traits::{BlockConfig, FilterLimits};

    // Real bzip2 -9 output for "hello crabz2\n"
    const REFERENCE_HELLO_BZ2: &[u8] = &[
        0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x71, 0x1c, 0x50, 0xc0, 0x00,
        0x00, 0x03, 0xd9, 0x80, 0x00, 0x10, 0x40, 0x00, 0x10, 0x00, 0x3a, 0x44, 0x90, 0x10, 0x20,
        0x00, 0x31, 0x03, 0x40, 0xd0, 0x29, 0x80, 0x1e, 0xa2, 0xe0, 0x4c, 0xed, 0x69, 0xe0, 0xe1,
        0x77, 0x24, 0x53, 0x85, 0x09, 0x07, 0x11, 0xc5, 0x0c, 0x00,
    ];

    // Real empty bzip2 stream (14 bytes)
    const REFERENCE_EMPTY_BZ2: &[u8] = &[
        0x42, 0x5a, 0x68, 0x39, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0x00, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn bzip2_decodes_reference_vectors_and_bids_77_bits() {
        let mut node = FilterNode::from_source(
            Box::new(SliceReadSource::new(REFERENCE_HELLO_BZ2)),
            FilterLimits::default(),
        );
        assert_eq!(Bzip2ReadBidder.bid(&mut node).unwrap(), 77);

        let mut node_empty = FilterNode::from_source(
            Box::new(SliceReadSource::new(REFERENCE_EMPTY_BZ2)),
            FilterLimits::default(),
        );
        assert_eq!(Bzip2ReadBidder.bid(&mut node_empty).unwrap(), 77);

        // Short / invalid magic / invalid level bid 0
        for bad in [
            &b"BZh9"[..],
            &b"BZh01AY&SY0000"[..],
            &b"BZh9XXXXXX0000"[..],
            &b"NOTBZIP2STREAM!!"[..],
        ] {
            let mut n = FilterNode::from_source(
                Box::new(SliceReadSource::new(bad)),
                FilterLimits::default(),
            );
            assert_eq!(Bzip2ReadBidder.bid(&mut n).unwrap(), 0);
        }

        // Decode reference vector through FilterChain with tiny 3-byte chunks
        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Bzip2).unwrap();
        let mut chain = builder
            .open(Box::new(
                SliceReadSource::new(REFERENCE_HELLO_BZ2).with_chunk_size(3),
            ))
            .unwrap();
        assert_eq!(chain.active_filter_codes(), vec![FilterCode::Bzip2]);
        let mut out = Vec::new();
        let mut buf = [0u8; 2];
        loop {
            let n = chain.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, b"hello crabz2\n");

        // Empty stream
        let mut builder2 = FilterChain::builder();
        builder2.support_filter_by_code(FilterCode::Bzip2).unwrap();
        let mut chain2 = builder2.open_slice(REFERENCE_EMPTY_BZ2).unwrap();
        let mut empty_out = Vec::new();
        chain2.read_to_end(&mut empty_out).unwrap();
        assert!(empty_out.is_empty());
    }

    #[test]
    fn bzip2_roundtrip_levels_rle1_runs_and_multiblock() {
        // Test edge-case RLE1 run lengths: 1, 2, 3, 4, 5, 255, 259, 260, 1000
        let mut rle_edge = Vec::new();
        for (idx, &run) in [1usize, 2, 3, 4, 5, 6, 255, 258, 259, 260, 600]
            .iter()
            .enumerate()
        {
            rle_edge.resize(rle_edge.len() + run, b'A' + (idx as u8));
        }

        // Multi-block payload (> 220 KiB at level 1 -> 3+ blocks!)
        let multiblock: Vec<u8> = (0..240_000usize)
            .map(|i| ((i.wrapping_mul(173) ^ (i >> 5)) & 0xff) as u8)
            .collect();

        for level in [0u8, 1, 5, 9] {
            for payload in [&b""[..], &b"x"[..], &rle_edge[..]] {
                let mut bz = Vec::new();
                {
                    let mut wchain = WriteFilterChain::from_writer(&mut bz)
                        .with_block_config(BlockConfig::unbuffered());
                    wchain.add_filter_by_name("bzip2").unwrap();
                    wchain
                        .set_option(Some("bzip2"), "compression-level", Some(&level.to_string()))
                        .unwrap();
                    wchain.open().unwrap();
                    wchain.write(payload).unwrap();
                    wchain.close().unwrap();
                }

                let expected_lvl_byte = b'0' + level.max(1);
                assert_eq!(&bz[0..3], b"BZh");
                assert_eq!(bz[3], expected_lvl_byte);

                // Decode via our FilterChain
                let mut builder = FilterChain::builder();
                builder.support_filter_by_code(FilterCode::Bzip2).unwrap();
                let mut rchain = builder.open_slice(&bz).unwrap();
                let mut decoded = Vec::new();
                rchain.read_to_end(&mut decoded).unwrap();
                assert_eq!(decoded, payload);

                // Cross-check with crabz2 reference decoder
                assert_eq!(crabz2::decompress(&bz).unwrap(), payload);
            }
        }

        // Multi-block round-trip at level 1 with chunked streaming
        let bz_multi = bzip2_compress(&multiblock, 1).unwrap();
        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Bzip2).unwrap();
        let src = SliceReadSource::new(&bz_multi).with_chunk_size(1021);
        let mut rchain = builder.open(Box::new(src)).unwrap();
        let mut decoded = Vec::new();
        rchain.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, multiblock);
    }

    #[test]
    fn bzip2_multi_stream_and_trailing_zero_padding() {
        let s1 = bzip2_compress(b"stream one; ", 1).unwrap();
        let s2 = REFERENCE_EMPTY_BZ2.to_vec();
        let s3 = bzip2_compress(b"stream three!", 9).unwrap();

        let mut combined = Vec::new();
        combined.extend_from_slice(&s1);
        combined.extend_from_slice(&s2);
        combined.extend_from_slice(&s3);
        // Simulate 10240-byte blocked tar.bz2 trailing zero padding
        combined.extend_from_slice(&[0u8; 4096]);

        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Bzip2).unwrap();
        let mut chain = builder.open_slice(&combined).unwrap();
        let mut out = Vec::new();
        chain.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"stream one; stream three!");

        // Also test WriteFilterChain with default 10240-byte blocking -> FilterChain
        let mut blocked = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut blocked);
            wchain.add_filter_by_code(FilterCode::Bzip2).unwrap();
            wchain.open().unwrap();
            wchain.write(b"padded bzip2 archive data").unwrap();
            wchain.close().unwrap();
        }
        assert_eq!(blocked.len(), 10_240);
        let mut b = FilterChain::builder();
        b.support_filter_by_code(FilterCode::Bzip2).unwrap();
        let mut rc = b.open_slice(&blocked).unwrap();
        let mut recovered = Vec::new();
        rc.read_to_end(&mut recovered).unwrap();
        assert_eq!(recovered, b"padded bzip2 archive data");
    }

    #[test]
    fn bzip2_detects_corrupt_crc_truncation_and_bad_options() {
        // Flip bit in stream CRC of REFERENCE_HELLO_BZ2
        let mut bad_crc = REFERENCE_HELLO_BZ2.to_vec();
        let last = bad_crc.len() - 2;
        bad_crc[last] ^= 0x04;
        assert!(bzip2_decompress(&bad_crc, None).is_err());

        // Flip bit in block CRC (bytes 10..14)
        let mut bad_block_crc = REFERENCE_HELLO_BZ2.to_vec();
        bad_block_crc[11] ^= 0x80;
        assert!(bzip2_decompress(&bad_block_crc, None).is_err());

        // Truncated stream
        let trunc = &REFERENCE_HELLO_BZ2[..REFERENCE_HELLO_BZ2.len() - 5];
        assert!(bzip2_decompress(trunc, None).is_err());

        // Bad write options
        let mut wf = Bzip2WriteFilter::new();
        assert_eq!(
            wf.set_option("unknown", Some("1")).unwrap(),
            OptionOutcome::UnknownOption
        );
        for bad in [None, Some(""), Some("10"), Some("-1"), Some("z")] {
            let err = wf.set_option("compression-level", bad).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
        }
        let mut sink = VecWriteSink::new();
        wf.open(&mut sink).unwrap();
        assert!(wf.open(&mut sink).is_err());
    }

    #[test]
    fn bzip2_bomb_caught_incrementally_and_stacked_with_gzip() {
        // Highly compressible RLE1 bomb (2 MiB of zeros compresses to ~100 bytes)
        let zeros = vec![0u8; 2 * 1024 * 1024];
        let bz = bzip2_compress(&zeros, 9).unwrap();
        assert!(bz.len() < 1024);

        // Bounded one-shot helper rejects it
        assert!(bzip2_decompress(&bz, Some(128 * 1024)).is_err());

        // FilterChain RatioGuard stops it mid-block without materializing 2 MiB
        let limits = FilterLimits::default()
            .with_max_output_bytes(Some(128 * 1024))
            .with_max_decompression_ratio(Some(100))
            .with_min_ratio_check_bytes(64 * 1024);
        let mut builder = FilterChain::builder().with_limits(limits);
        builder.support_filter_by_code(FilterCode::Bzip2).unwrap();
        let bomb_res = builder.open_slice(&bz).and_then(|mut chain| {
            let mut out = Vec::new();
            chain.read_to_end(&mut out).map_err(ArchiveError::from)
        });
        assert!(bomb_res.is_err());

        // Multi-layer stack 1: payload -> bzip2 -> gzip
        let mut stacked = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut stacked)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_name("bzip2").unwrap();
            wchain.add_filter_by_name("gzip").unwrap();
            wchain.open().unwrap();
            wchain.write(b"nested bzip2 inside gzip!").unwrap();
            wchain.close().unwrap();
        }

        let mut rb = FilterChain::builder();
        rb.support_filter_by_code(FilterCode::Gzip).unwrap();
        rb.support_filter_by_code(FilterCode::Bzip2).unwrap();
        let mut rchain = rb.open_slice(&stacked).unwrap();
        // Top-to-bottom (innermost-to-outermost): bzip2 over gzip
        assert_eq!(
            rchain.active_filter_codes(),
            vec![FilterCode::Bzip2, FilterCode::Gzip]
        );
        let mut decoded = Vec::new();
        rchain.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"nested bzip2 inside gzip!");

        // Multi-layer stack 2: payload -> gzip -> bzip2
        let mut stacked2 = Vec::new();
        {
            let mut wchain = WriteFilterChain::from_writer(&mut stacked2)
                .with_block_config(BlockConfig::unbuffered());
            wchain.add_filter_by_name("gzip").unwrap();
            wchain.add_filter_by_name("bzip2").unwrap();
            wchain.open().unwrap();
            wchain.write(b"nested gzip inside bzip2!").unwrap();
            wchain.close().unwrap();
        }

        let mut rb2 = FilterChain::builder();
        rb2.support_filter_by_code(FilterCode::Gzip).unwrap();
        rb2.support_filter_by_code(FilterCode::Bzip2).unwrap();
        let mut rchain2 = rb2.open_slice(&stacked2).unwrap();
        assert_eq!(
            rchain2.active_filter_codes(),
            vec![FilterCode::Gzip, FilterCode::Bzip2]
        );
        let mut decoded2 = Vec::new();
        rchain2.read_to_end(&mut decoded2).unwrap();
        assert_eq!(decoded2, b"nested gzip inside bzip2!");
    }

    #[test]
    fn bzip2_decodes_python_multi_stream_vector_one_byte_at_a_time() {
        // Real concatenated bzip2 stream produced by Python stdlib `bz2.compress`
        // (stream 1: level 1 with RLE1 runs of 4 and 260; stream 2: level 9).
        const PY_BZ2: &[u8] = &[
            66, 90, 104, 49, 49, 65, 89, 38, 83, 89, 60, 242, 222, 45, 0, 0, 5, 93, 128, 224, 0,
            96, 0, 16, 0, 48, 0, 19, 71, 212, 48, 0, 8, 32, 0, 34, 178, 12, 154, 52, 208, 100, 40,
            26, 104, 100, 100, 196, 177, 105, 153, 28, 131, 6, 16, 147, 12, 236, 85, 247, 214, 144,
            185, 159, 162, 33, 126, 46, 228, 138, 112, 161, 32, 121, 229, 188, 90, 66, 90, 104, 57,
            49, 65, 89, 38, 83, 89, 126, 50, 141, 101, 0, 0, 7, 25, 128, 96, 0, 16, 0, 62, 3, 156,
            16, 32, 0, 49, 76, 0, 1, 67, 76, 3, 40, 201, 6, 87, 149, 130, 128, 34, 88, 252, 93,
            201, 20, 225, 66, 65, 248, 202, 53, 148,
        ];

        let mut expected = Vec::new();
        expected.extend_from_slice(b"AAAA");
        expected.resize(expected.len() + 260, b'B');
        expected.extend_from_slice(b"hello from python bz2!second bz2 stream!");

        let mut builder = FilterChain::builder();
        builder.support_filter_by_code(FilterCode::Bzip2).unwrap();
        let src = SliceReadSource::new(PY_BZ2).with_chunk_size(1);
        let mut chain = builder.open(Box::new(src)).unwrap();

        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        while chain.read(&mut byte).unwrap() == 1 {
            out.push(byte[0]);
        }
        assert_eq!(out, expected);
    }

    #[test]
    fn bzip2_rejects_malformed_block_headers_without_panicking() {
        // Flip the `randomised` bit (bit 0 of byte 14 in REFERENCE_HELLO_BZ2)
        let mut rand_blk = REFERENCE_HELLO_BZ2.to_vec();
        rand_blk[14] |= 0x80;
        assert!(bzip2_decompress(&rand_blk, None).is_err());

        // Set `orig_ptr` to an absurd value (0x7FFFFF) in bytes 14..17
        let mut bad_orig = REFERENCE_HELLO_BZ2.to_vec();
        bad_orig[14] |= 0x7f;
        bad_orig[15] = 0xff;
        bad_orig[16] = 0xff;
        assert!(bzip2_decompress(&bad_orig, None).is_err());

        // Empty symbol map (all zeros after orig_ptr)
        let mut empty_sym = vec![0u8; 32];
        empty_sym[0..4].copy_from_slice(b"BZh1");
        empty_sym[4..10].copy_from_slice(&BZIP2_BLOCK_MAGIC_BYTES);
        assert!(bzip2_decompress(&empty_sym, None).is_err());

        // Corrupt EOS magic after valid block
        let mut bad_eos = REFERENCE_HELLO_BZ2.to_vec();
        let eos_pos = bad_eos.len() - 10;
        bad_eos[eos_pos] ^= 0xff;
        assert!(bzip2_decompress(&bad_eos, None).is_err());
    }

    #[test]
    fn reusable_single_stream_decoder_stops_at_first_eos() {
        let s1 = bzip2_compress(b"first", 1).unwrap();
        let s2 = bzip2_compress(b"second", 1).unwrap();
        let mut both = Vec::new();
        both.extend_from_slice(&s1);
        both.extend_from_slice(&s2);

        // Multi-stream reads both
        let mut multi = Bzip2Decoder::new(both.as_slice());
        let mut out_multi = Vec::new();
        multi.read_to_end(&mut out_multi).unwrap();
        assert_eq!(out_multi, b"firstsecond");

        // Single-stream stops after first stream
        let mut single = Bzip2Decoder::new_single_stream(both.as_slice());
        let mut out_single = Vec::new();
        single.read_to_end(&mut out_single).unwrap();
        assert_eq!(out_single, b"first");
    }
}
