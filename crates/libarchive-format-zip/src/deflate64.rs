//! Pure-Rust, 100% safe (`#![forbid(unsafe_code)]`) sans-I/O Deflate64
//! (PKWARE Enhanced Deflate, ZIP compression method 9) streaming decoder.
//!
//! Deflate64 extends RFC 1951 DEFLATE with:
//! - A 64 KiB (`65_536`-byte) sliding window instead of 32 KiB.
//! - Distance codes `30` (base `32_769`, 14 extra bits) and `31` (base `49_153`,
//!   14 extra bits), covering distances `1..=65_536`.
//! - Length symbol `285` using base `3` with `16` extra bits (`3..=65_538`)
//!   instead of fixed length `258`.
//!
//! The decoder maintains an invariant of fewer than 8 buffered unread bits on
//! every return so that it never over-consumes bytes past the end of a
//! Deflate64 stream (essential for ZIP streaming data descriptors and WinZip
//! AES authentication trailers).

use core::fmt;

use libarchive_core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_FILE_FORMAT};

/// Deflate64 sliding window size in bytes (64 KiB).
pub const DEFLATE64_WINDOW_SIZE: usize = 65_536;

/// Mask for indexing the circular 64 KiB sliding window (`DEFLATE64_WINDOW_SIZE - 1`).
const WINDOW_MASK: usize = DEFLATE64_WINDOW_SIZE - 1;

/// Maximum match length representable in Deflate64 (`3 + 65_535`).
pub const DEFLATE64_MAX_MATCH_LEN: usize = 65_538;

/// Maximum canonical Huffman code length in DEFLATE / Deflate64.
const MAX_CODE_BITS: usize = 15;

/// Fast-path bit-reversed Huffman lookup table width (`512` entries).
const FAST_BITS: usize = 9;
const FAST_MASK: usize = (1 << FAST_BITS) - 1;

/// Code-length alphabet permutation order (RFC 1951 Section 3.2.7).
const CODE_LEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Deflate64 length base values for symbols `257..=285`.
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 3,
];

/// Deflate64 length extra bit counts for symbols `257..=285`.
///
/// Symbol `285` has 16 extra bits (base `3`), yielding lengths `3..=65_538`.
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16,
];

/// Deflate64 distance base values for symbols `0..=31`.
///
/// Symbols `30` and `31` extend the dictionary window from 32 KiB to 64 KiB.
const DIST_BASE: [u32; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
];

/// Deflate64 distance extra bit counts for symbols `0..=31`.
const DIST_EXTRA: [u8; 32] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14,
];

/// Errors produced while decoding a Deflate64 stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deflate64Error {
    /// Reserved block type (`BTYPE = 0b11`).
    InvalidBlockType,
    /// Stored block `LEN` did not match `!NLEN`.
    InvalidStoredLength,
    /// Dynamic block declared more than 286 literal/length codes.
    InvalidLiteralCodeCount,
    /// Huffman code-length table was invalid (oversubscribed, incomplete, or
    /// missing required symbols).
    InvalidHuffmanTree,
    /// Repeat code `16` appeared with no preceding code length.
    InvalidRepeatStart,
    /// Code-length repeat exceeded `HLIT + HDIST`.
    CodeLengthOverflow,
    /// Invalid Huffman code encountered in bitstream.
    InvalidHuffmanCode,
    /// Reserved literal/length symbol (`286` or `287`) decoded.
    InvalidLiteralSymbol,
    /// Match encountered with an empty distance Huffman tree.
    MissingDistanceTree,
    /// Invalid distance symbol (`>= 32`) decoded.
    InvalidDistanceSymbol,
    /// Back-reference distance exceeded already emitted output or 64 KiB.
    InvalidDistance,
    /// Input ended before the final block completed.
    TruncatedStream,
    /// Output exceeded a caller-specified maximum size limit.
    OutputLimitExceeded,
}

impl fmt::Display for Deflate64Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidBlockType => "Invalid Deflate64 block type",
            Self::InvalidStoredLength => "Invalid Deflate64 stored block length",
            Self::InvalidLiteralCodeCount => "Invalid Deflate64 literal/length code count",
            Self::InvalidHuffmanTree => "Invalid Deflate64 Huffman table",
            Self::InvalidRepeatStart => "Invalid Deflate64 code-length repeat at start",
            Self::CodeLengthOverflow => "Deflate64 code-length table overflow",
            Self::InvalidHuffmanCode => "Invalid Deflate64 Huffman code",
            Self::InvalidLiteralSymbol => "Invalid Deflate64 literal/length symbol",
            Self::MissingDistanceTree => "Deflate64 match encountered with empty distance tree",
            Self::InvalidDistanceSymbol => "Invalid Deflate64 distance symbol",
            Self::InvalidDistance => "Deflate64 back-reference distance out of range",
            Self::TruncatedStream => "Truncated Deflate64 stream",
            Self::OutputLimitExceeded => "Deflate64 output exceeds maximum allowed size",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for Deflate64Error {}

impl Deflate64Error {
    /// Convert this decoder error into a libarchive [`ArchiveError`].
    #[must_use]
    pub fn into_archive_error(self) -> ArchiveError {
        ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, self.to_string())
    }
}

/// Outcome of a single incremental [`Deflate64Decoder::decompress`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deflate64Step {
    /// Exact number of compressed bytes consumed from `input`.
    pub consumed: usize,
    /// Number of uncompressed bytes written to `output`.
    pub produced: usize,
    /// `true` once the final Deflate64 block has completed cleanly.
    pub finished: bool,
}

/// Tree validation rule matching zlib `inftrees9.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TreeKind {
    /// Code-length table: must be complete (non-empty, zero unused leaves).
    CodeLengths,
    /// Literal/length table: must contain symbol 256 (EOB), incomplete only allowed
    /// if a single symbol has length 1.
    LitLen,
    /// Distance table: may be empty (if the block contains only literals) or a
    /// single 1-bit symbol; otherwise must be complete.
    Distance,
}

/// Canonical Huffman table with 9-bit bit-reversed fast lookup and exact
/// canonical fallback for codes of length `10..=15`.
#[derive(Debug, Clone)]
struct HuffTree {
    /// `true` if the table has zero assigned codes (only valid for distance tables).
    empty: bool,
    min_len: usize,
    max_len: usize,
    /// Fast lookup for lengths `1..=FAST_BITS`.
    /// `0` means slow-path or invalid; otherwise `(len << 12) | sym`.
    fast: [u16; 1 << FAST_BITS],
    first_code: [u32; MAX_CODE_BITS + 1],
    limit_excl: [u32; MAX_CODE_BITS + 1],
    first_sym: [u16; MAX_CODE_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffTree {
    fn empty_tree() -> Self {
        Self {
            empty: true,
            min_len: 0,
            max_len: 0,
            fast: [0; 1 << FAST_BITS],
            first_code: [0; MAX_CODE_BITS + 1],
            limit_excl: [0; MAX_CODE_BITS + 1],
            first_sym: [0; MAX_CODE_BITS + 1],
            symbols: Vec::new(),
        }
    }

    fn build(lengths: &[u8], kind: TreeKind) -> Result<Self, Deflate64Error> {
        let mut count = [0u32; MAX_CODE_BITS + 1];
        let mut min_len = MAX_CODE_BITS + 1;
        let mut max_len = 0usize;
        let mut total_syms = 0u32;

        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_CODE_BITS {
                return Err(Deflate64Error::InvalidHuffmanTree);
            }
            if l != 0 {
                count[l] += 1;
                total_syms += 1;
                if l < min_len {
                    min_len = l;
                }
                if l > max_len {
                    max_len = l;
                }
            }
        }

        if total_syms == 0 {
            return match kind {
                TreeKind::Distance => Ok(Self::empty_tree()),
                TreeKind::CodeLengths | TreeKind::LitLen => Err(Deflate64Error::InvalidHuffmanTree),
            };
        }

        if kind == TreeKind::LitLen && (lengths.len() <= 256 || lengths[256] == 0) {
            return Err(Deflate64Error::InvalidHuffmanTree);
        }

        // Check over-subscribed / incomplete Kraft sum.
        let mut left: i32 = 1;
        for &c in count.iter().take(max_len + 1).skip(1) {
            left = (left << 1) - (c as i32);
            if left < 0 {
                return Err(Deflate64Error::InvalidHuffmanTree);
            }
        }
        if left > 0 {
            match kind {
                TreeKind::CodeLengths => return Err(Deflate64Error::InvalidHuffmanTree),
                TreeKind::LitLen | TreeKind::Distance => {
                    // Single 1-bit symbol is allowed (RFC 1951 / zlib inftrees9).
                    if max_len > 1 {
                        return Err(Deflate64Error::InvalidHuffmanTree);
                    }
                }
            }
        }

        let mut symbols = Vec::with_capacity(total_syms as usize);
        let mut first_sym = [0u16; MAX_CODE_BITS + 1];
        for (len, slot) in first_sym
            .iter_mut()
            .enumerate()
            .take(max_len + 1)
            .skip(min_len)
        {
            *slot = symbols.len() as u16;
            for (sym, &l) in lengths.iter().enumerate() {
                if usize::from(l) == len {
                    symbols.push(sym as u16);
                }
            }
        }

        let mut first_code = [0u32; MAX_CODE_BITS + 1];
        let mut limit_excl = [0u32; MAX_CODE_BITS + 1];
        let mut fast = [0u16; 1 << FAST_BITS];
        let mut code = 0u32;

        for len in min_len..=max_len {
            let cnt = count[len];
            first_code[len] = code;
            limit_excl[len] = code + cnt;

            if len <= FAST_BITS {
                let base_idx = usize::from(first_sym[len]);
                let step = 1usize << len;
                for i in 0..(cnt as usize) {
                    let sym = symbols[base_idx + i];
                    let rev = reverse_bits(code + (i as u32), len);
                    let packed = ((len as u16) << 12) | sym;
                    let mut idx = rev;
                    while idx < fast.len() {
                        fast[idx] = packed;
                        idx += step;
                    }
                }
            }

            code = (code + cnt) << 1;
        }

        Ok(Self {
            empty: false,
            min_len,
            max_len,
            fast,
            first_code,
            limit_excl,
            first_sym,
            symbols,
        })
    }

    /// Build the fixed literal/length tree (identical to RFC 1951).
    fn fixed_litlen() -> Self {
        let mut lens = [0u8; 288];
        lens[0..=143].fill(8);
        lens[144..=255].fill(9);
        lens[256..=279].fill(7);
        lens[280..=287].fill(8);
        Self::build(&lens, TreeKind::LitLen).expect("fixed lit/len tree is valid")
    }

    /// Build the fixed distance tree (32 5-bit symbols `0..=31`).
    fn fixed_dist() -> Self {
        let lens = [5u8; 32];
        Self::build(&lens, TreeKind::Distance).expect("fixed dist tree is valid")
    }
}

#[inline]
fn reverse_bits(mut value: u32, bits: usize) -> usize {
    let mut out = 0usize;
    for _ in 0..bits {
        out = (out << 1) | ((value & 1) as usize);
        value >>= 1;
    }
    out
}

/// LSB-first bit reader maintaining `bit_cnt < 8` across `decompress()` calls.
#[derive(Debug, Default, Clone, Copy)]
struct BitBuf {
    bits: u64,
    cnt: u32,
}

impl BitBuf {
    #[inline]
    const fn new() -> Self {
        Self { bits: 0, cnt: 0 }
    }

    #[inline]
    fn clear(&mut self) {
        self.bits = 0;
        self.cnt = 0;
    }

    /// Pull bytes from `input[*in_pos..]` until `self.cnt >= needed` or input is empty.
    #[inline]
    fn ensure(&mut self, input: &[u8], in_pos: &mut usize, needed: u32) -> bool {
        while self.cnt < needed {
            if *in_pos >= input.len() {
                return false;
            }
            self.bits |= u64::from(input[*in_pos]) << self.cnt;
            self.cnt += 8;
            *in_pos += 1;
        }
        true
    }

    /// Consume `n` low bits (`n <= self.cnt`, `n <= 32`).
    #[inline]
    fn take_bits(&mut self, n: u32) -> u32 {
        debug_assert!(n <= self.cnt && n <= 32);
        let mask = if n == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << n) - 1
        };
        let val = (self.bits & mask) as u32;
        self.bits >>= n;
        self.cnt -= n;
        val
    }

    /// Discard `0..7` bits to align to a byte boundary.
    #[inline]
    fn align_to_byte(&mut self) {
        let drop = self.cnt % 8;
        if drop != 0 {
            self.bits >>= drop;
            self.cnt -= drop;
        }
    }

    /// Rewind any full unread bytes (`self.cnt / 8`) back into `in_pos` so that
    /// `self.cnt < 8` holds upon return from `decompress()`.
    #[inline]
    fn rewind_excess(&mut self, in_pos: &mut usize) {
        let full_bytes = (self.cnt / 8) as usize;
        let rewind = full_bytes.min(*in_pos);
        if rewind > 0 {
            *in_pos -= rewind;
            self.cnt -= (rewind as u32) * 8;
            if self.cnt == 0 {
                self.bits = 0;
            } else {
                self.bits &= (1u64 << self.cnt) - 1;
            }
        }
    }

    /// Decode one canonical Huffman symbol from `tree` without over-consuming
    /// bytes past the end of `input`.
    ///
    /// Returns:
    /// - `Ok(Some(sym))` when a symbol was decoded,
    /// - `Ok(None)` when more input bytes are required,
    /// - `Err(Deflate64Error::InvalidHuffmanCode)` on a malformed bit pattern.
    fn decode_symbol(
        &mut self,
        tree: &HuffTree,
        input: &[u8],
        in_pos: &mut usize,
    ) -> Result<Option<u16>, Deflate64Error> {
        if tree.empty {
            return Err(Deflate64Error::InvalidHuffmanCode);
        }

        // Fast path: try to fill up to FAST_BITS (or whatever input remains).
        let target = tree.max_len.min(FAST_BITS) as u32;
        while self.cnt < target && *in_pos < input.len() {
            self.bits |= u64::from(input[*in_pos]) << self.cnt;
            self.cnt += 8;
            *in_pos += 1;
        }

        if self.cnt >= tree.min_len as u32 {
            let entry = tree.fast[(self.bits as usize) & FAST_MASK];
            if entry != 0 {
                let len = u32::from(entry >> 12);
                if len <= self.cnt {
                    self.bits >>= len;
                    self.cnt -= len;
                    return Ok(Some(entry & 0x0fff));
                }
            }
        }

        if self.cnt < tree.min_len as u32 && *in_pos >= input.len() {
            return Ok(None);
        }

        // Slow path: decode bit-by-bit (only when code length > FAST_BITS, or
        // when the fast lookup did not match). Preserve bit state if input runs
        // dry before a complete code is read.
        let saved_bits = self.bits;
        let saved_cnt = self.cnt;
        let saved_pos = *in_pos;

        let mut code = 0u32;
        for len in 1..=tree.max_len {
            if !self.ensure(input, in_pos, 1) {
                self.bits = saved_bits;
                self.cnt = saved_cnt;
                *in_pos = saved_pos;
                return Ok(None);
            }
            let bit = self.take_bits(1);
            code = (code << 1) | bit;
            if len >= tree.min_len && code < tree.limit_excl[len] {
                let idx = usize::from(tree.first_sym[len]) + (code - tree.first_code[len]) as usize;
                return Ok(Some(tree.symbols[idx]));
            }
        }

        Err(Deflate64Error::InvalidHuffmanCode)
    }
}

#[derive(Debug, Clone)]
struct DynamicState {
    hlit: usize,
    hdist: usize,
    hclen: usize,
    cl_idx: usize,
    cl_lens: [u8; 19],
    cl_tree: Option<HuffTree>,
    lengths: Vec<u8>,
    pending_repeat: Option<u8>,
}

#[derive(Debug, Clone)]
enum Phase {
    BlockHeader,
    StoredLen {
        buf: [u8; 4],
        filled: usize,
    },
    StoredCopy {
        remaining: usize,
    },
    DynamicHeader,
    DynamicCodeLens(Box<DynamicState>),
    DynamicTreeLens(Box<DynamicState>),
    DecodeLitLen,
    ReadLenExtra {
        base: usize,
        extra_bits: u8,
    },
    DecodeDist {
        length: usize,
    },
    ReadDistExtra {
        length: usize,
        base: usize,
        extra_bits: u8,
    },
    CopyMatch {
        distance: usize,
        remaining: usize,
    },
    Done,
    Failed(Deflate64Error),
}

/// Sans-I/O streaming Deflate64 (ZIP method 9) decoder.
#[derive(Debug, Clone)]
pub struct Deflate64Decoder {
    bits: BitBuf,
    phase: Phase,
    bfinal: bool,
    litlen_tree: HuffTree,
    dist_tree: HuffTree,
    window: Vec<u8>,
    window_pos: usize,
    window_filled: usize,
    total_in: u64,
    total_out: u64,
}

impl Default for Deflate64Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Deflate64Decoder {
    /// Construct a fresh Deflate64 decoder with a 64 KiB sliding window.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bits: BitBuf::new(),
            phase: Phase::BlockHeader,
            bfinal: false,
            litlen_tree: HuffTree::empty_tree(),
            dist_tree: HuffTree::empty_tree(),
            window: vec![0u8; DEFLATE64_WINDOW_SIZE],
            window_pos: 0,
            window_filled: 0,
            total_in: 0,
            total_out: 0,
        }
    }

    /// Reset the decoder to decompress a new stream while reusing the 64 KiB
    /// sliding window allocation.
    pub fn reset(&mut self) {
        self.bits.clear();
        self.phase = Phase::BlockHeader;
        self.bfinal = false;
        self.litlen_tree = HuffTree::empty_tree();
        self.dist_tree = HuffTree::empty_tree();
        self.window_pos = 0;
        self.window_filled = 0;
        self.total_in = 0;
        self.total_out = 0;
    }

    /// Returns `true` once the stream has reached its final end-of-block marker.
    #[inline]
    #[must_use]
    pub fn is_finished(&self) -> bool {
        matches!(self.phase, Phase::Done)
    }

    /// Total compressed input bytes consumed since creation or last reset.
    #[inline]
    #[must_use]
    pub const fn total_in(&self) -> u64 {
        self.total_in
    }

    /// Total uncompressed output bytes produced since creation or last reset.
    #[inline]
    #[must_use]
    pub const fn total_out(&self) -> u64 {
        self.total_out
    }

    #[inline]
    fn fail(&mut self, err: Deflate64Error) -> Deflate64Error {
        self.phase = Phase::Failed(err);
        err
    }

    #[inline]
    fn push_window_byte(&mut self, b: u8) {
        self.window[self.window_pos] = b;
        self.window_pos = (self.window_pos + 1) & WINDOW_MASK;
        if self.window_filled < DEFLATE64_WINDOW_SIZE {
            self.window_filled += 1;
        }
    }

    fn push_window_slice(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if data.len() >= DEFLATE64_WINDOW_SIZE {
            let tail = &data[data.len() - DEFLATE64_WINDOW_SIZE..];
            self.window.copy_from_slice(tail);
            self.window_pos = 0;
            self.window_filled = DEFLATE64_WINDOW_SIZE;
            return;
        }
        let first = data.len().min(DEFLATE64_WINDOW_SIZE - self.window_pos);
        self.window[self.window_pos..self.window_pos + first].copy_from_slice(&data[..first]);
        let rem = data.len() - first;
        if rem > 0 {
            self.window[..rem].copy_from_slice(&data[first..]);
            self.window_pos = rem;
        } else {
            self.window_pos = (self.window_pos + first) & WINDOW_MASK;
        }
        self.window_filled = (self.window_filled + data.len()).min(DEFLATE64_WINDOW_SIZE);
    }

    /// Incrementally decompress bytes from `input` into `output`.
    ///
    /// Guarantees that any unread full bytes are rewound before returning, so
    /// `step.consumed` never includes bytes belonging to data following the
    /// Deflate64 stream.
    pub fn decompress(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<Deflate64Step, Deflate64Error> {
        let mut in_pos = 0usize;
        let mut out_pos = 0usize;

        let res = self.decompress_inner(input, output, &mut in_pos, &mut out_pos);

        // Rewind any lookahead full bytes whenever the stream completes or
        // output filled up; when input ran dry mid-symbol (e.g. 1-byte chunks),
        // retain the partial symbol's bytes in `self.bits` so callers advance.
        if matches!(self.phase, Phase::Done) || out_pos >= output.len() {
            self.bits.rewind_excess(&mut in_pos);
        }
        if matches!(self.phase, Phase::Done) {
            // Discard remaining padding bits in the final byte of the stream.
            self.bits.clear();
        }

        self.total_in = self.total_in.saturating_add(in_pos as u64);
        self.total_out = self.total_out.saturating_add(out_pos as u64);

        res?;
        Ok(Deflate64Step {
            consumed: in_pos,
            produced: out_pos,
            finished: matches!(self.phase, Phase::Done),
        })
    }

    fn decompress_inner(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        in_pos: &mut usize,
        out_pos: &mut usize,
    ) -> Result<(), Deflate64Error> {
        loop {
            match &mut self.phase {
                Phase::Done => return Ok(()),
                Phase::Failed(err) => return Err(*err),

                Phase::BlockHeader => {
                    if !self.bits.ensure(input, in_pos, 3) {
                        return Ok(());
                    }
                    let hdr = self.bits.take_bits(3);
                    self.bfinal = (hdr & 1) != 0;
                    match hdr >> 1 {
                        0 => {
                            self.bits.align_to_byte();
                            self.phase = Phase::StoredLen {
                                buf: [0; 4],
                                filled: 0,
                            };
                        }
                        1 => {
                            self.litlen_tree = HuffTree::fixed_litlen();
                            self.dist_tree = HuffTree::fixed_dist();
                            self.phase = Phase::DecodeLitLen;
                        }
                        2 => {
                            self.phase = Phase::DynamicHeader;
                        }
                        _ => return Err(self.fail(Deflate64Error::InvalidBlockType)),
                    }
                }

                Phase::StoredLen { buf, filled } => {
                    while *filled < 4 {
                        if self.bits.cnt >= 8 {
                            buf[*filled] = self.bits.take_bits(8) as u8;
                            *filled += 1;
                        } else if *in_pos < input.len() {
                            buf[*filled] = input[*in_pos];
                            *in_pos += 1;
                            *filled += 1;
                        } else {
                            return Ok(());
                        }
                    }
                    let len = u16::from_le_bytes([buf[0], buf[1]]);
                    let nlen = u16::from_le_bytes([buf[2], buf[3]]);
                    if len != !nlen {
                        return Err(self.fail(Deflate64Error::InvalidStoredLength));
                    }
                    if len == 0 {
                        self.phase = if self.bfinal {
                            Phase::Done
                        } else {
                            Phase::BlockHeader
                        };
                    } else {
                        self.phase = Phase::StoredCopy {
                            remaining: usize::from(len),
                        };
                    }
                }

                Phase::StoredCopy { remaining } => {
                    if *out_pos >= output.len() {
                        return Ok(());
                    }
                    let mut rem = *remaining;
                    // Drain any full bytes still sitting in `self.bits` first.
                    while rem > 0 && self.bits.cnt >= 8 && *out_pos < output.len() {
                        let b = self.bits.take_bits(8) as u8;
                        output[*out_pos] = b;
                        *out_pos += 1;
                        self.push_window_byte(b);
                        rem -= 1;
                    }
                    if rem > 0 && *out_pos < output.len() && *in_pos < input.len() {
                        let take = rem.min(output.len() - *out_pos).min(input.len() - *in_pos);
                        let src = &input[*in_pos..*in_pos + take];
                        output[*out_pos..*out_pos + take].copy_from_slice(src);
                        self.push_window_slice(src);
                        *in_pos += take;
                        *out_pos += take;
                        rem -= take;
                    }
                    if rem == 0 {
                        self.phase = if self.bfinal {
                            Phase::Done
                        } else {
                            Phase::BlockHeader
                        };
                    } else {
                        self.phase = Phase::StoredCopy { remaining: rem };
                        if *out_pos >= output.len() || *in_pos >= input.len() {
                            return Ok(());
                        }
                    }
                }

                Phase::DynamicHeader => {
                    if !self.bits.ensure(input, in_pos, 14) {
                        return Ok(());
                    }
                    let hlit = (self.bits.take_bits(5) as usize) + 257;
                    let hdist = (self.bits.take_bits(5) as usize) + 1;
                    let hclen = (self.bits.take_bits(4) as usize) + 4;
                    if hlit > 286 {
                        return Err(self.fail(Deflate64Error::InvalidLiteralCodeCount));
                    }
                    let dyn_state = DynamicState {
                        hlit,
                        hdist,
                        hclen,
                        cl_idx: 0,
                        cl_lens: [0; 19],
                        cl_tree: None,
                        lengths: Vec::with_capacity(hlit + hdist),
                        pending_repeat: None,
                    };
                    self.phase = Phase::DynamicCodeLens(Box::new(dyn_state));
                }

                Phase::DynamicCodeLens(dyn_state) => {
                    while dyn_state.cl_idx < dyn_state.hclen {
                        if !self.bits.ensure(input, in_pos, 3) {
                            return Ok(());
                        }
                        let val = self.bits.take_bits(3) as u8;
                        dyn_state.cl_lens[CODE_LEN_ORDER[dyn_state.cl_idx]] = val;
                        dyn_state.cl_idx += 1;
                    }
                    let cl_tree = match HuffTree::build(&dyn_state.cl_lens, TreeKind::CodeLengths) {
                        Ok(t) => t,
                        Err(e) => return Err(self.fail(e)),
                    };
                    dyn_state.cl_tree = Some(cl_tree);
                    let taken = std::mem::replace(
                        &mut self.phase,
                        Phase::Failed(Deflate64Error::InvalidHuffmanTree),
                    );
                    if let Phase::DynamicCodeLens(st) = taken {
                        self.phase = Phase::DynamicTreeLens(st);
                    }
                }

                Phase::DynamicTreeLens(dyn_state) => {
                    let total = dyn_state.hlit + dyn_state.hdist;
                    let cl_tree = dyn_state
                        .cl_tree
                        .as_ref()
                        .ok_or(Deflate64Error::InvalidHuffmanTree)?;

                    while dyn_state.lengths.len() < total {
                        let sym = if let Some(pending) = dyn_state.pending_repeat {
                            pending
                        } else {
                            match self.bits.decode_symbol(cl_tree, input, in_pos) {
                                Ok(Some(s)) => s as u8,
                                Ok(None) => return Ok(()),
                                Err(e) => return Err(self.fail(e)),
                            }
                        };

                        match sym {
                            0..=15 => {
                                dyn_state.pending_repeat = None;
                                dyn_state.lengths.push(sym);
                            }
                            16 => {
                                let Some(&prev) = dyn_state.lengths.last() else {
                                    return Err(self.fail(Deflate64Error::InvalidRepeatStart));
                                };
                                if !self.bits.ensure(input, in_pos, 2) {
                                    dyn_state.pending_repeat = Some(16);
                                    return Ok(());
                                }
                                dyn_state.pending_repeat = None;
                                let repeat = (self.bits.take_bits(2) as usize) + 3;
                                if dyn_state.lengths.len() + repeat > total {
                                    return Err(self.fail(Deflate64Error::CodeLengthOverflow));
                                }
                                dyn_state
                                    .lengths
                                    .resize(dyn_state.lengths.len() + repeat, prev);
                            }
                            17 => {
                                if !self.bits.ensure(input, in_pos, 3) {
                                    dyn_state.pending_repeat = Some(17);
                                    return Ok(());
                                }
                                dyn_state.pending_repeat = None;
                                let repeat = (self.bits.take_bits(3) as usize) + 3;
                                if dyn_state.lengths.len() + repeat > total {
                                    return Err(self.fail(Deflate64Error::CodeLengthOverflow));
                                }
                                dyn_state
                                    .lengths
                                    .resize(dyn_state.lengths.len() + repeat, 0);
                            }
                            18 => {
                                if !self.bits.ensure(input, in_pos, 7) {
                                    dyn_state.pending_repeat = Some(18);
                                    return Ok(());
                                }
                                dyn_state.pending_repeat = None;
                                let repeat = (self.bits.take_bits(7) as usize) + 11;
                                if dyn_state.lengths.len() + repeat > total {
                                    return Err(self.fail(Deflate64Error::CodeLengthOverflow));
                                }
                                dyn_state
                                    .lengths
                                    .resize(dyn_state.lengths.len() + repeat, 0);
                            }
                            _ => return Err(self.fail(Deflate64Error::InvalidHuffmanCode)),
                        }
                    }

                    let litlen_tree = match HuffTree::build(
                        &dyn_state.lengths[..dyn_state.hlit],
                        TreeKind::LitLen,
                    ) {
                        Ok(t) => t,
                        Err(e) => return Err(self.fail(e)),
                    };
                    let dist_tree = match HuffTree::build(
                        &dyn_state.lengths[dyn_state.hlit..],
                        TreeKind::Distance,
                    ) {
                        Ok(t) => t,
                        Err(e) => return Err(self.fail(e)),
                    };
                    self.litlen_tree = litlen_tree;
                    self.dist_tree = dist_tree;
                    self.phase = Phase::DecodeLitLen;
                }

                Phase::DecodeLitLen => {
                    // Decode tight loop for literals and short matches when output space exists.
                    loop {
                        if *out_pos >= output.len() {
                            return Ok(());
                        }
                        let sym = match self.bits.decode_symbol(&self.litlen_tree, input, in_pos) {
                            Ok(Some(s)) => s,
                            Ok(None) => return Ok(()),
                            Err(e) => return Err(self.fail(e)),
                        };

                        if sym < 256 {
                            let byte = sym as u8;
                            output[*out_pos] = byte;
                            *out_pos += 1;
                            self.push_window_byte(byte);
                        } else if sym == 256 {
                            self.phase = if self.bfinal {
                                Phase::Done
                            } else {
                                Phase::BlockHeader
                            };
                            break;
                        } else if sym <= 285 {
                            let idx = usize::from(sym - 257);
                            let base = usize::from(LEN_BASE[idx]);
                            let extra_bits = LEN_EXTRA[idx];
                            if extra_bits == 0 {
                                self.phase = Phase::DecodeDist { length: base };
                            } else {
                                self.phase = Phase::ReadLenExtra { base, extra_bits };
                            }
                            break;
                        } else {
                            return Err(self.fail(Deflate64Error::InvalidLiteralSymbol));
                        }
                    }
                }

                Phase::ReadLenExtra { base, extra_bits } => {
                    let eb = u32::from(*extra_bits);
                    if !self.bits.ensure(input, in_pos, eb) {
                        return Ok(());
                    }
                    let extra = self.bits.take_bits(eb) as usize;
                    let length = *base + extra;
                    self.phase = Phase::DecodeDist { length };
                }

                Phase::DecodeDist { length } => {
                    let length = *length;
                    if self.dist_tree.empty {
                        return Err(self.fail(Deflate64Error::MissingDistanceTree));
                    }
                    let sym = match self.bits.decode_symbol(&self.dist_tree, input, in_pos) {
                        Ok(Some(s)) => s,
                        Ok(None) => return Ok(()),
                        Err(e) => return Err(self.fail(e)),
                    };
                    if sym >= 32 {
                        return Err(self.fail(Deflate64Error::InvalidDistanceSymbol));
                    }
                    let idx = usize::from(sym);
                    let base = DIST_BASE[idx] as usize;
                    let extra_bits = DIST_EXTRA[idx];
                    if extra_bits == 0 {
                        if base == 0 || base > self.window_filled {
                            return Err(self.fail(Deflate64Error::InvalidDistance));
                        }
                        self.phase = Phase::CopyMatch {
                            distance: base,
                            remaining: length,
                        };
                    } else {
                        self.phase = Phase::ReadDistExtra {
                            length,
                            base,
                            extra_bits,
                        };
                    }
                }

                Phase::ReadDistExtra {
                    length,
                    base,
                    extra_bits,
                } => {
                    let eb = u32::from(*extra_bits);
                    if !self.bits.ensure(input, in_pos, eb) {
                        return Ok(());
                    }
                    let extra = self.bits.take_bits(eb) as usize;
                    let distance = *base + extra;
                    let length = *length;
                    if distance == 0 || distance > self.window_filled {
                        return Err(self.fail(Deflate64Error::InvalidDistance));
                    }
                    self.phase = Phase::CopyMatch {
                        distance,
                        remaining: length,
                    };
                }

                Phase::CopyMatch {
                    distance,
                    remaining,
                } => {
                    let dist = *distance;
                    let mut rem = *remaining;
                    let space = output.len() - *out_pos;
                    if space == 0 {
                        return Ok(());
                    }
                    let to_copy = rem.min(space);

                    if dist == 1 {
                        // Fast RLE fill for distance == 1.
                        let src_idx = self.window_pos.wrapping_sub(1) & WINDOW_MASK;
                        let byte = self.window[src_idx];
                        output[*out_pos..*out_pos + to_copy].fill(byte);
                        self.push_window_slice(&output[*out_pos..*out_pos + to_copy]);
                        *out_pos += to_copy;
                    } else {
                        let mut src_idx = self.window_pos.wrapping_sub(dist) & WINDOW_MASK;
                        for _ in 0..to_copy {
                            let byte = self.window[src_idx];
                            src_idx = (src_idx + 1) & WINDOW_MASK;
                            output[*out_pos] = byte;
                            *out_pos += 1;
                            self.push_window_byte(byte);
                        }
                    }

                    rem -= to_copy;
                    if rem == 0 {
                        self.phase = Phase::DecodeLitLen;
                        if *out_pos >= output.len() {
                            return Ok(());
                        }
                    } else {
                        self.phase = Phase::CopyMatch {
                            distance: dist,
                            remaining: rem,
                        };
                        return Ok(());
                    }
                }
            }

            // Guard before re-entering DecodeLitLen when output buffer is full.
            if matches!(self.phase, Phase::DecodeLitLen) && *out_pos >= output.len() {
                return Ok(());
            }
        }
    }
}

/// Bounded one-shot Deflate64 decompression helper.
pub fn decompress_deflate64(input: &[u8], max_output: Option<usize>) -> ArchiveResult<Vec<u8>> {
    let mut decoder = Deflate64Decoder::new();
    let mut out = Vec::new();
    let mut chunk = [0u8; 32 * 1024];
    let mut offset = 0usize;

    loop {
        let step = decoder
            .decompress(&input[offset..], &mut chunk)
            .map_err(Deflate64Error::into_archive_error)?;
        offset += step.consumed;

        if step.produced > 0 {
            if let Some(limit) = max_output {
                if out.len().saturating_add(step.produced) > limit {
                    return Err(Deflate64Error::OutputLimitExceeded.into_archive_error());
                }
            }
            out.extend_from_slice(&chunk[..step.produced]);
        }

        if step.finished {
            return Ok(out);
        }
        if step.consumed == 0 && step.produced == 0 {
            return Err(Deflate64Error::TruncatedStream.into_archive_error());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_filters::gzip::deflate_raw;

    /// Tiny LSB-first bit writer for crafting exact Deflate64 bitstreams in tests.
    struct BitWriter {
        bytes: Vec<u8>,
        cur: u64,
        cnt: u32,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                cnt: 0,
            }
        }

        fn push_bits(&mut self, val: u32, n: u32) {
            self.cur |= u64::from(val) << self.cnt;
            self.cnt += n;
            while self.cnt >= 8 {
                self.bytes.push((self.cur & 0xff) as u8);
                self.cur >>= 8;
                self.cnt -= 8;
            }
        }

        /// Write a fixed-Huffman literal/length code (MSB-first reversed into LSB-first stream).
        fn push_fixed_litlen(&mut self, sym: u16) {
            let (code, bits) = match sym {
                0..=143 => (0x30u32 + u32::from(sym), 8u32),
                144..=255 => (0x190u32 + u32::from(sym - 144), 9u32),
                256..=279 => (u32::from(sym - 256), 7u32),
                280..=287 => (0xc0u32 + u32::from(sym - 280), 8u32),
                _ => panic!("invalid fixed litlen symbol"),
            };
            let rev = reverse_bits(code, bits as usize) as u32;
            self.push_bits(rev, bits);
        }

        /// Write a fixed-Huffman 5-bit distance code (MSB-first reversed into LSB-first stream).
        fn push_fixed_dist(&mut self, sym: u16) {
            let rev = reverse_bits(u32::from(sym), 5) as u32;
            self.push_bits(rev, 5);
        }

        fn finish(mut self) -> Vec<u8> {
            if self.cnt > 0 {
                self.bytes.push((self.cur & 0xff) as u8);
            }
            self.bytes
        }
    }

    #[test]
    fn deflate64_decodes_standard_deflate_streams_all_chunk_sizes() {
        // Every RFC 1951 stream that doesn't use symbol 285 is also valid Deflate64;
        // test stored, fixed, and dynamic streams with varied input/output chunk sizes.
        let small = b"Hello Deflate64 world! Hello Deflate64 world! 1234567890".to_vec();
        let compressed = deflate_raw(&small, 6).unwrap();

        for in_chunk in [1, 2, 3, 7, 64, compressed.len()] {
            for out_chunk in [1, 5, 19, 1024] {
                let mut dec = Deflate64Decoder::new();
                let mut out = Vec::new();
                let mut pos = 0usize;
                let mut buf = vec![0u8; out_chunk];
                loop {
                    let end = (pos + in_chunk).min(compressed.len());
                    let step = dec.decompress(&compressed[pos..end], &mut buf).unwrap();
                    pos += step.consumed;
                    out.extend_from_slice(&buf[..step.produced]);
                    if step.finished {
                        break;
                    }
                    assert!(
                        step.consumed > 0 || step.produced > 0 || end < compressed.len(),
                        "stalled at pos={pos}"
                    );
                }
                assert_eq!(out, small);
                assert_eq!(pos, compressed.len());
                assert_eq!(dec.total_in(), compressed.len() as u64);
                assert_eq!(dec.total_out(), small.len() as u64);
            }
        }
    }

    #[test]
    fn deflate64_decodes_64k_distances_and_len285_16bit_extra() {
        // Craft a genuine Deflate64 stream using:
        // 1. A stored block of 40,000 distinct-pattern bytes (> 32 KiB).
        // 2. A fixed-Huffman block referencing distance 35,000 (dist code 30, 14 extra bits)
        //    with symbol 285 (16 extra bits) copying 1,000 bytes!
        // 3. Another match at distance 40,000 (dist code 30) + another at distance 50,000
        //    (dist code 31, 14 extra bits) after emitting enough bytes.
        let mut expected = Vec::new();
        let mut bw = BitWriter::new();

        // Block 1: non-final stored block of 50,000 bytes.
        let block1: Vec<u8> = (0..50_000usize)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 3)) & 0xff) as u8)
            .collect();
        bw.push_bits(0, 1); // BFINAL = 0
        bw.push_bits(0, 2); // BTYPE = 00 (stored)
                            // Align to byte boundary
        if bw.cnt > 0 {
            let pad = 8 - bw.cnt;
            bw.push_bits(0, pad);
        }
        let len1 = block1.len() as u16;
        bw.bytes.extend_from_slice(&len1.to_le_bytes());
        bw.bytes.extend_from_slice(&(!len1).to_le_bytes());
        bw.bytes.extend_from_slice(&block1);
        expected.extend_from_slice(&block1);

        // Block 2: final fixed-Huffman block using Deflate64 extensions.
        bw.push_bits(1, 1); // BFINAL = 1
        bw.push_bits(1, 2); // BTYPE = 01 (fixed)

        // Match 1: length = 300 (symbol 285 -> base 3 + extra 297 in 16 bits),
        //          distance = 35_000 (symbol 30 -> base 32_769 + extra 2_231 in 14 bits).
        bw.push_fixed_litlen(285);
        bw.push_bits(300 - 3, 16);
        bw.push_fixed_dist(30);
        bw.push_bits(35_000 - 32_769, 14);
        for _ in 0..300 {
            let b = expected[expected.len() - 35_000];
            expected.push(b);
        }

        // Match 2: length = 4096 (symbol 285 -> base 3 + extra 4093 in 16 bits),
        //          distance = 50_000 (symbol 31 -> base 49_153 + extra 847 in 14 bits).
        bw.push_fixed_litlen(285);
        bw.push_bits(4096 - 3, 16);
        bw.push_fixed_dist(31);
        bw.push_bits(50_000 - 49_153, 14);
        for _ in 0..4096 {
            let b = expected[expected.len() - 50_000];
            expected.push(b);
        }

        // Match 3: overlapping RLE with symbol 285 (length = 5000, distance = 1).
        bw.push_fixed_litlen(285);
        bw.push_bits(5000 - 3, 16);
        bw.push_fixed_dist(0); // distance 1
        let last_b = *expected.last().unwrap();
        expected.resize(expected.len() + 5000, last_b);

        // End of block (256)
        bw.push_fixed_litlen(256);

        let mut stream = bw.finish();
        let exact_stream_len = stream.len();
        // Append trailing bytes (simulating ZIP data descriptor / HMAC) to prove exact consumption!
        stream.extend_from_slice(b"PK\x07\x08TRAILER_BYTES");

        // Decode with small streaming chunks (13 bytes in, 17 bytes out).
        let mut dec = Deflate64Decoder::new();
        let mut decoded = Vec::new();
        let mut pos = 0usize;
        let mut out_buf = [0u8; 17];
        loop {
            let end = (pos + 13).min(stream.len());
            let step = dec.decompress(&stream[pos..end], &mut out_buf).unwrap();
            pos += step.consumed;
            decoded.extend_from_slice(&out_buf[..step.produced]);
            if step.finished {
                break;
            }
        }

        assert_eq!(decoded, expected);
        assert_eq!(
            pos, exact_stream_len,
            "Deflate64 must consume exact stream bytes without swallowing trailer"
        );
        assert_eq!(&stream[pos..], b"PK\x07\x08TRAILER_BYTES");
    }

    #[test]
    fn deflate64_rejects_malformed_inputs_without_panicking() {
        // Invalid block type 3
        let bad_btype = [0b0000_0111u8];
        assert_eq!(
            Deflate64Decoder::new().decompress(&bad_btype, &mut [0u8; 16]),
            Err(Deflate64Error::InvalidBlockType)
        );

        // Invalid stored LEN/NLEN mismatch
        let bad_stored = [0x01u8, 0x05, 0x00, 0x00, 0x00];
        assert_eq!(
            Deflate64Decoder::new().decompress(&bad_stored, &mut [0u8; 16]),
            Err(Deflate64Error::InvalidStoredLength)
        );

        // Distance > window_filled (back-reference at start of empty stream)
        let mut bw = BitWriter::new();
        bw.push_bits(1, 1); // BFINAL
        bw.push_bits(1, 2); // fixed
        bw.push_fixed_litlen(257); // len 3
        bw.push_fixed_dist(0); // dist 1, but window_filled == 0!
        let bad_dist = bw.finish();
        assert_eq!(
            Deflate64Decoder::new().decompress(&bad_dist, &mut [0u8; 16]),
            Err(Deflate64Error::InvalidDistance)
        );

        // Output limit enforced in bounded helper
        let mut bw2 = BitWriter::new();
        bw2.push_bits(1, 1);
        bw2.push_bits(1, 2);
        bw2.push_fixed_litlen(b'A' as u16);
        bw2.push_fixed_litlen(285);
        bw2.push_bits(1000 - 3, 16);
        bw2.push_fixed_dist(0);
        bw2.push_fixed_litlen(256);
        let rle_stream = bw2.finish();
        assert!(decompress_deflate64(&rle_stream, Some(100)).is_err());
        assert_eq!(
            decompress_deflate64(&rle_stream, Some(2000)).unwrap(),
            vec![b'A'; 1001]
        );
    }
}
