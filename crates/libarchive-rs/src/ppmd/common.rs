//! Shared constants, error types, byte I/O traits, range-coder traits, and
//! statistical helpers common to PPMd7 (PPMd var.H) and PPMd8 (PPMd var.I).

use std::fmt;

/// Precision bits for binary context probability integer part.
pub const PPMD_INT_BITS: u32 = 7;

/// Precision bits for binary context probability adaptation period.
pub const PPMD_PERIOD_BITS: u32 = 7;

/// Binary probability scale (`1 << (PPMD_INT_BITS + PPMD_PERIOD_BITS)` = 16384).
pub const PPMD_BIN_SCALE: u32 = 1 << (PPMD_INT_BITS + PPMD_PERIOD_BITS);

/// Sub-allocator free-list bucket counts matching `archive_ppmd_private.h`.
pub const PPMD_N1: usize = 4;
pub const PPMD_N2: usize = 4;
pub const PPMD_N3: usize = 4;
pub const PPMD_N4: usize = (128 + 3 - PPMD_N1 - 2 * PPMD_N2 - 3 * PPMD_N3) / 4;

/// Total number of sub-allocator free-list buckets (38).
pub const PPMD_NUM_INDEXES: usize = PPMD_N1 + PPMD_N2 + PPMD_N3 + PPMD_N4;

/// Size of one sub-allocator unit in bytes (one context or two states).
pub const UNIT_SIZE: usize = 12;

/// Size of one sub-allocator unit in bytes as `u32`.
pub const UNIT_SIZE_U32: u32 = 12;

/// Size of one serialized `PpmdState` entry in bytes.
pub const STATE_SIZE: usize = 6;

/// Size of one serialized `PpmdState` entry in bytes as `u32`.
pub const STATE_SIZE_U32: u32 = 6;

/// Maximum symbol frequency before context rescaling.
pub const MAX_FREQ: u8 = 124;

/// Top normalization threshold for range coders (`1 << 24`).
pub const K_TOP_VALUE: u32 = 1 << 24;

/// Default maximum dictionary/arena memory size enforced for untrusted streams
/// (576 MiB, matching libarchive's `MAX_DECODER_SIZE`).
pub const DEFAULT_MAX_MEM_SIZE: u32 = 576 * 1024 * 1024;

/// Initial binary-context escape probability table shared by PPMd7 and PPMd8.
pub const K_INIT_BIN_ESC: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];

/// Exponential escape table shared by PPMd7 and PPMd8.
pub const PPMD_K_EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

/// Computes `PPMD_GET_MEAN_SPEC(summ, shift, round)`.
#[inline]
pub const fn ppmd_get_mean_spec(summ: u32, shift: u32, round: u32) -> u32 {
    (summ + (1 << (shift - round))) >> shift
}

/// Computes `PPMD_GET_MEAN(summ)`.
#[inline]
pub const fn ppmd_get_mean(summ: u32) -> u32 {
    ppmd_get_mean_spec(summ, PPMD_PERIOD_BITS, 2)
}

/// Computes `PPMD_UPDATE_PROB_0(prob)`.
#[inline]
pub const fn ppmd_update_prob_0(prob: u16) -> u16 {
    let p = prob as u32;
    (p + (1 << PPMD_INT_BITS) - ppmd_get_mean(p)) as u16
}

/// Computes `PPMD_UPDATE_PROB_1(prob)`.
#[inline]
pub const fn ppmd_update_prob_1(prob: u16) -> u16 {
    let p = prob as u32;
    p.wrapping_sub(ppmd_get_mean(p)) as u16
}

/// Converts a unit count into a byte count (`U2B`).
#[inline]
pub const fn u2b(nu: u32) -> u32 {
    nu * UNIT_SIZE_U32
}

/// Populates the sub-allocator unit-count / free-list-index lookup tables
/// (`Indx2Units` and `Units2Indx`), identical for PPMd7 and PPMd8.
pub fn init_unit_tables(indx2units: &mut [u8; PPMD_NUM_INDEXES], units2indx: &mut [u8; 128]) {
    let mut k = 0usize;
    for (i, slot) in indx2units.iter_mut().enumerate() {
        let step = if i >= 12 { 4 } else { (i >> 2) + 1 };
        for _ in 0..step {
            units2indx[k] = i as u8;
            k += 1;
        }
        *slot = k as u8;
    }
}

/// Populates the `NS2BSIndx` table, identical for PPMd7 and PPMd8.
pub fn init_ns2bs_indx(ns2bs_indx: &mut [u8; 256]) {
    ns2bs_indx[0] = 0 << 1;
    ns2bs_indx[1] = 1 << 1;
    ns2bs_indx[2..11].fill(2 << 1);
    ns2bs_indx[11..256].fill(3 << 1);
}

/// Secondary Escape Estimation (SEE) context (`CPpmd_See`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PpmdSee {
    pub summ: u16,
    pub shift: u8,
    pub count: u8,
}

impl PpmdSee {
    /// Updates SEE frequency/shift counters (`Ppmd_See_Update`).
    #[inline]
    pub fn update(&mut self) {
        if u32::from(self.shift) < PPMD_PERIOD_BITS {
            self.count = self.count.wrapping_sub(1);
            if self.count == 0 {
                self.summ = self.summ.wrapping_shl(1);
                self.count = 3u8.wrapping_shl(u32::from(self.shift));
                self.shift = self.shift.wrapping_add(1);
            }
        }
    }
}

/// Symbol state entry (`CPpmd_State`), stored as 6 bytes in the arena.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PpmdState {
    pub symbol: u8,
    pub freq: u8,
    pub successor: u32,
}

/// Error returned by PPMd7 and PPMd8 codecs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpmdError {
    /// Model order is outside the codec's supported `[min, max]` range.
    InvalidOrder { order: u32, min: u32, max: u32 },
    /// Requested memory size is outside `[min, max]`.
    InvalidMemorySize { size: u32, min: u32, max: u32 },
    /// Failed to allocate the requested arena memory.
    OutOfMemory,
    /// Range decoder initialization rejected the stream header.
    RangeDecoderInitFailed,
    /// Compressed stream contained invalid or inconsistent range-coder data.
    CorruptStream,
    /// Codec was used before being allocated and initialized.
    NotInitialized,
    /// Invalid restore method (PPMd8).
    InvalidRestoreMethod(u32),
}

impl fmt::Display for PpmdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidOrder { order, min, max } => {
                write!(f, "invalid PPMd order {order} (expected {min}..={max})")
            }
            Self::InvalidMemorySize { size, min, max } => {
                write!(
                    f,
                    "invalid PPMd memory size {size} (expected {min}..={max})"
                )
            }
            Self::OutOfMemory => write!(f, "failed to allocate PPMd model memory"),
            Self::RangeDecoderInitFailed => write!(f, "failed to initialize PPMd range decoder"),
            Self::CorruptStream => write!(f, "corrupted PPMd compressed stream"),
            Self::NotInitialized => write!(f, "PPMd model is not initialized"),
            Self::InvalidRestoreMethod(m) => write!(f, "invalid PPMd8 restore method {m}"),
        }
    }
}

impl std::error::Error for PpmdError {}

/// Byte source for PPMd range decoders (`IByteIn`).
///
/// Implementations return the next byte from the compressed stream, or `0` on
/// EOF/error (callers that need to detect truncation track overconsumption
/// inside their `ByteIn` implementation, matching libarchive's C contract).
pub trait ByteIn {
    fn read_byte(&mut self) -> u8;
}

impl<T: ByteIn + ?Sized> ByteIn for &mut T {
    #[inline]
    fn read_byte(&mut self) -> u8 {
        (**self).read_byte()
    }
}

impl ByteIn for &[u8] {
    #[inline]
    fn read_byte(&mut self) -> u8 {
        if let Some((&b, rest)) = self.split_first() {
            *self = rest;
            b
        } else {
            0
        }
    }
}

/// Byte sink for PPMd range encoders (`IByteOut`).
pub trait ByteOut {
    fn write_byte(&mut self, byte: u8);
}

impl<T: ByteOut + ?Sized> ByteOut for &mut T {
    #[inline]
    fn write_byte(&mut self, byte: u8) {
        (**self).write_byte(byte);
    }
}

impl ByteOut for Vec<u8> {
    #[inline]
    fn write_byte(&mut self, byte: u8) {
        self.push(byte);
    }
}

/// Slice-backed `ByteIn` adapter that tracks consumed bytes and EOF overconsumption.
#[derive(Clone, Debug)]
pub struct SliceByteIn<'a> {
    data: &'a [u8],
    pos: usize,
    overconsumed: bool,
}

impl<'a> SliceByteIn<'a> {
    /// Creates a new reader over `data`.
    #[inline]
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            overconsumed: false,
        }
    }

    /// Returns the number of bytes consumed from the slice.
    #[inline]
    pub const fn consumed(&self) -> usize {
        self.pos
    }

    /// Returns the number of unread bytes remaining in the slice.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    /// Returns `true` if a read attempted to read past the end of `data`.
    #[inline]
    pub const fn overconsumed(&self) -> bool {
        self.overconsumed
    }
}

impl ByteIn for SliceByteIn<'_> {
    #[inline]
    fn read_byte(&mut self) -> u8 {
        if self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            b
        } else {
            self.overconsumed = true;
            0
        }
    }
}

/// Range decoder interface used by PPMd models (`IPpmd7_RangeDec`).
pub trait PpmdRangeDecoder {
    /// Returns the cumulative frequency threshold for `total`, or `None` if the
    /// range-coder state is degenerate/corrupt (`total == 0` or `range < total`).
    fn get_threshold(&mut self, total: u32) -> Option<u32>;

    /// Advances the range decoder for a symbol occupying `[start, start + size)`.
    fn decode<R: ByteIn>(&mut self, reader: &mut R, start: u32, size: u32);

    /// Decodes a single binary-context bit with zero-probability `size0` out of
    /// `PPMD_BIN_SCALE`.
    fn decode_bit<R: ByteIn>(&mut self, reader: &mut R, size0: u32) -> Result<u32, PpmdError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_and_ns2bs_tables_match_c_spec() {
        let mut indx2units = [0u8; PPMD_NUM_INDEXES];
        let mut units2indx = [0u8; 128];
        init_unit_tables(&mut indx2units, &mut units2indx);

        assert_eq!(PPMD_NUM_INDEXES, 38);
        assert_eq!(indx2units[0], 1);
        assert_eq!(indx2units[3], 4);
        assert_eq!(indx2units[4], 6);
        assert_eq!(indx2units[11], 24);
        assert_eq!(indx2units[37], 128);

        for nu in 1..=128usize {
            let idx = usize::from(units2indx[nu - 1]);
            assert!(usize::from(indx2units[idx]) >= nu);
            if idx > 0 {
                assert!(usize::from(indx2units[idx - 1]) < nu);
            }
        }

        let mut ns2bs = [0u8; 256];
        init_ns2bs_indx(&mut ns2bs);
        assert_eq!(ns2bs[0], 0);
        assert_eq!(ns2bs[1], 2);
        assert_eq!(ns2bs[2], 4);
        assert_eq!(ns2bs[10], 4);
        assert_eq!(ns2bs[11], 6);
        assert_eq!(ns2bs[255], 6);
    }

    #[test]
    fn see_update_and_prob_updates_match_c_macros() {
        let mut see = PpmdSee {
            summ: 80,
            shift: 3,
            count: 2,
        };
        see.update();
        assert_eq!(
            see,
            PpmdSee {
                summ: 80,
                shift: 3,
                count: 1
            }
        );
        see.update();
        assert_eq!(
            see,
            PpmdSee {
                summ: 160,
                shift: 4,
                count: 24
            }
        );

        // Shift >= PPMD_PERIOD_BITS is a no-op (e.g. DummySee).
        let mut dummy = PpmdSee {
            summ: 0,
            shift: PPMD_PERIOD_BITS as u8,
            count: 64,
        };
        dummy.update();
        assert_eq!(dummy.count, 64);
        assert_eq!(dummy.shift, PPMD_PERIOD_BITS as u8);

        let p0 = ppmd_update_prob_0(8192);
        assert_eq!(p0, 8192 + 128 - ((8192 + 32) >> 7));
        let p1 = ppmd_update_prob_1(8192);
        assert_eq!(p1, 8192 - ((8192 + 32) >> 7));
    }

    #[test]
    fn slice_byte_in_and_byte_out_adapters() {
        let mut r = SliceByteIn::new(&[0xAB, 0xCD]);
        assert_eq!(r.remaining(), 2);
        assert!(!r.overconsumed());
        assert_eq!(r.read_byte(), 0xAB);
        assert_eq!(r.read_byte(), 0xCD);
        assert_eq!(r.consumed(), 2);
        assert_eq!(r.remaining(), 0);
        assert!(!r.overconsumed());
        assert_eq!(r.read_byte(), 0);
        assert!(r.overconsumed());

        let mut out = Vec::new();
        out.write_byte(1);
        out.write_byte(2);
        assert_eq!(out, vec![1, 2]);
    }
}
