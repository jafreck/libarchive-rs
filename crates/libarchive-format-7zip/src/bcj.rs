//! Delta and Branch/Call/Jump (BCJ / BCJ2) executable filters for 7-Zip (`.7z`).
//!
//! Implements 100% safe, wrapping-arithmetic decoders matching
//! `libarchive/archive_read_support_format_7zip.c`:
//! - Byte Delta (`0x03`)
//! - x86 BCJ (`0x03030103`) and x86 BCJ2 (`0x0303011B`)
//! - PowerPC (`0x03030205`), IA-64 (`0x03030401`), ARM (`0x03030501`),
//!   ARM-Thumb (`0x03030701`), SPARC (`0x03030805`), ARM64 (`0x0A`), and
//!   RISC-V (`0x0B`).

use libarchive_core::endian::{be32dec, be32enc, le24dec, le24enc, le32dec, le32enc};
use libarchive_core::error::{ArchiveError, ArchiveResult, ARCHIVE_ERRNO_MISC};

// ---------------------------------------------------------------------------
// 7-Zip codec IDs (archive_read_support_format_7zip.c)
// ---------------------------------------------------------------------------

/// Uncompressed copy coder (`0x00`).
pub const CODEC_COPY: u64 = 0x00;
/// Byte delta filter (`0x03`).
pub const CODEC_DELTA: u64 = 0x03;
/// ARM64 BCJ executable filter (`0x0A`).
pub const CODEC_ARM64: u64 = 0x0A;
/// RISC-V BCJ executable filter (`0x0B`).
pub const CODEC_RISCV: u64 = 0x0B;
/// LZMA2 compression codec (`0x21`).
pub const CODEC_LZMA2: u64 = 0x21;
/// LZMA1 compression codec (`0x030101`).
pub const CODEC_LZMA: u64 = 0x03_01_01;
/// x86 BCJ executable filter (`0x03030103`).
pub const CODEC_X86: u64 = 0x03_03_01_03;
/// x86 BCJ2 multi-stream executable filter (`0x0303011B`).
pub const CODEC_X86_BCJ2: u64 = 0x03_03_01_1B;
/// PowerPC BCJ executable filter (`0x03030205`).
pub const CODEC_POWERPC: u64 = 0x03_03_02_05;
/// IA-64 BCJ executable filter (`0x03030401`).
pub const CODEC_IA64: u64 = 0x03_03_04_01;
/// ARM BCJ executable filter (`0x03030501`).
pub const CODEC_ARM: u64 = 0x03_03_05_01;
/// ARM-Thumb BCJ executable filter (`0x03030701`).
pub const CODEC_ARMTHUMB: u64 = 0x03_03_07_01;
/// SPARC BCJ executable filter (`0x03030805`).
pub const CODEC_SPARC: u64 = 0x03_03_08_05;
/// PPMd7 compression codec (`0x030401`).
pub const CODEC_PPMD: u64 = 0x03_04_01;
/// Raw DEFLATE compression codec (`0x040108`).
pub const CODEC_DEFLATE: u64 = 0x04_01_08;
/// BZip2 compression codec (`0x040202`).
pub const CODEC_BZ2: u64 = 0x04_02_02;
/// Zstandard compression codec (`0x04F71101`, 7-Zip-zstd).
pub const CODEC_ZSTD: u64 = 0x04_F7_11_01;

/// Traditional ZipCrypto encryption codec (`0x06F10101`).
pub const CODEC_CRYPTO_MAIN_ZIP: u64 = 0x06_F1_01_01;
/// RAR 2.9 AES-128 encryption codec (`0x06F10303`).
pub const CODEC_CRYPTO_RAR_29: u64 = 0x06_F1_03_03;
/// 7-Zip AES-256-CBC + SHA-256 encryption codec (`0x06F10701`).
pub const CODEC_CRYPTO_AES_256_SHA_256: u64 = 0x06_F1_07_01;

/// Maximum lookahead across all single-stream BCJ filters (IA-64 = 16 bytes).
pub const MAX_BCJ_LOOKAHEAD: usize = 16;

/// Decode a big-endian variable-length 7-Zip codec ID (`0..=8` bytes) with
/// checked arithmetic, matching `decode_codec_id`.
pub fn decode_codec_id(bytes: &[u8]) -> Option<u64> {
    let mut id: u64 = 0;
    for &b in bytes {
        id = id.checked_mul(256)?.checked_add(u64::from(b))?;
    }
    if id > i64::MAX as u64 {
        return None;
    }
    Some(id)
}

/// Returns `true` if `codec` is a known 7-Zip encryption codec ID.
#[inline]
pub const fn is_crypto_codec(codec: u64) -> bool {
    matches!(
        codec,
        CODEC_CRYPTO_MAIN_ZIP | CODEC_CRYPTO_RAR_29 | CODEC_CRYPTO_AES_256_SHA_256
    )
}

/// Returns the human-readable name of a primary compressor codec, or `None` if
/// `codec` is not a compressor (matching `compressor_name`).
#[inline]
pub const fn compressor_name(codec: u64) -> Option<&'static str> {
    match codec {
        CODEC_COPY => Some("Copy"),
        CODEC_LZMA => Some("LZMA"),
        CODEC_LZMA2 => Some("LZMA2"),
        CODEC_DEFLATE => Some("Deflate"),
        CODEC_BZ2 => Some("BZip2"),
        CODEC_PPMD => Some("PPMd"),
        CODEC_ZSTD => Some("Zstd"),
        _ => None,
    }
}

/// Returns the minimum lookahead width (in bytes) required by a single-stream
/// BCJ filter, or `0` if `codec` is not a single-stream BCJ filter.
///
/// Matches `bcj_lookahead()` in `archive_read_support_format_7zip.c`.
#[inline]
pub const fn bcj_lookahead(codec: u64) -> usize {
    match codec {
        CODEC_X86 => 5,
        CODEC_RISCV => 8,
        CODEC_IA64 => 16,
        CODEC_ARM | CODEC_ARMTHUMB | CODEC_ARM64 | CODEC_POWERPC | CODEC_SPARC => 4,
        _ => 0,
    }
}

/// Returns `true` if `codec` is any supported secondary filter (BCJ, BCJ2, or Delta).
#[inline]
pub const fn is_supported_filter(codec: u64) -> bool {
    bcj_lookahead(codec) != 0 || codec == CODEC_X86_BCJ2 || codec == CODEC_DELTA
}

// ---------------------------------------------------------------------------
// Byte Delta filter (CODEC_DELTA = 0x03)
// ---------------------------------------------------------------------------

/// Streaming byte-delta decoder matching `delta_Init` / `delta_Decode` in
/// `archive_read_support_format_7zip.c`.
#[derive(Debug, Clone)]
pub struct DeltaDecoder {
    dist: u8,
    pos: u8,
    history: [u8; 256],
}

impl DeltaDecoder {
    /// Construct a new Delta decoder with distance in `1..=256`.
    pub fn new(distance: u32) -> ArchiveResult<Self> {
        if !(1..=256).contains(&distance) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Invalid Delta parameter",
            ));
        }
        Ok(Self {
            // Note: distance 256 wraps cleanly to 0 modulo 256.
            dist: (distance & 0xFF) as u8,
            pos: 0,
            history: [0u8; 256],
        })
    }

    /// Construct a new Delta decoder from raw 7-Zip coder properties (must be 1 byte).
    pub fn from_properties(properties: &[u8]) -> ArchiveResult<Self> {
        if properties.len() != 1 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Invalid Delta parameter",
            ));
        }
        Self::new(u32::from(properties[0]) + 1)
    }

    /// Decode `data` in place.
    pub fn decode(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            let idx = usize::from(self.pos.wrapping_add(self.dist));
            *byte = byte.wrapping_add(self.history[idx]);
            self.history[usize::from(self.pos)] = *byte;
            self.pos = self.pos.wrapping_sub(1);
        }
    }
}

/// Streaming byte-delta encoder (inverse of [`DeltaDecoder`], useful for
/// round-trip testing and writer support).
#[derive(Debug, Clone)]
pub struct DeltaEncoder {
    dist: u8,
    pos: u8,
    history: [u8; 256],
}

impl DeltaEncoder {
    /// Construct a new Delta encoder with distance in `1..=256`.
    pub fn new(distance: u32) -> ArchiveResult<Self> {
        if !(1..=256).contains(&distance) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Invalid Delta parameter",
            ));
        }
        Ok(Self {
            dist: (distance & 0xFF) as u8,
            pos: 0,
            history: [0u8; 256],
        })
    }

    /// Encode `data` in place.
    pub fn encode(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            let orig = *byte;
            let idx = usize::from(self.pos.wrapping_add(self.dist));
            *byte = orig.wrapping_sub(self.history[idx]);
            self.history[usize::from(self.pos)] = orig;
            self.pos = self.pos.wrapping_sub(1);
        }
    }
}

// ---------------------------------------------------------------------------
// Single-stream BCJ filters (x86, ARM, ARMThumb, ARM64, IA64, PPC, SPARC, RISC-V)
// ---------------------------------------------------------------------------

/// Architecture kind for single-stream BCJ filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BcjKind {
    X86,
    Arm,
    ArmThumb,
    Arm64,
    Ia64,
    PowerPc,
    Sparc,
    RiscV,
}

impl BcjKind {
    /// Map a 7-Zip codec ID to a [`BcjKind`].
    #[inline]
    pub const fn from_codec(codec: u64) -> Option<Self> {
        match codec {
            CODEC_X86 => Some(Self::X86),
            CODEC_ARM => Some(Self::Arm),
            CODEC_ARMTHUMB => Some(Self::ArmThumb),
            CODEC_ARM64 => Some(Self::Arm64),
            CODEC_IA64 => Some(Self::Ia64),
            CODEC_POWERPC => Some(Self::PowerPc),
            CODEC_SPARC => Some(Self::Sparc),
            CODEC_RISCV => Some(Self::RiscV),
            _ => None,
        }
    }

    /// Minimum lookahead width required to guarantee progress.
    #[inline]
    pub const fn lookahead(self) -> usize {
        match self {
            Self::X86 => 5,
            Self::RiscV => 8,
            Self::Ia64 => 16,
            Self::Arm | Self::ArmThumb | Self::Arm64 | Self::PowerPc | Self::Sparc => 4,
        }
    }

    /// Required start-offset alignment in bytes when a 4-byte property is supplied.
    #[inline]
    const fn alignment(self) -> u32 {
        match self {
            Self::X86 => 1,
            Self::ArmThumb | Self::RiscV => 2,
            Self::Arm | Self::Arm64 | Self::PowerPc | Self::Sparc => 4,
            Self::Ia64 => 16,
        }
    }
}

/// Stateful single-stream BCJ executable filter decoder.
///
/// Handles streaming chunk boundaries automatically via a bounded 16-byte
/// lookahead carry buffer (`odd_buf`).
#[derive(Debug, Clone)]
pub struct BcjDecoder {
    kind: BcjKind,
    ip: u32,
    prev_pos_t: usize,
    prev_mask: u32,
    odd_buf: [u8; MAX_BCJ_LOOKAHEAD],
    odd_len: usize,
}

impl BcjDecoder {
    /// Construct a BCJ decoder from a 7-Zip codec ID and optional coder properties.
    ///
    /// Supports both empty properties (`start_offset = 0`, the 7-Zip default)
    /// and 4-byte little-endian `start_offset` properties.
    pub fn new(codec: u64, properties: &[u8]) -> ArchiveResult<Self> {
        let kind = BcjKind::from_codec(codec).ok_or_else(|| {
            ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                format!("Unsupported BCJ codec ID: {codec:X}"),
            )
        })?;

        let start_offset = match properties.len() {
            0 => 0u32,
            4 => {
                let off = le32dec(properties).unwrap_or(0);
                let align = kind.alignment();
                if align > 1 && !off.is_multiple_of(align) {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "Invalid BCJ start offset alignment",
                    ));
                }
                off
            }
            _ => {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Invalid BCJ filter properties",
                ));
            }
        };

        let ip = match kind {
            BcjKind::X86 => start_offset.wrapping_add(5),
            BcjKind::Arm => start_offset.wrapping_add(8),
            BcjKind::ArmThumb => start_offset.wrapping_add(4),
            BcjKind::Arm64 | BcjKind::Ia64 | BcjKind::PowerPc | BcjKind::Sparc | BcjKind::RiscV => {
                start_offset
            }
        };

        Ok(Self {
            kind,
            ip,
            prev_pos_t: usize::MAX,
            prev_mask: 0,
            odd_buf: [0u8; MAX_BCJ_LOOKAHEAD],
            odd_len: 0,
        })
    }

    /// Lookahead width (in bytes) required by this filter.
    #[inline]
    pub const fn lookahead(&self) -> usize {
        self.kind.lookahead()
    }

    /// Number of unconverted tail bytes currently parked from the previous chunk.
    #[inline]
    pub const fn odd_len(&self) -> usize {
        self.odd_len
    }

    /// Prepend any parked tail bytes into `out[..]` and return how many bytes
    /// were written.
    pub fn drain_odd_into(&mut self, out: &mut [u8]) -> usize {
        let n = self.odd_len.min(out.len());
        if n > 0 {
            out[..n].copy_from_slice(&self.odd_buf[..n]);
            if n < self.odd_len {
                self.odd_buf.copy_within(n..self.odd_len, 0);
            }
            self.odd_len -= n;
        }
        n
    }

    /// Convert `data` in place, parking any unconverted tail bytes if
    /// `!is_eof`, and return the number of finalized output bytes at the front
    /// of `data`.
    pub fn filter_chunk(&mut self, data: &mut [u8], is_eof: bool) -> usize {
        let converted = self.convert_raw(data);
        let tail = data.len().saturating_sub(converted);
        if !is_eof && tail > 0 && tail <= self.odd_buf.len() {
            self.odd_buf[..tail].copy_from_slice(&data[converted..]);
            self.odd_len = tail;
            converted
        } else {
            self.odd_len = 0;
            data.len()
        }
    }

    /// Convert as many bytes of `data` in place as lookahead permits, returning
    /// the number of converted bytes.
    pub fn convert_raw(&mut self, data: &mut [u8]) -> usize {
        match self.kind {
            BcjKind::X86 => self.convert_x86(data),
            BcjKind::Arm => self.convert_arm(data),
            BcjKind::ArmThumb => self.convert_armthumb(data),
            BcjKind::Arm64 => self.convert_arm64(data),
            BcjKind::Ia64 => self.convert_ia64(data),
            BcjKind::PowerPc => self.convert_powerpc(data),
            BcjKind::Sparc => self.convert_sparc(data),
            BcjKind::RiscV => self.convert_riscv(data),
        }
    }

    fn convert_x86(&mut self, data: &mut [u8]) -> usize {
        const K_MASK_TO_ALLOWED_STATUS: [u8; 8] = [1, 1, 1, 0, 1, 0, 0, 0];
        const K_MASK_TO_BIT_NUMBER: [u8; 8] = [0, 1, 2, 2, 3, 3, 3, 3];

        #[inline]
        const fn test_86_ms_byte(b: u8) -> bool {
            b == 0 || b == 0xFF
        }

        if data.len() < 5 {
            return 0;
        }

        let limit = data.len() - 4;
        let mut buffer_pos = 0usize;
        let mut prev_pos_t = self.prev_pos_t;
        let mut prev_mask = self.prev_mask;
        let ip = self.ip;

        loop {
            while buffer_pos < limit && (data[buffer_pos] & 0xFE) != 0xE8 {
                buffer_pos += 1;
            }
            if buffer_pos >= limit {
                break;
            }

            let diff = buffer_pos.wrapping_sub(prev_pos_t);
            if diff == 0 || diff > 3 {
                prev_mask = 0;
            } else {
                prev_mask = (prev_mask << (diff - 1)) & 0x7;
                if prev_mask != 0 {
                    let b = data
                        [buffer_pos + 4 - usize::from(K_MASK_TO_BIT_NUMBER[prev_mask as usize])];
                    if K_MASK_TO_ALLOWED_STATUS[prev_mask as usize] == 0 || test_86_ms_byte(b) {
                        prev_pos_t = buffer_pos;
                        prev_mask = ((prev_mask << 1) & 0x7) | 1;
                        buffer_pos += 1;
                        continue;
                    }
                }
            }
            prev_pos_t = buffer_pos;

            if test_86_ms_byte(data[buffer_pos + 4]) {
                let mut src = le32dec(&data[buffer_pos + 1..buffer_pos + 5]).unwrap_or(0);
                let mut dest;
                loop {
                    dest = src.wrapping_sub(ip.wrapping_add(buffer_pos as u32));
                    if prev_mask == 0 {
                        break;
                    }
                    let b_index = u32::from(K_MASK_TO_BIT_NUMBER[prev_mask as usize]) * 8;
                    let b = (dest >> (24 - b_index)) as u8;
                    if !test_86_ms_byte(b) {
                        break;
                    }
                    src = dest ^ ((1u32 << (32 - b_index)).wrapping_sub(1));
                }
                data[buffer_pos + 4] = (!(((dest >> 24) & 1).wrapping_sub(1))) as u8;
                data[buffer_pos + 3] = (dest >> 16) as u8;
                data[buffer_pos + 2] = (dest >> 8) as u8;
                data[buffer_pos + 1] = dest as u8;
                buffer_pos += 5;
            } else {
                prev_mask = ((prev_mask << 1) & 0x7) | 1;
                buffer_pos += 1;
            }
        }

        // Preserve cross-chunk relative distance for `prev_mask` when the previous
        // false match falls within 3 bytes of the chunk boundary.
        if prev_mask != 0 {
            let dist_to_end = buffer_pos.wrapping_sub(prev_pos_t);
            if dist_to_end <= 3 {
                self.prev_pos_t = 0usize.wrapping_sub(dist_to_end);
                self.prev_mask = prev_mask;
            } else {
                self.prev_pos_t = usize::MAX;
                self.prev_mask = 0;
            }
        } else {
            self.prev_pos_t = usize::MAX;
            self.prev_mask = 0;
        }
        self.ip = ip.wrapping_add(buffer_pos as u32);
        buffer_pos
    }

    fn convert_arm(&mut self, data: &mut [u8]) -> usize {
        let mut i = 0usize;
        while i + 4 <= data.len() {
            if data[i + 3] == 0xEB {
                let mut addr = le24dec(&data[i..i + 3]).unwrap_or(0) << 2;
                addr = addr.wrapping_sub(self.ip.wrapping_add(i as u32));
                addr >>= 2;
                let _ = le24enc(&mut data[i..i + 3], addr);
            }
            i += 4;
        }
        self.ip = self.ip.wrapping_add(i as u32);
        i
    }

    fn convert_armthumb(&mut self, data: &mut [u8]) -> usize {
        let mut i = 0usize;
        while i + 4 <= data.len() {
            if (data[i + 1] & 0xF8) == 0xF0 && (data[i + 3] & 0xF8) == 0xF8 {
                let mut addr = ((u32::from(data[i + 1]) & 0x07) << 19)
                    | (u32::from(data[i]) << 11)
                    | ((u32::from(data[i + 3]) & 0x07) << 8)
                    | u32::from(data[i + 2]);
                addr <<= 1;
                addr = addr.wrapping_sub(self.ip.wrapping_add(i as u32));
                addr >>= 1;
                data[i + 1] = (0xF0 | ((addr >> 19) & 0x07)) as u8;
                data[i] = (addr >> 11) as u8;
                data[i + 3] = (0xF8 | ((addr >> 8) & 0x07)) as u8;
                data[i + 2] = addr as u8;
                i += 4;
            } else {
                i += 2;
            }
        }
        self.ip = self.ip.wrapping_add(i as u32);
        i
    }

    fn convert_arm64(&mut self, data: &mut [u8]) -> usize {
        let mut i = 0usize;
        while i + 4 <= data.len() {
            let mut instr = le32dec(&data[i..i + 4]).unwrap_or(0);
            if (instr >> 26) == 0x25 {
                // BL instruction
                let addr = instr.wrapping_sub(self.ip.wrapping_add(i as u32) >> 2);
                instr = 0x9400_0000 | (addr & 0x03FF_FFFF);
                let _ = le32enc(&mut data[i..i + 4], instr);
            } else if (instr & 0x9F00_0000) == 0x9000_0000 {
                // ADRP instruction
                let mut addr = ((instr >> 29) & 3) | ((instr >> 3) & 0x1F_FFFC);
                if (addr.wrapping_add(0x02_0000) & 0x1C_0000) == 0 {
                    addr = addr.wrapping_sub(self.ip.wrapping_add(i as u32) >> 12);
                    instr &= 0x9000_001F;
                    instr |= (addr & 3) << 29;
                    instr |= (addr & 0x03_FFFC) << 3;
                    instr |= 0u32.wrapping_sub(addr & 0x02_0000) & 0xE0_0000;
                    let _ = le32enc(&mut data[i..i + 4], instr);
                }
            }
            i += 4;
        }
        self.ip = self.ip.wrapping_add(i as u32);
        i
    }

    fn convert_sparc(&mut self, data: &mut [u8]) -> usize {
        let size = data.len() & !3usize;
        let mut i = 0usize;
        while i < size {
            let mut instr = be32dec(&data[i..i + 4]).unwrap_or(0);
            if (instr >> 22) == 0x100 || (instr >> 22) == 0x1FF {
                instr = instr.wrapping_shl(2);
                instr = instr.wrapping_sub(self.ip.wrapping_add(i as u32));
                instr >>= 2;
                instr = (0x4000_0000u32.wrapping_sub(instr & 0x0040_0000))
                    | 0x4000_0000
                    | (instr & 0x003F_FFFF);
                let _ = be32enc(&mut data[i..i + 4], instr);
            }
            i += 4;
        }
        self.ip = self.ip.wrapping_add(size as u32);
        size
    }

    fn convert_powerpc(&mut self, data: &mut [u8]) -> usize {
        let size = data.len() & !3usize;
        let mut i = 0usize;
        while i < size {
            if (data[i] >> 2) == 0x12 && (data[i + 3] & 3) == 1 {
                let src = ((u32::from(data[i]) & 3) << 24)
                    | (u32::from(data[i + 1]) << 16)
                    | (u32::from(data[i + 2]) << 8)
                    | (u32::from(data[i + 3]) & !3u32);
                let dest = src.wrapping_sub(self.ip.wrapping_add(i as u32));
                data[i] = 0x48 | ((dest >> 24) & 0x03) as u8;
                data[i + 1] = (dest >> 16) as u8;
                data[i + 2] = (dest >> 8) as u8;
                data[i + 3] = (data[i + 3] & 0x03) | (dest as u8);
            }
            i += 4;
        }
        self.ip = self.ip.wrapping_add(size as u32);
        size
    }

    fn convert_riscv(&mut self, data: &mut [u8]) -> usize {
        if data.len() < 8 {
            return 0;
        }
        let limit = data.len() - 8;
        let mut i = 0usize;
        while i <= limit {
            let mut inst = u32::from(data[i]);
            if inst == 0xEF {
                // JAL (rd = x1 or x5)
                let b1 = u32::from(data[i + 1]);
                if (b1 & 0x0D) != 0 {
                    i += 2;
                    continue;
                }
                let b2 = u32::from(data[i + 2]);
                let b3 = u32::from(data[i + 3]);

                let mut addr = ((b1 & 0xF0) << 13) | (b2 << 9) | (b3 << 1);
                addr = addr.wrapping_sub(self.ip.wrapping_add(i as u32));

                data[i + 1] = ((b1 & 0x0F) | ((addr >> 8) & 0xF0)) as u8;
                data[i + 2] =
                    (((addr >> 16) & 0x0F) | ((addr >> 7) & 0x10) | ((addr << 4) & 0xE0)) as u8;
                data[i + 3] = (((addr >> 4) & 0x7F) | ((addr >> 13) & 0x80)) as u8;
                i += 4;
            } else if (inst & 0x7F) == 0x17 {
                // AUIPC paired with following instruction
                inst |= u32::from(data[i + 1]) << 8;
                inst |= u32::from(data[i + 2]) << 16;
                inst |= u32::from(data[i + 3]) << 24;

                let inst2;
                if (inst & 0xE80) != 0 {
                    let raw2 = le32dec(&data[i + 4..i + 8]).unwrap_or(0);
                    if ((inst.wrapping_shl(8) ^ raw2.wrapping_sub(3)) & 0xF_8003) != 0 {
                        i += 6;
                        continue;
                    }
                    let addr = (inst & 0xFFFF_F000).wrapping_add(raw2 >> 20);
                    inst = 0x17 | (2 << 7) | raw2.wrapping_shl(12);
                    inst2 = addr;
                } else {
                    let inst2_rs1 = inst >> 27;
                    if inst.wrapping_sub(0x3117).wrapping_shl(18) >= (inst2_rs1 & 0x1D) {
                        i += 4;
                        continue;
                    }
                    let mut addr = be32dec(&data[i + 4..i + 8]).unwrap_or(0);
                    addr = addr.wrapping_sub(self.ip.wrapping_add(i as u32));
                    inst2 = (inst >> 12) | addr.wrapping_shl(20);
                    inst = 0x17 | (inst2_rs1 << 7) | (addr.wrapping_add(0x800) & 0xFFFF_F000);
                }

                let _ = le32enc(&mut data[i..i + 4], inst);
                let _ = le32enc(&mut data[i + 4..i + 8], inst2);
                i += 8;
            } else {
                i += 2;
            }
        }
        self.ip = self.ip.wrapping_add(i as u32);
        i
    }

    fn convert_ia64(&mut self, data: &mut [u8]) -> usize {
        const BRANCH_TABLE: [u8; 32] = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4,
            4, 0, 0,
        ];

        let size = data.len() & !15usize;
        let mut i = 0usize;
        while i < size {
            let mask = BRANCH_TABLE[usize::from(data[i] & 0x1F)];
            let mut bit_pos = 5u32;
            for slot in 0..3u32 {
                if ((mask >> slot) & 1) != 0 {
                    let byte_pos = (bit_pos >> 3) as usize;
                    let bit_res = bit_pos & 7;
                    let mut instr = 0u64;
                    for j in 0..6usize {
                        instr |= u64::from(data[i + j + byte_pos]) << (8 * j);
                    }
                    let mut norm = instr >> bit_res;
                    if ((norm >> 37) & 0x0F) == 0x05 && ((norm >> 9) & 0x07) == 0 {
                        let mut addr = ((norm >> 13) & 0x0F_FFFF) as u32;
                        addr |= (((norm >> 36) & 1) as u32) << 20;
                        addr <<= 4;
                        addr = addr.wrapping_sub(self.ip.wrapping_add(i as u32));
                        addr >>= 4;

                        norm &= !(0x8F_FFFFu64 << 13);
                        norm |= u64::from(addr & 0x0F_FFFF) << 13;
                        norm |= u64::from(addr & 0x10_0000) << (36 - 20);

                        instr &= (1u64 << bit_res) - 1;
                        instr |= norm << bit_res;

                        for j in 0..6usize {
                            data[i + j + byte_pos] = (instr >> (8 * j)) as u8;
                        }
                    }
                }
                bit_pos += 41;
            }
            i += 16;
        }
        self.ip = self.ip.wrapping_add(size as u32);
        size
    }
}

// ---------------------------------------------------------------------------
// x86 BCJ2 multi-stream decoder (CODEC_X86_BCJ2 = 0x0303011B)
// ---------------------------------------------------------------------------

const BCJ2_NUM_TOP_BITS: u32 = 24;
const BCJ2_TOP_VALUE: u32 = 1u32 << BCJ2_NUM_TOP_BITS;
const BCJ2_NUM_BIT_MODEL_TOTAL_BITS: u32 = 11;
const BCJ2_BIT_MODEL_TOTAL: u16 = 1u16 << BCJ2_NUM_BIT_MODEL_TOTAL_BITS;
const BCJ2_NUM_MOVE_BITS: u32 = 5;

#[inline]
const fn bcj2_is_jcc(b0: u8, b1: u8) -> bool {
    b0 == 0x0F && (b1 & 0xF0) == 0x80
}

#[inline]
const fn bcj2_is_j(b0: u8, b1: u8) -> bool {
    (b1 & 0xFE) == 0xE8 || bcj2_is_jcc(b0, b1)
}

/// Streaming x86 BCJ2 decoder combining a main byte stream with three
/// pre-decoded sub-streams (`call`, `jump`, and `range`).
#[derive(Debug, Clone)]
pub struct Bcj2Decoder {
    sub_bufs: [Vec<u8>; 3],
    sub_pos: [usize; 3],
    state: u8,
    pending_opcode: u8,
    probs: [u16; 258],
    prev_byte: u8,
    range: u32,
    code: u32,
    total_out_pos: u32,
    odd_buf: [u8; 4],
    odd_len: usize,
}

impl Bcj2Decoder {
    /// Construct a new BCJ2 decoder from its three decoded sub-streams:
    /// `call_stream` (0xE8 targets), `jump_stream` (0xE9 / 0x0F 0x8x targets),
    /// and `range_stream` (range-coded decision bits).
    pub fn new(call_stream: Vec<u8>, jump_stream: Vec<u8>, range_stream: Vec<u8>) -> Self {
        Self {
            sub_bufs: [call_stream, jump_stream, range_stream],
            sub_pos: [0; 3],
            state: 0,
            pending_opcode: 0,
            probs: [BCJ2_BIT_MODEL_TOTAL >> 1; 258],
            prev_byte: 0,
            range: 0xFFFF_FFFF,
            code: 0,
            total_out_pos: 0,
            odd_buf: [0; 4],
            odd_len: 0,
        }
    }

    /// Returns `true` if output can still be produced without additional main
    /// stream bytes (e.g. parked target address bytes or a pending branch
    /// decision).
    #[inline]
    pub const fn has_pending_output(&self) -> bool {
        self.odd_len > 0 || self.state == 2
    }

    #[inline]
    fn read_rc_byte(&mut self) -> ArchiveResult<u8> {
        let pos = self.sub_pos[2];
        if pos >= self.sub_bufs[2].len() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "BCJ2 conversion failed",
            ));
        }
        let b = self.sub_bufs[2][pos];
        self.sub_pos[2] = pos + 1;
        Ok(b)
    }

    #[inline]
    fn normalize(&mut self) -> ArchiveResult<()> {
        if self.range < BCJ2_TOP_VALUE {
            let b = self.read_rc_byte()?;
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(b);
        }
        Ok(())
    }

    /// Decode from `main_buf` into `out_buf`, returning `(main_consumed, out_written)`.
    pub fn decode(&mut self, main_buf: &[u8], out_buf: &mut [u8]) -> ArchiveResult<(usize, usize)> {
        if self.state == 0 {
            self.prev_byte = 0;
            self.probs.fill(BCJ2_BIT_MODEL_TOTAL >> 1);
            self.range = 0xFFFF_FFFF;
            self.code = 0;
            for _ in 0..5 {
                let b = self.read_rc_byte()?;
                self.code = (self.code << 8) | u32::from(b);
            }
            self.state = 1;
        }

        let mut in_pos = 0usize;
        let mut out_pos = 0usize;

        // Flush any odd bytes left over from a previous call.
        if self.odd_len > 0 && !out_buf.is_empty() {
            let n = self.odd_len.min(out_buf.len());
            out_buf[..n].copy_from_slice(&self.odd_buf[..n]);
            if n < self.odd_len {
                self.odd_buf.copy_within(n..self.odd_len, 0);
            }
            self.odd_len -= n;
            out_pos += n;
        }

        if out_pos == out_buf.len() {
            self.total_out_pos = self.total_out_pos.wrapping_add(out_pos as u32);
            return Ok((0, out_pos));
        }

        loop {
            if self.state == 1 {
                while in_pos < main_buf.len() && out_pos < out_buf.len() {
                    let bb = main_buf[in_pos];
                    out_buf[out_pos] = bb;
                    out_pos += 1;
                    in_pos += 1;
                    if bcj2_is_j(self.prev_byte, bb) {
                        self.pending_opcode = bb;
                        self.state = 2;
                        break;
                    }
                    self.prev_byte = bb;
                }
            }

            if self.state != 2 || out_pos == out_buf.len() {
                break;
            }

            self.state = 1;
            let b = self.pending_opcode;
            let prob_idx = if b == 0xE8 {
                usize::from(self.prev_byte)
            } else if b == 0xE9 {
                256
            } else {
                257
            };

            let ttt = u32::from(self.probs[prob_idx]);
            let bound = (self.range >> BCJ2_NUM_BIT_MODEL_TOTAL_BITS).wrapping_mul(ttt);
            if self.code < bound {
                self.range = bound;
                self.probs[prob_idx] =
                    (ttt + ((u32::from(BCJ2_BIT_MODEL_TOTAL) - ttt) >> BCJ2_NUM_MOVE_BITS)) as u16;
                self.normalize()?;
                self.prev_byte = b;
            } else {
                self.range = self.range.wrapping_sub(bound);
                self.code = self.code.wrapping_sub(bound);
                self.probs[prob_idx] = (ttt - (ttt >> BCJ2_NUM_MOVE_BITS)) as u16;
                self.normalize()?;

                let stream_idx = usize::from(b != 0xE8);
                let sp = self.sub_pos[stream_idx];
                if sp + 4 > self.sub_bufs[stream_idx].len() {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "BCJ2 conversion failed",
                    ));
                }
                let raw = be32dec(&self.sub_bufs[stream_idx][sp..sp + 4]).unwrap_or(0);
                self.sub_pos[stream_idx] = sp + 4;

                let dest = raw.wrapping_sub(
                    self.total_out_pos
                        .wrapping_add(out_pos as u32)
                        .wrapping_add(4),
                );
                let out_bytes = dest.to_le_bytes();
                self.prev_byte = out_bytes[3];

                let avail = out_buf.len() - out_pos;
                let copy_now = avail.min(4);
                out_buf[out_pos..out_pos + copy_now].copy_from_slice(&out_bytes[..copy_now]);
                out_pos += copy_now;
                if copy_now < 4 {
                    let rem = 4 - copy_now;
                    self.odd_buf[..rem].copy_from_slice(&out_bytes[copy_now..]);
                    self.odd_len = rem;
                    break;
                }
            }
        }

        self.total_out_pos = self.total_out_pos.wrapping_add(out_pos as u32);
        Ok((in_pos, out_pos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: decode `encoded` through `BcjDecoder` using arbitrary input chunk
    /// sizes to verify chunk-boundary invariance against one-shot decoding.
    fn decode_bcj_chunked(codec: u64, props: &[u8], encoded: &[u8], chunk_size: usize) -> Vec<u8> {
        let mut dec = BcjDecoder::new(codec, props).unwrap();
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < encoded.len() {
            let end = (pos + chunk_size).min(encoded.len());
            let is_eof = end == encoded.len();
            let mut work = vec![0u8; dec.odd_len() + (end - pos)];
            let odd = dec.drain_odd_into(&mut work);
            work[odd..odd + (end - pos)].copy_from_slice(&encoded[pos..end]);
            let produced = dec.filter_chunk(&mut work, is_eof);
            out.extend_from_slice(&work[..produced]);
            pos = end;
        }
        if dec.odd_len() > 0 {
            let mut tail = vec![0u8; dec.odd_len()];
            let n = dec.drain_odd_into(&mut tail);
            out.extend_from_slice(&tail[..n]);
        }
        out
    }

    /// Minimal BCJ2 encoder matching `Bcj2Decoder` for deterministic testing.
    fn encode_bcj2_test(raw: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut main = Vec::new();
        let mut call = Vec::new();
        let mut jump = Vec::new();
        let mut range_out = Vec::new();

        let mut probs = [BCJ2_BIT_MODEL_TOTAL >> 1; 258];
        let mut low: u64 = 0;
        let mut range: u32 = 0xFFFF_FFFF;
        let mut cache: u8 = 0;
        let mut cache_size: u64 = 1;

        let shift_low = |low: &mut u64, cache: &mut u8, cache_size: &mut u64, out: &mut Vec<u8>| {
            if (*low as u32) < 0xFF00_0000 || (*low >> 32) != 0 {
                let mut temp = *cache;
                loop {
                    out.push(temp.wrapping_add((*low >> 32) as u8));
                    temp = 0xFF;
                    *cache_size -= 1;
                    if *cache_size == 0 {
                        break;
                    }
                }
                *cache = ((*low >> 24) & 0xFF) as u8;
            }
            *cache_size += 1;
            *low = (*low << 8) & 0xFFFF_FFFF;
        };

        let mut encode_bit = |prob: &mut u16, bit: u32| {
            let ttt = u32::from(*prob);
            let bound = (range >> BCJ2_NUM_BIT_MODEL_TOTAL_BITS) * ttt;
            if bit == 0 {
                range = bound;
                *prob =
                    (ttt + ((u32::from(BCJ2_BIT_MODEL_TOTAL) - ttt) >> BCJ2_NUM_MOVE_BITS)) as u16;
            } else {
                low += u64::from(bound);
                range -= bound;
                *prob = (ttt - (ttt >> BCJ2_NUM_MOVE_BITS)) as u16;
            }
            if range < BCJ2_TOP_VALUE {
                range <<= 8;
                shift_low(&mut low, &mut cache, &mut cache_size, &mut range_out);
            }
        };

        let mut prev: u8 = 0;
        let mut i = 0usize;
        while i < raw.len() {
            let b = raw[i];
            main.push(b);
            if bcj2_is_j(prev, b) {
                let prob_idx = if b == 0xE8 {
                    usize::from(prev)
                } else if b == 0xE9 {
                    256
                } else {
                    257
                };
                if i + 5 <= raw.len() && (raw[i + 4] == 0x00 || raw[i + 4] == 0xFF) {
                    encode_bit(&mut probs[prob_idx], 1);
                    let rel = le32dec(&raw[i + 1..i + 5]).unwrap();
                    let abs = rel.wrapping_add((i + 5) as u32);
                    if b == 0xE8 {
                        call.extend_from_slice(&abs.to_be_bytes());
                    } else {
                        jump.extend_from_slice(&abs.to_be_bytes());
                    }
                    prev = raw[i + 4];
                    i += 5;
                } else {
                    encode_bit(&mut probs[prob_idx], 0);
                    prev = b;
                    i += 1;
                }
            } else {
                prev = b;
                i += 1;
            }
        }
        for _ in 0..5 {
            shift_low(&mut low, &mut cache, &mut cache_size, &mut range_out);
        }
        (main, call, jump, range_out)
    }

    #[test]
    fn codec_id_decoding_and_overflow() {
        assert_eq!(decode_codec_id(&[0x00]), Some(CODEC_COPY));
        assert_eq!(decode_codec_id(&[0x21]), Some(CODEC_LZMA2));
        assert_eq!(decode_codec_id(&[0x03, 0x01, 0x01]), Some(CODEC_LZMA));
        assert_eq!(decode_codec_id(&[0x04, 0xF7, 0x11, 0x01]), Some(CODEC_ZSTD));
        assert_eq!(decode_codec_id(&[0x80, 0, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(decode_codec_id(&[0xFF; 9]), None);
    }

    #[test]
    fn delta_roundtrip_all_distances_and_chunk_sizes() {
        let orig: Vec<u8> = (0..1024usize)
            .map(|i| ((i * 37 + (i >> 3) * 13) & 0xFF) as u8)
            .collect();

        for dist in [1u32, 2, 3, 4, 16, 127, 255, 256] {
            let mut enc_data = orig.clone();
            let mut enc = DeltaEncoder::new(dist).unwrap();
            enc.encode(&mut enc_data);

            // One-shot decode via properties byte.
            let prop = [(dist - 1) as u8];
            let mut dec = DeltaDecoder::from_properties(&prop).unwrap();
            let mut decoded = enc_data.clone();
            dec.decode(&mut decoded);
            assert_eq!(decoded, orig, "delta one-shot mismatch for dist={dist}");

            // Chunked decode.
            for chunk_sz in [1usize, 3, 7, 64, 257] {
                let mut dec = DeltaDecoder::new(dist).unwrap();
                let mut buf = enc_data.clone();
                for chunk in buf.chunks_mut(chunk_sz) {
                    dec.decode(chunk);
                }
                assert_eq!(
                    buf, orig,
                    "delta chunked mismatch for dist={dist}, chunk={chunk_sz}"
                );
            }
        }

        assert!(DeltaDecoder::new(0).is_err());
        assert!(DeltaDecoder::new(257).is_err());
        assert!(DeltaDecoder::from_properties(&[]).is_err());
        assert!(DeltaDecoder::from_properties(&[0, 1]).is_err());
    }

    #[test]
    fn bcj_x86_known_vector_and_chunk_invariance() {
        // Construct encoded x86 buffer with real CALL (0xE8), JMP (0xE9), and
        // false 0xE8 matches near chunk boundaries.
        let mut encoded = vec![0x90u8; 64];
        // At offset 0: E8 <abs 0x00001005> => rel = 0x1005 - (5 + 0) = 0x1000.
        encoded[0] = 0xE8;
        encoded[1..5].copy_from_slice(&0x0000_1005u32.to_le_bytes());
        // False match at offset 5 (MS byte = 0x12 != 0x00/0xFF), followed closely by 0xE9 at offset 7.
        encoded[5] = 0xE8;
        encoded[6] = 0x34;
        encoded[7] = 0xE9;
        encoded[8] = 0x00;
        encoded[9] = 0x12;
        encoded[10] = 0x00;
        encoded[11] = 0x00;
        // Another CALL at offset 20: E8 <abs 0x00000100> => rel = 0x100 - (5 + 20) = 0xE7.
        encoded[20] = 0xE8;
        encoded[21..25].copy_from_slice(&0x0000_0100u32.to_le_bytes());

        let oneshot = decode_bcj_chunked(CODEC_X86, &[], &encoded, encoded.len());
        assert_eq!(le32dec(&oneshot[1..5]), Some(0x0000_1000));
        assert_eq!(le32dec(&oneshot[21..25]), Some(0x0000_00E7));

        for chunk_sz in [1usize, 2, 3, 4, 5, 6, 7, 11, 16, 31] {
            let chunked = decode_bcj_chunked(CODEC_X86, &[], &encoded, chunk_sz);
            assert_eq!(chunked, oneshot, "x86 mismatch at chunk_size={chunk_sz}");
        }
    }

    #[test]
    fn bcj_all_architectures_chunk_invariance() {
        // Pseudo-random data seeded with architecture-specific branch opcodes so
        // every filter actually rewrites instructions across chunk boundaries.
        let mut arm = vec![0u8; 80];
        arm[3] = 0xEB;
        arm[0..3].copy_from_slice(&[0x10, 0x00, 0x00]);
        arm[19] = 0xEB;
        arm[16..19].copy_from_slice(&[0x20, 0x01, 0x00]);

        let mut thumb = vec![0u8; 80];
        thumb[0] = 0x01;
        thumb[1] = 0xF0;
        thumb[2] = 0x20;
        thumb[3] = 0xF8;
        thumb[14] = 0x05;
        thumb[15] = 0xF1;
        thumb[16] = 0x10;
        thumb[17] = 0xF9;

        let mut arm64 = vec![0u8; 80];
        // BL instruction (top 6 bits = 0x25 -> 0x94xxxxxx)
        let _ = le32enc(&mut arm64[0..4], 0x9400_0010);
        // ADRP instruction (op & 0x9F000000 == 0x90000000)
        let _ = le32enc(&mut arm64[12..16], 0x9000_0020);

        let mut sparc = vec![0u8; 80];
        let _ = be32enc(&mut sparc[0..4], 0x4000_0010);
        let _ = be32enc(&mut sparc[12..16], 0x7FFF_FFF0);

        let mut ppc = vec![0u8; 80];
        let _ = be32enc(&mut ppc[0..4], 0x4800_0041);
        let _ = be32enc(&mut ppc[16..20], 0x4800_0101);

        let mut ia64 = vec![0u8; 64];
        ia64[0] = 0x10; // template 0x10 -> branch_table = 4 (slot 2)
        ia64[16] = 0x16; // template 0x16 -> branch_table = 7 (slots 0,1,2)

        let mut riscv = vec![0u8; 80];
        // JAL rd=x1 (0xEF, b1 low nibble = 0x00 -> (b1 & 0x0D) == 0)
        riscv[0] = 0xEF;
        riscv[1] = 0x00;
        riscv[2] = 0x10;
        riscv[3] = 0x00;
        // AUIPC + pair
        riscv[8] = 0x17;
        riscv[9] = 0x05;
        riscv[10] = 0x00;
        riscv[11] = 0x00;

        let cases: &[(u64, &[u8])] = &[
            (CODEC_ARM, &arm),
            (CODEC_ARMTHUMB, &thumb),
            (CODEC_ARM64, &arm64),
            (CODEC_SPARC, &sparc),
            (CODEC_POWERPC, &ppc),
            (CODEC_IA64, &ia64),
            (CODEC_RISCV, &riscv),
        ];

        for &(codec, data) in cases {
            let oneshot = decode_bcj_chunked(codec, &[], data, data.len());
            for chunk_sz in [1usize, 2, 3, 4, 5, 7, 15, 16, 17, 33] {
                let chunked = decode_bcj_chunked(codec, &[], data, chunk_sz);
                assert_eq!(
                    chunked, oneshot,
                    "BCJ codec {codec:#x} mismatch at chunk_size={chunk_sz}"
                );
            }
        }

        // Verify start-offset alignment validation.
        assert!(BcjDecoder::new(CODEC_ARM, &4u32.to_le_bytes()).is_ok());
        assert!(BcjDecoder::new(CODEC_ARM, &2u32.to_le_bytes()).is_err());
        assert!(BcjDecoder::new(CODEC_IA64, &16u32.to_le_bytes()).is_ok());
        assert!(BcjDecoder::new(CODEC_IA64, &4u32.to_le_bytes()).is_err());
        assert!(BcjDecoder::new(CODEC_X86, &[1, 2]).is_err());
    }

    #[test]
    fn bcj2_roundtrip_all_chunk_combinations_and_truncation() {
        let mut raw = vec![0x90u8; 96];
        // CALL at offset 2
        raw[2] = 0xE8;
        raw[3..7].copy_from_slice(&0x0000_0040u32.to_le_bytes());
        // False CALL at offset 12 (MS byte = 0x77)
        raw[12] = 0xE8;
        raw[13..17].copy_from_slice(&0x7700_0010u32.to_le_bytes());
        // JMP at offset 25
        raw[25] = 0xE9;
        raw[26..30].copy_from_slice(&0xFFFF_FFE0u32.to_le_bytes());
        // Jcc (0x0F 0x84) at offset 40
        raw[40] = 0x0F;
        raw[41] = 0x84;
        raw[42..46].copy_from_slice(&0x0000_0020u32.to_le_bytes());
        // CALL right at the very end (offset 91..96)
        raw[91] = 0xE8;
        raw[92..96].copy_from_slice(&0x0000_0004u32.to_le_bytes());

        let (main, call, jump, range) = encode_bcj2_test(&raw);

        for in_chunk in [1usize, 2, 3, 5, 13, main.len()] {
            for out_chunk in [1usize, 2, 3, 4, 5, 7, 16, 128] {
                let mut dec = Bcj2Decoder::new(call.clone(), jump.clone(), range.clone());
                let mut out = Vec::new();
                let mut in_pos = 0usize;
                let mut scratch = vec![0u8; out_chunk];
                while out.len() < raw.len() {
                    let end = (in_pos + in_chunk).min(main.len());
                    let (consumed, written) = dec.decode(&main[in_pos..end], &mut scratch).unwrap();
                    in_pos += consumed;
                    out.extend_from_slice(&scratch[..written]);
                    assert!(
                        consumed > 0 || written > 0,
                        "stalled at in_chunk={in_chunk}, out_chunk={out_chunk}"
                    );
                }
                assert_eq!(
                    out, raw,
                    "BCJ2 mismatch at in_chunk={in_chunk}, out_chunk={out_chunk}"
                );
            }
        }

        // Truncated range stream fails cleanly without panicking.
        let mut bad_dec = Bcj2Decoder::new(call, jump, vec![0u8; 3]);
        let mut out = [0u8; 16];
        assert!(bad_dec.decode(&main, &mut out).is_err());
    }
}
