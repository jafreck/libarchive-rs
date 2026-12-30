//! Streaming RAR4 (RAR v1.5-v4.x) read-only archive format reader.
//!
//! Mirrors and extends `libarchive/archive_read_support_format_rar.c` in 100% safe Rust
//! (`#![forbid(unsafe_code)]`):
//! - Format bidding (`Rar!\x1A\x07\x00`, plus PE `MZ` and ELF `\x7FELF` SFX scanning)
//! - Full RAR4 header parsing (`MARK`, `MAIN`, `FILE`, `NEWSUB`, `COMM`, `AV`, `SUB`,
//!   `PROTECT`, `SIGN`, `ENDARC`) with CRC16/CRC32 validation
//! - Unicode (`FHD_UNICODE` UTF-8 and RAR-compressed UTF-16BE) and `hdrcharset` filenames,
//!   MS-DOS and extended nanosecond timestamps (`FHD_EXTTIME`), POSIX/DOS modes, symlinks,
//!   64-bit `FHD_LARGE` sizes, encryption detection, multivolume split continuations, and
//!   seeking on stored entries
//! - Decompression codecs:
//!   - Store (`0x30`)
//!   - LZSS v15 (`unp_ver == 15`, adaptive Huffman/LZSS)
//!   - LZSS v20/v26 (`unp_ver == 20 | 26`, canonical Huffman LZSS + audio predictor)
//!   - LZSS v29 (`unp_ver >= 29`, canonical Huffman LZSS with low-offset repeats)
//!   - PPMd7 Variant H (`is_ppmd_block`, via `libarchive-ppmd` `Ppmd7` + `Ppmd7RarRangeDec`)
//! - Solid archives (`MHD_SOLID` / `FHD_SOLID`) across LZSS v15, v20, v29, and PPMd7,
//!   including dictionary/model synchronization on `read_data_skip`
//! - RAR3 VM filters (both fast-path standard Delta/E8/E8E9/RGB/Audio filters and a full
//!   bounded-step RAR3 VM bytecode compiler and interpreter, from both LZSS and PPMd streams)

use std::borrow::Cow;
use std::collections::VecDeque;

use libarchive_core::codes::{EncryptionStatus, FormatCode, ReadFormatCaps};
use libarchive_core::endian::{le16dec, le32dec, le32enc};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::StringConv;
use libarchive_core::time::{dos_to_unix, local_to_unix_raw, unix_to_local};
use libarchive_crypto::crc32::{crc32, crc32_update};
use libarchive_engine::{
    ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory, ReadStream, SeekWhence,
};
use libarchive_entry::{ArchiveEntry, AE_IFDIR, AE_IFLNK, AE_IFMT, AE_IFREG};
use libarchive_ppmd::{ByteIn, Ppmd7, Ppmd7RarRangeDec, PPMD7_MAX_ORDER, PPMD7_MIN_ORDER};

// ---------------------------------------------------------------------------
// RAR4 format constants & limits
// ---------------------------------------------------------------------------

/// RAR4 marker signature (`Rar!\x1A\x07\x00`).
const RAR_SIGNATURE: &[u8; 7] = b"Rar!\x1A\x07\x00";

// Header types
const MARK_HEAD: u8 = 0x72;
const MAIN_HEAD: u8 = 0x73;
const FILE_HEAD: u8 = 0x74;
const COMM_HEAD: u8 = 0x75;
const AV_HEAD: u8 = 0x76;
const SUB_HEAD: u8 = 0x77;
const PROTECT_HEAD: u8 = 0x78;
const SIGN_HEAD: u8 = 0x79;
const NEWSUB_HEAD: u8 = 0x7A;
const ENDARC_HEAD: u8 = 0x7B;

// Main header flags
const MHD_VOLUME: u16 = 0x0001;
const MHD_SOLID: u16 = 0x0008;
const MHD_PASSWORD: u16 = 0x0080;
const MHD_ENCRYPTVER: u16 = 0x0200;

// Common header flags
const HD_ADD_SIZE_PRESENT: u16 = 0x8000;

// File header flags
const FHD_SPLIT_BEFORE: u16 = 0x0001;
const FHD_SPLIT_AFTER: u16 = 0x0002;
const FHD_PASSWORD: u16 = 0x0004;
const FHD_SOLID: u16 = 0x0010;
const FHD_LARGE: u16 = 0x0100;
const FHD_UNICODE: u16 = 0x0200;
const FHD_SALT: u16 = 0x0400;
const FHD_EXTTIME: u16 = 0x1000;

// Dictionary flags inside `file_flags`
const FILE_IS_DIRECTORY: u16 = 0x00E0;
const DICTIONARY_MASK: u16 = 0x00E0;

// Host OS codes
const OS_MSDOS: u8 = 0;
const OS_OS2: u8 = 1;
const OS_WIN32: u8 = 2;
const OS_UNIX: u8 = 3;
const OS_MAC_OS: u8 = 4;
const OS_BEOS: u8 = 5;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

// Compression methods
const COMPRESS_METHOD_STORE: u8 = 0x30;
const COMPRESS_METHOD_FASTEST: u8 = 0x31;
const COMPRESS_METHOD_FAST: u8 = 0x32;
const COMPRESS_METHOD_NORMAL: u8 = 0x33;
const COMPRESS_METHOD_GOOD: u8 = 0x34;
const COMPRESS_METHOD_BEST: u8 = 0x35;

// Unpack versions
const UNP_VER_15: u8 = 15;
const UNP_VER_20: u8 = 20;
const UNP_VER_26: u8 = 26;

// Limits and buffer sizes
const NS_UNIT: u32 = 10_000_000;
const RAR_MAX_SYMLINK_SIZE: usize = 1024 * 1024;
const SFX_MAX_READAHEAD: usize = 512 * 1024;
const DICTIONARY_MIN_SIZE: usize = 0x10000; // 64 KiB
const DICTIONARY_MAX_SIZE: usize = 0x400000; // 4 MiB
const PPMD_MAX_MEM_SIZE: u32 = 256 * 1024 * 1024; // 256 MiB (max 8-bit MB field)
const UNP_BUFFER_SIZE: usize = 128 * 1024;
const MAX_COMPRESS_DEPTH: usize = 1024;
const MAX_MULTIVOLUME_CONTINUATIONS: usize = 1024;
const BIT_READER_BUF_SIZE: usize = 4096;

// RAR 2.9 Huffman table sizes
const MAINCODE_SIZE: usize = 299;
const OFFSETCODE_SIZE: usize = 60;
const LOWOFFSETCODE_SIZE: usize = 17;
const LENGTHCODE_SIZE: usize = 28;
const HUFFMAN_TABLE_SIZE: usize =
    MAINCODE_SIZE + OFFSETCODE_SIZE + LOWOFFSETCODE_SIZE + LENGTHCODE_SIZE;
const MAX_SYMBOL_LENGTH: usize = 15;
const MAX_PRECODE_SYMBOLS: usize = 20;

// RAR 2.0 Huffman table sizes
const NC20: usize = 298;
const DC20: usize = 48;
const RC20: usize = 28;
const BC20: usize = 19;
const MC20: usize = 257;
const HUFFMAN20_TABLE_SIZE: usize = NC20 + DC20 + RC20;
const MAX_AUDIO_CHANNELS: usize = 4;

// RAR3 Virtual Machine constants & security bounds
const VM_MEMORY_SIZE: usize = 0x40000; // 256 KiB
const VM_MEMORY_MASK: usize = VM_MEMORY_SIZE - 1;
const PROGRAM_WORK_SIZE: usize = 0x3C000;
const PROGRAM_GLOBAL_SIZE: usize = 0x2000;
const PROGRAM_SYSTEM_GLOBAL_ADDRESS: usize = PROGRAM_WORK_SIZE;
const PROGRAM_SYSTEM_GLOBAL_SIZE: usize = 0x40;
const PROGRAM_USER_GLOBAL_ADDRESS: usize =
    PROGRAM_SYSTEM_GLOBAL_ADDRESS + PROGRAM_SYSTEM_GLOBAL_SIZE;
const PROGRAM_USER_GLOBAL_SIZE: usize = PROGRAM_GLOBAL_SIZE - PROGRAM_SYSTEM_GLOBAL_SIZE;
const MAX_FILTER_PROGS: usize = 1024;
const MAX_FILTER_STACK: usize = 1024;
const VM_MAX_INSTRUCTIONS: usize = 8192;
const DEFAULT_VM_MAX_STEPS: u64 = 25_000_000;

// Standard RAR3 filter fingerprints ((length << 32) | crc32(bytecode))
const FINGERPRINT_DELTA: u64 = 0x1D_0E06_077D;
const FINGERPRINT_E8: u64 = 0x35_AD57_6887;
const FINGERPRINT_E8E9: u64 = 0x39_3CD7_E57E;
const FINGERPRINT_RGB: u64 = 0x95_1C2C_5DC8;
const FINGERPRINT_AUDIO: u64 = 0xD8_BC85_E701;

// RAR3 VM flags
const VM_FC: u32 = 1;
const VM_FZ: u32 = 2;
const VM_FS: u32 = 0x8000_0000;

// ---------------------------------------------------------------------------
// RAR 2.9 & 2.0 LZSS tables
// ---------------------------------------------------------------------------

const LENGTH_BASES: [u32; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];

const LENGTH_BITS: [u32; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];

const OFFSET_BASES_29: [u32; 60] = [
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
    2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608,
    262144, 327680, 393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
    1048576, 1310720, 1572864, 1835008, 2097152, 2359296, 2621440, 2883584, 3145728, 3407872,
    3670016, 3932160,
];

const OFFSET_BITS_29: [u32; 60] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18,
];

const SHORT_BASES: [u32; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SHORT_BITS: [u32; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

// ---------------------------------------------------------------------------
// RAR 1.5 decode tables
// ---------------------------------------------------------------------------

const START_L1: u32 = 2;
const START_L2: u32 = 3;
const START_HF0: u32 = 4;
const START_HF1: u32 = 5;
const START_HF2: u32 = 5;
const START_HF3: u32 = 6;
const START_HF4: u32 = 8;

const DEC_L1: [u32; 11] = [
    0x8000, 0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000, 0xF200, 0xF200, 0xFFFF,
];
const POS_L1: [u32; 13] = [0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32];

const DEC_L2: [u32; 10] = [
    0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000, 0xF200, 0xF240, 0xFFFF,
];
const POS_L2: [u32; 13] = [0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36];

const DEC_HF0: [u32; 9] = [
    0x8000, 0xC000, 0xE000, 0xF200, 0xF200, 0xF200, 0xF200, 0xF200, 0xFFFF,
];
const POS_HF0: [u32; 13] = [0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33];

const DEC_HF1: [u32; 8] = [
    0x2000, 0xC000, 0xE000, 0xF000, 0xF200, 0xF200, 0xF7E0, 0xFFFF,
];
const POS_HF1: [u32; 13] = [0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127];

const DEC_HF2: [u32; 8] = [
    0x1000, 0x2400, 0x8000, 0xC000, 0xFA00, 0xFFFF, 0xFFFF, 0xFFFF,
];
const POS_HF2: [u32; 13] = [0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0];

const DEC_HF3: [u32; 7] = [0x0800, 0x2400, 0xEE00, 0xFE80, 0xFFFF, 0xFFFF, 0xFFFF];
const POS_HF3: [u32; 13] = [0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0];

const DEC_HF4: [u32; 6] = [0xFF00, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF];
const POS_HF4: [u32; 13] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0];

const SHORT_LEN1: [u32; 16] = [1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0];
const SHORT_XOR1: [u32; 15] = [
    0x00, 0xA0, 0xD0, 0xE0, 0xF0, 0xF8, 0xFC, 0xFE, 0xFF, 0xC0, 0x80, 0x90, 0x98, 0x9C, 0xB0,
];
const SHORT_LEN2: [u32; 16] = [2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0];
const SHORT_XOR2: [u32; 15] = [
    0x00, 0x40, 0x60, 0xA0, 0xD0, 0xE0, 0xF0, 0xF8, 0xFC, 0xC0, 0x80, 0x90, 0x98, 0x9C, 0xB0,
];

// ---------------------------------------------------------------------------
// Bitmasks for bit readers
// ---------------------------------------------------------------------------

#[inline]
const fn bit_mask(n: u32) -> u32 {
    if n == 0 {
        0
    } else if n >= 32 {
        u32::MAX
    } else {
        (1u32 << n) - 1
    }
}

// ---------------------------------------------------------------------------
// Data block offsets (for multivolume & stored seeking)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct DataBlockOffset {
    header_size: i64,
    start_offset: i64,
    end_offset: i64,
}

// ---------------------------------------------------------------------------
// Safe LZSS sliding window
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct LzssWindow {
    window: Vec<u8>,
    mask: usize,
    position: i64,
}

impl LzssWindow {
    fn ensure_size(&mut self, size: usize, preserve: bool) -> ArchiveResult<()> {
        if size == 0 || !size.is_power_of_two() || size > DICTIONARY_MAX_SIZE {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid RAR dictionary size",
            ));
        }
        if self.window.len() < size {
            if preserve && !self.window.is_empty() {
                // Re-linearize existing circular content when growing in solid mode.
                let old_len = self.window.len();
                let mut new_win = vec![0u8; size];
                let count = (self.position as usize).min(old_len);
                let start_pos = self.position - count as i64;
                for i in 0..count {
                    let p = start_pos + i as i64;
                    let src_idx = (p as usize) & self.mask;
                    let dst_idx = (p as usize) & (size - 1);
                    new_win[dst_idx] = self.window[src_idx];
                }
                self.window = new_win;
            } else {
                self.window = vec![0u8; size];
            }
            self.mask = size - 1;
        } else if !preserve {
            self.window.fill(0);
        }
        Ok(())
    }

    #[inline]
    fn size(&self) -> usize {
        self.window.len()
    }

    #[inline]
    fn is_allocated(&self) -> bool {
        !self.window.is_empty()
    }

    #[inline]
    fn offset_for(&self, pos: i64) -> usize {
        (pos as usize) & self.mask
    }

    #[inline]
    fn emit_literal(&mut self, literal: u8) {
        let idx = self.offset_for(self.position);
        self.window[idx] = literal;
        self.position += 1;
    }

    fn emit_match(&mut self, offset: usize, length: usize) {
        if length == 0 || self.window.is_empty() {
            return;
        }
        let win_size = self.window.len();
        let mask = self.mask;
        let mut dst = self.offset_for(self.position);
        let mut src = dst.wrapping_sub(offset) & mask;
        let mut remaining = length;

        while remaining > 0 {
            let max_step = if dst > src {
                win_size - dst
            } else {
                win_size - src
            };
            let chunk = remaining.min(max_step);
            if dst.saturating_add(chunk) <= src || src.saturating_add(chunk) <= dst {
                self.window.copy_within(src..src + chunk, dst);
            } else {
                for i in 0..chunk {
                    let b = self.window[src + i];
                    self.window[dst + i] = b;
                }
            }
            remaining -= chunk;
            dst = (dst + chunk) & mask;
            src = (src + chunk) & mask;
        }
        self.position += length as i64;
    }

    fn copy_out(&self, start_pos: i64, dst: &mut [u8]) -> ArchiveResult<()> {
        let len = dst.len();
        if len == 0 {
            return Ok(());
        }
        let win_size = self.window.len();
        if len > win_size {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Bad RAR file data",
            ));
        }
        let off = self.offset_for(start_pos);
        let first = win_size - off;
        if first >= len {
            dst.copy_from_slice(&self.window[off..off + len]);
        } else {
            dst[..first].copy_from_slice(&self.window[off..win_size]);
            dst[first..].copy_from_slice(&self.window[..len - first]);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Canonical Huffman decoder (used by RAR 2.0 and RAR 2.9)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct HuffmanNode {
    branches: [i32; 2],
}

#[derive(Debug, Clone, Copy, Default)]
struct HuffmanTableEntry {
    length: i32,
    value: i32,
}

#[derive(Debug, Default)]
struct HuffmanCode {
    tree: Vec<HuffmanNode>,
    min_length: i32,
    max_length: i32,
    table_size: u32,
    table: Vec<HuffmanTableEntry>,
    valid: bool,
}

impl HuffmanCode {
    fn clear(&mut self) {
        self.tree.clear();
        self.table.clear();
        self.min_length = 0;
        self.max_length = 0;
        self.table_size = 0;
        self.valid = false;
    }

    fn build(lengths: &[u8], max_len: usize) -> ArchiveResult<Self> {
        let mut code = Self {
            tree: Vec::with_capacity(lengths.len().saturating_mul(2).max(16)),
            min_length: i32::MAX,
            max_length: i32::MIN,
            table_size: 0,
            table: Vec::new(),
            valid: false,
        };
        code.tree.push(HuffmanNode { branches: [-1, -2] });

        let mut codebits: u32 = 0;
        let mut symbols_left = lengths.len();
        let mut has_any = false;

        for bit_len in 1..=max_len {
            for (sym, &len) in lengths.iter().enumerate() {
                if usize::from(len) != bit_len {
                    continue;
                }
                has_any = true;
                code.add_value(sym as i32, codebits, bit_len as i32)?;
                codebits = codebits.checked_add(1).ok_or_else(|| {
                    ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Invalid prefix code in bitstream",
                    )
                })?;
                symbols_left -= 1;
                if symbols_left == 0 {
                    break;
                }
            }
            if symbols_left == 0 {
                break;
            }
            codebits = codebits.wrapping_shl(1);
        }

        if has_any {
            code.make_table()?;
            code.valid = true;
        }
        Ok(code)
    }

    fn add_value(&mut self, value: i32, codebits: u32, length: i32) -> ArchiveResult<()> {
        if length > self.max_length {
            self.max_length = length;
        }
        if length < self.min_length {
            self.min_length = length;
        }

        let mut node_idx: usize = 0;
        for bitpos in (0..length).rev() {
            let bit = ((codebits >> bitpos) & 1) as usize;
            if self.tree[node_idx].branches[0] == self.tree[node_idx].branches[1] {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Prefix found",
                ));
            }
            if self.tree[node_idx].branches[bit] < 0 {
                let next_idx = self.tree.len();
                if next_idx > i32::MAX as usize {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Huffman tree overflow",
                    ));
                }
                self.tree.push(HuffmanNode { branches: [-1, -2] });
                self.tree[node_idx].branches[bit] = next_idx as i32;
            }
            node_idx = self.tree[node_idx].branches[bit] as usize;
        }

        if self.tree[node_idx].branches[0] != -1 || self.tree[node_idx].branches[1] != -2 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Prefix found",
            ));
        }
        self.tree[node_idx].branches[0] = value;
        self.tree[node_idx].branches[1] = value;
        Ok(())
    }

    fn make_table(&mut self) -> ArchiveResult<()> {
        let ts = if self.max_length < self.min_length || self.max_length > 10 {
            10u32
        } else {
            self.max_length.max(1) as u32
        };
        self.table_size = ts;
        let entries = 1usize << ts;
        self.table = vec![
            HuffmanTableEntry {
                length: -1,
                value: -1,
            };
            entries
        ];
        self.fill_table(0, 0, 0, ts as i32)
    }

    fn fill_table(
        &mut self,
        node: i32,
        table_offset: usize,
        depth: i32,
        max_depth: i32,
    ) -> ArchiveResult<()> {
        let curr_size = 1usize << (max_depth - depth);
        if node < 0 {
            // Unassigned branch in an incomplete Huffman tree -> mark invalid.
            for entry in &mut self.table[table_offset..table_offset + curr_size] {
                entry.length = -1;
                entry.value = -1;
            }
            return Ok(());
        }
        let idx = node as usize;
        if idx >= self.tree.len() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid location to Huffman tree specified",
            ));
        }
        let b0 = self.tree[idx].branches[0];
        let b1 = self.tree[idx].branches[1];
        if b0 == b1 {
            for entry in &mut self.table[table_offset..table_offset + curr_size] {
                entry.length = depth;
                entry.value = b0;
            }
            return Ok(());
        }
        if depth == max_depth {
            self.table[table_offset] = HuffmanTableEntry {
                length: max_depth + 1,
                value: node,
            };
            return Ok(());
        }
        self.fill_table(b0, table_offset, depth + 1, max_depth)?;
        self.fill_table(b1, table_offset + curr_size / 2, depth + 1, max_depth)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Buffered bitstream reader (bounded to current entry payload + multivolume)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct RarBitReader {
    in_buf: Vec<u8>,
    in_pos: usize,
    in_len: usize,
    cache_buffer: u64,
    cache_avail: u32,
    eof: bool,
}

impl Default for RarBitReader {
    fn default() -> Self {
        Self::new()
    }
}

impl RarBitReader {
    fn new() -> Self {
        Self {
            in_buf: vec![0u8; BIT_READER_BUF_SIZE],
            in_pos: 0,
            in_len: 0,
            cache_buffer: 0,
            cache_avail: 0,
            eof: false,
        }
    }

    fn reset(&mut self) {
        self.in_pos = 0;
        self.in_len = 0;
        self.cache_buffer = 0;
        self.cache_avail = 0;
        self.eof = false;
    }

    #[inline]
    fn has(&self, n: u32) -> bool {
        self.cache_avail >= n
    }

    #[inline]
    fn peek_bits(&self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        ((self.cache_buffer >> (self.cache_avail - n)) as u32) & bit_mask(n)
    }

    #[inline]
    fn peek_bits_forced(&self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        if self.cache_avail >= n {
            self.peek_bits(n)
        } else {
            ((self.cache_buffer << (n - self.cache_avail)) as u32) & bit_mask(n)
        }
    }

    #[inline]
    fn consume(&mut self, n: u32) {
        debug_assert!(self.cache_avail >= n);
        self.cache_avail -= n;
    }

    #[inline]
    fn consume_unaligned_bits(&mut self) {
        self.cache_avail &= !7;
    }

    #[inline]
    fn has_any_data(&self, bytes_remaining: i64) -> bool {
        self.cache_avail > 0 || self.in_pos < self.in_len || bytes_remaining > 0
    }
}

// ---------------------------------------------------------------------------
// RAR 1.5 adaptive LZSS/Huffman decoder state
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Unpack15State {
    ch_set: [u16; 256],
    ch_set_a: [u16; 256],
    ch_set_b: [u16; 256],
    ch_set_c: [u16; 256],
    n_to_pl: [u8; 256],
    n_to_pl_b: [u8; 256],
    n_to_pl_c: [u8; 256],
    flag_buf: u32,
    avr_plc: u32,
    avr_plc_b: u32,
    avr_ln1: u32,
    avr_ln2: u32,
    avr_ln3: u32,
    buf60: i32,
    num_huf: i32,
    st_mode: bool,
    l_count: i32,
    flags_cnt: i32,
    nhfb: u32,
    nlzb: u32,
    max_dist3: u32,
    old_dist: [u32; 4],
    old_dist_ptr: usize,
    last_dist: u32,
    last_length: u32,
    initialized: bool,
}

impl Default for Unpack15State {
    fn default() -> Self {
        let mut s = Self {
            ch_set: [0; 256],
            ch_set_a: [0; 256],
            ch_set_b: [0; 256],
            ch_set_c: [0; 256],
            n_to_pl: [0; 256],
            n_to_pl_b: [0; 256],
            n_to_pl_c: [0; 256],
            flag_buf: 0,
            avr_plc: 0x3500,
            avr_plc_b: 0,
            avr_ln1: 0,
            avr_ln2: 0,
            avr_ln3: 0,
            buf60: 0,
            num_huf: 0,
            st_mode: false,
            l_count: 0,
            flags_cnt: 0,
            nhfb: 0x80,
            nlzb: 0x80,
            max_dist3: 0x2001,
            old_dist: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_length: 0,
            initialized: false,
        };
        s.init(false);
        s
    }
}

impl Unpack15State {
    fn init(&mut self, solid: bool) {
        if !solid || !self.initialized {
            self.old_dist = [0; 4];
            self.old_dist_ptr = 0;
            self.last_dist = 0;
            self.last_length = 0;
            self.avr_plc_b = 0;
            self.avr_ln1 = 0;
            self.avr_ln2 = 0;
            self.avr_ln3 = 0;
            self.num_huf = 0;
            self.buf60 = 0;
            self.avr_plc = 0x3500;
            self.max_dist3 = 0x2001;
            self.nhfb = 0x80;
            self.nlzb = 0x80;
            self.init_huff();
            self.initialized = true;
        }
        // Reset per-file flag buffer & mode even in solid archives (matches UnRAR UnpInitData15).
        self.flags_cnt = 0;
        self.flag_buf = 0;
        self.st_mode = false;
        self.l_count = 0;
    }

    fn init_huff(&mut self) {
        for i in 0..256u16 {
            let idx = i as usize;
            self.ch_set[idx] = i << 8;
            self.ch_set_b[idx] = i << 8;
            self.ch_set_a[idx] = i;
            self.ch_set_c[idx] = u16::from(!(i as u8)) << 8;
        }
        self.n_to_pl.fill(0);
        self.n_to_pl_b.fill(0);
        self.n_to_pl_c.fill(0);
        Self::corr_huff(&mut self.ch_set_b, &mut self.n_to_pl_b);
    }

    fn corr_huff(char_set: &mut [u16; 256], num_to_place: &mut [u8; 256]) {
        let mut idx = 0usize;
        for i in (0..=7u16).rev() {
            for _ in 0..32 {
                char_set[idx] = (char_set[idx] & !0xFF) | i;
                idx += 1;
            }
        }
        num_to_place.fill(0);
        for i in (0..=6usize).rev() {
            num_to_place[i] = ((7 - i) * 32) as u8;
        }
    }

    fn decode_num(num: u32, start_pos: u32, dec_tab: &[u32], pos_tab: &[u32]) -> (u32, u32) {
        let masked = num & 0xFFF0;
        let mut i = 0usize;
        let mut bits = start_pos;
        while i < dec_tab.len() && dec_tab[i] <= masked {
            bits += 1;
            i += 1;
        }
        let prev = if i == 0 { 0 } else { dec_tab[i - 1] };
        let shift = 16u32.saturating_sub(bits);
        let pos = pos_tab.get(bits as usize).copied().unwrap_or(0);
        let val = ((masked - prev) >> shift) + pos;
        (val, bits)
    }

    fn bump_place(char_set: &mut [u16; 256], num_to_place: &mut [u8; 256], place: usize) {
        let mut entry = char_set[place];
        let freq = (entry & 0xFF) as usize;
        let new_place = num_to_place[freq] as usize;
        num_to_place[freq] = num_to_place[freq].wrapping_add(1);
        entry = entry.wrapping_add(1);
        if (entry & 0xFF) == 0 {
            Self::corr_huff(char_set, num_to_place);
        } else {
            char_set[place] = char_set[new_place];
            char_set[new_place] = entry;
        }
    }

    fn emit_match15(&mut self, lzss: &mut LzssWindow, distance: u32, length: u32) {
        let eff_dist = if distance == 0 {
            lzss.size()
        } else {
            distance as usize
        };
        lzss.emit_match(eff_dist, length as usize);
    }

    fn record_and_emit_match15(&mut self, lzss: &mut LzssWindow, distance: u32, length: u32) {
        self.last_dist = distance;
        self.last_length = length;
        self.old_dist[self.old_dist_ptr & 3] = distance;
        self.old_dist_ptr = self.old_dist_ptr.wrapping_add(1);
        self.emit_match15(lzss, distance, length);
    }
}

// ---------------------------------------------------------------------------
// RAR 2.0 / 2.6 LZSS + Audio decoder state
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Copy)]
struct AudioVariables20 {
    k1: i32,
    k2: i32,
    k3: i32,
    k4: i32,
    k5: i32,
    d1: i32,
    d2: i32,
    d3: i32,
    d4: i32,
    last_delta: i32,
    dif: [u32; 11],
    byte_count: u32,
    last_char: i32,
}

impl AudioVariables20 {
    fn decode_with_channel_delta(&mut self, delta: i32, channel_delta: &mut i32) -> u8 {
        self.byte_count = self.byte_count.wrapping_add(1);
        self.d4 = self.d3;
        self.d3 = self.d2;
        self.d2 = self.last_delta - self.d1;
        self.d1 = self.last_delta;

        let pch = (8i32
            .wrapping_mul(self.last_char)
            .wrapping_add(self.k1.wrapping_mul(self.d1))
            .wrapping_add(self.k2.wrapping_mul(self.d2))
            .wrapping_add(self.k3.wrapping_mul(self.d3))
            .wrapping_add(self.k4.wrapping_mul(self.d4))
            .wrapping_add(self.k5.wrapping_mul(*channel_delta))
            >> 3)
            & 0xFF;

        let ch = (pch - delta) as u8;
        let d = (delta as i8) as i32 * 8;
        self.dif[0] = self.dif[0].wrapping_add(d.unsigned_abs());
        self.dif[1] = self.dif[1].wrapping_add((d - self.d1).unsigned_abs());
        self.dif[2] = self.dif[2].wrapping_add((d + self.d1).unsigned_abs());
        self.dif[3] = self.dif[3].wrapping_add((d - self.d2).unsigned_abs());
        self.dif[4] = self.dif[4].wrapping_add((d + self.d2).unsigned_abs());
        self.dif[5] = self.dif[5].wrapping_add((d - self.d3).unsigned_abs());
        self.dif[6] = self.dif[6].wrapping_add((d + self.d3).unsigned_abs());
        self.dif[7] = self.dif[7].wrapping_add((d - self.d4).unsigned_abs());
        self.dif[8] = self.dif[8].wrapping_add((d + self.d4).unsigned_abs());
        self.dif[9] = self.dif[9].wrapping_add((d - *channel_delta).unsigned_abs());
        self.dif[10] = self.dif[10].wrapping_add((d + *channel_delta).unsigned_abs());

        let new_delta = ((ch as i32) - self.last_char) as i8 as i32;
        self.last_delta = new_delta;
        *channel_delta = new_delta;
        self.last_char = i32::from(ch);

        if (self.byte_count & 0x1F) == 0 {
            let mut min_dif = self.dif[0];
            let mut num_min_dif = 0usize;
            self.dif[0] = 0;
            for i in 1..self.dif.len() {
                if self.dif[i] < min_dif {
                    min_dif = self.dif[i];
                    num_min_dif = i;
                }
                self.dif[i] = 0;
            }
            match num_min_dif {
                1 if self.k1 >= -16 => self.k1 -= 1,
                2 if self.k1 < 16 => self.k1 += 1,
                3 if self.k2 >= -16 => self.k2 -= 1,
                4 if self.k2 < 16 => self.k2 += 1,
                5 if self.k3 >= -16 => self.k3 -= 1,
                6 if self.k3 < 16 => self.k3 += 1,
                7 if self.k4 >= -16 => self.k4 -= 1,
                8 if self.k4 < 16 => self.k4 += 1,
                9 if self.k5 >= -16 => self.k5 -= 1,
                10 if self.k5 < 16 => self.k5 += 1,
                _ => {}
            }
        }
        ch
    }
}

#[derive(Debug)]
struct Unpack20State {
    ld: HuffmanCode,
    dd: HuffmanCode,
    rd: HuffmanCode,
    md: [HuffmanCode; MAX_AUDIO_CHANNELS],
    old_table: Vec<u8>,
    audio_block: bool,
    channels: usize,
    cur_channel: usize,
    channel_delta: i32,
    aud_v: [AudioVariables20; MAX_AUDIO_CHANNELS],
    old_dist: [u32; 4],
    old_dist_ptr: usize,
    last_dist: u32,
    last_length: u32,
    tables_ready: bool,
}

impl Default for Unpack20State {
    fn default() -> Self {
        Self {
            ld: HuffmanCode::default(),
            dd: HuffmanCode::default(),
            rd: HuffmanCode::default(),
            md: [
                HuffmanCode::default(),
                HuffmanCode::default(),
                HuffmanCode::default(),
                HuffmanCode::default(),
            ],
            old_table: vec![0u8; MC20 * MAX_AUDIO_CHANNELS],
            audio_block: false,
            channels: 1,
            cur_channel: 0,
            channel_delta: 0,
            aud_v: [AudioVariables20::default(); MAX_AUDIO_CHANNELS],
            old_dist: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_length: 0,
            tables_ready: false,
        }
    }
}

impl Unpack20State {
    fn init(&mut self, solid: bool) {
        if !solid {
            self.ld.clear();
            self.dd.clear();
            self.rd.clear();
            for m in &mut self.md {
                m.clear();
            }
            self.old_table.fill(0);
            self.audio_block = false;
            self.channels = 1;
            self.cur_channel = 0;
            self.channel_delta = 0;
            self.aud_v = [AudioVariables20::default(); MAX_AUDIO_CHANNELS];
            self.old_dist = [0; 4];
            self.old_dist_ptr = 0;
            self.last_dist = 0;
            self.last_length = 0;
            self.tables_ready = false;
        }
    }

    fn emit_match20(lzss: &mut LzssWindow, distance: u32, length: u32) {
        let eff_dist = if distance == 0 {
            lzss.size()
        } else {
            distance as usize
        };
        lzss.emit_match(eff_dist, length as usize);
    }

    fn copy_string20(&mut self, lzss: &mut LzssWindow, distance: u32, length: u32) {
        self.last_dist = distance;
        self.last_length = length;
        self.old_dist[self.old_dist_ptr & 3] = distance;
        self.old_dist_ptr = self.old_dist_ptr.wrapping_add(1);
        Self::emit_match20(lzss, distance, length);
    }
}

// ---------------------------------------------------------------------------
// RAR3 Virtual Machine & Filter subsystem (fast-path + full bounded VM)
// ---------------------------------------------------------------------------

struct MemoryBitReader<'a> {
    bytes: &'a [u8],
    offset: usize,
    bits: u64,
    available: u32,
    at_eof: bool,
}

impl<'a> MemoryBitReader<'a> {
    fn new(bytes: &'a [u8], start_offset: usize) -> Self {
        Self {
            bytes,
            offset: start_offset.min(bytes.len()),
            bits: 0,
            available: 0,
            at_eof: false,
        }
    }

    #[inline]
    fn bits_remaining(&self) -> usize {
        (self.available as usize) + (self.bytes.len() - self.offset) * 8
    }

    fn fill(&mut self, needed: u32) -> bool {
        while self.available < needed && self.offset < self.bytes.len() {
            self.bits = (self.bits << 8) | u64::from(self.bytes[self.offset]);
            self.offset += 1;
            self.available += 8;
        }
        if needed > self.available {
            self.at_eof = true;
            false
        } else {
            true
        }
    }

    fn read_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        if n > self.available && (self.at_eof || !self.fill(n)) {
            return 0;
        }
        self.available -= n;
        ((self.bits >> self.available) as u32) & bit_mask(n)
    }

    fn next_rarvm_number(&mut self) -> u32 {
        match self.read_bits(2) {
            0 => self.read_bits(4),
            1 => {
                let val = self.read_bits(8);
                if val >= 16 {
                    val
                } else {
                    0xFFFF_FF00 | (val << 4) | self.read_bits(4)
                }
            }
            2 => self.read_bits(16),
            _ => self.read_bits(32),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum VmOp {
    Mov = 0,
    Cmp = 1,
    Add = 2,
    Sub = 3,
    Jz = 4,
    Jnz = 5,
    Inc = 6,
    Dec = 7,
    Jmp = 8,
    Xor = 9,
    And = 10,
    Or = 11,
    Test = 12,
    Js = 13,
    Jns = 14,
    Jb = 15,
    Jbe = 16,
    Ja = 17,
    Jae = 18,
    Push = 19,
    Pop = 20,
    Call = 21,
    Ret = 22,
    Not = 23,
    Shl = 24,
    Shr = 25,
    Sar = 26,
    Neg = 27,
    Pusha = 28,
    Popa = 29,
    Pushf = 30,
    Popf = 31,
    Movzx = 32,
    Movsx = 33,
    Xchg = 34,
    Mul = 35,
    Div = 36,
    Adc = 37,
    Sbb = 38,
    Print = 39,
}

impl VmOp {
    fn from_code(code: u32) -> Option<Self> {
        Some(match code {
            0 => Self::Mov,
            1 => Self::Cmp,
            2 => Self::Add,
            3 => Self::Sub,
            4 => Self::Jz,
            5 => Self::Jnz,
            6 => Self::Inc,
            7 => Self::Dec,
            8 => Self::Jmp,
            9 => Self::Xor,
            10 => Self::And,
            11 => Self::Or,
            12 => Self::Test,
            13 => Self::Js,
            14 => Self::Jns,
            15 => Self::Jb,
            16 => Self::Jbe,
            17 => Self::Ja,
            18 => Self::Jae,
            19 => Self::Push,
            20 => Self::Pop,
            21 => Self::Call,
            22 => Self::Ret,
            23 => Self::Not,
            24 => Self::Shl,
            25 => Self::Shr,
            26 => Self::Sar,
            27 => Self::Neg,
            28 => Self::Pusha,
            29 => Self::Popa,
            30 => Self::Pushf,
            31 => Self::Popf,
            32 => Self::Movzx,
            33 => Self::Movsx,
            34 => Self::Xchg,
            35 => Self::Mul,
            36 => Self::Div,
            37 => Self::Adc,
            38 => Self::Sbb,
            39 => Self::Print,
            _ => return None,
        })
    }

    const fn num_operands(self) -> u8 {
        match self {
            Self::Ret | Self::Pusha | Self::Popa | Self::Pushf | Self::Popf | Self::Print => 0,
            Self::Jz
            | Self::Jnz
            | Self::Inc
            | Self::Dec
            | Self::Jmp
            | Self::Js
            | Self::Jns
            | Self::Jb
            | Self::Jbe
            | Self::Ja
            | Self::Jae
            | Self::Push
            | Self::Pop
            | Self::Call
            | Self::Not
            | Self::Neg => 1,
            _ => 2,
        }
    }

    const fn has_byte_mode(self) -> bool {
        matches!(
            self,
            Self::Mov
                | Self::Cmp
                | Self::Add
                | Self::Sub
                | Self::Inc
                | Self::Dec
                | Self::Xor
                | Self::And
                | Self::Or
                | Self::Test
                | Self::Not
                | Self::Shl
                | Self::Shr
                | Self::Sar
                | Self::Neg
                | Self::Xchg
                | Self::Mul
                | Self::Div
                | Self::Adc
                | Self::Sbb
        )
    }

    const fn is_branch_or_call(self) -> bool {
        matches!(
            self,
            Self::Jz
                | Self::Jnz
                | Self::Jmp
                | Self::Js
                | Self::Jns
                | Self::Jb
                | Self::Jbe
                | Self::Ja
                | Self::Jae
                | Self::Call
        )
    }
}

#[derive(Debug, Clone, Copy)]
enum VmOperand {
    None,
    Reg(usize),
    Int(u32),
    RegMem { base: usize, disp: u32 },
    Mem(u32),
}

#[derive(Debug, Clone, Copy)]
struct VmInstruction {
    op: VmOp,
    byte_mode: bool,
    op1: VmOperand,
    op2: VmOperand,
}

#[derive(Debug, Clone)]
struct RarProgramCode {
    static_data: Vec<u8>,
    global_data: Vec<u8>,
    fingerprint: u64,
    usage_count: u32,
    old_filter_length: u32,
    instructions: Vec<VmInstruction>,
}

#[derive(Debug, Clone)]
struct RarFilter {
    id: u64,
    prog_index: usize,
    initial_registers: [u32; 8],
    global_data: Vec<u8>,
    block_start_pos: i64,
    block_length: u32,
    filtered_block_address: u32,
    filtered_block_length: u32,
}

#[derive(Debug)]
struct RarVirtualMachine {
    registers: [u32; 8],
    flags: u32,
    memory: Vec<u8>,
}

impl Default for RarVirtualMachine {
    fn default() -> Self {
        Self {
            registers: [0; 8],
            flags: 0,
            memory: vec![0u8; VM_MEMORY_SIZE + 4],
        }
    }
}

impl RarVirtualMachine {
    #[inline]
    fn read_u8(&self, addr: usize) -> u8 {
        self.memory[addr & VM_MEMORY_MASK]
    }

    #[inline]
    fn write_u8(&mut self, addr: usize, val: u8) {
        self.memory[addr & VM_MEMORY_MASK] = val;
    }

    #[inline]
    fn read_u32(&self, addr: usize) -> u32 {
        let a = addr & VM_MEMORY_MASK;
        if a + 4 <= VM_MEMORY_SIZE {
            u32::from_le_bytes([
                self.memory[a],
                self.memory[a + 1],
                self.memory[a + 2],
                self.memory[a + 3],
            ])
        } else {
            u32::from_le_bytes([
                self.memory[a],
                self.memory[(a + 1) & VM_MEMORY_MASK],
                self.memory[(a + 2) & VM_MEMORY_MASK],
                self.memory[(a + 3) & VM_MEMORY_MASK],
            ])
        }
    }

    #[inline]
    fn write_u32(&mut self, addr: usize, val: u32) {
        let a = addr & VM_MEMORY_MASK;
        let bytes = val.to_le_bytes();
        if a + 4 <= VM_MEMORY_SIZE {
            self.memory[a..a + 4].copy_from_slice(&bytes);
        } else {
            for (i, &b) in bytes.iter().enumerate() {
                self.memory[(a + i) & VM_MEMORY_MASK] = b;
            }
        }
    }

    #[inline]
    fn get_operand(&self, op: VmOperand, byte_mode: bool) -> u32 {
        let val = match op {
            VmOperand::None => 0,
            VmOperand::Reg(r) => self.registers[r & 7],
            VmOperand::Int(v) => v,
            VmOperand::RegMem { base, disp } => {
                let addr = self.registers[base & 7].wrapping_add(disp) as usize;
                if byte_mode {
                    u32::from(self.read_u8(addr))
                } else {
                    self.read_u32(addr)
                }
            }
            VmOperand::Mem(addr) => {
                if byte_mode {
                    u32::from(self.read_u8(addr as usize))
                } else {
                    self.read_u32(addr as usize)
                }
            }
        };
        if byte_mode {
            val & 0xFF
        } else {
            val
        }
    }

    #[inline]
    fn set_operand(&mut self, op: VmOperand, val: u32, byte_mode: bool) {
        match op {
            VmOperand::None | VmOperand::Int(_) => {}
            VmOperand::Reg(r) => {
                let r = r & 7;
                if byte_mode {
                    self.registers[r] = (self.registers[r] & !0xFF) | (val & 0xFF);
                } else {
                    self.registers[r] = val;
                }
            }
            VmOperand::RegMem { base, disp } => {
                let addr = self.registers[base & 7].wrapping_add(disp) as usize;
                if byte_mode {
                    self.write_u8(addr, val as u8);
                } else {
                    self.write_u32(addr, val);
                }
            }
            VmOperand::Mem(addr) => {
                if byte_mode {
                    self.write_u8(addr as usize, val as u8);
                } else {
                    self.write_u32(addr as usize, val);
                }
            }
        }
    }

    #[inline]
    fn set_flags_from_result(&mut self, result: u32, carry: bool, byte_mode: bool) {
        let masked = if byte_mode { result & 0xFF } else { result };
        let mut f = if carry { VM_FC } else { 0 };
        if masked == 0 {
            f |= VM_FZ;
        } else if (byte_mode && (masked & 0x80) != 0) || (!byte_mode && (masked & 0x8000_0000) != 0)
        {
            f |= VM_FS;
        }
        self.flags = f;
    }

    fn execute_bytecode(
        &mut self,
        prog: &mut RarProgramCode,
        filter: &mut RarFilter,
        file_pos: u64,
        max_steps: u64,
    ) -> ArchiveResult<()> {
        // Clear the VM global memory region so stale data from prior filter runs cannot leak.
        self.memory
            [PROGRAM_SYSTEM_GLOBAL_ADDRESS..PROGRAM_SYSTEM_GLOBAL_ADDRESS + PROGRAM_GLOBAL_SIZE]
            .fill(0);

        // Load system globals (0x00..0x40) from the filter descriptor.
        let sys_len = filter.global_data.len().min(PROGRAM_SYSTEM_GLOBAL_SIZE);
        self.memory[PROGRAM_SYSTEM_GLOBAL_ADDRESS..PROGRAM_SYSTEM_GLOBAL_ADDRESS + sys_len]
            .copy_from_slice(&filter.global_data[..sys_len]);

        // Populate current file offset (WrittenFileSize) in R6 and system globals 0x24..0x2C
        // per UnRAR `Unpack::ExecuteCode`.
        let file_pos_lo = file_pos as u32;
        let file_pos_hi = (file_pos >> 32) as u32;
        filter.initial_registers[6] = file_pos_lo;
        self.write_u32(PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x18, file_pos_lo);
        self.write_u32(PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x24, file_pos_lo);
        self.write_u32(PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x28, file_pos_hi);

        // Load persistent user globals from `prog.global_data`, then overlay any
        // per-invocation user globals supplied via `(flags & 0x08) != 0`.
        let mut user_len = prog.global_data.len().min(PROGRAM_USER_GLOBAL_SIZE);
        if user_len > 0 {
            self.memory[PROGRAM_USER_GLOBAL_ADDRESS..PROGRAM_USER_GLOBAL_ADDRESS + user_len]
                .copy_from_slice(&prog.global_data[..user_len]);
        }
        if filter.global_data.len() > PROGRAM_SYSTEM_GLOBAL_SIZE {
            let flt_user = &filter.global_data[PROGRAM_SYSTEM_GLOBAL_SIZE..];
            let flt_len = flt_user.len().min(PROGRAM_USER_GLOBAL_SIZE);
            self.memory[PROGRAM_USER_GLOBAL_ADDRESS..PROGRAM_USER_GLOBAL_ADDRESS + flt_len]
                .copy_from_slice(&flt_user[..flt_len]);
            user_len = user_len.max(flt_len);
        }

        // Load static data immediately after user global data (matching UnRAR `RarVM::Execute`).
        if !prog.static_data.is_empty() && user_len < PROGRAM_USER_GLOBAL_SIZE {
            let static_len = prog
                .static_data
                .len()
                .min(PROGRAM_USER_GLOBAL_SIZE - user_len);
            let dst = PROGRAM_USER_GLOBAL_ADDRESS + user_len;
            self.memory[dst..dst + static_len].copy_from_slice(&prog.static_data[..static_len]);
        }

        self.registers = filter.initial_registers;
        self.registers[7] = VM_MEMORY_SIZE as u32;
        self.flags = 0;

        let insns = &prog.instructions;
        if insns.is_empty() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Empty RAR VM program",
            ));
        }

        let mut pc: usize = 0;
        let mut steps: u64 = 0;

        loop {
            steps += 1;
            if steps > max_steps {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "RAR VM filter exceeded maximum step limit",
                ));
            }
            if pc >= insns.len() {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "RAR VM program counter out of bounds",
                ));
            }
            let insn = insns[pc];
            let bm = insn.byte_mode;
            let mut next_pc = pc + 1;

            match insn.op {
                VmOp::Mov => {
                    let v = self.get_operand(insn.op2, bm);
                    self.set_operand(insn.op1, v, bm);
                }
                VmOp::Cmp => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    let res = a.wrapping_sub(b);
                    let carry = a < b;
                    self.set_flags_from_result(res, carry, bm);
                }
                VmOp::Add => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    let (res, carry) = if bm {
                        let sum = (a & 0xFF) + (b & 0xFF);
                        (sum & 0xFF, sum > 0xFF)
                    } else {
                        a.overflowing_add(b)
                    };
                    self.set_operand(insn.op1, res, bm);
                    self.set_flags_from_result(res, carry, bm);
                }
                VmOp::Sub => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    let res = a.wrapping_sub(b);
                    let carry = a < b;
                    self.set_operand(insn.op1, res, bm);
                    self.set_flags_from_result(res, carry, bm);
                }
                VmOp::Jz => {
                    if (self.flags & VM_FZ) != 0 {
                        next_pc = self.get_operand(insn.op1, false) as usize;
                    }
                }
                VmOp::Jnz => {
                    if (self.flags & VM_FZ) == 0 {
                        next_pc = self.get_operand(insn.op1, false) as usize;
                    }
                }
                VmOp::Inc => {
                    let a = self.get_operand(insn.op1, bm);
                    let res = a.wrapping_add(1);
                    self.set_operand(insn.op1, res, bm);
                    let carry = (self.flags & VM_FC) != 0;
                    self.set_flags_from_result(res, carry, bm);
                }
                VmOp::Dec => {
                    let a = self.get_operand(insn.op1, bm);
                    let res = a.wrapping_sub(1);
                    self.set_operand(insn.op1, res, bm);
                    let carry = (self.flags & VM_FC) != 0;
                    self.set_flags_from_result(res, carry, bm);
                }
                VmOp::Jmp => {
                    next_pc = self.get_operand(insn.op1, false) as usize;
                }
                VmOp::Xor => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    let res = a ^ b;
                    self.set_operand(insn.op1, res, bm);
                    self.set_flags_from_result(res, false, bm);
                }
                VmOp::And => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    let res = a & b;
                    self.set_operand(insn.op1, res, bm);
                    self.set_flags_from_result(res, false, bm);
                }
                VmOp::Or => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    let res = a | b;
                    self.set_operand(insn.op1, res, bm);
                    self.set_flags_from_result(res, false, bm);
                }
                VmOp::Test => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    self.set_flags_from_result(a & b, false, bm);
                }
                VmOp::Js => {
                    if (self.flags & VM_FS) != 0 {
                        next_pc = self.get_operand(insn.op1, false) as usize;
                    }
                }
                VmOp::Jns => {
                    if (self.flags & VM_FS) == 0 {
                        next_pc = self.get_operand(insn.op1, false) as usize;
                    }
                }
                VmOp::Jb => {
                    if (self.flags & VM_FC) != 0 {
                        next_pc = self.get_operand(insn.op1, false) as usize;
                    }
                }
                VmOp::Jbe => {
                    if (self.flags & (VM_FC | VM_FZ)) != 0 {
                        next_pc = self.get_operand(insn.op1, false) as usize;
                    }
                }
                VmOp::Ja => {
                    if (self.flags & (VM_FC | VM_FZ)) == 0 {
                        next_pc = self.get_operand(insn.op1, false) as usize;
                    }
                }
                VmOp::Jae => {
                    if (self.flags & VM_FC) == 0 {
                        next_pc = self.get_operand(insn.op1, false) as usize;
                    }
                }
                VmOp::Push => {
                    let v = self.get_operand(insn.op1, false);
                    self.registers[7] = self.registers[7].wrapping_sub(4);
                    self.write_u32(self.registers[7] as usize, v);
                }
                VmOp::Pop => {
                    let v = self.read_u32(self.registers[7] as usize);
                    self.registers[7] = self.registers[7].wrapping_add(4);
                    self.set_operand(insn.op1, v, false);
                }
                VmOp::Call => {
                    let target = self.get_operand(insn.op1, false) as usize;
                    self.registers[7] = self.registers[7].wrapping_sub(4);
                    self.write_u32(self.registers[7] as usize, next_pc as u32);
                    next_pc = target;
                }
                VmOp::Ret => {
                    if self.registers[7] as usize >= VM_MEMORY_SIZE {
                        break;
                    }
                    next_pc = self.read_u32(self.registers[7] as usize) as usize;
                    self.registers[7] = self.registers[7].wrapping_add(4);
                }
                VmOp::Not => {
                    let a = self.get_operand(insn.op1, bm);
                    self.set_operand(insn.op1, !a, bm);
                }
                VmOp::Shl => {
                    let a = self.get_operand(insn.op1, bm);
                    let shift = self.get_operand(insn.op2, bm);
                    let (res, carry) = if shift == 0 {
                        (a, (self.flags & VM_FC) != 0)
                    } else if bm {
                        let r = if shift >= 8 { 0 } else { (a << shift) & 0xFF };
                        let c = shift <= 8 && ((a << (shift - 1)) & 0x80) != 0;
                        (r, c)
                    } else {
                        let r = if shift >= 32 { 0 } else { a << shift };
                        let c = shift <= 32 && ((a << (shift - 1)) & 0x8000_0000) != 0;
                        (r, c)
                    };
                    self.set_operand(insn.op1, res, bm);
                    self.set_flags_from_result(res, carry, bm);
                }
                VmOp::Shr => {
                    let a = self.get_operand(insn.op1, bm);
                    let shift = self.get_operand(insn.op2, bm);
                    let (res, carry) = if shift == 0 {
                        (a, (self.flags & VM_FC) != 0)
                    } else if bm {
                        let r = if shift >= 8 { 0 } else { (a & 0xFF) >> shift };
                        let c = shift <= 8 && (((a & 0xFF) >> (shift - 1)) & 1) != 0;
                        (r, c)
                    } else {
                        let r = if shift >= 32 { 0 } else { a >> shift };
                        let c = shift <= 32 && ((a >> (shift - 1)) & 1) != 0;
                        (r, c)
                    };
                    self.set_operand(insn.op1, res, bm);
                    self.set_flags_from_result(res, carry, bm);
                }
                VmOp::Sar => {
                    let a = self.get_operand(insn.op1, bm);
                    let shift = self.get_operand(insn.op2, bm);
                    let (res, carry) = if shift == 0 {
                        (a, (self.flags & VM_FC) != 0)
                    } else if bm {
                        let sa = (a as u8) as i8;
                        let eff = shift.min(7);
                        let r = ((sa >> eff) as u8) as u32;
                        let c = (((sa >> (eff - 1)) as u8) & 1) != 0;
                        (r, c)
                    } else {
                        let sa = a as i32;
                        let eff = shift.min(31);
                        let r = (sa >> eff) as u32;
                        let c = ((sa >> (eff - 1)) & 1) != 0;
                        (r, c)
                    };
                    self.set_operand(insn.op1, res, bm);
                    self.set_flags_from_result(res, carry, bm);
                }
                VmOp::Neg => {
                    let a = self.get_operand(insn.op1, bm);
                    let res = 0u32.wrapping_sub(a);
                    self.set_operand(insn.op1, res, bm);
                    let carry = if bm { (a & 0xFF) != 0 } else { a != 0 };
                    self.set_flags_from_result(res, carry, bm);
                }
                VmOp::Pusha => {
                    for i in 0..8 {
                        let sp = self.registers[7].wrapping_sub((i as u32 + 1) * 4);
                        let val = self.registers[i];
                        self.write_u32(sp as usize, val);
                    }
                    self.registers[7] = self.registers[7].wrapping_sub(32);
                }
                VmOp::Popa => {
                    let sp = self.registers[7];
                    for i in (0..8).rev() {
                        let val = self.read_u32(sp.wrapping_add((7 - i as u32) * 4) as usize);
                        self.registers[i] = val;
                    }
                }
                VmOp::Pushf => {
                    self.registers[7] = self.registers[7].wrapping_sub(4);
                    self.write_u32(self.registers[7] as usize, self.flags);
                }
                VmOp::Popf => {
                    self.flags = self.read_u32(self.registers[7] as usize);
                    self.registers[7] = self.registers[7].wrapping_add(4);
                }
                VmOp::Movzx => {
                    let v = self.get_operand(insn.op2, true) & 0xFF;
                    self.set_operand(insn.op1, v, false);
                }
                VmOp::Movsx => {
                    let v = ((self.get_operand(insn.op2, true) as u8) as i8) as i32 as u32;
                    self.set_operand(insn.op1, v, false);
                }
                VmOp::Xchg => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    self.set_operand(insn.op1, b, bm);
                    self.set_operand(insn.op2, a, bm);
                }
                VmOp::Mul => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    self.set_operand(insn.op1, a.wrapping_mul(b), bm);
                }
                VmOp::Div => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    if let Some(q) = a.checked_div(b) {
                        self.set_operand(insn.op1, q, bm);
                    }
                }
                VmOp::Adc => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    let fc = u32::from((self.flags & VM_FC) != 0);
                    let (res, carry) = if bm {
                        let sum = (a & 0xFF) + (b & 0xFF) + fc;
                        (sum & 0xFF, sum > 0xFF)
                    } else {
                        let sum = u64::from(a) + u64::from(b) + u64::from(fc);
                        (sum as u32, sum > u64::from(u32::MAX))
                    };
                    self.set_operand(insn.op1, res, bm);
                    self.set_flags_from_result(res, carry, bm);
                }
                VmOp::Sbb => {
                    let a = self.get_operand(insn.op1, bm);
                    let b = self.get_operand(insn.op2, bm);
                    let fc = u32::from((self.flags & VM_FC) != 0);
                    let (res, carry) = if bm {
                        let lhs = i32::from(a as u8);
                        let rhs = i32::from(b as u8) + fc as i32;
                        ((lhs.wrapping_sub(rhs) as u32) & 0xFF, lhs < rhs)
                    } else {
                        let lhs = u64::from(a);
                        let rhs = u64::from(b) + u64::from(fc);
                        (lhs.wrapping_sub(rhs) as u32, lhs < rhs)
                    };
                    self.set_operand(insn.op1, res, bm);
                    self.set_flags_from_result(res, carry, bm);
                }
                VmOp::Print => {}
            }

            pc = next_pc;
        }

        let out_addr =
            self.read_u32(PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x20) & (VM_MEMORY_MASK as u32);
        let out_len = self.read_u32(PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x1C) & (VM_MEMORY_MASK as u32);
        let end_addr = (out_addr as usize)
            .checked_add(out_len as usize)
            .ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid RAR VM output range")
            })?;
        if end_addr > VM_MEMORY_SIZE {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "RAR VM output exceeds memory bounds",
            ));
        }

        filter.filtered_block_address = out_addr;
        filter.filtered_block_length = out_len;

        // Persist user global data back to the program template (`prog.global_data`) so
        // subsequent invocations with `(flags & 0x08) == 0` observe modified state.
        let requested_save = (self.read_u32(PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x30) as usize)
            .min(PROGRAM_USER_GLOBAL_SIZE);
        let persist_user_len = requested_save.max(user_len).min(PROGRAM_USER_GLOBAL_SIZE);
        if persist_user_len > 0 {
            prog.global_data.resize(persist_user_len, 0);
            prog.global_data.copy_from_slice(
                &self.memory
                    [PROGRAM_USER_GLOBAL_ADDRESS..PROGRAM_USER_GLOBAL_ADDRESS + persist_user_len],
            );
            let total_len = PROGRAM_SYSTEM_GLOBAL_SIZE + persist_user_len;
            if filter.global_data.len() < total_len {
                filter.global_data.resize(total_len, 0);
            }
            filter.global_data[..total_len].copy_from_slice(
                &self.memory
                    [PROGRAM_SYSTEM_GLOBAL_ADDRESS..PROGRAM_SYSTEM_GLOBAL_ADDRESS + total_len],
            );
        }
        Ok(())
    }
}

#[derive(Debug)]
struct RarFilters {
    vm: Option<RarVirtualMachine>,
    progs: Vec<RarProgramCode>,
    stack: VecDeque<RarFilter>,
    next_filter_id: u64,
    filter_start: i64,
    last_filter_num: usize,
    last_end: i64,
    bytes_offset: usize,
    bytes_ready: usize,
    vm_max_steps: u64,
}

impl Default for RarFilters {
    fn default() -> Self {
        Self {
            vm: None,
            progs: Vec::new(),
            stack: VecDeque::new(),
            next_filter_id: 1,
            filter_start: i64::MAX,
            last_filter_num: 0,
            last_end: 0,
            bytes_offset: 0,
            bytes_ready: 0,
            vm_max_steps: DEFAULT_VM_MAX_STEPS,
        }
    }
}

impl RarFilters {
    fn clear_all(&mut self) {
        self.stack.clear();
        self.progs.clear();
        self.vm = None;
        self.filter_start = i64::MAX;
        self.last_filter_num = 0;
        self.last_end = 0;
        self.bytes_offset = 0;
        self.bytes_ready = 0;
    }

    fn reset_for_solid_entry(&mut self) {
        self.stack.clear();
        self.filter_start = i64::MAX;
        self.last_end = 0;
        self.bytes_offset = 0;
        self.bytes_ready = 0;
    }
}

/// Decode a RAR3 VM instruction operand matching UnRAR `RarVM::DecodeArg`:
/// - `1 rrr` -> register `R[rrr]`
/// - `00` + (8 bits if `byte_mode` else `next_rarvm_number`) -> immediate integer
/// - `010 rrr` -> register-indirect memory `[R[rrr]]` (displacement 0)
/// - `0110 rrr` + `next_rarvm_number` -> indexed memory `[R[rrr] + disp]`
/// - `0111` + `next_rarvm_number` -> absolute memory `[addr]`
fn decode_vm_operand(br: &mut MemoryBitReader<'_>, byte_mode: bool) -> VmOperand {
    if br.read_bits(1) != 0 {
        VmOperand::Reg(br.read_bits(3) as usize)
    } else if br.read_bits(1) == 0 {
        if byte_mode {
            VmOperand::Int(br.read_bits(8))
        } else {
            VmOperand::Int(br.next_rarvm_number())
        }
    } else if br.read_bits(1) == 0 {
        let base = br.read_bits(3) as usize;
        VmOperand::RegMem { base, disp: 0 }
    } else if br.read_bits(1) == 0 {
        let base = br.read_bits(3) as usize;
        let disp = br.next_rarvm_number();
        VmOperand::RegMem { base, disp }
    } else {
        VmOperand::Mem(br.next_rarvm_number())
    }
}

fn compile_program(bytes: &[u8]) -> Option<RarProgramCode> {
    if bytes.is_empty() {
        return None;
    }
    let mut xor = 0u8;
    for &b in &bytes[1..] {
        xor ^= b;
    }
    if xor != bytes[0] {
        return None;
    }

    let fingerprint = ((bytes.len() as u64) << 32) | u64::from(crc32(bytes));
    let mut br = MemoryBitReader::new(bytes, 1);

    let mut static_data = Vec::new();
    if br.read_bits(1) != 0 {
        let static_len = br.next_rarvm_number() as usize;
        if static_len >= VM_MEMORY_SIZE {
            return None;
        }
        let total = static_len + 1;
        static_data.reserve_exact(total);
        for _ in 0..total {
            static_data.push(br.read_bits(8) as u8);
        }
        if br.at_eof {
            return None;
        }
    }

    // For known standard filters, we still compile instructions only if needed;
    // compiling for all programs is fast and validates bytecode structure.
    let mut instructions = Vec::new();
    let is_standard = matches!(
        fingerprint,
        FINGERPRINT_DELTA | FINGERPRINT_E8 | FINGERPRINT_E8E9 | FINGERPRINT_RGB | FINGERPRINT_AUDIO
    );

    if !is_standard {
        while br.bits_remaining() >= 8 {
            if instructions.len() >= VM_MAX_INSTRUCTIONS {
                return None;
            }
            let first4 = br.read_bits(4);
            let op_code = if (first4 & 0x08) == 0 {
                first4
            } else {
                let extra2 = br.read_bits(2);
                ((first4 << 2) | extra2).checked_sub(24)?
            };
            let op = VmOp::from_code(op_code)?;
            let byte_mode = if op.has_byte_mode() {
                br.read_bits(1) != 0
            } else {
                false
            };
            let n_ops = op.num_operands();
            let mut op1 = if n_ops >= 1 {
                decode_vm_operand(&mut br, byte_mode)
            } else {
                VmOperand::None
            };
            let op2 = if n_ops >= 2 {
                decode_vm_operand(&mut br, byte_mode)
            } else {
                VmOperand::None
            };
            if br.at_eof {
                return None;
            }
            // Per UnRAR `RarVM::Prepare`, all 1-operand instructions (including
            // `VMCF_JUMP | VMCF_PROC` branches and `Call`) decode `op1` through
            // `DecodeArg` first; only when `op1` decoded as `VM_OPINT` is the
            // jump/call distance resolved relative to `instructions.len()`.
            if op.is_branch_or_call() {
                if let VmOperand::Int(raw_dist) = op1 {
                    let mut dist = raw_dist as i64;
                    if dist >= 256 {
                        dist -= 256;
                    } else {
                        if dist >= 136 {
                            dist -= 264;
                        } else if dist >= 16 {
                            dist -= 8;
                        } else if dist >= 8 {
                            dist -= 16;
                        }
                        dist += instructions.len() as i64;
                    }
                    if dist < 0 || dist > VM_MAX_INSTRUCTIONS as i64 {
                        return None;
                    }
                    op1 = VmOperand::Int(dist as u32);
                }
            }
            instructions.push(VmInstruction {
                op,
                byte_mode,
                op1,
                op2,
            });
        }
        instructions.push(VmInstruction {
            op: VmOp::Ret,
            byte_mode: false,
            op1: VmOperand::None,
            op2: VmOperand::None,
        });
    }

    Some(RarProgramCode {
        static_data,
        global_data: Vec::new(),
        fingerprint,
        usage_count: 0,
        old_filter_length: 0,
        instructions,
    })
}

fn execute_filter_delta(filter: &mut RarFilter, vm: &mut RarVirtualMachine) -> bool {
    let length = filter.initial_registers[4] as usize;
    let num_channels = filter.initial_registers[0] as usize;

    if length > PROGRAM_WORK_SIZE / 2 || num_channels == 0 || num_channels > 128 {
        return false;
    }

    let mut src_idx = 0usize;
    let dst_base = length;
    for ch in 0..num_channels {
        let mut last_byte = 0u8;
        let mut idx = ch;
        while idx < length {
            if src_idx >= dst_base {
                return false;
            }
            last_byte = last_byte.wrapping_sub(vm.memory[src_idx]);
            src_idx += 1;
            vm.memory[dst_base + idx] = last_byte;
            idx += num_channels;
        }
    }

    filter.filtered_block_address = length as u32;
    filter.filtered_block_length = length as u32;
    true
}

fn execute_filter_e8(
    filter: &mut RarFilter,
    vm: &mut RarVirtualMachine,
    pos: usize,
    e9_also: bool,
) -> bool {
    let length = filter.initial_registers[4] as usize;
    let file_size: u32 = 0x0100_0000;

    if length > PROGRAM_WORK_SIZE || length <= 4 {
        return false;
    }

    let mut i = 0usize;
    while i <= length - 5 {
        let b = vm.memory[i];
        if b == 0xE8 || (e9_also && b == 0xE9) {
            let curr_pos = (pos as u32).wrapping_add(i as u32).wrapping_add(1);
            let address = vm.read_u32(i + 1) as i32;
            if address < 0 && curr_pos >= (address as u32).wrapping_neg() {
                vm.write_u32(i + 1, (address as u32).wrapping_add(file_size));
            } else if address >= 0 && (address as u32) < file_size {
                vm.write_u32(i + 1, (address as u32).wrapping_sub(curr_pos));
            }
            i += 5;
        } else {
            i += 1;
        }
    }

    filter.filtered_block_address = 0;
    filter.filtered_block_length = length as u32;
    true
}

fn execute_filter_rgb(filter: &mut RarFilter, vm: &mut RarVirtualMachine) -> bool {
    let stride = filter.initial_registers[0] as usize;
    let byte_offset = filter.initial_registers[1] as usize;
    let block_length = filter.initial_registers[4] as usize;

    if block_length > PROGRAM_WORK_SIZE / 2
        || stride > block_length
        || block_length < 3
        || byte_offset > 2
    {
        return false;
    }

    let mut src_idx = 0usize;
    let dst_base = block_length;

    for i in 0..3 {
        let mut byte = 0u8;
        let mut j = i;
        while j < block_length {
            if src_idx >= dst_base {
                return false;
            }
            if j >= stride {
                let prev_off = dst_base + (j - stride);
                if prev_off + 3 >= VM_MEMORY_SIZE {
                    return false;
                }
                let p0 = i32::from(vm.memory[prev_off]);
                let p3 = i32::from(vm.memory[prev_off + 3]);
                let b_i32 = i32::from(byte);
                let delta1 = (p3 - p0).abs();
                let delta2 = (b_i32 - p0).abs();
                let delta3 = (p3 - p0 + b_i32 - p0).abs();
                if delta1 > delta2 || delta1 > delta3 {
                    byte = if delta2 <= delta3 { p3 as u8 } else { p0 as u8 };
                }
            }
            byte = byte.wrapping_sub(vm.memory[src_idx]);
            src_idx += 1;
            vm.memory[dst_base + j] = byte;
            j += 3;
        }
    }

    let mut i = byte_offset;
    while i + 2 < block_length {
        let g = vm.memory[dst_base + i + 1];
        vm.memory[dst_base + i] = vm.memory[dst_base + i].wrapping_add(g);
        vm.memory[dst_base + i + 2] = vm.memory[dst_base + i + 2].wrapping_add(g);
        i += 3;
    }

    filter.filtered_block_address = block_length as u32;
    filter.filtered_block_length = block_length as u32;
    true
}

fn execute_filter_audio(filter: &mut RarFilter, vm: &mut RarVirtualMachine) -> bool {
    let length = filter.initial_registers[4] as usize;
    let num_channels = filter.initial_registers[0] as usize;

    if length > PROGRAM_WORK_SIZE / 2 || num_channels == 0 || num_channels > 128 {
        return false;
    }

    let mut src_idx = 0usize;
    let dst_base = length;

    for ch in 0..num_channels {
        let mut weight = [0i8; 5];
        let mut delta_hist = [0i16; 4];
        let mut last_delta = 0i8;
        let mut error = [0i32; 11];
        let mut count = 0u32;
        let mut last_byte = 0u8;

        let mut j = ch;
        while j < length {
            if src_idx >= dst_base {
                return false;
            }
            let delta = vm.memory[src_idx] as i8;
            src_idx += 1;

            delta_hist[2] = delta_hist[1];
            delta_hist[1] = i16::from(last_delta).wrapping_sub(delta_hist[0]);
            delta_hist[0] = i16::from(last_delta);

            let pred_sum = 8 * i32::from(last_byte)
                + i32::from(weight[0]) * i32::from(delta_hist[0])
                + i32::from(weight[1]) * i32::from(delta_hist[1])
                + i32::from(weight[2]) * i32::from(delta_hist[2]);
            let pred_byte = (pred_sum >> 3) as u8;
            let byte = pred_byte.wrapping_sub(delta as u8);

            let pred_error = i32::from(delta) * 8;
            error[0] = error[0].wrapping_add(pred_error.abs());
            error[1] = error[1].wrapping_add((pred_error - i32::from(delta_hist[0])).abs());
            error[2] = error[2].wrapping_add((pred_error + i32::from(delta_hist[0])).abs());
            error[3] = error[3].wrapping_add((pred_error - i32::from(delta_hist[1])).abs());
            error[4] = error[4].wrapping_add((pred_error + i32::from(delta_hist[1])).abs());
            error[5] = error[5].wrapping_add((pred_error - i32::from(delta_hist[2])).abs());
            error[6] = error[6].wrapping_add((pred_error + i32::from(delta_hist[2])).abs());

            last_delta = byte.wrapping_sub(last_byte) as i8;
            last_byte = byte;
            vm.memory[dst_base + j] = byte;

            let c = count;
            count = count.wrapping_add(1);
            if (c & 0x1F) == 0 {
                let mut best = 0usize;
                for k in 1..7 {
                    if error[k] < error[best] {
                        best = k;
                    }
                }
                error.fill(0);
                match best {
                    1 if weight[0] >= -16 => weight[0] -= 1,
                    2 if weight[0] < 16 => weight[0] += 1,
                    3 if weight[1] >= -16 => weight[1] -= 1,
                    4 if weight[1] < 16 => weight[1] += 1,
                    5 if weight[2] >= -16 => weight[2] -= 1,
                    6 if weight[2] < 16 => weight[2] += 1,
                    _ => {}
                }
            }

            j += num_channels;
        }
    }

    filter.filtered_block_address = length as u32;
    filter.filtered_block_length = length as u32;
    true
}

// ---------------------------------------------------------------------------
// PPMd7 ByteIn adapter bridging `RarBitReader` + `ReadContext`
// ---------------------------------------------------------------------------

struct RarPpmdByteIn<'a, 'b, 'c> {
    rar: &'a mut Rar4ReadFormat,
    ctx: &'b mut ReadContext<'c>,
    truncated: bool,
}

impl ByteIn for RarPpmdByteIn<'_, '_, '_> {
    fn read_byte(&mut self) -> u8 {
        if self.truncated {
            return 0;
        }
        match self.rar.br_read_bits(self.ctx, 8) {
            Ok(Some(b)) => b as u8,
            Ok(None) | Err(_) => {
                self.truncated = true;
                self.rar.valid = false;
                0
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Rar4ReadFormat: full streaming RAR4 archive reader
// ---------------------------------------------------------------------------

/// Streaming RAR4 (RAR v1.5-v4.x) read-only archive format handler.
pub struct Rar4ReadFormat {
    // Main RAR header fields
    main_flags: u16,
    reserved1: [u8; 2],
    reserved2: [u8; 4],
    encryptver: u8,

    // Current file header fields
    compression_method: u8,
    unp_ver: u8,
    file_flags: u16,
    file_crc: u32,
    packed_size: i64,
    unp_size: i64,
    mtime: i64,
    mnsec: i64,
    atime: i64,
    ansec: i64,
    ctime: i64,
    cnsec: i64,
    arctime: i64,
    arcnsec: i64,
    mode: u32,
    salt: [u8; 8],
    header_dict_size: usize,

    // Multivolume & filename tracking
    filename_save: Option<Vec<u8>>,
    filename_must_match: bool,
    dbo: Vec<DataBlockOffset>,
    cursor: usize,
    has_endarc_header: bool,

    // Decompression tracking
    bytes_remaining: i64,
    bytes_uncopied: i64,
    entry_offset: i64,
    offset_outgoing: i64,
    offset_seek: i64,
    lzss_read_pos: i64,
    entry_lzss_start: i64,
    valid: bool,
    unp_buffer: Vec<u8>,
    unp_offset: usize,
    dictionary_size: usize,
    entry_eof: bool,
    crc_calculated: u32,
    crc_check_enabled: bool,
    found_first_header: bool,
    newfile_seen: bool,
    has_active_entry: bool,

    // LZSS sliding window (shared across v15/v20/v29/PPMd and preserved across solid files)
    lzss: LzssWindow,

    // RAR 2.9 LZSS state
    maincode: HuffmanCode,
    offsetcode: HuffmanCode,
    lowoffsetcode: HuffmanCode,
    lengthcode: HuffmanCode,
    lengthtable: [u8; HUFFMAN_TABLE_SIZE],
    last_length: u32,
    last_offset: u32,
    old_offset: [u32; 4],
    last_low_offset: u32,
    num_low_offset_repeats: u32,
    start_new_table: bool,

    // RAR 1.5 & RAR 2.0 states
    unpack15: Unpack15State,
    unpack20: Unpack20State,

    // RAR3 VM Filters
    filters: RarFilters,

    // PPMd7 Variant H state
    ppmd_valid: bool,
    ppmd_eod: bool,
    is_ppmd_block: bool,
    ppmd_escape: u8,
    ppmd7_context: Ppmd7,
    range_dec: Ppmd7RarRangeDec,

    // Charset conversion
    opt_sconv: Option<StringConv>,
    sconv_utf8: Option<StringConv>,
    sconv_utf16be: Option<StringConv>,

    // Bitstream reader
    br: RarBitReader,

    // Encryption reporting
    has_encrypted_entries: EncryptionStatus,
}

impl Default for Rar4ReadFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar4ReadFormat {
    /// Create a new RAR4 streaming format reader.
    pub fn new() -> Self {
        Self {
            main_flags: 0,
            reserved1: [0; 2],
            reserved2: [0; 4],
            encryptver: 0,
            compression_method: 0,
            unp_ver: 0,
            file_flags: 0,
            file_crc: 0,
            packed_size: 0,
            unp_size: 0,
            mtime: 0,
            mnsec: 0,
            atime: 0,
            ansec: 0,
            ctime: 0,
            cnsec: 0,
            arctime: 0,
            arcnsec: 0,
            mode: 0,
            salt: [0; 8],
            header_dict_size: DICTIONARY_MIN_SIZE,
            filename_save: None,
            filename_must_match: false,
            dbo: Vec::new(),
            cursor: 0,
            has_endarc_header: false,
            bytes_remaining: 0,
            bytes_uncopied: 0,
            entry_offset: 0,
            offset_outgoing: 0,
            offset_seek: 0,
            lzss_read_pos: 0,
            entry_lzss_start: 0,
            valid: false,
            unp_buffer: Vec::new(),
            unp_offset: 0,
            dictionary_size: 0,
            entry_eof: false,
            crc_calculated: 0,
            crc_check_enabled: true,
            found_first_header: false,
            newfile_seen: false,
            has_active_entry: false,
            lzss: LzssWindow::default(),
            maincode: HuffmanCode::default(),
            offsetcode: HuffmanCode::default(),
            lowoffsetcode: HuffmanCode::default(),
            lengthcode: HuffmanCode::default(),
            lengthtable: [0; HUFFMAN_TABLE_SIZE],
            last_length: 0,
            last_offset: 0,
            old_offset: [0; 4],
            last_low_offset: 0,
            num_low_offset_repeats: 0,
            start_new_table: true,
            unpack15: Unpack15State::default(),
            unpack20: Unpack20State::default(),
            filters: RarFilters::default(),
            ppmd_valid: false,
            ppmd_eod: false,
            is_ppmd_block: false,
            ppmd_escape: 2,
            ppmd7_context: Ppmd7::construct(),
            range_dec: Ppmd7RarRangeDec::new(),
            opt_sconv: None,
            sconv_utf8: None,
            sconv_utf16be: None,
            br: RarBitReader::new(),
            has_encrypted_entries: EncryptionStatus::DontKnow,
        }
    }

    /// Override the maximum instruction step limit for RAR3 VM bytecode filters.
    pub fn set_vm_max_steps(&mut self, max_steps: u64) {
        self.filters.vm_max_steps = max_steps;
    }

    // -----------------------------------------------------------------------
    // Stream helpers (SFX, multivolume read-ahead, bit reader)
    // -----------------------------------------------------------------------

    fn skip_sfx(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let mut total = 0usize;
        let mut window = 4096usize;
        while total + window <= SFX_MAX_READAHEAD {
            let buf = ctx.peek(window)?;
            if buf.len() < window {
                if buf.len() >= 0x40 {
                    window = buf.len();
                } else {
                    // Check if signature exists inside the final small tail.
                    let mut p = 0usize;
                    while p + 7 <= buf.len() {
                        if &buf[p..p + 7] == RAR_SIGNATURE {
                            ctx.consume(p as u64)?;
                            return Ok(());
                        }
                        p += 0x10;
                    }
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Couldn't find out RAR header",
                    ));
                }
            }
            let buf = ctx.peek(window)?;
            let buf_len = buf.len();
            if buf_len < 7 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Couldn't find out RAR header",
                ));
            }
            let mut p = 0usize;
            while p + 7 <= buf_len {
                if &buf[p..p + 7] == RAR_SIGNATURE {
                    ctx.consume(p as u64)?;
                    return Ok(());
                }
                p += 0x10;
            }
            let skip = p.min(buf_len);
            if skip == 0 {
                break;
            }
            ctx.consume(skip as u64)?;
            total += skip;
            if buf_len < window {
                break;
            }
        }
        Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_FILE_FORMAT,
            "Couldn't find out RAR header",
        ))
    }

    fn advance_multivolume(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<bool> {
        if (self.main_flags & MHD_VOLUME) == 0 || (self.file_flags & FHD_SPLIT_AFTER) == 0 {
            return Ok(false);
        }
        let mut dummy = ArchiveEntry::new();
        self.filename_must_match = true;
        let mut res = self.read_header_loop(ctx, &mut dummy);
        if matches!(res, Ok(ArchiveStatus::Eof)) {
            self.has_endarc_header = true;
            res = self.read_header_loop(ctx, &mut dummy);
        }
        self.filename_must_match = false;
        match res {
            Ok(ArchiveStatus::Ok | ArchiveStatus::Warn | ArchiveStatus::Retry) => Ok(true),
            Ok(ArchiveStatus::Eof) => Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated multivolume RAR archive",
            )),
            Ok(ArchiveStatus::Failed | ArchiveStatus::Fatal) => Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Failed reading multivolume RAR header",
            )),
            Err(e) => Err(e),
        }
    }

    fn refill_bit_buf(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<bool> {
        loop {
            if self.bytes_remaining <= 0 {
                if self.advance_multivolume(ctx)? {
                    continue;
                }
                self.br.eof = true;
                return Ok(false);
            }
            let want = (self.bytes_remaining as usize).min(self.br.in_buf.len());
            let avail = ctx.peek(1)?;
            if avail.is_empty() {
                self.br.eof = true;
                return Ok(false);
            }
            let to_copy = avail.len().min(want);
            self.br.in_buf[..to_copy].copy_from_slice(&avail[..to_copy]);
            self.br.in_pos = 0;
            self.br.in_len = to_copy;
            ctx.consume(to_copy as u64)?;
            self.bytes_remaining -= to_copy as i64;
            return Ok(true);
        }
    }

    fn br_fillup(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<bool> {
        while self.br.cache_avail <= 56 {
            if self.br.in_pos >= self.br.in_len && !self.refill_bit_buf(ctx)? {
                return Ok(false);
            }
            let avail_bytes = self.br.in_len - self.br.in_pos;
            let free_bytes = ((64 - self.br.cache_avail) / 8) as usize;
            let take = avail_bytes.min(free_bytes);
            if take == 0 {
                return Ok(true);
            }
            for &b in &self.br.in_buf[self.br.in_pos..self.br.in_pos + take] {
                self.br.cache_buffer = (self.br.cache_buffer << 8) | u64::from(b);
            }
            self.br.in_pos += take;
            self.br.cache_avail += (take as u32) * 8;
        }
        Ok(true)
    }

    #[inline]
    fn br_ensure(&mut self, ctx: &mut ReadContext<'_>, n: u32) -> ArchiveResult<bool> {
        if self.br.has(n) {
            return Ok(true);
        }
        let _ = self.br_fillup(ctx)?;
        Ok(self.br.has(n))
    }

    fn br_read_bits(&mut self, ctx: &mut ReadContext<'_>, n: u32) -> ArchiveResult<Option<u32>> {
        if n == 0 {
            return Ok(Some(0));
        }
        if !self.br_ensure(ctx, n)? {
            return Ok(None);
        }
        let v = self.br.peek_bits(n);
        self.br.consume(n);
        Ok(Some(v))
    }

    fn br_peek_bits_16_padded(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<Option<u32>> {
        if !self.br.has(16) {
            let _ = self.br_fillup(ctx)?;
        }
        if self.br.cache_avail == 0 {
            return Ok(None);
        }
        Ok(Some(self.br.peek_bits_forced(16)))
    }

    fn br_consume_checked(&mut self, ctx: &mut ReadContext<'_>, n: u32) -> ArchiveResult<()> {
        if !self.br_ensure(ctx, n)? {
            self.valid = false;
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated RAR file data",
            ));
        }
        self.br.consume(n);
        Ok(())
    }

    fn read_next_symbol_from(
        &mut self,
        ctx: &mut ReadContext<'_>,
        code: &HuffmanCode,
    ) -> ArchiveResult<usize> {
        if !code.valid || code.table.is_empty() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid prefix code in bitstream",
            ));
        }
        let ts = code.table_size;
        if !self.br.has(ts) {
            let _ = self.br_fillup(ctx)?;
        }
        if self.br.cache_avail == 0 {
            self.valid = false;
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated RAR file data",
            ));
        }

        let bits = self.br.peek_bits_forced(ts) as usize;
        let entry = code.table[bits];
        if entry.length < 0 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid prefix code in bitstream",
            ));
        }
        if (entry.length as u32) <= ts {
            let len = entry.length as u32;
            if self.br.cache_avail < len {
                self.valid = false;
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated RAR file data",
                ));
            }
            self.br.consume(len);
            return Ok(entry.value as usize);
        }

        if self.br.cache_avail < ts {
            self.valid = false;
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated RAR file data",
            ));
        }
        self.br.consume(ts);

        let mut node = entry.value as usize;
        while node < code.tree.len() && code.tree[node].branches[0] != code.tree[node].branches[1] {
            let bit = match self.br_read_bits(ctx, 1)? {
                Some(b) => b as usize,
                None => {
                    self.valid = false;
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Truncated RAR file data",
                    ));
                }
            };
            let next = code.tree[node].branches[bit];
            if next < 0 {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Invalid prefix code in bitstream",
                ));
            }
            node = next as usize;
        }
        if node >= code.tree.len() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid prefix code in bitstream",
            ));
        }
        Ok(code.tree[node].branches[0] as usize)
    }

    /// Advance past trailing end-of-block / end-of-file markers in a solid v29 entry
    /// once `entry_offset >= unp_size` so subsequent `FHD_SOLID` entries stay synchronized.
    fn probe_solid_trailing_end_of_block(&mut self, ctx: &mut ReadContext<'_>) {
        if (self.main_flags & MHD_SOLID) == 0 && (self.file_flags & FHD_SOLID) == 0 {
            return;
        }

        // In RAR3/RAR4 solid PPMd7 archives, the encoder emits `(ppmd_escape, 2)` (and
        // possibly intervening `(ppmd_escape, 0)` table-switch escapes) after the last
        // output byte. Decode those symbols through `ppmd7_context` before draining
        // range-coder flush bytes so the statistical model stays synchronized when the
        // next `FHD_SOLID` entry resumes with `(ppmd_flags & 0x20) == 0`.
        if self.is_ppmd_block {
            if self.ppmd_eod || !self.ppmd_valid || self.start_new_table {
                return;
            }
            let mut table_switches = 0usize;
            while self.is_ppmd_block && !self.ppmd_eod && self.ppmd_valid {
                let saved_valid = self.valid;
                let sym = match self.ppmd_decode_symbol(ctx) {
                    Ok(s) => s,
                    Err(_) => {
                        self.valid = saved_valid;
                        return;
                    }
                };
                if sym != self.ppmd_escape {
                    return;
                }
                let code = match self.ppmd_decode_symbol(ctx) {
                    Ok(c) => c,
                    Err(_) => {
                        self.valid = saved_valid;
                        return;
                    }
                };
                match code {
                    2 => {
                        self.ppmd_eod = true;
                        self.start_new_table = true;
                        return;
                    }
                    0 => {
                        table_switches += 1;
                        if table_switches > MAX_COMPRESS_DEPTH {
                            return;
                        }
                        if !self.br.has_any_data(self.bytes_remaining) {
                            self.start_new_table = true;
                            return;
                        }
                        let saved_valid_tbl = self.valid;
                        if self.parse_codes_v29(ctx).is_err() {
                            self.valid = saved_valid_tbl;
                            self.start_new_table = true;
                            return;
                        }
                        // If `parse_codes_v29` switched to an LZSS block, exit this loop
                        // and fall through to probe for a trailing LZSS `symbol 256 (newfile)`.
                    }
                    _ => {
                        return;
                    }
                }
            }
            if self.is_ppmd_block {
                return;
            }
        }

        if self.newfile_seen || !self.maincode.valid || self.maincode.table.is_empty() {
            return;
        }
        if !self.br.has_any_data(self.bytes_remaining) {
            return;
        }

        // Fill the bit cache (up to >= 57 bits when available). MAX_SYMBOL_LENGTH (15) +
        // 2 control bits = 17 bits, so the full decode + trailing flags fit in `cache_buffer`
        // without mutating `self.br` until a valid symbol 256 + newfile(0) marker is confirmed.
        let _ = self.br_fillup(ctx);
        if self.br.cache_avail == 0 {
            return;
        }

        let ts = self.maincode.table_size;
        let bits = self.br.peek_bits_forced(ts) as usize;
        let entry = self.maincode.table[bits];
        if entry.length <= 0 {
            return;
        }

        let (sym, total_bits) = if (entry.length as u32) <= ts {
            let len = entry.length as u32;
            if self.br.cache_avail < len {
                return;
            }
            (entry.value, len)
        } else {
            // Traverse `self.maincode.tree` for codes longer than `ts` (11-15 bits).
            if self.br.cache_avail < ts {
                return;
            }
            let mut consumed = ts;
            let mut node = entry.value as usize;
            while node < self.maincode.tree.len()
                && self.maincode.tree[node].branches[0] != self.maincode.tree[node].branches[1]
            {
                if consumed >= self.br.cache_avail {
                    return;
                }
                let shift = self.br.cache_avail - consumed - 1;
                let bit = ((self.br.cache_buffer >> shift) & 1) as usize;
                consumed += 1;
                let next = self.maincode.tree[node].branches[bit];
                if next < 0 {
                    return;
                }
                node = next as usize;
            }
            if node >= self.maincode.tree.len() {
                return;
            }
            (self.maincode.tree[node].branches[0], consumed)
        };

        if sym != 256 {
            return;
        }

        if self.br.cache_avail < total_bits + 2 {
            return;
        }
        let bit0 = (self.br.cache_buffer >> (self.br.cache_avail - total_bits - 1)) & 1;
        if bit0 == 0 {
            let bit1 = (self.br.cache_buffer >> (self.br.cache_avail - total_bits - 2)) & 1;
            self.br.consume(total_bits + 2);
            self.start_new_table = bit1 != 0;
            self.newfile_seen = true;
        }
    }

    fn drain_remaining_packed_bytes(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        if self.bytes_remaining > 0 {
            ctx.consume(self.bytes_remaining as u64)?;
            self.bytes_remaining = 0;
        }
        self.br.reset();
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Header parsing
    // -----------------------------------------------------------------------

    fn read_header_loop(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        loop {
            let h = ctx.peek(7)?;
            if h.len() < 7 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Failed to read next header",
                ));
            }

            let head_type = h[2];
            match head_type {
                MARK_HEAD => {
                    if &h[..7] != RAR_SIGNATURE {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Invalid marker header",
                        ));
                    }
                    ctx.consume(7)?;
                }
                MAIN_HEAD => {
                    let crc_expected = le16dec(&h[0..2]).unwrap_or(0);
                    let main_flags = le16dec(&h[3..5]).unwrap_or(0);
                    let skip = usize::from(le16dec(&h[5..7]).unwrap_or(0));
                    if skip < 7 + 2 + 4 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Invalid header size",
                        ));
                    }
                    let full = ctx.peek(skip)?;
                    if full.len() < skip {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Truncated RAR file header",
                        ));
                    }
                    self.main_flags = main_flags;
                    self.reserved1.copy_from_slice(&full[7..9]);
                    self.reserved2.copy_from_slice(&full[9..13]);
                    if (main_flags & MHD_ENCRYPTVER) != 0 {
                        if skip < 7 + 2 + 4 + 1 {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Invalid header size",
                            ));
                        }
                        self.encryptver = full[13];
                    }
                    if (main_flags & MHD_PASSWORD) != 0 {
                        entry.set_is_metadata_encrypted(true);
                        entry.set_is_data_encrypted(true);
                        self.has_encrypted_entries = EncryptionStatus::Encrypted;
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "RAR encryption support unavailable",
                        ));
                    }
                    let crc_val = crc32(&full[2..skip]);
                    if (crc_val & 0xFFFF) as u16 != crc_expected {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Header CRC error",
                        ));
                    }
                    ctx.consume(skip as u64)?;
                }
                FILE_HEAD => {
                    return self.read_file_header(ctx, entry, head_type);
                }
                NEWSUB_HEAD => {
                    let st = self.read_file_header(ctx, entry, head_type)?;
                    if st != ArchiveStatus::Ok && st != ArchiveStatus::Warn {
                        return Ok(st);
                    }
                }
                COMM_HEAD | AV_HEAD | SUB_HEAD | PROTECT_HEAD | SIGN_HEAD | ENDARC_HEAD => {
                    let crc_expected = le16dec(&h[0..2]).unwrap_or(0);
                    let flags = le16dec(&h[3..5]).unwrap_or(0);
                    let head_size = u64::from(le16dec(&h[5..7]).unwrap_or(0));
                    if head_size < 7 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Invalid header size too small",
                        ));
                    }
                    let add_size = if (flags & HD_ADD_SIZE_PRESENT) != 0 {
                        if head_size < 11 {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Invalid header size too small",
                            ));
                        }
                        let full = ctx.peek(head_size as usize)?;
                        if full.len() < head_size as usize {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Truncated RAR file header",
                            ));
                        }
                        u64::from(le32dec(&full[7..11]).unwrap_or(0))
                    } else {
                        0
                    };

                    // Consume the 2-byte CRC field and compute header CRC over `head_size - 2`.
                    ctx.consume(2)?;
                    let mut rem_head = head_size - 2;
                    let mut crc_val = 0u32;
                    while rem_head > 0 {
                        let to_read = rem_head.min(32 * 1024) as usize;
                        let chunk = ctx.peek(to_read)?;
                        if chunk.len() < to_read {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Bad RAR file",
                            ));
                        }
                        crc_val = crc32_update(crc_val, &chunk[..to_read]);
                        ctx.consume(to_read as u64)?;
                        rem_head -= to_read as u64;
                    }
                    let header_crc_ok = (crc_val & 0xFFFF) as u16 == crc_expected;

                    // Stream over optional ADD_SIZE payload.
                    let mut rem_add = add_size;
                    while rem_add > 0 {
                        let to_read = rem_add.min(32 * 1024) as usize;
                        let chunk = ctx.peek(to_read)?;
                        if chunk.len() < to_read {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Bad RAR file",
                            ));
                        }
                        if !header_crc_ok {
                            crc_val = crc32_update(crc_val, &chunk[..to_read]);
                        }
                        ctx.consume(to_read as u64)?;
                        rem_add -= to_read as u64;
                    }
                    if !header_crc_ok && (crc_val & 0xFFFF) as u16 != crc_expected {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Header CRC error",
                        ));
                    }
                    if head_type == ENDARC_HEAD {
                        return Ok(ArchiveStatus::Eof);
                    }
                }
                _ => {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Bad RAR file",
                    ));
                }
            }
        }
    }

    fn read_file_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        head_type: u8,
    ) -> ArchiveResult<ArchiveStatus> {
        let base = ctx.peek(7)?;
        if base.len() < 7 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Failed to read next header",
            ));
        }
        let crc_read = le16dec(&base[0..2]).unwrap_or(0);
        let file_flags = le16dec(&base[3..5]).unwrap_or(0);
        let header_size = usize::from(le16dec(&base[5..7]).unwrap_or(0));
        if header_size < 7 + 25 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid header size",
            ));
        }
        let crc_prefix = crc32(&base[2..7]);
        ctx.consume(7)?;

        let body_len = header_size - 7;
        let body_slice = ctx.peek(body_len)?;
        if body_slice.len() < body_len {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Failed to read full header content",
            ));
        }
        let body = body_slice[..body_len].to_vec();

        let crc_computed = crc32_update(crc_prefix, &body);
        if (crc_computed & 0xFFFF) as u16 != crc_read {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Header CRC error",
            ));
        }

        let pack_size_lo = le32dec(&body[0..4]).unwrap_or(0);
        let unp_size_lo = le32dec(&body[4..8]).unwrap_or(0);
        let host_os = body[8];
        let file_crc = le32dec(&body[9..13]).unwrap_or(0);
        let file_time = le32dec(&body[13..17]).unwrap_or(0);
        let unp_ver = body[17];
        let method = body[18];
        let name_size = usize::from(le16dec(&body[19..21]).unwrap_or(0));
        let file_attr = le32dec(&body[21..25]).unwrap_or(0);
        let mut p = 25usize;

        let (packed_size_u64, unp_size_u64) = if (file_flags & FHD_LARGE) != 0 {
            if p + 8 > body.len() {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Invalid header size",
                ));
            }
            let hi_pack = le32dec(&body[p..p + 4]).unwrap_or(0);
            let hi_unp = le32dec(&body[p + 4..p + 8]).unwrap_or(0);
            p += 8;
            (
                u64::from(pack_size_lo) | (u64::from(hi_pack) << 32),
                u64::from(unp_size_lo) | (u64::from(hi_unp) << 32),
            )
        } else {
            (u64::from(pack_size_lo), u64::from(unp_size_lo))
        };

        let packed_size = i64::try_from(packed_size_u64).map_err(|_| {
            ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid sizes specified")
        })?;
        let unp_size = i64::try_from(unp_size_u64).map_err(|_| {
            ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid sizes specified")
        })?;

        // NEWSUB records are metadata-only: skip header body + payload.
        if head_type == NEWSUB_HEAD {
            let total_skip = (body_len as u64)
                .checked_add(packed_size_u64)
                .ok_or_else(|| {
                    ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Invalid RAR file: Overlarge extended header",
                    )
                })?;
            ctx.consume(total_skip)?;
            return Ok(ArchiveStatus::Ok);
        }

        if p + name_size > body.len() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid filename size",
            ));
        }

        let raw_name = &body[p..p + name_size];
        p += name_size;

        // Decode filename according to FHD_UNICODE flag.
        let (decoded_name, name_kind) =
            decode_rar_filename(raw_name, (file_flags & FHD_UNICODE) != 0)?;

        // Handle multivolume split file continuation.
        let is_split_continuation = self.filename_must_match
            || ((self.main_flags & MHD_VOLUME) != 0 && (file_flags & FHD_SPLIT_BEFORE) != 0);
        if is_split_continuation {
            if self.filename_save.as_deref() == Some(decoded_name.as_slice()) {
                ctx.consume(body_len as u64)?;
                self.file_flags = file_flags;
                self.packed_size = packed_size;
                self.bytes_remaining = packed_size;
                self.br.in_pos = 0;
                self.br.in_len = 0;
                self.cursor += 1;
                if self.cursor >= self.dbo.len() {
                    if self.dbo.len() > MAX_MULTIVOLUME_CONTINUATIONS {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Too many multivolume RAR continuation headers",
                        ));
                    }
                    self.dbo.push(DataBlockOffset {
                        header_size: header_size as i64,
                        start_offset: -1,
                        end_offset: -1,
                    });
                }
                if self.dbo[self.cursor].start_offset < 0 {
                    let pos = i64::try_from(ctx.position()).map_err(|_| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Unable to store offsets")
                    })?;
                    let end = pos.checked_add(packed_size).ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Unable to store offsets")
                    })?;
                    self.dbo[self.cursor].start_offset = pos;
                    self.dbo[self.cursor].end_offset = end;
                }
                return Ok(ArchiveStatus::Ok);
            } else if self.filename_must_match {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Mismatch of file parts split across multi-volume archive",
                ));
            }
        }

        // Parse optional SALT and EXTTIME fields before consuming body.
        let mut salt = [0u8; 8];
        if (file_flags & FHD_SALT) != 0 {
            if p + 8 > body.len() {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Invalid header size",
                ));
            }
            salt.copy_from_slice(&body[p..p + 8]);
            p += 8;
        }

        let mut mtime = dos_to_unix(file_time);
        let mut mnsec = 0i64;
        let mut ctime = 0i64;
        let mut cnsec = 0i64;
        let mut atime = 0i64;
        let mut ansec = 0i64;
        let mut arctime = 0i64;
        let mut arcnsec = 0i64;

        if (file_flags & FHD_EXTTIME) != 0 {
            read_exttime(
                &body[p..],
                &mut mtime,
                &mut mnsec,
                &mut ctime,
                &mut cnsec,
                &mut atime,
                &mut ansec,
                &mut arctime,
                &mut arcnsec,
            )?;
        }

        // Determine file mode from host_os and file_attr.
        let mode = match host_os {
            OS_MSDOS | OS_OS2 | OS_WIN32 => {
                let is_dir = (file_attr & FILE_ATTRIBUTE_DIRECTORY) != 0
                    || (file_flags & DICTIONARY_MASK) == FILE_IS_DIRECTORY;
                if is_dir {
                    AE_IFDIR | 0o755
                } else {
                    AE_IFREG | 0o644
                }
            }
            OS_UNIX | OS_MAC_OS | OS_BEOS => file_attr,
            _ => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Unknown file attributes from RAR file's host OS",
                ));
            }
        };

        // Consume the header body now that all header fields are validated.
        ctx.consume(body_len as u64)?;
        let data_start = i64::try_from(ctx.position()).map_err(|_| {
            ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Unable to store offsets")
        })?;
        let data_end = data_start.checked_add(packed_size).ok_or_else(|| {
            ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Unable to store offsets")
        })?;

        let is_solid = (file_flags & FHD_SOLID) != 0;
        let preserve_solid_state = (self.main_flags & MHD_SOLID) != 0
            && (method == COMPRESS_METHOD_STORE
                || (file_flags & DICTIONARY_MASK) == FILE_IS_DIRECTORY
                || (mode & AE_IFMT) == AE_IFDIR
                || (mode & AE_IFMT) == AE_IFLNK);

        // Compute header dictionary size.
        let dict_bits = ((file_flags & DICTIONARY_MASK) >> 5) as usize;
        let header_dict_size =
            if unp_ver == UNP_VER_15 || (file_flags & DICTIONARY_MASK) == FILE_IS_DIRECTORY {
                DICTIONARY_MIN_SIZE
            } else {
                (DICTIONARY_MIN_SIZE << dict_bits).min(DICTIONARY_MAX_SIZE)
            };

        // Update entry metadata state.
        self.file_flags = file_flags;
        self.compression_method = method;
        self.unp_ver = unp_ver;
        self.file_crc = file_crc;
        self.packed_size = packed_size;
        self.unp_size = unp_size;
        self.mtime = mtime;
        self.mnsec = mnsec;
        self.ctime = ctime;
        self.cnsec = cnsec;
        self.atime = atime;
        self.ansec = ansec;
        self.arctime = arctime;
        self.arcnsec = arcnsec;
        self.mode = mode;
        self.salt = salt;
        self.header_dict_size = header_dict_size;
        self.filename_save = Some(decoded_name.clone());

        self.dbo.clear();
        self.dbo.push(DataBlockOffset {
            header_size: header_size as i64,
            start_offset: data_start,
            end_offset: data_end,
        });
        self.cursor = 0;

        self.bytes_remaining = packed_size;
        self.bytes_uncopied = 0;
        self.entry_offset = 0;
        self.offset_outgoing = 0;
        self.offset_seek = 0;
        self.crc_calculated = 0;
        self.crc_check_enabled = true;
        self.entry_eof = false;
        self.valid = true;
        self.newfile_seen = false;
        self.has_active_entry = true;
        self.unp_offset = 0;
        self.br.reset();

        if preserve_solid_state {
            // In RAR4 solid archives, directory, symlink, and stored/empty entries do not
            // set FHD_SOLID. Preserve the active solid decompressor state across them so
            // subsequent FHD_SOLID entries continue intact.
        } else if !is_solid {
            self.lzss.position = 0;
            self.lzss_read_pos = 0;
            self.entry_lzss_start = 0;
            self.dictionary_size = 0;
            self.is_ppmd_block = false;
            self.start_new_table = true;
            self.lengthtable.fill(0);
            self.free_v29_codes();
            self.old_offset = [0; 4];
            self.last_offset = 0;
            self.last_length = 0;
            self.last_low_offset = 0;
            self.num_low_offset_repeats = 0;
            self.ppmd7_context.free();
            self.ppmd_valid = false;
            self.ppmd_eod = false;
            self.filters.clear_all();
            self.unpack15.init(false);
            self.unpack20.init(false);
        } else {
            // Solid continuation: preserve LZSS window, Huffman/PPMd/VM program state!
            self.lzss_read_pos = self.lzss.position;
            self.entry_lzss_start = self.lzss.position;
            self.ppmd_eod = false;
            self.filters.reset_for_solid_entry();
            if unp_ver == UNP_VER_15 {
                self.unpack15.init(true);
            } else if unp_ver == UNP_VER_20 || unp_ver == UNP_VER_26 {
                self.unpack20.init(true);
            } else if self.is_ppmd_block {
                // Each FILE_HEAD has its own byte stream so PPMd range decoder re-inits.
                self.start_new_table = true;
            }
        }

        if (file_flags & FHD_PASSWORD) != 0 {
            entry.set_is_data_encrypted(true);
            self.has_encrypted_entries = EncryptionStatus::Encrypted;
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "RAR encryption support unavailable",
            );
        }

        entry.set_mtime(self.mtime, self.mnsec);
        entry.set_ctime(self.ctime, self.cnsec);
        entry.set_atime(self.atime, self.ansec);
        entry.set_size(self.unp_size);
        entry.set_mode(self.mode);

        // Apply pathname with appropriate StringConv.
        let mut status = ArchiveStatus::Ok;
        match name_kind {
            NameKind::Utf16Be => {
                if self.sconv_utf16be.is_none() {
                    self.sconv_utf16be = Some(
                        StringConv::from_charset("UTF-16BE", true)
                            .map_err(|e| e.with_status(ArchiveStatus::Fatal))?,
                    );
                }
                let ok = entry.copy_pathname_l(&decoded_name, self.sconv_utf16be.as_ref())?;
                if !ok {
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Pathname cannot be converted from UTF-16BE to current locale",
                    );
                    status = ArchiveStatus::Warn;
                }
            }
            NameKind::Utf8 => {
                if self.sconv_utf8.is_none() {
                    self.sconv_utf8 = Some(
                        StringConv::from_charset("UTF-8", true)
                            .map_err(|e| e.with_status(ArchiveStatus::Fatal))?,
                    );
                }
                let ok = entry.copy_pathname_l(&decoded_name, self.sconv_utf8.as_ref())?;
                if !ok {
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Pathname cannot be converted from UTF-8 to current locale",
                    );
                    status = ArchiveStatus::Warn;
                }
            }
            NameKind::Raw => {
                let ok = entry.copy_pathname_l(&decoded_name, self.opt_sconv.as_ref())?;
                if !ok {
                    let cname = self
                        .opt_sconv
                        .as_ref()
                        .map_or("current locale", StringConv::charset_name);
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!("Pathname cannot be converted from {cname} to current locale"),
                    );
                    status = ArchiveStatus::Warn;
                }
            }
        }

        // Handle Unix symbolic links (stored in entry payload).
        if (self.mode & AE_IFMT) == AE_IFLNK {
            self.bytes_remaining = 0;
            entry.set_size(0);
            let link_st = self.read_symlink_stored(ctx, entry)?;
            if link_st == ArchiveStatus::Warn && status == ArchiveStatus::Ok {
                status = ArchiveStatus::Warn;
            }
        }

        if self.bytes_remaining == 0 && (self.file_flags & FHD_SPLIT_AFTER) == 0 {
            self.entry_eof = true;
        }

        Ok(status)
    }

    fn read_symlink_stored(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        let len = usize::try_from(self.packed_size)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Unable to read link"))?;
        if len > RAR_MAX_SYMLINK_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Unable to read link",
            ));
        }
        let mut target = vec![0u8; len];
        if len > 0 {
            let mut filled = 0usize;
            while filled < len {
                let chunk = ctx.peek(1)?;
                if chunk.is_empty() {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Failed to read link",
                    ));
                }
                let take = chunk.len().min(len - filled);
                target[filled..filled + take].copy_from_slice(&chunk[..take]);
                ctx.consume(take as u64)?;
                filled += take;
            }
        }
        let ok = entry.copy_symlink_l(Some(&target), self.opt_sconv.as_ref())?;
        if !ok {
            let cname = self
                .opt_sconv
                .as_ref()
                .map_or("current locale", StringConv::charset_name);
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("link cannot be converted from {cname} to current locale"),
            );
            return Ok(ArchiveStatus::Warn);
        }
        Ok(ArchiveStatus::Ok)
    }

    // -----------------------------------------------------------------------
    // Store data reader
    // -----------------------------------------------------------------------

    fn read_data_stored(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        loop {
            if self.bytes_remaining == 0 {
                if self.advance_multivolume(ctx)? {
                    continue;
                }
                buf.clear();
                if self.crc_check_enabled && self.file_crc != self.crc_calculated {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "File CRC error",
                    ));
                }
                self.entry_eof = true;
                return Ok(ReadDataStatus::Eof {
                    offset: self.entry_offset,
                });
            }

            let max_chunk = if ctx.is_posix_read() && ctx.read_data_requested() > 0 {
                ctx.read_data_requested().min(UNP_BUFFER_SIZE)
            } else {
                UNP_BUFFER_SIZE
            };
            let peeked = ctx.peek(1)?;
            if peeked.is_empty() {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated RAR file data",
                ));
            }
            let take = peeked
                .len()
                .min(self.bytes_remaining as usize)
                .min(max_chunk);
            buf.clear();
            buf.extend_from_slice(&peeked[..take]);
            ctx.consume(take as u64)?;

            let offset = self.entry_offset;
            self.entry_offset += take as i64;
            self.offset_seek += take as i64;
            self.bytes_remaining -= take as i64;
            self.crc_calculated = crc32_update(self.crc_calculated, &buf[..take]);

            if self.bytes_remaining == 0
                && ((self.main_flags & MHD_VOLUME) == 0 || (self.file_flags & FHD_SPLIT_AFTER) == 0)
            {
                if self.crc_check_enabled && self.file_crc != self.crc_calculated {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "File CRC error",
                    ));
                }
                self.entry_eof = true;
            }

            return Ok(ReadDataStatus::Data { offset, len: take });
        }
    }

    // -----------------------------------------------------------------------
    // Compressed data reader (dispatches v15 / v20 / v29 + PPMd7 + RAR VM)
    // -----------------------------------------------------------------------

    fn ensure_lzss_window(&mut self) -> ArchiveResult<()> {
        let is_solid = (self.main_flags & MHD_SOLID) != 0 || (self.file_flags & FHD_SOLID) != 0;
        let desired = if is_solid {
            self.header_dict_size
                .clamp(DICTIONARY_MIN_SIZE, DICTIONARY_MAX_SIZE)
                .next_power_of_two()
        } else {
            let need = if self.unp_size >= DICTIONARY_MAX_SIZE as i64 {
                DICTIONARY_MAX_SIZE
            } else {
                let u = (self.unp_size.max(0) as usize).next_power_of_two();
                u.max(DICTIONARY_MIN_SIZE).min(self.header_dict_size)
            };
            need.clamp(DICTIONARY_MIN_SIZE, DICTIONARY_MAX_SIZE)
        };

        if self.dictionary_size == 0 || !self.lzss.is_allocated() || self.lzss.size() < desired {
            let preserve = (self.file_flags & FHD_SOLID) != 0;
            self.lzss.ensure_size(desired, preserve)?;
        }
        self.dictionary_size = self.lzss.size();
        Ok(())
    }

    fn flush_unp_to_caller(&mut self, buf: &mut Vec<u8>) -> ArchiveResult<ReadDataStatus> {
        let len = self.unp_offset;
        buf.clear();
        buf.extend_from_slice(&self.unp_buffer[..len]);
        let offset = self.offset_outgoing;
        self.offset_outgoing += len as i64;
        self.unp_offset = 0;
        self.crc_calculated = crc32_update(self.crc_calculated, &buf[..len]);
        if self.offset_outgoing >= self.unp_size
            && self.filters.bytes_ready == 0
            && self.crc_check_enabled
            && self.file_crc != self.crc_calculated
        {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "File CRC error",
            ));
        }
        Ok(ReadDataStatus::Data { offset, len })
    }

    fn copy_lzss_into_unp(&mut self, count: usize) -> ArchiveResult<bool> {
        if self.unp_buffer.len() < UNP_BUFFER_SIZE {
            self.unp_buffer.resize(UNP_BUFFER_SIZE, 0);
        }
        if count > UNP_BUFFER_SIZE - self.unp_offset {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Bad RAR file data",
            ));
        }
        self.lzss.copy_out(
            self.lzss_read_pos,
            &mut self.unp_buffer[self.unp_offset..self.unp_offset + count],
        )?;
        self.unp_offset += count;
        self.lzss_read_pos += count as i64;
        self.entry_offset += count as i64;
        self.bytes_uncopied -= count as i64;
        Ok(self.unp_offset >= UNP_BUFFER_SIZE)
    }

    fn read_data_compressed(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        match self.unp_ver {
            UNP_VER_15 => self.read_data_v15(ctx, buf),
            UNP_VER_20 | UNP_VER_26 => self.read_data_v20(ctx, buf),
            _ => self.read_data_v29(ctx, buf),
        }
    }

    fn read_data_v15(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        self.ensure_lzss_window()?;

        loop {
            if !self.valid {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Bad RAR file data",
                ));
            }
            if self.entry_offset >= self.unp_size {
                if self.unp_offset > 0 {
                    return self.flush_unp_to_caller(buf);
                }
                self.drain_remaining_packed_bytes(ctx)?;
                if self.crc_check_enabled && self.file_crc != self.crc_calculated {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "File CRC error",
                    ));
                }
                self.entry_eof = true;
                buf.clear();
                return Ok(ReadDataStatus::Eof {
                    offset: self.entry_offset,
                });
            }

            if self.bytes_uncopied > 0 {
                let avail_space = UNP_BUFFER_SIZE - self.unp_offset;
                let bs = (self.bytes_uncopied as usize).min(avail_space);
                if self.copy_lzss_into_unp(bs)? {
                    return self.flush_unp_to_caller(buf);
                }
                continue;
            }

            let start = self.lzss_read_pos;
            let remaining = self.unp_size - self.entry_offset;
            let max_step = (self.dictionary_size as i64).saturating_sub(260).max(1);
            let end = start + remaining.min(max_step);

            self.expand_v15(ctx, end)?;
            self.bytes_uncopied = (end - start).min(remaining);
            if self.bytes_uncopied == 0 {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Internal error extracting RAR file",
                ));
            }
        }
    }

    fn read_data_v20(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        self.ensure_lzss_window()?;

        if !self.unpack20.tables_ready {
            self.read_tables_v20(ctx)?;
        }

        loop {
            if !self.valid {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Bad RAR file data",
                ));
            }
            if self.entry_offset >= self.unp_size {
                if self.unp_offset > 0 {
                    return self.flush_unp_to_caller(buf);
                }
                self.drain_remaining_packed_bytes(ctx)?;
                if self.crc_check_enabled && self.file_crc != self.crc_calculated {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "File CRC error",
                    ));
                }
                self.entry_eof = true;
                buf.clear();
                return Ok(ReadDataStatus::Eof {
                    offset: self.entry_offset,
                });
            }

            if self.bytes_uncopied > 0 {
                let avail_space = UNP_BUFFER_SIZE - self.unp_offset;
                let bs = (self.bytes_uncopied as usize).min(avail_space);
                if self.copy_lzss_into_unp(bs)? {
                    return self.flush_unp_to_caller(buf);
                }
                continue;
            }

            let start = self.lzss_read_pos;
            let remaining = self.unp_size - self.entry_offset;
            let max_step = (self.dictionary_size as i64).saturating_sub(260).max(1);
            let end = start + remaining.min(max_step);

            self.expand_v20(ctx, end)?;
            self.bytes_uncopied = (end - start).min(remaining);
            if self.bytes_uncopied == 0 {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Internal error extracting RAR file",
                ));
            }
        }
    }

    fn read_data_v29(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        let mut table_switches = 0usize;

        loop {
            if !self.valid {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Bad RAR file data",
                ));
            }

            // Deliver any filtered output ready in VM memory (flushing unp_buffer first).
            if self.filters.bytes_ready > 0 {
                if self.unp_offset > 0 {
                    return self.flush_unp_to_caller(buf);
                }
                let take = self.filters.bytes_ready.min(UNP_BUFFER_SIZE);
                let vm_off = self.filters.bytes_offset;
                let vm = self.filters.vm.as_ref().ok_or_else(|| {
                    ArchiveError::failed(ARCHIVE_ERRNO_FILE_FORMAT, "Missing RAR VM state")
                })?;
                if vm_off + take > vm.memory.len() {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "RAR VM output out of bounds",
                    ));
                }
                buf.clear();
                buf.extend_from_slice(&vm.memory[vm_off..vm_off + take]);
                self.filters.bytes_offset += take;
                self.filters.bytes_ready -= take;

                let offset = self.offset_outgoing;
                self.offset_outgoing += take as i64;
                self.entry_offset += take as i64;
                self.lzss_read_pos = self.filters.last_end;
                self.crc_calculated = crc32_update(self.crc_calculated, &buf[..take]);
                if self.offset_outgoing >= self.unp_size
                    && self.filters.bytes_ready == 0
                    && self.crc_check_enabled
                    && self.file_crc != self.crc_calculated
                {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "File CRC error",
                    ));
                }
                return Ok(ReadDataStatus::Data { offset, len: take });
            }

            // Drain previously decoded LZSS/PPMd bytes into unp_buffer before checking
            // `ppmd_eod` or decoding further symbols, regardless of `is_ppmd_block`.
            if self.dictionary_size > 0 && self.bytes_uncopied > 0 {
                let remaining = self.unp_size - self.entry_offset;
                if remaining > 0 {
                    if self.bytes_uncopied > remaining {
                        self.bytes_uncopied = remaining;
                    }
                    let avail_space = UNP_BUFFER_SIZE - self.unp_offset;
                    let bs = (self.bytes_uncopied as usize).min(avail_space);
                    if self.copy_lzss_into_unp(bs)? {
                        return self.flush_unp_to_caller(buf);
                    }
                    continue;
                } else {
                    self.bytes_uncopied = 0;
                }
            }

            // Check end-of-file condition.
            if self.ppmd_eod
                || (self.dictionary_size > 0 && self.entry_offset >= self.unp_size)
                || (self.newfile_seen && self.bytes_uncopied == 0 && self.filters.stack.is_empty())
            {
                if self.unp_offset > 0 {
                    return self.flush_unp_to_caller(buf);
                }
                self.probe_solid_trailing_end_of_block(ctx);
                self.drain_remaining_packed_bytes(ctx)?;
                if self.crc_check_enabled && self.file_crc != self.crc_calculated {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "File CRC error",
                    ));
                }
                self.entry_eof = true;
                buf.clear();
                return Ok(ReadDataStatus::Eof {
                    offset: self.entry_offset,
                });
            }

            // Execute queued RAR3 VM filters once decoding reaches or passes `filter_start`.
            if !self.filters.stack.is_empty()
                && (self.filters.last_end == self.filters.filter_start
                    || self.lzss.position >= self.filters.filter_start)
            {
                // Drain any raw bytes prior to `filter_start` first.
                let pre_filter = (self.filters.filter_start - self.lzss_read_pos).max(0);
                if pre_filter > 0 {
                    let remaining = (self.unp_size - self.entry_offset).max(0);
                    let to_drain = pre_filter.min(remaining);
                    if to_drain > 0 {
                        let avail_space = UNP_BUFFER_SIZE - self.unp_offset;
                        let bs = (to_drain as usize).min(avail_space);
                        self.bytes_uncopied = to_drain;
                        if self.copy_lzss_into_unp(bs)? {
                            return self.flush_unp_to_caller(buf);
                        }
                        continue;
                    }
                }
                self.filters.last_end = self.filters.filter_start;
                self.run_filters(ctx)?;
                continue;
            }

            // Parse new block table if requested.
            if self.start_new_table {
                table_switches += 1;
                if table_switches > MAX_COMPRESS_DEPTH {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Excessive RAR block table switches",
                    ));
                }
                self.parse_codes_v29(ctx)?;
            }

            if self.is_ppmd_block {
                let sym = self.ppmd_decode_symbol(ctx)?;
                if sym != self.ppmd_escape {
                    self.lzss.emit_literal(sym);
                } else {
                    let code = self.ppmd_decode_symbol(ctx)?;
                    match code {
                        0 => {
                            self.start_new_table = true;
                            continue;
                        }
                        2 => {
                            self.ppmd_eod = true;
                            self.start_new_table = true;
                            continue;
                        }
                        3 => {
                            let mut dummy_end = i64::MAX;
                            self.read_filter_ppmd(ctx, &mut dummy_end)?;
                            continue;
                        }
                        4 => {
                            let b2 = u32::from(self.ppmd_decode_symbol(ctx)?);
                            let b1 = u32::from(self.ppmd_decode_symbol(ctx)?);
                            let b0 = u32::from(self.ppmd_decode_symbol(ctx)?);
                            let lzss_off = ((b2 << 16) | (b1 << 8) | b0) as usize;
                            let length = usize::from(self.ppmd_decode_symbol(ctx)?) + 32;
                            self.lzss.emit_match(lzss_off + 2, length);
                        }
                        5 => {
                            let length = usize::from(self.ppmd_decode_symbol(ctx)?) + 4;
                            self.lzss.emit_match(1, length);
                        }
                        _ => {
                            self.lzss.emit_literal(sym);
                        }
                    }
                }

                // Only copy raw bytes up to `filter_start` and remaining entry size; bytes
                // at or past `filter_start` belong to the queued filter block.
                let raw_end = self.lzss.position.min(self.filters.filter_start);
                let remaining = (self.unp_size - self.entry_offset).max(0);
                self.bytes_uncopied = (raw_end - self.lzss_read_pos).max(0).min(remaining);
                if self.bytes_uncopied > 0 {
                    let avail_space = UNP_BUFFER_SIZE - self.unp_offset;
                    let bs = (self.bytes_uncopied as usize).min(avail_space);
                    if self.copy_lzss_into_unp(bs)? {
                        return self.flush_unp_to_caller(buf);
                    }
                }
            } else {
                let start = self.lzss_read_pos;
                let remaining = self.unp_size - self.entry_offset;
                let max_step = if self.dictionary_size > 260 {
                    (self.dictionary_size - 260) as i64
                } else {
                    self.dictionary_size as i64
                };
                let mut end = start + remaining.min(max_step);
                if self.filters.filter_start < end {
                    end = self.filters.filter_start;
                }

                self.expand_v29(ctx, &mut end)?;
                self.bytes_uncopied = (end - start).min(remaining).max(0);
                self.filters.last_end = end;

                if self.filters.last_end != self.filters.filter_start
                    && self.bytes_uncopied == 0
                    && !self.is_ppmd_block
                    && !self.newfile_seen
                {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Internal error extracting RAR file",
                    ));
                }

                if self.bytes_uncopied > 0 {
                    let avail_space = UNP_BUFFER_SIZE - self.unp_offset;
                    let bs = (self.bytes_uncopied as usize).min(avail_space);
                    if self.copy_lzss_into_unp(bs)? {
                        return self.flush_unp_to_caller(buf);
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // PPMd7 helper methods
    // -----------------------------------------------------------------------

    fn ppmd_decode_symbol(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<u8> {
        // Temporarily move `ppmd7_context` and `range_dec` out to avoid double-borrow with `self`.
        let mut model = std::mem::replace(&mut self.ppmd7_context, Ppmd7::construct());
        let mut rc = std::mem::take(&mut self.range_dec);
        let result = {
            let mut reader = RarPpmdByteIn {
                rar: self,
                ctx,
                truncated: false,
            };
            let res = model.decode_symbol(&mut rc, &mut reader);
            let truncated = reader.truncated;
            (res, truncated)
        };
        self.ppmd7_context = model;
        self.range_dec = rc;

        let (sym_res, truncated) = result;
        if truncated {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated RAR file data",
            ));
        }
        match sym_res {
            Ok(Some(b)) => Ok(b),
            Ok(None) | Err(_) => Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid symbol",
            )),
        }
    }

    fn ppmd_init_range_dec(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let mut rc = std::mem::take(&mut self.range_dec);
        let (res, truncated) = {
            let mut reader = RarPpmdByteIn {
                rar: self,
                ctx,
                truncated: false,
            };
            let r = rc.init(&mut reader);
            (r, reader.truncated)
        };
        self.range_dec = rc;
        if truncated {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated RAR file data",
            ));
        }
        res.map_err(|_| {
            ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Unable to initialize PPMd range decoder",
            )
        })
    }

    // -----------------------------------------------------------------------
    // RAR 2.9 table parser & LZSS expander
    // -----------------------------------------------------------------------

    fn free_v29_codes(&mut self) {
        self.maincode.clear();
        self.offsetcode.clear();
        self.lowoffsetcode.clear();
        self.lengthcode.clear();
    }

    fn parse_codes_v29(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        self.free_v29_codes();
        self.br.consume_unaligned_bits();

        let is_ppmd = self
            .br_read_bits(ctx, 1)?
            .ok_or_else(|| self.truncated_err())?;
        self.is_ppmd_block = is_ppmd != 0;

        if self.is_ppmd_block {
            let ppmd_flags = self
                .br_read_bits(ctx, 7)?
                .ok_or_else(|| self.truncated_err())? as u8;

            let ppmd_mem_size = if (ppmd_flags & 0x20) != 0 {
                let mb_byte = self
                    .br_read_bits(ctx, 8)?
                    .ok_or_else(|| self.truncated_err())?;
                (mb_byte + 1) << 20
            } else {
                0
            };

            if (ppmd_flags & 0x40) != 0 {
                let esc = self
                    .br_read_bits(ctx, 8)?
                    .ok_or_else(|| self.truncated_err())?;
                self.ppmd_escape = esc as u8;
                self.ppmd7_context.set_init_esc(esc);
            } else if (ppmd_flags & 0x20) != 0 {
                self.ppmd_escape = 2;
            }

            if (ppmd_flags & 0x20) != 0 {
                let mut max_order = u32::from(ppmd_flags & 0x1F) + 1;
                if max_order > 16 {
                    max_order = 16 + (max_order - 16) * 3;
                }
                if !(PPMD7_MIN_ORDER..=PPMD7_MAX_ORDER).contains(&max_order) {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Invalid PPMd model order",
                    ));
                }
                if ppmd_mem_size == 0 || ppmd_mem_size > PPMD_MAX_MEM_SIZE {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Invalid PPMd memory size",
                    ));
                }

                self.ppmd7_context.free();
                self.ppmd7_context
                    .alloc_with_limit(ppmd_mem_size, PPMD_MAX_MEM_SIZE)
                    .map_err(|_| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Out of memory allocating PPMd7")
                    })?;
                if (ppmd_flags & 0x40) != 0 {
                    self.ppmd7_context.set_init_esc(u32::from(self.ppmd_escape));
                }
                self.ppmd_init_range_dec(ctx)?;
                self.ppmd7_context.init(max_order).map_err(|_| {
                    ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Unable to initialize PPMd7 model",
                    )
                })?;
                self.ppmd_valid = true;
            } else {
                if !self.ppmd_valid {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Invalid PPMd sequence",
                    ));
                }
                self.ppmd_init_range_dec(ctx)?;
            }
        } else {
            self.last_low_offset = 0;
            self.num_low_offset_repeats = 0;

            let keep_table = self
                .br_read_bits(ctx, 1)?
                .ok_or_else(|| self.truncated_err())?;
            if keep_table == 0 {
                self.lengthtable.fill(0);
            }

            let mut bitlengths = [0u8; MAX_PRECODE_SYMBOLS];
            let mut i = 0usize;
            while i < MAX_PRECODE_SYMBOLS {
                let len = self
                    .br_read_bits(ctx, 4)?
                    .ok_or_else(|| self.truncated_err())? as u8;
                bitlengths[i] = len;
                i += 1;
                if len == 0x0F {
                    let zero_count =
                        self.br_read_bits(ctx, 4)?
                            .ok_or_else(|| self.truncated_err())? as usize;
                    if zero_count != 0 {
                        i -= 1;
                        let count = (zero_count + 2).min(MAX_PRECODE_SYMBOLS - i);
                        for slot in &mut bitlengths[i..i + count] {
                            *slot = 0;
                        }
                        i += count;
                    }
                }
            }

            let precode = HuffmanCode::build(&bitlengths, MAX_SYMBOL_LENGTH)?;
            let mut idx = 0usize;
            while idx < HUFFMAN_TABLE_SIZE {
                let val = self.read_next_symbol_from(ctx, &precode)?;
                if val < 16 {
                    self.lengthtable[idx] = (self.lengthtable[idx] + val as u8) & 0x0F;
                    idx += 1;
                } else if val < 18 {
                    if idx == 0 {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Internal error extracting RAR file",
                        ));
                    }
                    let n = if val == 16 {
                        self.br_read_bits(ctx, 3)?
                            .ok_or_else(|| self.truncated_err())? as usize
                            + 3
                    } else {
                        self.br_read_bits(ctx, 7)?
                            .ok_or_else(|| self.truncated_err())? as usize
                            + 11
                    };
                    let prev = self.lengthtable[idx - 1];
                    let count = n.min(HUFFMAN_TABLE_SIZE - idx);
                    for slot in &mut self.lengthtable[idx..idx + count] {
                        *slot = prev;
                    }
                    idx += count;
                } else {
                    let n = if val == 18 {
                        self.br_read_bits(ctx, 3)?
                            .ok_or_else(|| self.truncated_err())? as usize
                            + 3
                    } else {
                        self.br_read_bits(ctx, 7)?
                            .ok_or_else(|| self.truncated_err())? as usize
                            + 11
                    };
                    let count = n.min(HUFFMAN_TABLE_SIZE - idx);
                    for slot in &mut self.lengthtable[idx..idx + count] {
                        *slot = 0;
                    }
                    idx += count;
                }
            }

            self.maincode =
                HuffmanCode::build(&self.lengthtable[0..MAINCODE_SIZE], MAX_SYMBOL_LENGTH)?;
            self.offsetcode = HuffmanCode::build(
                &self.lengthtable[MAINCODE_SIZE..MAINCODE_SIZE + OFFSETCODE_SIZE],
                MAX_SYMBOL_LENGTH,
            )?;
            self.lowoffsetcode = HuffmanCode::build(
                &self.lengthtable[MAINCODE_SIZE + OFFSETCODE_SIZE
                    ..MAINCODE_SIZE + OFFSETCODE_SIZE + LOWOFFSETCODE_SIZE],
                MAX_SYMBOL_LENGTH,
            )?;
            self.lengthcode = HuffmanCode::build(
                &self.lengthtable
                    [MAINCODE_SIZE + OFFSETCODE_SIZE + LOWOFFSETCODE_SIZE..HUFFMAN_TABLE_SIZE],
                MAX_SYMBOL_LENGTH,
            )?;
        }

        self.ensure_lzss_window()?;
        self.start_new_table = false;
        Ok(())
    }

    fn expand_v29(&mut self, ctx: &mut ReadContext<'_>, end: &mut i64) -> ArchiveResult<()> {
        if self.filters.filter_start < *end {
            *end = self.filters.filter_start;
        }
        let mut table_switches = 0usize;

        loop {
            if self.lzss.position >= *end {
                return Ok(());
            }
            if self.is_ppmd_block {
                *end = self.lzss.position;
                return Ok(());
            }

            // Borrow `maincode` by swapping temporarily or indexing via helper.
            let symbol = self.read_v29_main_symbol(ctx)?;

            if symbol < 256 {
                self.lzss.emit_literal(symbol as u8);
                continue;
            }
            if symbol == 256 {
                let bit0 = self
                    .br_read_bits(ctx, 1)?
                    .ok_or_else(|| self.truncated_err())?;
                let newfile = bit0 == 0;
                if newfile {
                    let bit1 = self
                        .br_read_bits(ctx, 1)?
                        .ok_or_else(|| self.truncated_err())?;
                    self.start_new_table = bit1 != 0;
                    self.newfile_seen = true;
                    *end = self.lzss.position;
                    return Ok(());
                } else {
                    table_switches += 1;
                    if table_switches > MAX_COMPRESS_DEPTH {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Excessive RAR block table switches",
                        ));
                    }
                    self.parse_codes_v29(ctx)?;
                    continue;
                }
            }
            if symbol == 257 {
                self.read_filter_lzss(ctx, end)?;
                continue;
            }

            let (offs, len) = if symbol == 258 {
                if self.last_length == 0 {
                    continue;
                }
                (self.last_offset, self.last_length)
            } else if symbol <= 262 {
                let offs_idx = symbol - 259;
                let offs = self.old_offset[offs_idx];
                let len_sym = self.read_v29_length_symbol(ctx)?;
                if len_sym >= LENGTH_BASES.len() {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Bad RAR file data",
                    ));
                }
                let mut len = LENGTH_BASES[len_sym] + 2;
                let bits = LENGTH_BITS[len_sym];
                if bits > 0 {
                    len += self
                        .br_read_bits(ctx, bits)?
                        .ok_or_else(|| self.truncated_err())?;
                }
                for i in (1..=offs_idx).rev() {
                    self.old_offset[i] = self.old_offset[i - 1];
                }
                self.old_offset[0] = offs;
                (offs, len)
            } else if symbol <= 270 {
                let idx = symbol - 263;
                let mut offs = SHORT_BASES[idx] + 1;
                let bits = SHORT_BITS[idx];
                if bits > 0 {
                    offs += self
                        .br_read_bits(ctx, bits)?
                        .ok_or_else(|| self.truncated_err())?;
                }
                for i in (1..=3).rev() {
                    self.old_offset[i] = self.old_offset[i - 1];
                }
                self.old_offset[0] = offs;
                (offs, 2)
            } else {
                let len_idx = symbol - 271;
                if len_idx >= LENGTH_BASES.len() {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Bad RAR file data",
                    ));
                }
                let mut len = LENGTH_BASES[len_idx] + 3;
                let lbits = LENGTH_BITS[len_idx];
                if lbits > 0 {
                    len += self
                        .br_read_bits(ctx, lbits)?
                        .ok_or_else(|| self.truncated_err())?;
                }

                let offs_sym = self.read_v29_offset_symbol(ctx)?;
                if offs_sym >= OFFSET_BASES_29.len() {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Bad RAR file data",
                    ));
                }
                let mut offs = OFFSET_BASES_29[offs_sym] + 1;
                let obits = OFFSET_BITS_29[offs_sym];
                if obits > 0 {
                    if offs_sym > 9 {
                        if obits > 4 {
                            let hi = self
                                .br_read_bits(ctx, obits - 4)?
                                .ok_or_else(|| self.truncated_err())?;
                            offs += hi << 4;
                        }
                        if self.num_low_offset_repeats > 0 {
                            self.num_low_offset_repeats -= 1;
                            offs += self.last_low_offset;
                        } else {
                            let low_sym = self.read_v29_lowoffset_symbol(ctx)?;
                            if low_sym == 16 {
                                self.num_low_offset_repeats = 15;
                                offs += self.last_low_offset;
                            } else {
                                offs += low_sym as u32;
                                self.last_low_offset = low_sym as u32;
                            }
                        }
                    } else {
                        offs += self
                            .br_read_bits(ctx, obits)?
                            .ok_or_else(|| self.truncated_err())?;
                    }
                }

                if offs >= 0x40000 {
                    len += 1;
                }
                if offs >= 0x2000 {
                    len += 1;
                }
                for i in (1..=3).rev() {
                    self.old_offset[i] = self.old_offset[i - 1];
                }
                self.old_offset[0] = offs;
                (offs, len)
            };

            self.last_offset = offs;
            self.last_length = len;
            self.lzss.emit_match(offs as usize, len as usize);
        }
    }

    fn read_v29_main_symbol(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<usize> {
        let code = std::mem::take(&mut self.maincode);
        let res = self.read_next_symbol_from(ctx, &code);
        self.maincode = code;
        res
    }

    fn read_v29_offset_symbol(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<usize> {
        let code = std::mem::take(&mut self.offsetcode);
        let res = self.read_next_symbol_from(ctx, &code);
        self.offsetcode = code;
        res
    }

    fn read_v29_lowoffset_symbol(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<usize> {
        let code = std::mem::take(&mut self.lowoffsetcode);
        let res = self.read_next_symbol_from(ctx, &code);
        self.lowoffsetcode = code;
        res
    }

    fn read_v29_length_symbol(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<usize> {
        let code = std::mem::take(&mut self.lengthcode);
        let res = self.read_next_symbol_from(ctx, &code);
        self.lengthcode = code;
        res
    }

    // -----------------------------------------------------------------------
    // RAR 1.5 (`Unpack15`) expander
    // -----------------------------------------------------------------------

    fn expand_v15(&mut self, ctx: &mut ReadContext<'_>, end: i64) -> ArchiveResult<()> {
        while self.lzss.position < end {
            if self.unpack15.st_mode {
                self.v15_huff_decode(ctx)?;
                continue;
            }
            self.unpack15.flags_cnt -= 1;
            if self.unpack15.flags_cnt < 0 {
                self.v15_get_flags_buf(ctx)?;
                self.unpack15.flags_cnt = 7;
            }
            if (self.unpack15.flag_buf & 0x80) != 0 {
                self.unpack15.flag_buf = (self.unpack15.flag_buf << 1) & 0xFF;
                if self.unpack15.nlzb > self.unpack15.nhfb {
                    self.v15_long_lz(ctx)?;
                } else {
                    self.v15_huff_decode(ctx)?;
                }
            } else {
                self.unpack15.flag_buf = (self.unpack15.flag_buf << 1) & 0xFF;
                self.unpack15.flags_cnt -= 1;
                if self.unpack15.flags_cnt < 0 {
                    self.v15_get_flags_buf(ctx)?;
                    self.unpack15.flags_cnt = 7;
                }
                if (self.unpack15.flag_buf & 0x80) != 0 {
                    self.unpack15.flag_buf = (self.unpack15.flag_buf << 1) & 0xFF;
                    if self.unpack15.nlzb > self.unpack15.nhfb {
                        self.v15_huff_decode(ctx)?;
                    } else {
                        self.v15_long_lz(ctx)?;
                    }
                } else {
                    self.unpack15.flag_buf = (self.unpack15.flag_buf << 1) & 0xFF;
                    self.v15_short_lz(ctx)?;
                }
            }
        }
        Ok(())
    }

    fn v15_get_flags_buf(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let bits16 = self
            .br_peek_bits_16_padded(ctx)?
            .ok_or_else(|| self.truncated_err())?;
        let (flags_place, used) = Unpack15State::decode_num(bits16, START_HF2, &DEC_HF2, &POS_HF2);
        self.br_consume_checked(ctx, used)?;
        let place = (flags_place as usize) & 0xFF;
        self.unpack15.flag_buf = u32::from(self.unpack15.ch_set_c[place] >> 8);
        Unpack15State::bump_place(
            &mut self.unpack15.ch_set_c,
            &mut self.unpack15.n_to_pl_c,
            place,
        );
        Ok(())
    }

    fn v15_huff_decode(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let bit_field = self
            .br_peek_bits_16_padded(ctx)?
            .ok_or_else(|| self.truncated_err())?;

        let (mut cur_byte, used) = if self.unpack15.avr_plc > 0x75FF {
            Unpack15State::decode_num(bit_field, START_HF4, &DEC_HF4, &POS_HF4)
        } else if self.unpack15.avr_plc > 0x5DFF {
            Unpack15State::decode_num(bit_field, START_HF3, &DEC_HF3, &POS_HF3)
        } else if self.unpack15.avr_plc > 0x35FF {
            Unpack15State::decode_num(bit_field, START_HF2, &DEC_HF2, &POS_HF2)
        } else if self.unpack15.avr_plc > 0x0DFF {
            Unpack15State::decode_num(bit_field, START_HF1, &DEC_HF1, &POS_HF1)
        } else {
            Unpack15State::decode_num(bit_field, START_HF0, &DEC_HF0, &POS_HF0)
        };
        self.br_consume_checked(ctx, used)?;

        if self.unpack15.st_mode {
            if cur_byte == 0 && bit_field > 0x0FFF {
                cur_byte = 0x100;
            }
            if cur_byte == 0 {
                let exit_bit = self
                    .br_read_bits(ctx, 1)?
                    .ok_or_else(|| self.truncated_err())?;
                if exit_bit != 0 {
                    self.unpack15.num_huf = 0;
                    self.unpack15.st_mode = false;
                    return Ok(());
                }
                let len_bit = self
                    .br_read_bits(ctx, 1)?
                    .ok_or_else(|| self.truncated_err())?;
                let length = if len_bit != 0 { 4 } else { 3 };
                let bits16 = self
                    .br_peek_bits_16_padded(ctx)?
                    .ok_or_else(|| self.truncated_err())?;
                let (dist_hi, used_d) =
                    Unpack15State::decode_num(bits16, START_HF2, &DEC_HF2, &POS_HF2);
                self.br_consume_checked(ctx, used_d)?;
                let dist_lo = self
                    .br_read_bits(ctx, 5)?
                    .ok_or_else(|| self.truncated_err())?;
                let distance = (dist_hi << 5) | dist_lo;
                self.unpack15.emit_match15(&mut self.lzss, distance, length);
                return Ok(());
            }
            cur_byte -= 1;
        } else {
            let prev = self.unpack15.num_huf;
            self.unpack15.num_huf += 1;
            if prev >= 16 && self.unpack15.flags_cnt == 0 {
                self.unpack15.st_mode = true;
            }
        }

        cur_byte &= 0xFF;
        self.unpack15.avr_plc =
            (self.unpack15.avr_plc + cur_byte).wrapping_sub(self.unpack15.avr_plc >> 8);
        self.unpack15.nhfb += 16;
        if self.unpack15.nhfb > 0xFF {
            self.unpack15.nhfb = 0x90;
            self.unpack15.nlzb >>= 1;
        }

        let literal = (self.unpack15.ch_set[cur_byte as usize] >> 8) as u8;
        self.lzss.emit_literal(literal);

        Unpack15State::bump_place(
            &mut self.unpack15.ch_set,
            &mut self.unpack15.n_to_pl,
            cur_byte as usize,
        );
        Ok(())
    }

    fn v15_short_lz(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        self.unpack15.num_huf = 0;
        let mut bit_field = self
            .br_peek_bits_16_padded(ctx)?
            .ok_or_else(|| self.truncated_err())?;

        if self.unpack15.l_count == 2 {
            self.br_consume_checked(ctx, 1)?;
            if bit_field >= 0x8000 {
                let d = self.unpack15.last_dist;
                let l = self.unpack15.last_length;
                self.unpack15.emit_match15(&mut self.lzss, d, l);
                return Ok(());
            }
            bit_field = (bit_field << 1) & 0xFFFF;
            self.unpack15.l_count = 0;
        }

        let top8 = bit_field >> 8;
        let dyn_len = 3 + (self.unpack15.buf60 as u32);
        let (short_len, short_xor, dyn_idx) = if self.unpack15.avr_ln1 < 37 {
            (&SHORT_LEN1, &SHORT_XOR1, 1usize)
        } else {
            (&SHORT_LEN2, &SHORT_XOR2, 3usize)
        };

        let mut len_place = 0usize;
        let mut matched_bits = 0u32;
        while len_place < 15 {
            let bits = if len_place == dyn_idx {
                dyn_len
            } else {
                short_len[len_place]
            };
            let mask = !(0xFFu32 >> bits) & 0xFF;
            if ((top8 ^ short_xor[len_place]) & mask) == 0 {
                matched_bits = bits;
                break;
            }
            len_place += 1;
        }
        self.br_consume_checked(ctx, matched_bits)?;

        if len_place == 9 {
            self.unpack15.l_count += 1;
            let d = self.unpack15.last_dist;
            let l = self.unpack15.last_length;
            self.unpack15.emit_match15(&mut self.lzss, d, l);
            return Ok(());
        }

        if len_place == 14 {
            self.unpack15.l_count = 0;
            let b16 = self
                .br_peek_bits_16_padded(ctx)?
                .ok_or_else(|| self.truncated_err())?;
            let (len_val, used_l) = Unpack15State::decode_num(b16, START_L2, &DEC_L2, &POS_L2);
            self.br_consume_checked(ctx, used_l)?;
            let length = len_val + 5;
            let dist_bits = self
                .br_read_bits(ctx, 15)?
                .ok_or_else(|| self.truncated_err())?;
            let distance = dist_bits | 0x8000;
            self.unpack15.last_length = length;
            self.unpack15.last_dist = distance;
            self.unpack15.emit_match15(&mut self.lzss, distance, length);
            return Ok(());
        }

        self.unpack15.l_count = 0;

        if len_place < 9 {
            let lp = len_place as u32;
            self.unpack15.avr_ln1 += lp;
            self.unpack15.avr_ln1 -= self.unpack15.avr_ln1 >> 4;

            let b16 = self
                .br_peek_bits_16_padded(ctx)?
                .ok_or_else(|| self.truncated_err())?;
            let (dist_place_u32, used_d) =
                Unpack15State::decode_num(b16, START_HF2, &DEC_HF2, &POS_HF2);
            self.br_consume_checked(ctx, used_d)?;
            let dist_place = (dist_place_u32 as usize) & 0xFF;
            let distance = u32::from(self.unpack15.ch_set_a[dist_place]);
            if dist_place > 0 {
                self.unpack15.ch_set_a.swap(dist_place, dist_place - 1);
            }
            let length = lp + 2;
            self.unpack15
                .record_and_emit_match15(&mut self.lzss, distance + 1, length);
            return Ok(());
        }

        // len_place in 10..=13 (or 15)
        let save_len = len_place;
        let idx = self.unpack15.old_dist_ptr.wrapping_sub(len_place - 9) & 3;
        let distance = self.unpack15.old_dist[idx];

        let b16 = self
            .br_peek_bits_16_padded(ctx)?
            .ok_or_else(|| self.truncated_err())?;
        let (len_val, used_l) = Unpack15State::decode_num(b16, START_L1, &DEC_L1, &POS_L1);
        self.br_consume_checked(ctx, used_l)?;
        let mut length = len_val + 2;
        if length == 0x101 && save_len == 10 {
            self.unpack15.buf60 ^= 1;
            return Ok(());
        }
        if distance > 256 {
            length += 1;
        }
        if distance >= self.unpack15.max_dist3 {
            length += 1;
        }
        self.unpack15
            .record_and_emit_match15(&mut self.lzss, distance, length);
        Ok(())
    }

    fn v15_long_lz(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        self.unpack15.num_huf = 0;
        self.unpack15.nlzb += 16;
        if self.unpack15.nlzb > 0xFF {
            self.unpack15.nlzb = 0x90;
            self.unpack15.nhfb >>= 1;
        }
        let old_avr2 = self.unpack15.avr_ln2;
        let bit_field = self
            .br_peek_bits_16_padded(ctx)?
            .ok_or_else(|| self.truncated_err())?;

        let mut length = if self.unpack15.avr_ln2 >= 122 {
            let (v, used) = Unpack15State::decode_num(bit_field, START_L2, &DEC_L2, &POS_L2);
            self.br_consume_checked(ctx, used)?;
            v
        } else if self.unpack15.avr_ln2 >= 64 {
            let (v, used) = Unpack15State::decode_num(bit_field, START_L1, &DEC_L1, &POS_L1);
            self.br_consume_checked(ctx, used)?;
            v
        } else if bit_field < 0x100 {
            self.br_consume_checked(ctx, 16)?;
            bit_field
        } else {
            let mut count = 0u32;
            while count < 16 && ((bit_field << count) & 0x8000) == 0 {
                count += 1;
            }
            self.br_consume_checked(ctx, count + 1)?;
            count
        };

        self.unpack15.avr_ln2 += length;
        self.unpack15.avr_ln2 -= self.unpack15.avr_ln2 >> 5;

        let bit_field2 = self
            .br_peek_bits_16_padded(ctx)?
            .ok_or_else(|| self.truncated_err())?;
        let (dist_place_u32, used_d) = if self.unpack15.avr_plc_b > 0x28FF {
            Unpack15State::decode_num(bit_field2, START_HF2, &DEC_HF2, &POS_HF2)
        } else if self.unpack15.avr_plc_b > 0x06FF {
            Unpack15State::decode_num(bit_field2, START_HF1, &DEC_HF1, &POS_HF1)
        } else {
            Unpack15State::decode_num(bit_field2, START_HF0, &DEC_HF0, &POS_HF0)
        };
        self.br_consume_checked(ctx, used_d)?;
        let dist_place = (dist_place_u32 as usize) & 0xFF;

        self.unpack15.avr_plc_b =
            (self.unpack15.avr_plc_b + dist_place_u32).wrapping_sub(self.unpack15.avr_plc_b >> 8);
        let dist_hi = u32::from(self.unpack15.ch_set_b[dist_place] & 0xFF00);
        Unpack15State::bump_place(
            &mut self.unpack15.ch_set_b,
            &mut self.unpack15.n_to_pl_b,
            dist_place,
        );
        let dist_lo = self
            .br_read_bits(ctx, 8)?
            .ok_or_else(|| self.truncated_err())?;
        let distance = dist_hi | dist_lo;

        length += 3;
        if distance >= self.unpack15.max_dist3 {
            length += 1;
        }
        if distance <= 256 {
            length += 8;
        }
        if old_avr2 > 0xB0 || (self.unpack15.avr_plc >= 0x2A00 && old_avr2 < 0x40) {
            self.unpack15.max_dist3 = 0x7F00;
        } else {
            self.unpack15.max_dist3 = 0x2001;
        }

        self.unpack15
            .record_and_emit_match15(&mut self.lzss, distance, length);
        Ok(())
    }

    // -----------------------------------------------------------------------
    // RAR 2.0 / 2.6 (`Unpack20`) table parser & expander
    // -----------------------------------------------------------------------

    fn read_tables_v20(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let audio_flag = self
            .br_read_bits(ctx, 1)?
            .ok_or_else(|| self.truncated_err())?;
        self.unpack20.audio_block = audio_flag != 0;

        let keep_old = self
            .br_read_bits(ctx, 1)?
            .ok_or_else(|| self.truncated_err())?;
        if keep_old == 0 {
            self.unpack20.old_table.fill(0);
        }

        let table_size = if self.unpack20.audio_block {
            let ch = self
                .br_read_bits(ctx, 2)?
                .ok_or_else(|| self.truncated_err())? as usize
                + 1;
            self.unpack20.channels = ch;
            if self.unpack20.cur_channel >= ch {
                self.unpack20.cur_channel = 0;
            }
            MC20 * ch
        } else {
            HUFFMAN20_TABLE_SIZE
        };

        let mut bit_lengths = [0u8; BC20];
        for slot in &mut bit_lengths {
            *slot = self
                .br_read_bits(ctx, 4)?
                .ok_or_else(|| self.truncated_err())? as u8;
        }
        let bd = HuffmanCode::build(&bit_lengths, MAX_SYMBOL_LENGTH)?;

        let mut table = vec![0u8; table_size];
        let mut i = 0usize;
        while i < table_size {
            let num = self.read_next_symbol_from(ctx, &bd)?;
            if num < 16 {
                table[i] = (num as u8 + self.unpack20.old_table[i]) & 0x0F;
                i += 1;
            } else if num == 16 {
                if i == 0 {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Bad RAR 2.0 Huffman table",
                    ));
                }
                let n = self
                    .br_read_bits(ctx, 2)?
                    .ok_or_else(|| self.truncated_err())? as usize
                    + 3;
                let prev = table[i - 1];
                let count = n.min(table_size - i);
                for slot in &mut table[i..i + count] {
                    *slot = prev;
                }
                i += count;
            } else {
                let n = if num == 17 {
                    self.br_read_bits(ctx, 3)?
                        .ok_or_else(|| self.truncated_err())? as usize
                        + 3
                } else {
                    self.br_read_bits(ctx, 7)?
                        .ok_or_else(|| self.truncated_err())? as usize
                        + 11
                };
                let count = n.min(table_size - i);
                for slot in &mut table[i..i + count] {
                    *slot = 0;
                }
                i += count;
            }
        }

        self.unpack20.old_table[..table_size].copy_from_slice(&table);

        if self.unpack20.audio_block {
            for ch in 0..self.unpack20.channels {
                self.unpack20.md[ch] =
                    HuffmanCode::build(&table[ch * MC20..(ch + 1) * MC20], MAX_SYMBOL_LENGTH)?;
            }
        } else {
            self.unpack20.ld = HuffmanCode::build(&table[0..NC20], MAX_SYMBOL_LENGTH)?;
            self.unpack20.dd = HuffmanCode::build(&table[NC20..NC20 + DC20], MAX_SYMBOL_LENGTH)?;
            self.unpack20.rd =
                HuffmanCode::build(&table[NC20 + DC20..NC20 + DC20 + RC20], MAX_SYMBOL_LENGTH)?;
        }

        self.unpack20.tables_ready = true;
        Ok(())
    }

    fn expand_v20(&mut self, ctx: &mut ReadContext<'_>, end: i64) -> ArchiveResult<()> {
        let mut table_switches = 0usize;
        while self.lzss.position < end {
            if self.unpack20.audio_block {
                let ch = self.unpack20.cur_channel;
                let code = std::mem::take(&mut self.unpack20.md[ch]);
                let num_res = self.read_next_symbol_from(ctx, &code);
                self.unpack20.md[ch] = code;
                let num = num_res?;
                if num == 256 {
                    table_switches += 1;
                    if table_switches > MAX_COMPRESS_DEPTH {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Excessive RAR 2.0 table switches",
                        ));
                    }
                    self.read_tables_v20(ctx)?;
                    continue;
                }
                let mut ch_delta = self.unpack20.channel_delta;
                let byte =
                    self.unpack20.aud_v[ch].decode_with_channel_delta(num as i32, &mut ch_delta);
                self.unpack20.channel_delta = ch_delta;
                self.lzss.emit_literal(byte);
                self.unpack20.cur_channel += 1;
                if self.unpack20.cur_channel >= self.unpack20.channels {
                    self.unpack20.cur_channel = 0;
                }
                continue;
            }

            let ld = std::mem::take(&mut self.unpack20.ld);
            let sym_res = self.read_next_symbol_from(ctx, &ld);
            self.unpack20.ld = ld;
            let number = sym_res?;

            if number < 256 {
                self.lzss.emit_literal(number as u8);
            } else if number == 256 {
                let d = self.unpack20.last_dist;
                let l = self.unpack20.last_length;
                if l > 0 {
                    Unpack20State::emit_match20(&mut self.lzss, d, l);
                }
            } else if number < 261 {
                let idx = self.unpack20.old_dist_ptr.wrapping_sub(number - 256) & 3;
                let dist = self.unpack20.old_dist[idx];

                let rd = std::mem::take(&mut self.unpack20.rd);
                let lnum_res = self.read_next_symbol_from(ctx, &rd);
                self.unpack20.rd = rd;
                let lnum = lnum_res?;
                if lnum >= LENGTH_BASES.len() {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Bad RAR 2.0 length symbol",
                    ));
                }
                let mut length = LENGTH_BASES[lnum] + 2;
                let lbits = LENGTH_BITS[lnum];
                if lbits > 0 {
                    length += self
                        .br_read_bits(ctx, lbits)?
                        .ok_or_else(|| self.truncated_err())?;
                }
                if dist >= 0x101 {
                    length += 1;
                    if dist >= 0x2000 {
                        length += 1;
                        if dist >= 0x40000 {
                            length += 1;
                        }
                    }
                }
                self.unpack20.copy_string20(&mut self.lzss, dist, length);
            } else if number < 269 {
                let idx = number - 261;
                let mut dist = SHORT_BASES[idx] + 1;
                let bits = SHORT_BITS[idx];
                if bits > 0 {
                    dist += self
                        .br_read_bits(ctx, bits)?
                        .ok_or_else(|| self.truncated_err())?;
                }
                self.unpack20.copy_string20(&mut self.lzss, dist, 2);
            } else if number == 269 {
                table_switches += 1;
                if table_switches > MAX_COMPRESS_DEPTH {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Excessive RAR 2.0 table switches",
                    ));
                }
                self.read_tables_v20(ctx)?;
            } else {
                let lidx = number - 270;
                if lidx >= LENGTH_BASES.len() {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Bad RAR 2.0 symbol",
                    ));
                }
                let mut length = LENGTH_BASES[lidx] + 3;
                let lbits = LENGTH_BITS[lidx];
                if lbits > 0 {
                    length += self
                        .br_read_bits(ctx, lbits)?
                        .ok_or_else(|| self.truncated_err())?;
                }

                let dd = std::mem::take(&mut self.unpack20.dd);
                let dnum_res = self.read_next_symbol_from(ctx, &dd);
                self.unpack20.dd = dd;
                let dnum = dnum_res?;
                if dnum >= DC20 {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Bad RAR 2.0 distance symbol",
                    ));
                }
                let mut dist = OFFSET_BASES_29[dnum] + 1;
                let dbits = OFFSET_BITS_29[dnum];
                if dbits > 0 {
                    dist += self
                        .br_read_bits(ctx, dbits)?
                        .ok_or_else(|| self.truncated_err())?;
                }
                if dist >= 0x2000 {
                    length += 1;
                    if dist >= 0x40000 {
                        length += 1;
                    }
                }
                self.unpack20.copy_string20(&mut self.lzss, dist, length);
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // RAR3 VM filter parsing & execution (from both LZSS and PPMd streams)
    // -----------------------------------------------------------------------

    fn read_filter_lzss(&mut self, ctx: &mut ReadContext<'_>, end: &mut i64) -> ArchiveResult<()> {
        let flags = self
            .br_read_bits(ctx, 8)?
            .ok_or_else(|| self.truncated_err())? as u8;
        let mut length = usize::from(flags & 0x07) + 1;
        if length == 7 {
            let v = self
                .br_read_bits(ctx, 8)?
                .ok_or_else(|| self.truncated_err())? as usize;
            length = v + 7;
        } else if length == 8 {
            let hi = self
                .br_read_bits(ctx, 8)?
                .ok_or_else(|| self.truncated_err())? as usize;
            let lo = self
                .br_read_bits(ctx, 8)?
                .ok_or_else(|| self.truncated_err())? as usize;
            length = (hi << 8) | lo;
        }

        let mut code = vec![0u8; length];
        for b in &mut code {
            *b = self
                .br_read_bits(ctx, 8)?
                .ok_or_else(|| self.truncated_err())? as u8;
        }

        self.parse_filter(&code, flags)?;
        if self.filters.filter_start < *end {
            *end = self.filters.filter_start;
        }
        Ok(())
    }

    fn read_filter_ppmd(&mut self, ctx: &mut ReadContext<'_>, end: &mut i64) -> ArchiveResult<()> {
        let flags = self.ppmd_decode_symbol(ctx)?;
        let mut length = usize::from(flags & 0x07) + 1;
        if length == 7 {
            let v = usize::from(self.ppmd_decode_symbol(ctx)?);
            length = v + 7;
        } else if length == 8 {
            let hi = usize::from(self.ppmd_decode_symbol(ctx)?);
            let lo = usize::from(self.ppmd_decode_symbol(ctx)?);
            length = (hi << 8) | lo;
        }

        let mut code = vec![0u8; length];
        for b in &mut code {
            *b = self.ppmd_decode_symbol(ctx)?;
        }

        self.parse_filter(&code, flags)?;
        if self.filters.filter_start < *end {
            *end = self.filters.filter_start;
        }
        Ok(())
    }

    fn parse_filter(&mut self, bytes: &[u8], flags: u8) -> ArchiveResult<()> {
        if self.filters.stack.len() >= MAX_FILTER_STACK {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Too many queued RAR VM filters",
            ));
        }

        let mut br = MemoryBitReader::new(bytes, 0);
        let num_progs = self.filters.progs.len();

        let num = if (flags & 0x80) != 0 {
            let n = br.next_rarvm_number() as usize;
            if n == 0 {
                self.filters.stack.clear();
                self.filters.progs.clear();
                self.filters.filter_start = i64::MAX;
                0
            } else {
                let idx = n - 1;
                if idx > num_progs {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Invalid RAR VM filter index",
                    ));
                }
                idx
            }
        } else {
            self.filters.last_filter_num
        };

        if (flags & 0x80) != 0 {
            self.filters.last_filter_num = num;
        }

        let is_existing = num < self.filters.progs.len();
        if is_existing {
            self.filters.progs[num].usage_count =
                self.filters.progs[num].usage_count.wrapping_add(1);
        } else if num > self.filters.progs.len() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid RAR VM filter index",
            ));
        }

        let rel_start = i64::from(br.next_rarvm_number());
        let mut block_start_pos = self.lzss.position.checked_add(rel_start).ok_or_else(|| {
            ArchiveError::failed(ARCHIVE_ERRNO_FILE_FORMAT, "Filter start overflow")
        })?;
        if (flags & 0x40) != 0 {
            block_start_pos = block_start_pos.checked_add(258).ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_FILE_FORMAT, "Filter start overflow")
            })?;
        }

        let block_length = if (flags & 0x20) != 0 {
            br.next_rarvm_number()
        } else if is_existing {
            self.filters.progs[num].old_filter_length
        } else {
            0
        };

        if (block_length as usize) > self.dictionary_size
            || (block_length as usize) > self.lzss.size()
            || (block_length as usize) > VM_MEMORY_SIZE
        {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid RAR VM filter block length",
            ));
        }

        let mut registers = [0u32; 8];
        registers[3] = PROGRAM_SYSTEM_GLOBAL_ADDRESS as u32;
        registers[4] = block_length;
        registers[5] = if is_existing {
            self.filters.progs[num].usage_count
        } else {
            0
        };
        registers[7] = VM_MEMORY_SIZE as u32;

        if (flags & 0x10) != 0 {
            let mask = br.read_bits(7);
            for (i, reg) in registers.iter_mut().enumerate().take(7) {
                if (mask & (1 << i)) != 0 {
                    *reg = br.next_rarvm_number();
                }
            }
        }

        let prog_index = if is_existing {
            num
        } else {
            if self.filters.progs.len() >= MAX_FILTER_PROGS {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Too many RAR VM filter programs",
                ));
            }
            let len = br.next_rarvm_number() as usize;
            if len == 0 || len > 0x10000 {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Invalid RAR VM bytecode length",
                ));
            }
            let mut bytecode = vec![0u8; len];
            for b in &mut bytecode {
                *b = br.read_bits(8) as u8;
            }
            if br.at_eof {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated RAR VM bytecode",
                ));
            }
            let prog = compile_program(&bytecode).ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid RAR VM bytecode")
            })?;
            let idx = self.filters.progs.len();
            self.filters.progs.push(prog);
            idx
        };

        self.filters.progs[prog_index].old_filter_length = block_length;
        let usage_count = self.filters.progs[prog_index].usage_count;

        let mut global_data = vec![0u8; PROGRAM_SYSTEM_GLOBAL_SIZE];
        if (flags & 0x08) != 0 {
            let user_len = br.next_rarvm_number() as usize;
            if user_len > PROGRAM_USER_GLOBAL_SIZE {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "RAR VM global data too large",
                ));
            }
            global_data.resize(PROGRAM_SYSTEM_GLOBAL_SIZE + user_len, 0);
            for slot in &mut global_data[PROGRAM_SYSTEM_GLOBAL_SIZE..] {
                *slot = br.read_bits(8) as u8;
            }
        }

        if br.at_eof {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated RAR VM filter descriptor",
            ));
        }

        for (i, &reg) in registers.iter().enumerate().take(7) {
            le32enc(&mut global_data[i * 4..i * 4 + 4], reg);
        }
        le32enc(&mut global_data[0x1C..0x20], block_length);
        le32enc(&mut global_data[0x20..0x24], 0);
        le32enc(&mut global_data[0x2C..0x30], usage_count);

        let id = self.filters.next_filter_id;
        self.filters.next_filter_id = self.filters.next_filter_id.wrapping_add(1);
        let was_empty = self.filters.stack.is_empty();
        self.filters.stack.push_back(RarFilter {
            id,
            prog_index,
            initial_registers: registers,
            global_data,
            block_start_pos,
            block_length,
            filtered_block_address: 0,
            filtered_block_length: 0,
        });
        if was_empty {
            self.filters.filter_start = block_start_pos;
        }
        Ok(())
    }

    fn execute_single_filter(
        prog: &mut RarProgramCode,
        filter: &mut RarFilter,
        vm: &mut RarVirtualMachine,
        file_pos: u64,
        max_steps: u64,
    ) -> ArchiveResult<()> {
        match prog.fingerprint {
            FINGERPRINT_DELTA => {
                if execute_filter_delta(filter, vm) {
                    return Ok(());
                }
                Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "RAR Delta filter failed",
                ))
            }
            FINGERPRINT_E8 => {
                if execute_filter_e8(filter, vm, file_pos as usize, false) {
                    return Ok(());
                }
                Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "RAR E8 filter failed",
                ))
            }
            FINGERPRINT_E8E9 => {
                if execute_filter_e8(filter, vm, file_pos as usize, true) {
                    return Ok(());
                }
                Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "RAR E8E9 filter failed",
                ))
            }
            FINGERPRINT_RGB => {
                if execute_filter_rgb(filter, vm) {
                    return Ok(());
                }
                Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "RAR RGB filter failed",
                ))
            }
            FINGERPRINT_AUDIO => {
                if execute_filter_audio(filter, vm) {
                    return Ok(());
                }
                Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "RAR Audio filter failed",
                ))
            }
            _ => vm.execute_bytecode(prog, filter, file_pos, max_steps),
        }
    }

    fn run_filters(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let (first_id, first_block_len) = match self.filters.stack.front() {
            Some(f) => (f.id, f.block_length),
            None => {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Empty RAR filter stack",
                ));
            }
        };
        let start = self.filters.filter_start;
        let expected_end = start
            .checked_add(i64::from(first_block_len))
            .ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_FILE_FORMAT, "RAR filter end overflow")
            })?;

        self.filters.filter_start = i64::MAX;

        // Decompress the filter input block [start..expected_end) into LZSS window.
        let started_in_ppmd = self.is_ppmd_block;
        let mut table_switches = 0usize;
        while self.lzss.position < expected_end {
            if self.start_new_table {
                table_switches += 1;
                if table_switches > MAX_COMPRESS_DEPTH {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Excessive RAR block table switches",
                    ));
                }
                self.parse_codes_v29(ctx)?;
                if !started_in_ppmd && self.is_ppmd_block {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Bad RAR file data: filter block was not fully decompressed",
                    ));
                }
            }
            if self.is_ppmd_block {
                let sym = self.ppmd_decode_symbol(ctx)?;
                if sym != self.ppmd_escape {
                    self.lzss.emit_literal(sym);
                } else {
                    let code = self.ppmd_decode_symbol(ctx)?;
                    match code {
                        0 => {
                            self.start_new_table = true;
                        }
                        2 => {
                            self.ppmd_eod = true;
                            self.start_new_table = true;
                            break;
                        }
                        3 => {
                            let mut dummy_end = i64::MAX;
                            self.read_filter_ppmd(ctx, &mut dummy_end)?;
                        }
                        4 => {
                            let b2 = u32::from(self.ppmd_decode_symbol(ctx)?);
                            let b1 = u32::from(self.ppmd_decode_symbol(ctx)?);
                            let b0 = u32::from(self.ppmd_decode_symbol(ctx)?);
                            let lzss_off = ((b2 << 16) | (b1 << 8) | b0) as usize;
                            let length = usize::from(self.ppmd_decode_symbol(ctx)?) + 32;
                            self.lzss.emit_match(lzss_off + 2, length);
                        }
                        5 => {
                            let length = usize::from(self.ppmd_decode_symbol(ctx)?) + 4;
                            self.lzss.emit_match(1, length);
                        }
                        _ => {
                            self.lzss.emit_literal(sym);
                        }
                    }
                }
            } else {
                let mut tend = expected_end;
                self.expand_v29(ctx, &mut tend)?;
                if tend != expected_end || self.lzss.position < expected_end {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Bad RAR file data: filter block was not fully decompressed",
                    ));
                }
            }
        }

        // Mirror C run_filters: verify that the original active filter was not
        // cleared or replaced on `self.filters.stack` during expansion.
        if self.filters.stack.front().map(|f| f.id) != Some(first_id) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "RAR filter stack was modified during expansion",
            ));
        }

        if self.lzss.position < expected_end {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Bad RAR file data: filter block was not fully decompressed",
            ));
        }

        if self.lzss.position - start > self.lzss.size() as i64 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Bad RAR file data",
            ));
        }

        let mut filter = self.filters.stack.pop_front().ok_or_else(|| {
            ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Filter stack cleared during expand",
            )
        })?;
        if filter.block_length as usize > VM_MEMORY_SIZE {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Bad RAR file data",
            ));
        }

        let mut vm = self.filters.vm.take().unwrap_or_default();
        let blen = filter.block_length as usize;
        self.lzss.copy_out(start, &mut vm.memory[..blen])?;

        let file_pos = (start - self.entry_lzss_start).max(0) as u64;
        let max_steps = self.filters.vm_max_steps;

        let Some(prog) = self.filters.progs.get_mut(filter.prog_index) else {
            self.filters.vm = Some(vm);
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid RAR filter program",
            ));
        };
        let exec_res = Self::execute_single_filter(prog, &mut filter, &mut vm, file_pos, max_steps);
        if let Err(e) = exec_res {
            self.filters.vm = Some(vm);
            return Err(e);
        }

        let mut last_addr = filter.filtered_block_address as usize;
        let mut last_len = filter.filtered_block_length as usize;

        // Execute chained filters queued at the exact same block start & output length.
        while let Some(next_f) = self.filters.stack.front() {
            if next_f.block_start_pos == start && next_f.block_length as usize == last_len {
                let mut f2 = self.filters.stack.pop_front().unwrap();
                if last_addr + last_len > VM_MEMORY_SIZE {
                    self.filters.vm = Some(vm);
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "RAR VM output out of bounds",
                    ));
                }
                vm.memory.copy_within(last_addr..last_addr + last_len, 0);
                let Some(prog2) = self.filters.progs.get_mut(f2.prog_index) else {
                    self.filters.vm = Some(vm);
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Invalid RAR filter program",
                    ));
                };
                if let Err(e) =
                    Self::execute_single_filter(prog2, &mut f2, &mut vm, file_pos, max_steps)
                {
                    self.filters.vm = Some(vm);
                    return Err(e);
                }
                last_addr = f2.filtered_block_address as usize;
                last_len = f2.filtered_block_length as usize;
            } else {
                break;
            }
        }

        self.filters.vm = Some(vm);

        if let Some(next_f) = self.filters.stack.front() {
            if next_f.block_start_pos < expected_end {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Overlapping RAR VM filters",
                ));
            }
            self.filters.filter_start = next_f.block_start_pos;
        }

        self.filters.last_end = expected_end;
        self.lzss_read_pos = expected_end;
        // Preserve any bytes decoded past `expected_end` (e.g. from a PPMd or LZSS match
        // overshoot) up to the next queued filter start so `read_data_v29` drains them
        // after delivering the filtered output.
        let overshoot_raw_end = self.lzss.position.min(self.filters.filter_start);
        self.bytes_uncopied = (overshoot_raw_end - expected_end).max(0);
        self.filters.bytes_offset = last_addr;
        self.filters.bytes_ready = last_len;
        Ok(())
    }

    #[inline]
    fn truncated_err(&mut self) -> ArchiveError {
        self.valid = false;
        ArchiveError::failed(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated RAR file data")
    }
}

// ---------------------------------------------------------------------------
// Filename & extended timestamp helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NameKind {
    Utf16Be,
    Utf8,
    Raw,
}

fn decode_rar_filename(raw: &[u8], unicode_flag: bool) -> ArchiveResult<(Vec<u8>, NameKind)> {
    if unicode_flag {
        if let Some(nul_pos) = raw.iter().position(|&b| b == 0) {
            // RAR compressed UTF-16BE representation following the NUL-terminated ASCII name.
            let ascii_part = &raw[..nul_pos];
            let end = raw.len();
            let max_out = end * 2;
            let mut out = Vec::with_capacity(max_out);
            let mut offset = nul_pos + 1;
            let high_byte = if offset < end {
                let b = raw[offset];
                offset += 1;
                b
            } else {
                0
            };
            let mut flag_bits = 0u8;
            let mut flag_byte = 0u8;

            while offset < end && out.len() < max_out {
                if flag_bits == 0 {
                    flag_byte = raw[offset];
                    offset += 1;
                    flag_bits = 8;
                }
                flag_bits -= 2;
                match (flag_byte >> flag_bits) & 3 {
                    0 => {
                        if offset >= end {
                            continue;
                        }
                        out.push(0);
                        out.push(raw[offset]);
                        offset += 1;
                    }
                    1 => {
                        if offset >= end {
                            continue;
                        }
                        out.push(high_byte);
                        out.push(raw[offset]);
                        offset += 1;
                    }
                    2 => {
                        if offset + 1 >= end {
                            offset = end;
                            continue;
                        }
                        out.push(raw[offset + 1]);
                        out.push(raw[offset]);
                        offset += 2;
                    }
                    _ => {
                        if offset >= end {
                            continue;
                        }
                        let len_byte = raw[offset];
                        offset += 1;
                        let (extra, high) = if (len_byte & 0x80) != 0 {
                            if offset >= end {
                                continue;
                            }
                            let e = raw[offset];
                            offset += 1;
                            (e, high_byte)
                        } else {
                            (0u8, 0u8)
                        };
                        let mut count = usize::from(len_byte & 0x7F) + 2;
                        while count > 0 && out.len() + 2 <= max_out {
                            let cp = out.len() >> 1;
                            let base = ascii_part.get(cp).copied().unwrap_or(0);
                            out.push(high);
                            out.push(base.wrapping_add(extra));
                            count -= 1;
                        }
                    }
                }
            }
            if out.len() > max_out {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Invalid filename",
                ));
            }
            // Convert UTF-16BE backslashes (`\0\\`) to forward slashes (`\0/`).
            let mut i = 0usize;
            while i + 1 < out.len() {
                if out[i] == 0 && out[i + 1] == b'\\' {
                    out[i + 1] = b'/';
                }
                i += 2;
            }
            return Ok((out, NameKind::Utf16Be));
        }

        // FHD_UNICODE set without NUL separator -> UTF-8 pathname.
        let mut out = raw.to_vec();
        for b in &mut out {
            if *b == b'\\' {
                *b = b'/';
            }
        }
        return Ok((out, NameKind::Utf8));
    }

    let mut out = raw.to_vec();
    for b in &mut out {
        if *b == b'\\' {
            *b = b'/';
        }
    }
    Ok((out, NameKind::Raw))
}

#[allow(clippy::too_many_arguments)]
fn read_exttime(
    data: &[u8],
    mtime: &mut i64,
    mnsec: &mut i64,
    ctime: &mut i64,
    cnsec: &mut i64,
    atime: &mut i64,
    ansec: &mut i64,
    arctime: &mut i64,
    arcnsec: &mut i64,
) -> ArchiveResult<()> {
    if data.len() < 2 {
        return Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_FILE_FORMAT,
            "Invalid header size",
        ));
    }
    let flags = le16dec(&data[0..2]).unwrap_or(0);
    let mut pos = 2usize;

    for i in (0..=3).rev() {
        let mut t = if i == 3 { *mtime } else { 0 };
        let rmode = (flags >> (i * 4)) & 0x0F;
        if (rmode & 8) != 0 {
            if t == 0 {
                if pos + 4 > data.len() {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Invalid header size",
                    ));
                }
                let ttime = le32dec(&data[pos..pos + 4]).unwrap_or(0);
                t = dos_to_unix(ttime);
                pos += 4;
            }
            let count = usize::from(rmode & 3);
            if pos + count > data.len() {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Invalid header size",
                ));
            }
            let mut rem = 0u32;
            for _ in 0..count {
                rem = (u32::from(data[pos]) << 16) | (rem >> 8);
                pos += 1;
            }
            // Match libarchive 3.8.12 `read_exttime` semantics exactly.
            let (tm_sec, next_t) = if let Some(dt) = unix_to_local(t) {
                let adjusted = if (rmode & 4) != 0 {
                    local_to_unix_raw(
                        dt.year,
                        i64::from(dt.month),
                        i64::from(dt.day),
                        i64::from(dt.hour),
                        i64::from(dt.minute),
                        i64::from(dt.second) + 1,
                    )
                    .unwrap_or_else(|| t.saturating_add(1))
                } else {
                    t
                };
                (i64::from(dt.second), adjusted)
            } else {
                let adjusted = if (rmode & 4) != 0 {
                    t.saturating_add(1)
                } else {
                    t
                };
                (t.rem_euclid(60), adjusted)
            };
            let nsec = tm_sec + i64::from(rem / NS_UNIT);
            t = next_t;

            match i {
                3 => {
                    *mtime = t;
                    *mnsec = nsec;
                }
                2 => {
                    *ctime = t;
                    *cnsec = nsec;
                }
                1 => {
                    *atime = t;
                    *ansec = nsec;
                }
                _ => {
                    *arctime = t;
                    *arcnsec = nsec;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ReadFormat & ReadFormatFactory implementations
// ---------------------------------------------------------------------------

impl ReadFormat for Rar4ReadFormat {
    fn name(&self) -> &str {
        "rar"
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, best_bid: i32) -> ArchiveResult<i32> {
        if best_bid > 30 {
            return Ok(-1);
        }
        let h = ctx.peek(7)?;
        if h.len() < 7 {
            return Ok(-1);
        }
        if &h[..7] == RAR_SIGNATURE {
            return Ok(30);
        }

        // Self-extracting PE ("MZ") or ELF ("\x7FELF") archives.
        if (h[0] == b'M' && h[1] == b'Z') || &h[..4] == b"\x7FELF" {
            let mut offset = 0x10usize;
            let mut window = 4096usize;
            while offset < SFX_MAX_READAHEAD {
                let req = (offset + window).min(SFX_MAX_READAHEAD);
                let buf = ctx.peek(req)?;
                let avail = buf.len().min(SFX_MAX_READAHEAD);
                if avail < offset + 7 {
                    return Ok(0);
                }
                while offset + 7 <= avail {
                    if &buf[offset..offset + 7] == RAR_SIGNATURE {
                        return Ok(30);
                    }
                    offset += 0x10;
                }
                if buf.len() < req {
                    return Ok(0);
                }
                window = window.min(SFX_MAX_READAHEAD.saturating_sub(offset)).max(1);
            }
        }
        Ok(0)
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        if key == "hdrcharset" {
            match value {
                None | Some("") => {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "rar: hdrcharset option needs a character-set name",
                    ));
                }
                Some(charset) => {
                    let sc = StringConv::from_charset(charset, false)
                        .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;
                    self.opt_sconv = Some(sc);
                    return Ok(OptionOutcome::Ok);
                }
            }
        }
        Ok(OptionOutcome::UnknownOption)
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        ctx.set_format(FormatCode::RAR, Cow::Borrowed("RAR"));
        if self.has_encrypted_entries == EncryptionStatus::DontKnow {
            self.has_encrypted_entries = EncryptionStatus::Unencrypted;
        }

        // RAR archives may omit an ENDARC header; EOF when fewer than 7 bytes remain.
        let h = ctx.peek(7)?;
        if h.len() < 7 {
            return Ok(ArchiveStatus::Eof);
        }

        if !self.found_first_header && ((h[0] == b'M' && h[1] == b'Z') || &h[..4] == b"\x7FELF") {
            self.skip_sfx(ctx)?;
        }
        self.found_first_header = true;

        self.read_header_loop(ctx, entry)
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.has_encrypted_entries == EncryptionStatus::DontKnow {
            self.has_encrypted_entries = EncryptionStatus::Unencrypted;
        }

        if (self.file_flags & FHD_PASSWORD) != 0 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "RAR encryption support unavailable",
            ));
        }

        if self.entry_eof || self.offset_seek >= self.unp_size {
            if !self.entry_eof && self.unp_size == 0 {
                self.drain_remaining_packed_bytes(ctx)?;
                if (self.main_flags & MHD_VOLUME) == 0 || (self.file_flags & FHD_SPLIT_AFTER) == 0 {
                    self.entry_eof = true;
                }
            }
            buf.clear();
            return Ok(ReadDataStatus::Eof {
                offset: self.entry_offset,
            });
        }

        match self.compression_method {
            COMPRESS_METHOD_STORE => self.read_data_stored(ctx, buf),
            COMPRESS_METHOD_FASTEST
            | COMPRESS_METHOD_FAST
            | COMPRESS_METHOD_NORMAL
            | COMPRESS_METHOD_GOOD
            | COMPRESS_METHOD_BEST => {
                let res = self.read_data_compressed(ctx, buf);
                if res.is_err() {
                    self.ppmd7_context.free();
                    self.start_new_table = true;
                    self.ppmd_valid = false;
                }
                res
            }
            _ => Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Unsupported compression method for RAR file",
            )),
        }
    }

    fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if !self.has_active_entry {
            return Ok(ArchiveStatus::Ok);
        }

        let mut status = ArchiveStatus::Ok;

        // In solid archives, skipping a compressed entry MUST still decompress it so
        // the sliding window, Huffman/PPMd tables, and filter programs stay synchronized
        // for subsequent solid entries.
        if !self.entry_eof
            && (self.main_flags & MHD_SOLID) != 0
            && self.compression_method != COMPRESS_METHOD_STORE
            && (self.file_flags & FHD_PASSWORD) == 0
            && (self.mode & AE_IFMT) != AE_IFLNK
            && (self.mode & AE_IFMT) != AE_IFDIR
        {
            let mut scratch = Vec::new();
            loop {
                match self.read_data(ctx, &mut scratch)? {
                    ReadDataStatus::Data { .. } | ReadDataStatus::StreamSlice { .. } => continue,
                    ReadDataStatus::Warn { .. } => {
                        status = ArchiveStatus::Warn;
                        continue;
                    }
                    ReadDataStatus::Eof { .. } => break,
                }
            }
        }

        let mut dummy: Option<ArchiveEntry> = None;
        let mut continuations: usize = 0;
        loop {
            if self.bytes_remaining > 0 {
                ctx.consume(self.bytes_remaining as u64)?;
                self.bytes_remaining = 0;
            }
            self.br.reset();

            if (self.main_flags & MHD_VOLUME) == 0 || (self.file_flags & FHD_SPLIT_AFTER) == 0 {
                break;
            }

            continuations += 1;
            if continuations > MAX_MULTIVOLUME_CONTINUATIONS {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Too many multivolume RAR continuation headers",
                ));
            }

            let entry = dummy.get_or_insert_with(ArchiveEntry::new);
            entry.clear();
            let mut st = self.read_header_loop(ctx, entry)?;
            if st == ArchiveStatus::Eof {
                entry.clear();
                st = self.read_header_loop(ctx, entry)?;
            }
            if st != ArchiveStatus::Ok {
                return Ok(st);
            }
        }

        self.entry_eof = true;
        Ok(status)
    }

    fn seek_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        offset: i64,
        whence: SeekWhence,
    ) -> ArchiveResult<i64> {
        if self.compression_method != COMPRESS_METHOD_STORE {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Seeking of compressed RAR files is unsupported",
            ));
        }
        if self.dbo.is_empty() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "No RAR data block available for seek",
            ));
        }

        let base = match whence {
            SeekWhence::Current => self.offset_seek,
            SeekWhence::End => self.unp_size,
            SeekWhence::Start => 0,
        };
        let requested = base
            .checked_add(offset)
            .ok_or_else(|| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Seek offset overflow"))?;
        if requested < 0 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Cannot seek before beginning of RAR data block",
            ));
        }

        let clamped_logical = if requested > self.unp_size {
            self.offset_seek = requested;
            self.unp_size
        } else {
            requested
        };

        let mut client_offset = clamped_logical
            .checked_add(self.dbo[0].start_offset)
            .ok_or_else(|| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Seek offset overflow"))?;
        for i in 1..=self.cursor {
            client_offset += self.dbo[i].start_offset - self.dbo[i - 1].end_offset;
        }

        if (self.main_flags & MHD_VOLUME) != 0 {
            loop {
                if client_offset < self.dbo[self.cursor].start_offset
                    && (self.file_flags & FHD_SPLIT_BEFORE) != 0
                {
                    if self.cursor == 0 {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            "Attempt to seek past beginning of RAR data block",
                        ));
                    }
                    self.cursor -= 1;
                    client_offset -=
                        self.dbo[self.cursor + 1].start_offset - self.dbo[self.cursor].end_offset;
                    if client_offset < self.dbo[self.cursor].start_offset {
                        continue;
                    }
                    let hdr_pos =
                        self.dbo[self.cursor].start_offset - self.dbo[self.cursor].header_size;
                    ctx.seek(hdr_pos, SeekWhence::Start)?;
                    let mut dummy = ArchiveEntry::new();
                    self.filename_must_match = true;
                    let st = self.read_header_loop(ctx, &mut dummy);
                    self.filename_must_match = false;
                    if !matches!(st, Ok(ArchiveStatus::Ok)) {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            "Error during seek of RAR file",
                        ));
                    }
                    self.cursor -= 1;
                    break;
                } else if client_offset > self.dbo[self.cursor].end_offset
                    && (self.file_flags & FHD_SPLIT_AFTER) != 0
                {
                    self.cursor += 1;
                    if self.cursor < self.dbo.len()
                        && client_offset > self.dbo[self.cursor].end_offset
                    {
                        client_offset += self.dbo[self.cursor].start_offset
                            - self.dbo[self.cursor - 1].end_offset;
                        continue;
                    }
                    self.cursor -= 1;
                    ctx.seek(self.dbo[self.cursor].end_offset, SeekWhence::Start)?;
                    let mut dummy = ArchiveEntry::new();
                    self.filename_must_match = true;
                    let mut st = self.read_header_loop(ctx, &mut dummy);
                    if matches!(st, Ok(ArchiveStatus::Eof)) {
                        self.has_endarc_header = true;
                        st = self.read_header_loop(ctx, &mut dummy);
                    }
                    self.filename_must_match = false;
                    if !matches!(st, Ok(ArchiveStatus::Ok)) || self.cursor == 0 {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            "Error during seek of RAR file",
                        ));
                    }
                    client_offset +=
                        self.dbo[self.cursor].start_offset - self.dbo[self.cursor - 1].end_offset;
                    continue;
                }
                break;
            }
        }

        let sought_u64 = ctx.seek(client_offset, SeekWhence::Start)?;
        let mut ret = i64::try_from(sought_u64)
            .map_err(|_| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Seek position overflow"))?;
        self.bytes_remaining = self.dbo[self.cursor].end_offset - ret;

        for i in (0..self.cursor).rev() {
            ret -= self.dbo[i + 1].start_offset - self.dbo[i].end_offset;
        }
        ret -= self.dbo[0].start_offset;

        self.entry_offset = ret;
        self.offset_outgoing = ret;
        self.entry_eof = false;
        self.crc_check_enabled = ret == 0;
        if ret == 0 {
            self.crc_calculated = 0;
        }
        self.br.reset();

        if ret == self.unp_size && self.offset_seek > self.unp_size {
            return Ok(self.offset_seek);
        }
        self.offset_seek = ret;
        Ok(self.offset_seek)
    }

    fn capabilities(&self) -> ReadFormatCaps {
        ReadFormatCaps::ENCRYPT_DATA | ReadFormatCaps::ENCRYPT_METADATA
    }

    fn has_encrypted_entries(&self) -> EncryptionStatus {
        self.has_encrypted_entries
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.free_v29_codes();
        self.filters.clear_all();
        self.unp_buffer.clear();
        self.lzss.window.clear();
        self.ppmd7_context.free();
        self.dbo.clear();
        self.filename_save = None;
        Ok(())
    }
}

/// Stateless factory for [`Rar4ReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct Rar4ReadFormatFactory;

impl ReadFormatFactory for Rar4ReadFormatFactory {
    fn name(&self) -> &'static str {
        "rar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::RAR
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(Rar4ReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<Rar4ReadFormat>(), "rar"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        if best_bid > 30 {
            return Ok(Some(-1));
        }
        let h = ctx.peek(7)?;
        if h.len() < 7 {
            return Ok(Some(-1));
        }
        if &h[..7] == RAR_SIGNATURE {
            return Ok(Some(30));
        }
        if (h[0] == b'M' && h[1] == b'Z') || &h[..4] == b"\x7FELF" {
            return Ok(None);
        }
        Ok(Some(0))
    }
}

/// Construct a boxed [`ReadFormatFactory`] for RAR4 archives.
pub fn rar4_read_factory() -> Box<dyn ReadFormatFactory> {
    Box::new(Rar4ReadFormatFactory)
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::support_format_rar;
    use libarchive_core::codes::FormatCode;
    use libarchive_engine::ArchiveReader;
    use libarchive_ppmd::common::PPMD_BIN_SCALE;
    use libarchive_ppmd::{PpmdError, PpmdRangeDecoder};

    // ---- Test RAR4 archive builder helpers ----

    struct BitWriter {
        bytes: Vec<u8>,
        cur: u8,
        bits_in_cur: u8,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                bits_in_cur: 0,
            }
        }

        fn write_bits(&mut self, val: u32, count: u32) {
            for i in (0..count).rev() {
                let bit = ((val >> i) & 1) as u8;
                self.cur = (self.cur << 1) | bit;
                self.bits_in_cur += 1;
                if self.bits_in_cur == 8 {
                    self.bytes.push(self.cur);
                    self.cur = 0;
                    self.bits_in_cur = 0;
                }
            }
        }

        fn write_rarvm_num(&mut self, v: u32) {
            if v < 16 {
                self.write_bits(0, 2);
                self.write_bits(v, 4);
            } else if v < 256 {
                self.write_bits(1, 2);
                self.write_bits(v, 8);
            } else if v < 65536 {
                self.write_bits(2, 2);
                self.write_bits(v, 16);
            } else {
                self.write_bits(3, 2);
                self.write_bits(v, 32);
            }
        }

        fn align_byte(&mut self) {
            if self.bits_in_cur > 0 {
                self.cur <<= 8 - self.bits_in_cur;
                self.bytes.push(self.cur);
                self.cur = 0;
                self.bits_in_cur = 0;
            }
        }

        fn finish(mut self) -> Vec<u8> {
            self.align_byte();
            self.bytes
        }
    }

    fn make_block(head_type: u8, flags: u16, body: &[u8]) -> Vec<u8> {
        let head_size = (7 + body.len()) as u16;
        let mut hdr = Vec::with_capacity(usize::from(head_size));
        hdr.extend_from_slice(&[0, 0]); // CRC placeholder
        hdr.push(head_type);
        hdr.extend_from_slice(&flags.to_le_bytes());
        hdr.extend_from_slice(&head_size.to_le_bytes());
        hdr.extend_from_slice(body);
        let c = (crc32(&hdr[2..]) & 0xFFFF) as u16;
        hdr[0..2].copy_from_slice(&c.to_le_bytes());
        hdr
    }

    fn make_main_block(flags: u16) -> Vec<u8> {
        let mut body = vec![0u8; 6];
        if (flags & MHD_ENCRYPTVER) != 0 {
            body.push(0);
        }
        make_block(MAIN_HEAD, flags, &body)
    }

    fn make_endarc_block() -> Vec<u8> {
        make_block(ENDARC_HEAD, 0x4000, &[])
    }

    #[allow(clippy::too_many_arguments)]
    fn make_file_block(
        name: &[u8],
        flags: u16,
        host_os: u8,
        attr: u32,
        unp_ver: u8,
        method: u8,
        dos_time: u32,
        unp_size: u64,
        file_crc: u32,
        packed_data: &[u8],
        extra: &[u8],
    ) -> Vec<u8> {
        let packed_size = packed_data.len() as u64;
        let mut body = Vec::new();
        body.extend_from_slice(&(packed_size as u32).to_le_bytes());
        body.extend_from_slice(&(unp_size as u32).to_le_bytes());
        body.push(host_os);
        body.extend_from_slice(&file_crc.to_le_bytes());
        body.extend_from_slice(&dos_time.to_le_bytes());
        body.push(unp_ver);
        body.push(method);
        body.extend_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend_from_slice(&attr.to_le_bytes());
        if (flags & FHD_LARGE) != 0 {
            body.extend_from_slice(&((packed_size >> 32) as u32).to_le_bytes());
            body.extend_from_slice(&((unp_size >> 32) as u32).to_le_bytes());
        }
        body.extend_from_slice(name);
        body.extend_from_slice(extra);

        let mut block = make_block(FILE_HEAD, flags, &body);
        block.extend_from_slice(packed_data);
        block
    }

    /// Build canonical Huffman codewords (code, length) matching `HuffmanCode::build`.
    fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u32)> {
        let mut codes = vec![(0u32, 0u32); lengths.len()];
        let mut codebits = 0u32;
        for bit_len in 1..=15u8 {
            for (sym, &l) in lengths.iter().enumerate() {
                if l == bit_len {
                    codes[sym] = (codebits, u32::from(bit_len));
                    codebits += 1;
                }
            }
            codebits <<= 1;
        }
        codes
    }

    /// Write a RAR 2.9 LZSS table block using a simple uniform precode (symbols 0..16 len=5, 16..20 len=4? Better: exact Kraft sum 1).
    /// Precode lengths: 20 symbols -> 12 symbols of length 4 + 8 symbols of length 5: 12/16 + 8/32 = 1.0!
    fn write_v29_table(bw: &mut BitWriter, keep_old: bool, lengths: &[u8; HUFFMAN_TABLE_SIZE]) {
        bw.align_byte();
        bw.write_bits(0, 1); // is_ppmd_block = 0
        bw.write_bits(u32::from(keep_old), 1);

        // Precode: symbols 0..12 => len 4, symbols 12..20 => len 5 (exact complete tree!).
        let mut pre_lens = [0u8; MAX_PRECODE_SYMBOLS];
        for slot in &mut pre_lens[0..12] {
            *slot = 4;
        }
        for slot in &mut pre_lens[12..20] {
            *slot = 5;
        }
        for &l in &pre_lens {
            bw.write_bits(u32::from(l), 4);
        }
        let pre_codes = canonical_codes(&pre_lens);

        for &len in lengths {
            let (code, bits) = pre_codes[usize::from(len)];
            bw.write_bits(code, bits);
        }
    }

    /// Build a complete canonical length table for `n` active symbols (assigns depths so Kraft sum = 1).
    fn make_lengths_for_active(total: usize, active: &[usize]) -> Vec<u8> {
        let mut lens = vec![0u8; total];
        if active.is_empty() {
            return lens;
        }
        if active.len() == 1 {
            lens[active[0]] = 1;
            return lens;
        }
        // Build a balanced binary tree over `active`:
        // Smallest power of 2 >= active.len() is 2^k; first `2^k - active.len()` get len `k-1`, rest get len `k`.
        let k = (active.len().next_power_of_two().trailing_zeros()) as u8;
        let short_count = (1usize << k) - active.len();
        for (idx, &sym) in active.iter().enumerate() {
            lens[sym] = if idx < short_count { k - 1 } else { k };
        }
        lens
    }

    /// Write a RAR 2.0 LZSS table block.
    fn write_v20_table(
        bw: &mut BitWriter,
        audio: bool,
        keep_old: bool,
        channels: usize,
        lengths: &[u8],
    ) {
        bw.write_bits(u32::from(audio), 1);
        bw.write_bits(u32::from(keep_old), 1);
        if audio {
            bw.write_bits((channels - 1) as u32, 2);
        }
        // BC20 = 19 symbols: 13 of len 4 + 6 of len 5 -> 13/16 + 6/32 = 1.0!
        let mut pre_lens = [0u8; BC20];
        for slot in &mut pre_lens[0..13] {
            *slot = 4;
        }
        for slot in &mut pre_lens[13..19] {
            *slot = 5;
        }
        for &l in &pre_lens {
            bw.write_bits(u32::from(l), 4);
        }
        let pre_codes = canonical_codes(&pre_lens);
        for &l in lengths {
            let (code, bits) = pre_codes[usize::from(l)];
            bw.write_bits(code, bits);
        }
    }

    /// Encode a RAR3 VM bytecode instruction stream and prepend the XOR checksum byte.
    fn build_vm_bytecode(
        static_data: Option<&[u8]>,
        insn_writer: impl FnOnce(&mut BitWriter),
    ) -> Vec<u8> {
        let mut bw = BitWriter::new();
        if let Some(sd) = static_data {
            bw.write_bits(1, 1);
            bw.write_rarvm_num((sd.len() - 1) as u32);
            for &b in sd {
                bw.write_bits(u32::from(b), 8);
            }
        } else {
            bw.write_bits(0, 1);
        }
        insn_writer(&mut bw);
        let body = bw.finish();
        let mut xor = 0u8;
        for &b in &body {
            xor ^= b;
        }
        let mut out = Vec::with_capacity(1 + body.len());
        out.push(xor);
        out.extend_from_slice(&body);
        out
    }

    fn write_vm_op(bw: &mut BitWriter, op: VmOp, byte_mode: bool) {
        let code = op as u32;
        if code < 8 {
            bw.write_bits(code, 4);
        } else {
            bw.write_bits(code + 24, 6);
        }
        if op.has_byte_mode() {
            bw.write_bits(u32::from(byte_mode), 1);
        }
    }

    fn write_vm_reg(bw: &mut BitWriter, r: u32) {
        bw.write_bits(1, 1);
        bw.write_bits(r, 3);
    }

    fn write_vm_int(bw: &mut BitWriter, val: u32, byte_mode: bool) {
        bw.write_bits(0, 2);
        if byte_mode {
            bw.write_bits(val & 0xFF, 8);
        } else {
            bw.write_rarvm_num(val);
        }
    }

    fn write_vm_regmem(bw: &mut BitWriter, base: u32, disp: Option<u32>) {
        if let Some(d) = disp {
            bw.write_bits(0b0110, 4);
            bw.write_bits(base, 3);
            bw.write_rarvm_num(d);
        } else {
            bw.write_bits(0b010, 3);
            bw.write_bits(base, 3);
        }
    }

    fn write_vm_mem(bw: &mut BitWriter, addr: u32) {
        bw.write_bits(0b0111, 4);
        bw.write_rarvm_num(addr);
    }

    /// Encode a RAR3 filter descriptor (`symbol 257` payload) returning `(flags, desc_bytes)`.
    fn build_filter_descriptor(
        new_prog_idx: Option<u32>,
        rel_start: u32,
        block_len: Option<u32>,
        regs: &[(usize, u32)],
        bytecode: Option<&[u8]>,
        user_globals: Option<&[u8]>,
    ) -> (u8, Vec<u8>) {
        let mut flags = 0u8;
        let mut bw = BitWriter::new();
        if let Some(idx) = new_prog_idx {
            flags |= 0x80;
            bw.write_rarvm_num(idx);
        }
        bw.write_rarvm_num(rel_start);
        if let Some(bl) = block_len {
            flags |= 0x20;
            bw.write_rarvm_num(bl);
        }
        if !regs.is_empty() {
            flags |= 0x10;
            let mut mask = 0u32;
            for &(r, _) in regs {
                mask |= 1 << r;
            }
            bw.write_bits(mask, 7);
            for r in 0..7 {
                if let Some(&(_, v)) = regs.iter().find(|&&(ri, _)| ri == r) {
                    bw.write_rarvm_num(v);
                }
            }
        }
        if let Some(bc) = bytecode {
            bw.write_rarvm_num(bc.len() as u32);
            for &b in bc {
                bw.write_bits(u32::from(b), 8);
            }
        }
        if let Some(ug) = user_globals {
            flags |= 0x08;
            bw.write_rarvm_num(ug.len() as u32);
            for &b in ug {
                bw.write_bits(u32::from(b), 8);
            }
        }
        let desc = bw.finish();
        assert!(desc.len() <= 0xFFFF);
        if desc.len() < 7 {
            flags |= (desc.len() - 1) as u8;
        } else if desc.len() < 256 + 7 {
            flags |= 6;
        } else {
            flags |= 7;
        }
        (flags, desc)
    }

    fn write_filter_to_lzss(bw: &mut BitWriter, sym257: (u32, u32), flags: u8, desc: &[u8]) {
        bw.write_bits(sym257.0, sym257.1);
        bw.write_bits(u32::from(flags), 8);
        let low = flags & 7;
        if low == 6 {
            bw.write_bits((desc.len() - 7) as u32, 8);
        } else if low == 7 {
            bw.write_bits((desc.len() >> 8) as u32, 8);
            bw.write_bits((desc.len() & 0xFF) as u32, 8);
        }
        for &b in desc {
            bw.write_bits(u32::from(b), 8);
        }
    }

    // ---- Test-only RAR4 PPMd7 carryless encoder via decision probing ----

    struct TestRarRangeEnc {
        low: u32,
        range: u32,
        out: Vec<u8>,
    }

    impl TestRarRangeEnc {
        fn new() -> Self {
            Self {
                low: 0,
                range: 0xFFFF_FFFF,
                out: Vec::new(),
            }
        }

        fn normalize(&mut self) {
            loop {
                if (self.low ^ self.low.wrapping_add(self.range)) >= (1u32 << 24) {
                    if self.range >= 0x8000 {
                        break;
                    }
                    self.range = self.low.wrapping_neg() & 0x7FFF;
                }
                self.out.push((self.low >> 24) as u8);
                self.range <<= 8;
                self.low <<= 8;
            }
        }

        fn encode(&mut self, start: u32, size: u32, total: u32) {
            self.range /= total;
            self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
            self.range = self.range.wrapping_mul(size);
            self.normalize();
        }

        fn flush(mut self) -> Vec<u8> {
            for _ in 0..4 {
                self.out.push((self.low >> 24) as u8);
                self.low <<= 8;
            }
            self.out
        }
    }

    #[derive(Clone, Copy)]
    enum PpmdEvent {
        Threshold { start: u32, size: u32, total: u32 },
        Bit { bit: u32, size0: u32 },
    }

    struct DummyByteIn;
    impl ByteIn for DummyByteIn {
        fn read_byte(&mut self) -> u8 {
            0
        }
    }

    /// Replays recorded decisions and probes a candidate decision sequence for the next symbol.
    struct ProbeRangeDec<'a> {
        replay: &'a [PpmdEvent],
        replay_pos: usize,
        probe_counts: &'a [u32],
        probe_pos: usize,
        recorded: Vec<PpmdEvent>,
        last_total: u32,
    }

    impl PpmdRangeDecoder for ProbeRangeDec<'_> {
        fn get_threshold(&mut self, total: u32) -> Option<u32> {
            self.last_total = total;
            if self.replay_pos < self.replay.len() {
                let ev = self.replay[self.replay_pos];
                self.replay_pos += 1;
                match ev {
                    PpmdEvent::Threshold { start, .. } => Some(start),
                    PpmdEvent::Bit { .. } => None,
                }
            } else {
                let c = self
                    .probe_counts
                    .get(self.probe_pos)
                    .copied()
                    .unwrap_or(total - 1);
                self.probe_pos += 1;
                Some(c.min(total - 1))
            }
        }

        fn decode<R: ByteIn>(&mut self, _reader: &mut R, start: u32, size: u32) {
            if self.probe_pos > 0 {
                self.recorded.push(PpmdEvent::Threshold {
                    start,
                    size,
                    total: self.last_total,
                });
            }
        }

        fn decode_bit<R: ByteIn>(&mut self, _reader: &mut R, size0: u32) -> Result<u32, PpmdError> {
            if self.replay_pos < self.replay.len() {
                let ev = self.replay[self.replay_pos];
                self.replay_pos += 1;
                match ev {
                    PpmdEvent::Bit { bit, .. } => Ok(bit),
                    PpmdEvent::Threshold { .. } => Err(PpmdError::CorruptStream),
                }
            } else {
                let bit = self.probe_counts.get(self.probe_pos).copied().unwrap_or(1) & 1;
                self.probe_pos += 1;
                self.recorded.push(PpmdEvent::Bit { bit, size0 });
                Ok(bit)
            }
        }
    }

    /// Encode arbitrary byte slices for RAR4 PPMd7 (single or multi-block solid) by probing
    /// a tiny 64 KiB `Ppmd7` instance (identical state trajectory for short test inputs).
    fn encode_rar_ppmd_blocks(blocks: &[&[u8]], order: u32, init_esc: u8) -> Vec<Vec<u8>> {
        let mut all_events: Vec<PpmdEvent> = Vec::new();
        let mut out_blocks = Vec::with_capacity(blocks.len());
        let probe_mem = 64 * 1024u32;

        for &block in blocks {
            let mut enc = TestRarRangeEnc::new();
            for &target in block {
                let found = find_events_for_byte(&all_events, target, order, probe_mem, init_esc);
                for ev in &found {
                    match *ev {
                        PpmdEvent::Threshold { start, size, total } => {
                            enc.encode(start, size, total)
                        }
                        PpmdEvent::Bit { bit, size0 } => {
                            if bit == 0 {
                                enc.encode(0, size0, PPMD_BIN_SCALE);
                            } else {
                                enc.encode(size0, PPMD_BIN_SCALE - size0, PPMD_BIN_SCALE);
                            }
                        }
                    }
                }
                all_events.extend_from_slice(&found);
            }
            out_blocks.push(enc.flush());
        }
        out_blocks
    }

    fn find_events_for_byte(
        prefix: &[PpmdEvent],
        target: u8,
        order: u32,
        mem_size: u32,
        init_esc: u8,
    ) -> Vec<PpmdEvent> {
        // Explore escape depth 0, 1, 2, ...; at the active depth scan each distinct symbol interval.
        let mut escape_prefix: Vec<u32> = Vec::new();
        for _depth in 0..=order + 2 {
            // Try candidate counts starting from 0, jumping by `start + size` each time!
            let mut count = 0u32;
            loop {
                let mut probe_vec = escape_prefix.clone();
                probe_vec.push(count);
                let mut model = Ppmd7::construct();
                model.alloc(mem_size).unwrap();
                model.set_init_esc(u32::from(init_esc));
                model.init(order).unwrap();

                let mut dec = ProbeRangeDec {
                    replay: prefix,
                    replay_pos: 0,
                    probe_counts: &probe_vec,
                    probe_pos: 0,
                    recorded: Vec::new(),
                    last_total: 0,
                };
                let mut rdr = DummyByteIn;
                // Replay prefix symbols
                while dec.replay_pos < prefix.len() {
                    let _ = model.decode_symbol(&mut dec, &mut rdr).unwrap();
                }
                let sym = model.decode_symbol(&mut dec, &mut rdr).unwrap();
                if sym == Some(target) && dec.recorded.len() == escape_prefix.len() + 1 {
                    return dec.recorded;
                }
                // Inspect the decision taken at `escape_prefix.len()`.
                let ev = dec.recorded[escape_prefix.len()];
                match ev {
                    PpmdEvent::Bit { bit, .. } => {
                        if bit == 0 {
                            // Try bit 1 next (which is escape for binary context).
                            escape_prefix.push(1);
                            break;
                        } else {
                            escape_prefix.push(1);
                            break;
                        }
                    }
                    PpmdEvent::Threshold { start, size, total } => {
                        let next_c = start + size;
                        if next_c >= total {
                            // That was the escape interval; descend one order deeper.
                            escape_prefix.push(start);
                            break;
                        }
                        count = next_c;
                    }
                }
            }
        }
        panic!("could not find PPMd7 encoding for byte {target:#x}");
    }

    fn read_all_entries(archive_bytes: &[u8]) -> Vec<(String, u32, Vec<u8>, Option<String>)> {
        let mut reader = ArchiveReader::new();
        support_format_rar(&mut reader).unwrap();
        reader.open_memory(archive_bytes).unwrap();
        let mut out = Vec::new();
        while let Some((entry, _status)) = reader.next_header().unwrap() {
            assert_eq!(reader.format(), FormatCode::RAR);
            assert_eq!(reader.format_name(), Some("RAR"));
            let name = entry.pathname().unwrap_or("").to_string();
            let mode = entry.mode();
            let symlink = entry.symlink().map(str::to_string);
            let mut data = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = reader.read_data(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&tmp[..n]);
            }
            out.push((name, mode, data, symlink));
        }
        out
    }

    // ---- Tests ----

    #[test]
    fn bid_rar4_rar5_and_sfx() {
        // Plain RAR4 archive
        let mut rar4 = RAR_SIGNATURE.to_vec();
        rar4.extend_from_slice(&make_main_block(0));
        rar4.extend_from_slice(&make_endarc_block());

        let mut reader = ArchiveReader::new();
        support_format_rar(&mut reader).unwrap();
        reader.open_memory(&rar4).unwrap();
        assert!(reader.next_header().unwrap().is_none());
        assert_eq!(reader.format(), FormatCode::RAR);

        // RAR5 magic must NOT be claimed by RAR4
        let rar5 = b"Rar!\x1A\x07\x01\x00\x00\x00\x00\x00";
        let mut reader5 = ArchiveReader::new();
        support_format_rar(&mut reader5).unwrap();
        assert!(reader5.open_memory(rar5).is_err());

        // PE MZ SFX archive
        let mut pe_sfx = vec![0u8; 0x100];
        pe_sfx[0] = b'M';
        pe_sfx[1] = b'Z';
        pe_sfx.extend_from_slice(&rar4);
        let mut reader_pe = ArchiveReader::new();
        support_format_rar(&mut reader_pe).unwrap();
        reader_pe.open_memory(&pe_sfx).unwrap();
        assert!(reader_pe.next_header().unwrap().is_none());

        // ELF SFX archive with stored file
        let payload = b"hello from ELF SFX!";
        let mut elf_sfx = vec![0u8; 0x120];
        elf_sfx[0..4].copy_from_slice(b"\x7FELF");
        elf_sfx.extend_from_slice(RAR_SIGNATURE);
        elf_sfx.extend_from_slice(&make_main_block(0));
        elf_sfx.extend_from_slice(&make_file_block(
            b"sfx.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            payload.len() as u64,
            crc32(payload),
            payload,
            &[],
        ));
        elf_sfx.extend_from_slice(&make_endarc_block());
        let entries = read_all_entries(&elf_sfx);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "sfx.txt");
        assert_eq!(entries[0].2, payload);
    }

    #[test]
    fn stored_files_dir_symlink_unicode_exttime_large_and_newsub() {
        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(0));

        // NEWSUB metadata block (should be skipped cleanly)
        let newsub_payload = b"comment payload";
        let mut newsub_body = Vec::new();
        newsub_body.extend_from_slice(&(newsub_payload.len() as u32).to_le_bytes());
        newsub_body.extend_from_slice(&(newsub_payload.len() as u32).to_le_bytes());
        newsub_body.push(OS_UNIX);
        newsub_body.extend_from_slice(&crc32(newsub_payload).to_le_bytes());
        newsub_body.extend_from_slice(&0u32.to_le_bytes());
        newsub_body.push(29);
        newsub_body.push(COMPRESS_METHOD_STORE);
        newsub_body.extend_from_slice(&3u16.to_le_bytes());
        newsub_body.extend_from_slice(&0u32.to_le_bytes());
        newsub_body.extend_from_slice(b"CMT");
        arc.extend_from_slice(&make_block(NEWSUB_HEAD, 0, &newsub_body));
        arc.extend_from_slice(newsub_payload);

        // Directory (Windows attributes + backslash)
        arc.extend_from_slice(&make_file_block(
            b"sub\\dir",
            FILE_IS_DIRECTORY,
            OS_WIN32,
            FILE_ATTRIBUTE_DIRECTORY,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            0,
            0,
            &[],
            &[],
        ));

        // Stored file with FHD_LARGE, FHD_UNICODE (UTF-8), and FHD_EXTTIME
        let data = b"stored payload with extended time";
        let mut exttime = Vec::new();
        // flags: mtime present with +1s bit (0x8 | 0x4 | 0x1 -> 1 sub-second byte)
        exttime.extend_from_slice(&0xD000u16.to_le_bytes());
        exttime.push(0x42);
        arc.extend_from_slice(&make_file_block(
            "caf\u{00E9}\\file.txt".as_bytes(),
            FHD_LARGE | FHD_UNICODE | FHD_EXTTIME,
            OS_UNIX,
            AE_IFREG | 0o640,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            data.len() as u64,
            crc32(data),
            data,
            &exttime,
        ));

        // RAR compressed UTF-16BE filename (`dir\a.txt` with Unicode `é` = U+00E9)
        // ASCII part: `dir\`, then NUL, high_byte=0x00, flags: 0b00_00_00_00 (4 x case 0),
        // then 0b01_00_00_00 (1 x case 1: 0x00E9, 3 x case 0)
        let mut rar_u16_name = b"dir\\x".to_vec();
        rar_u16_name.push(0); // NUL separator
        rar_u16_name.push(0x00); // highbyte = 0x00
        rar_u16_name.push(0b00_00_00_00); // 4 ASCII chars via case 0: 'd','i','r','\\'
        rar_u16_name.extend_from_slice(b"dir\\");
        rar_u16_name.push(0b01_00_00_00); // case 1: (0x00, 0xE9) = 'é', then no more bytes
        rar_u16_name.push(0xE9);
        arc.extend_from_slice(&make_file_block(
            &rar_u16_name,
            FHD_UNICODE,
            OS_WIN32,
            0,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            0,
            0,
            &[],
            &[],
        ));

        // Unix symlink
        let link_target = b"caf\xC3\xA9/file.txt";
        arc.extend_from_slice(&make_file_block(
            b"link.txt",
            0,
            OS_UNIX,
            AE_IFLNK | 0o777,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            link_target.len() as u64,
            crc32(link_target),
            link_target,
            &[],
        ));

        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].0, "sub/dir");
        assert_eq!(entries[0].1, AE_IFDIR | 0o755);
        assert!(
            entries[1].0 == "caf\u{00E9}/file.txt" || entries[1].0 == "cafe\u{0301}/file.txt",
            "unexpected unicode pathname: {:?}",
            entries[1].0
        );
        assert_eq!(entries[1].1, AE_IFREG | 0o640);
        assert_eq!(entries[1].2, data);
        assert!(
            entries[2].0 == "dir/\u{00E9}" || entries[2].0 == "dir/e\u{0301}",
            "unexpected UTF-16BE pathname: {:?}",
            entries[2].0
        );
        assert_eq!(entries[3].0, "link.txt");
        assert_eq!(entries[3].1, AE_IFLNK | 0o777);
        assert!(
            entries[3].3.as_deref() == Some("caf\u{00E9}/file.txt")
                || entries[3].3.as_deref() == Some("cafe\u{0301}/file.txt"),
            "unexpected symlink target: {:?}",
            entries[3].3
        );
    }

    #[test]
    fn crc_mismatch_header_and_payload_rejected() {
        let payload = b"integrity check";
        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(0));
        arc.extend_from_slice(&make_file_block(
            b"badcrc.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            payload.len() as u64,
            crc32(payload) ^ 0xDEAD_BEEF,
            payload,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let mut reader = ArchiveReader::new();
        support_format_rar(&mut reader).unwrap();
        reader.open_memory(&arc).unwrap();
        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("badcrc.txt"));
        let mut buf = [0u8; 64];
        let mut err = None;
        loop {
            match reader.read_data(&mut buf) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        assert!(err.is_some(), "CRC mismatch must fail read_data");

        // Corrupt main header CRC
        let mut bad_hdr = RAR_SIGNATURE.to_vec();
        let mut main = make_main_block(0);
        main[0] ^= 0xFF;
        bad_hdr.extend_from_slice(&main);
        let mut reader2 = ArchiveReader::new();
        support_format_rar(&mut reader2).unwrap();
        reader2.open_memory(&bad_hdr).unwrap();
        assert!(reader2.next_header().is_err());

        // Compressed v29 payload CRC32 mismatch
        let exp = b"ABC";
        let m_lens = make_lengths_for_active(
            MAINCODE_SIZE,
            &[usize::from(b'A'), usize::from(b'B'), usize::from(b'C'), 256],
        );
        let mut tbl = [0u8; HUFFMAN_TABLE_SIZE];
        tbl[0..MAINCODE_SIZE].copy_from_slice(&m_lens);
        let mc = canonical_codes(&m_lens);
        let mut bw = BitWriter::new();
        write_v29_table(&mut bw, false, &tbl);
        for &b in exp {
            bw.write_bits(mc[usize::from(b)].0, mc[usize::from(b)].1);
        }
        bw.write_bits(mc[256].0, mc[256].1);
        bw.write_bits(0, 1);
        bw.write_bits(1, 1);
        let comp = bw.finish();

        let mut bad_comp = RAR_SIGNATURE.to_vec();
        bad_comp.extend_from_slice(&make_main_block(0));
        bad_comp.extend_from_slice(&make_file_block(
            b"badcomp.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            exp.len() as u64,
            crc32(exp) ^ 1,
            &comp,
            &[],
        ));
        bad_comp.extend_from_slice(&make_endarc_block());
        let mut reader3 = ArchiveReader::new();
        support_format_rar(&mut reader3).unwrap();
        reader3.open_memory(&bad_comp).unwrap();
        let _ = reader3.next_header().unwrap().unwrap();
        let mut b3 = [0u8; 32];
        assert!(reader3.read_data(&mut b3).is_err());
    }

    #[test]
    fn encryption_metadata_reporting() {
        // Encrypted main header (MHD_PASSWORD)
        let mut enc_main = RAR_SIGNATURE.to_vec();
        enc_main.extend_from_slice(&make_main_block(MHD_PASSWORD));
        let mut r1 = ArchiveReader::new();
        support_format_rar(&mut r1).unwrap();
        r1.open_memory(&enc_main).unwrap();
        assert!(r1.next_header().is_err());
        assert_eq!(r1.has_encrypted_entries(), EncryptionStatus::Encrypted);

        // Encrypted file header (FHD_PASSWORD): header succeeds with flag set, read_data fails
        let mut enc_file = RAR_SIGNATURE.to_vec();
        enc_file.extend_from_slice(&make_main_block(0));
        enc_file.extend_from_slice(&make_file_block(
            b"secret.bin",
            FHD_PASSWORD,
            OS_UNIX,
            AE_IFREG | 0o600,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            4,
            0,
            b"xxxx",
            &[],
        ));
        enc_file.extend_from_slice(&make_endarc_block());

        let mut r2 = ArchiveReader::new();
        support_format_rar(&mut r2).unwrap();
        r2.open_memory(&enc_file).unwrap();
        let (entry, _) = r2.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("secret.bin"));
        assert!(entry.is_data_encrypted());
        assert_eq!(r2.has_encrypted_entries(), EncryptionStatus::Encrypted);
        let mut buf = [0u8; 16];
        assert!(r2.read_data(&mut buf).is_err());
    }

    #[test]
    fn stored_seek_and_multivolume_split() {
        let part1 = b"0123456789";
        let part2 = b"ABCDEFGHIJ";
        let full = b"0123456789ABCDEFGHIJ";

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(MHD_VOLUME));
        arc.extend_from_slice(&make_file_block(
            b"split.bin",
            FHD_SPLIT_AFTER,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            full.len() as u64,
            crc32(full),
            part1,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());
        // Volume 2 concatenated
        arc.extend_from_slice(RAR_SIGNATURE);
        arc.extend_from_slice(&make_main_block(MHD_VOLUME));
        arc.extend_from_slice(&make_file_block(
            b"split.bin",
            FHD_SPLIT_BEFORE,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            full.len() as u64,
            crc32(full),
            part2,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        // Read all across volumes
        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "split.bin");
        assert_eq!(entries[0].2, full);

        // Seek within stored single-volume entry
        let mut single = RAR_SIGNATURE.to_vec();
        single.extend_from_slice(&make_main_block(0));
        single.extend_from_slice(&make_file_block(
            b"seek.bin",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            full.len() as u64,
            crc32(full),
            full,
            &[],
        ));
        single.extend_from_slice(&make_endarc_block());

        let mut reader = ArchiveReader::new();
        support_format_rar(&mut reader).unwrap();
        reader.open_memory(&single).unwrap();
        let _ = reader.next_header().unwrap().unwrap();
        let pos = reader.seek_data(10, SeekWhence::Start).unwrap();
        assert_eq!(pos, 10);
        let mut tail = [0u8; 10];
        let n = reader.read_data(&mut tail).unwrap();
        assert_eq!(n, 10);
        assert_eq!(&tail, b"ABCDEFGHIJ");
    }

    #[test]
    fn lzss_v29_matches_short_repeat_lowoffset_and_table_switch() {
        // Expected output:
        // "ABCD" (4 literals)
        // + normal match(offs=4, len=4) -> "ABCD" ("ABCDABCD")
        // + repeat last (sym 258: offs=4, len=4) -> "ABCD" ("ABCDABCDABCD")
        // + short match (sym 263 + 2 bits = 3 => offs=4, len=2) -> "AB" ("ABCDABCDABCDAB")
        // + oldoffset[0] (sym 259, length sym 1 => len=3, offs=4) -> "CDA" ("ABCDABCDABCDABCDA")
        // + table switch (sym 256 + 1) -> literal 'Z' -> "ABCDABCDABCDABCDAZ"
        let expected = b"ABCDABCDABCDABCDAZ";

        let main_active = vec![
            usize::from(b'A'),
            usize::from(b'B'),
            usize::from(b'C'),
            usize::from(b'D'),
            256,
            258,
            259,
            263,
            272, // len = lengthbases[1] + 3 = 4
        ];
        let offs_active = vec![3]; // offsetbases[3] + 1 = 4, bits = 0
        let len_active = vec![1]; // lengthbases[1] + 2 = 3, bits = 0

        let main_lens = make_lengths_for_active(MAINCODE_SIZE, &main_active);
        let offs_lens = make_lengths_for_active(OFFSETCODE_SIZE, &offs_active);
        let low_lens = make_lengths_for_active(LOWOFFSETCODE_SIZE, &[0, 1]);
        let len_lens = make_lengths_for_active(LENGTHCODE_SIZE, &len_active);

        let mut tbl1 = [0u8; HUFFMAN_TABLE_SIZE];
        tbl1[0..MAINCODE_SIZE].copy_from_slice(&main_lens);
        tbl1[MAINCODE_SIZE..MAINCODE_SIZE + OFFSETCODE_SIZE].copy_from_slice(&offs_lens);
        tbl1[MAINCODE_SIZE + OFFSETCODE_SIZE..MAINCODE_SIZE + OFFSETCODE_SIZE + LOWOFFSETCODE_SIZE]
            .copy_from_slice(&low_lens);
        tbl1[MAINCODE_SIZE + OFFSETCODE_SIZE + LOWOFFSETCODE_SIZE..].copy_from_slice(&len_lens);

        let mc = canonical_codes(&main_lens);
        let oc = canonical_codes(&offs_lens);
        let lc = canonical_codes(&len_lens);

        let mut bw = BitWriter::new();
        write_v29_table(&mut bw, false, &tbl1);

        // Emit A, B, C, D
        for &ch in b"ABCD" {
            let (c, b) = mc[usize::from(ch)];
            bw.write_bits(c, b);
        }
        // Normal match: sym 272 (len=4), offs_sym 3 (offs=4)
        bw.write_bits(mc[272].0, mc[272].1);
        bw.write_bits(oc[3].0, oc[3].1);
        // Repeat last match: sym 258 (offs=4, len=4)
        bw.write_bits(mc[258].0, mc[258].1);
        // Short match: sym 263 + 2 bits = 3 -> offs = 0+1+3 = 4, len = 2
        bw.write_bits(mc[263].0, mc[263].1);
        bw.write_bits(3, 2);
        // Repeat oldoffset[0] (=4): sym 259, length sym 1 -> len = 3
        bw.write_bits(mc[259].0, mc[259].1);
        bw.write_bits(lc[1].0, lc[1].1);
        // Mid-stream table switch: sym 256 + bit 1 (same file, new table)
        bw.write_bits(mc[256].0, mc[256].1);
        bw.write_bits(1, 1);

        // Second table: just literal 'Z' and sym 256
        let main2_lens = make_lengths_for_active(MAINCODE_SIZE, &[usize::from(b'Z'), 256]);
        let mut tbl2 = [0u8; HUFFMAN_TABLE_SIZE];
        tbl2[0..MAINCODE_SIZE].copy_from_slice(&main2_lens);
        let mc2 = canonical_codes(&main2_lens);
        write_v29_table(&mut bw, false, &tbl2);
        bw.write_bits(mc2[usize::from(b'Z')].0, mc2[usize::from(b'Z')].1);
        // End of file marker: sym 256 + 0 (newfile) + 1 (start_new_table)
        bw.write_bits(mc2[256].0, mc2[256].1);
        bw.write_bits(0, 1);
        bw.write_bits(1, 1);

        let compressed = bw.finish();

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(0));
        arc.extend_from_slice(&make_file_block(
            b"v29.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            expected.len() as u64,
            crc32(expected),
            &compressed,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].2, expected);
    }

    #[test]
    fn lzss_v29_solid_archive_sequential_and_skip() {
        // File 1: "HELLO_SOLID_" (12 bytes)
        // File 2 (FHD_SOLID): match(offs=12, len=12) referencing File 1 + "WORLD" -> "HELLO_SOLID_WORLD" (17 bytes)
        let f1_exp = b"HELLO_SOLID_";
        let f2_exp = b"HELLO_SOLID_WORLD";

        let main1_active: Vec<usize> = vec![
            usize::from(b'H'),
            usize::from(b'E'),
            usize::from(b'L'),
            usize::from(b'O'),
            usize::from(b'_'),
            usize::from(b'S'),
            usize::from(b'I'),
            usize::from(b'D'),
            256,
        ];
        let m1_lens = make_lengths_for_active(MAINCODE_SIZE, &main1_active);
        let mut tbl1 = [0u8; HUFFMAN_TABLE_SIZE];
        tbl1[0..MAINCODE_SIZE].copy_from_slice(&m1_lens);
        let mc1 = canonical_codes(&m1_lens);

        let mut bw1 = BitWriter::new();
        write_v29_table(&mut bw1, false, &tbl1);
        for &b in f1_exp {
            bw1.write_bits(mc1[usize::from(b)].0, mc1[usize::from(b)].1);
        }
        // End of file 1 -> newfile=1, newtable=1
        bw1.write_bits(mc1[256].0, mc1[256].1);
        bw1.write_bits(0, 1);
        bw1.write_bits(1, 1);
        let c1 = bw1.finish();

        // File 2: normal match len=12 (sym 271 + 8 => base 8 + 3 = 11 + 1 bit(1) = 12),
        // offs=12 (offs_sym 6 => base 8 + 1 = 9 + 2 bits(3) = 12) + "WORLD"
        let main2_active: Vec<usize> = vec![
            usize::from(b'W'),
            usize::from(b'O'),
            usize::from(b'R'),
            usize::from(b'L'),
            usize::from(b'D'),
            256,
            271 + 8, // len base 8 + 3 = 11, 1 extra bit
        ];
        let m2_lens = make_lengths_for_active(MAINCODE_SIZE, &main2_active);
        let o2_lens = make_lengths_for_active(OFFSETCODE_SIZE, &[6]); // base 8 + 1 = 9, 2 extra bits
        let mut tbl2 = [0u8; HUFFMAN_TABLE_SIZE];
        tbl2[0..MAINCODE_SIZE].copy_from_slice(&m2_lens);
        tbl2[MAINCODE_SIZE..MAINCODE_SIZE + OFFSETCODE_SIZE].copy_from_slice(&o2_lens);
        let mc2 = canonical_codes(&m2_lens);
        let oc2 = canonical_codes(&o2_lens);

        let mut bw2 = BitWriter::new();
        write_v29_table(&mut bw2, false, &tbl2);
        bw2.write_bits(mc2[271 + 8].0, mc2[271 + 8].1);
        bw2.write_bits(1, 1); // len = 12
        bw2.write_bits(oc2[6].0, oc2[6].1);
        bw2.write_bits(3, 2); // offs = 12
        for &b in b"WORLD" {
            bw2.write_bits(mc2[usize::from(b)].0, mc2[usize::from(b)].1);
        }
        bw2.write_bits(mc2[256].0, mc2[256].1);
        bw2.write_bits(0, 1);
        bw2.write_bits(1, 1);
        let c2 = bw2.finish();

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(MHD_SOLID));
        arc.extend_from_slice(&make_file_block(
            b"first.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f1_exp.len() as u64,
            crc32(f1_exp),
            &c1,
            &[],
        ));
        arc.extend_from_slice(&make_file_block(
            b"second.txt",
            FHD_SOLID,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f2_exp.len() as u64,
            crc32(f2_exp),
            &c2,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        // 1. Sequential extraction of both solid entries
        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].2, f1_exp);
        assert_eq!(entries[1].2, f2_exp);

        // 2. Skip first solid entry and still accurately extract second solid entry!
        let mut reader = ArchiveReader::new();
        support_format_rar(&mut reader).unwrap();
        reader.open_memory(&arc).unwrap();
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("first.txt"));
        // Do NOT read e1 data; advance straight to e2 (triggers read_data_skip).
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("second.txt"));
        let mut got2 = Vec::new();
        let mut tmp = [0u8; 64];
        loop {
            let n = reader.read_data(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            got2.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(got2, f2_exp);
    }

    #[test]
    fn lzss_v20_normal_and_solid_and_audio() {
        // Test LZSS v20: "XYZ" + normal match(offs=3, len=3) + short match(offs=3, len=2) + repeat old_dist(offs=3, len=3)
        // => "XYZ" + "XYZ" + "XY" + "ZXY" = "XYZXYZXYZXY" (11 bytes)
        let f1_exp = b"XYZXYZXYZXY";
        // Solid file 2: symbol 269 (new table) + match(offs=11, len=6) from file 1 -> "XYZXYZ"
        let f2_exp = b"XYZXYZ";

        let ld_active = vec![
            usize::from(b'X'),
            usize::from(b'Y'),
            usize::from(b'Z'),
            257, // repeat old_dist[-1]
            261, // short match (base 0 + 1, 2 bits)
            269, // read_tables_v20
            270, // normal match len = 3
        ];
        let dd_active = vec![2]; // offs = 2 + 1 = 3, 0 bits
        let rd_active = vec![1]; // len = 1 + 2 = 3, 0 bits

        let ld_lens = make_lengths_for_active(NC20, &ld_active);
        let dd_lens = make_lengths_for_active(DC20, &dd_active);
        let rd_lens = make_lengths_for_active(RC20, &rd_active);
        let mut tbl1 = Vec::with_capacity(HUFFMAN20_TABLE_SIZE);
        tbl1.extend_from_slice(&ld_lens);
        tbl1.extend_from_slice(&dd_lens);
        tbl1.extend_from_slice(&rd_lens);

        let ld_c = canonical_codes(&ld_lens);
        let dd_c = canonical_codes(&dd_lens);
        let rd_c = canonical_codes(&rd_lens);

        let mut bw1 = BitWriter::new();
        write_v20_table(&mut bw1, false, false, 1, &tbl1);
        for &ch in b"XYZ" {
            bw1.write_bits(ld_c[usize::from(ch)].0, ld_c[usize::from(ch)].1);
        }
        // Normal match: sym 270 (len=3), dd 2 (offs=3)
        bw1.write_bits(ld_c[270].0, ld_c[270].1);
        bw1.write_bits(dd_c[2].0, dd_c[2].1);
        // Short match: sym 261 + 2 bits(2) => offs=3, len=2
        bw1.write_bits(ld_c[261].0, ld_c[261].1);
        bw1.write_bits(2, 2);
        // Repeat old_dist (offs=3): sym 257, rd 1 => len=3
        bw1.write_bits(ld_c[257].0, ld_c[257].1);
        bw1.write_bits(rd_c[1].0, rd_c[1].1);
        let c1 = bw1.finish();

        // File 2 (solid v20): starts with sym 269 (new table), then normal match(offs=11, len=6)
        let ld2_lens = make_lengths_for_active(NC20, &[270 + 3]); // len = 3 + 3 = 6
        let dd2_lens = make_lengths_for_active(DC20, &[6]); // offs = 8 + 1 + 2bits(2) = 11
        let rd2_lens = make_lengths_for_active(RC20, &[0]);
        let mut tbl2 = Vec::with_capacity(HUFFMAN20_TABLE_SIZE);
        tbl2.extend_from_slice(&ld2_lens);
        tbl2.extend_from_slice(&dd2_lens);
        tbl2.extend_from_slice(&rd2_lens);
        let ld2_c = canonical_codes(&ld2_lens);
        let dd2_c = canonical_codes(&dd2_lens);

        let mut bw2 = BitWriter::new();
        // Switch table using existing ld_c[269]!
        bw2.write_bits(ld_c[269].0, ld_c[269].1);
        write_v20_table(&mut bw2, false, false, 1, &tbl2);
        bw2.write_bits(ld2_c[270 + 3].0, ld2_c[270 + 3].1);
        bw2.write_bits(dd2_c[6].0, dd2_c[6].1);
        bw2.write_bits(2, 2); // offs = 8 + 1 + 2 = 11
        let c2 = bw2.finish();

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(MHD_SOLID));
        arc.extend_from_slice(&make_file_block(
            b"v20_1.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            UNP_VER_20,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f1_exp.len() as u64,
            crc32(f1_exp),
            &c1,
            &[],
        ));
        arc.extend_from_slice(&make_file_block(
            b"v20_2.txt",
            FHD_SOLID,
            OS_UNIX,
            AE_IFREG | 0o644,
            UNP_VER_20,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f2_exp.len() as u64,
            crc32(f2_exp),
            &c2,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].2, f1_exp);
        assert_eq!(entries[1].2, f2_exp);

        // Also test RAR 2.0 audio block (1 channel, constant delta 0 -> predicts 0, or delta (-10 & 0xFF) -> 10)
        let mut aud_state = AudioVariables20::default();
        let mut ch_delta = 0i32;
        let deltas = [0u8, 0xF6, 0x05, 0x00, 0xFE, 0x03];
        let aud_exp: Vec<u8> = deltas
            .iter()
            .map(|&d| aud_state.decode_with_channel_delta(i32::from(d), &mut ch_delta))
            .collect();
        let md_active: Vec<usize> = vec![0x00, 0x03, 0x05, 0xF6, 0xFE];
        let md_lens = make_lengths_for_active(MC20, &md_active);
        let md_c = canonical_codes(&md_lens);
        let mut bwa = BitWriter::new();
        write_v20_table(&mut bwa, true, false, 1, &md_lens);
        for &d in &deltas {
            bwa.write_bits(md_c[usize::from(d)].0, md_c[usize::from(d)].1);
        }
        let ca = bwa.finish();

        let mut arc_aud = RAR_SIGNATURE.to_vec();
        arc_aud.extend_from_slice(&make_main_block(0));
        arc_aud.extend_from_slice(&make_file_block(
            b"audio.raw",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            UNP_VER_20,
            COMPRESS_METHOD_GOOD,
            0x5421_0000,
            aud_exp.len() as u64,
            crc32(&aud_exp),
            &ca,
            &[],
        ));
        arc_aud.extend_from_slice(&make_endarc_block());
        let aud_entries = read_all_entries(&arc_aud);
        assert_eq!(aud_entries[0].2, aud_exp);
    }

    #[test]
    fn lzss_v15_adaptive_and_solid() {
        // Encode a valid RAR 1.5 bitstream exercising GetFlagsBuf, HuffDecode (literals),
        // ShortLZ (short match), and solid file continuation!
        //
        // Initial state of Unpack15:
        // - nlzb = 0x80, nhfb = 0x80 => nlzb <= nhfb (so flag bit '1' -> HuffDecode, '01' -> LongLZ, '00' -> ShortLZ)
        // - ch_set_c[i] = ((255 - i) << 8), so ch_set_c[0] >> 8 = 0xFF (8 consecutive '1' bits => 8 literals!)
        //   Wait: DEC_HF2 = [0x1000, ...], START_HF2 = 5 => code 0b00000 (5 zeros) decodes place 0 -> flag_buf = 0xFF!
        // - In HuffDecode, avr_plc = 0x3500 (<= 0x35FF, > 0x0DFF) => uses START_HF1 = 5, DEC_HF1 = [0x2000, ...], POS_HF1[5] = 0
        //   Let's encode 4 literals + short match!
        //   Actually: flag_buf = 0xF0 (1,1,1,1,0,0,0,0) = 255 - 0xF0 = 15 => ch_set_c[15] >> 8 = 0xF0!
        //   Even cleaner: pick 0xF0 = 0b1111_0000 (4 literals, then 2 ShortLZs!).
        //   Let's verify exact DecodeNum inverse for any place in [0..255]:
        fn encode_v15_num(
            bw: &mut BitWriter,
            target: u32,
            start_pos: u32,
            dec_tab: &[u32],
            pos_tab: &[u32],
        ) {
            for i in 0..dec_tab.len() {
                let bits = start_pos + i as u32;
                let prev = if i == 0 { 0 } else { dec_tab[i - 1] };
                let hi = dec_tab[i];
                if hi <= prev {
                    continue;
                }
                let hi_lim = if hi == 0xFFFF { 0xFFF0 } else { hi - 1 };
                let shift = 16 - bits;
                let base = pos_tab[bits as usize];
                let max_val = base + ((hi_lim - prev) >> shift);
                if target >= base && target <= max_val {
                    let num = prev + ((target - base) << shift);
                    bw.write_bits(num >> (16 - bits), bits);
                    return;
                }
            }
            panic!("cannot encode v15 num {target}");
        }

        // Simulate Unpack15 encoder state to build an exact RAR 1.5 compressed stream!
        let mut sim = Unpack15State::default();
        let mut bw1 = BitWriter::new();

        // Flag byte 0xFC = 0b1111_1100: 6 HuffDecode literals ('A','B','C','D','E','F') + 1 ShortLZ (len=3, dist=6 -> "ABC")
        // Wait: after 6 literals, flag_buf bits left: 0, 0 -> ShortLZ!
        let flag_place = sim.ch_set_c.iter().position(|&x| (x >> 8) == 0xFC).unwrap();
        encode_v15_num(&mut bw1, flag_place as u32, START_HF2, &DEC_HF2, &POS_HF2);
        Unpack15State::bump_place(&mut sim.ch_set_c, &mut sim.n_to_pl_c, flag_place);

        for &lit in b"ABCDEF" {
            let place = sim
                .ch_set
                .iter()
                .position(|&x| (x >> 8) == u16::from(lit))
                .unwrap() as u32;
            let (sp, dt, pt): (u32, &[u32], &[u32]) = if sim.avr_plc > 0x75FF {
                (START_HF4, &DEC_HF4, &POS_HF4)
            } else if sim.avr_plc > 0x5DFF {
                (START_HF3, &DEC_HF3, &POS_HF3)
            } else if sim.avr_plc > 0x35FF {
                (START_HF2, &DEC_HF2, &POS_HF2)
            } else if sim.avr_plc > 0x0DFF {
                (START_HF1, &DEC_HF1, &POS_HF1)
            } else {
                (START_HF0, &DEC_HF0, &POS_HF0)
            };
            encode_v15_num(&mut bw1, place, sp, dt, pt);
            sim.avr_plc = (sim.avr_plc + place).wrapping_sub(sim.avr_plc >> 8);
            Unpack15State::bump_place(&mut sim.ch_set, &mut sim.n_to_pl, place as usize);
        }

        // Now ShortLZ: len_place = 1 (len = 1 + 2 = 3): SHORT_LEN1[1] = 3, SHORT_XOR1[1] = 0xA0 (top 3 bits = 0b101)
        bw1.write_bits(SHORT_XOR1[1] >> (8 - SHORT_LEN1[1]), SHORT_LEN1[1]);
        // dist = 6 => distance = 5 (since emit uses distance + 1): ch_set_a[5] == 5
        let dplace = sim.ch_set_a.iter().position(|&x| x == 5).unwrap();
        encode_v15_num(&mut bw1, dplace as u32, START_HF2, &DEC_HF2, &POS_HF2);
        sim.ch_set_a.swap(dplace, dplace - 1);

        let c1 = bw1.finish();
        let f1_exp = b"ABCDEFABC";

        // File 2 (solid v15): reuse window from File 1 via ShortLZ (flag_buf = 0x00 -> 4 ShortLZs)
        // First ShortLZ: len_place = 2 (len = 4, SHORT_LEN1[2]=4, SHORT_XOR1[2]=0xD0 -> 0b1101), dist = 9 (distance = 8 -> "ABCD")
        let mut bw2 = BitWriter::new();
        let flag_place2 = sim.ch_set_c.iter().position(|&x| (x >> 8) == 0x00).unwrap();
        encode_v15_num(&mut bw2, flag_place2 as u32, START_HF2, &DEC_HF2, &POS_HF2);
        bw2.write_bits(SHORT_XOR1[2] >> (8 - SHORT_LEN1[2]), SHORT_LEN1[2]);
        let dplace2 = sim.ch_set_a.iter().position(|&x| x == 8).unwrap();
        encode_v15_num(&mut bw2, dplace2 as u32, START_HF2, &DEC_HF2, &POS_HF2);
        let c2 = bw2.finish();
        let f2_exp = b"ABCD";

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(MHD_SOLID));
        arc.extend_from_slice(&make_file_block(
            b"v15_1.txt",
            0,
            OS_MSDOS,
            0,
            UNP_VER_15,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f1_exp.len() as u64,
            crc32(f1_exp),
            &c1,
            &[],
        ));
        arc.extend_from_slice(&make_file_block(
            b"v15_2.txt",
            FHD_SOLID,
            OS_MSDOS,
            0,
            UNP_VER_15,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f2_exp.len() as u64,
            crc32(f2_exp),
            &c2,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].2, f1_exp);
        assert_eq!(entries[1].2, f2_exp);
    }

    #[test]
    fn ppmd7_single_escapes_and_solid_archive() {
        // Test PPMd7 with:
        // - File 1: "PPMD!" + escape(5, 2) -> RLE '!' * 6 + escape(2) EOD => "PPMD!!!!!!!" (11 bytes)
        // - File 2 (FHD_SOLID, ppmd_flags & 0x20 == 0 reusing model!): "SOLID" + escape(2) EOD => "SOLID" (5 bytes)
        let esc: u8 = 0x02;
        let order: u32 = 4;
        // File 1 emits exact `unp_size` (11 bytes) via 5 literals + RLE escape(5, 2) -> 6 '!'s,
        // followed by the standard RAR3/RAR4 trailing `(esc, 2)` EOD marker.
        // File 2 continues from the exact same PPMd7 model state (ppmd_flags & 0x20 == 0).
        let block1_syms: Vec<u8> = vec![b'P', b'P', b'M', b'D', b'!', esc, 5, 2, esc, 2];
        let block2_syms: Vec<u8> = vec![b'S', b'O', b'L', b'I', b'D', esc, 2];

        let encoded = encode_rar_ppmd_blocks(&[&block1_syms, &block2_syms], order, esc);

        // File 1 header: bit 1 (is_ppmd) | 7-bit flags: 0x20 (reset+alloc) | 0x40 (esc byte) | (order - 1)
        let mut bw1 = BitWriter::new();
        bw1.write_bits(1, 1);
        bw1.write_bits(0x20 | 0x40 | (order - 1), 7);
        bw1.write_bits(0, 8); // (0 + 1) MB = 1 MiB
        bw1.write_bits(u32::from(esc), 8);
        let mut c1 = bw1.finish();
        c1.extend_from_slice(&encoded[0]);

        // File 2 header: bit 1 (is_ppmd) | 7-bit flags: 0x00 (reuse existing PPMd7 model!)
        let mut bw2 = BitWriter::new();
        bw2.write_bits(1, 1);
        bw2.write_bits(0, 7);
        let mut c2 = bw2.finish();
        c2.extend_from_slice(&encoded[1]);

        let f1_exp = b"PPMD!!!!!!!";
        let f2_exp = b"SOLID";

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(MHD_SOLID));
        arc.extend_from_slice(&make_file_block(
            b"ppmd1.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_BEST,
            0x5421_0000,
            f1_exp.len() as u64,
            crc32(f1_exp),
            &c1,
            &[],
        ));
        arc.extend_from_slice(&make_file_block(
            b"ppmd2.txt",
            FHD_SOLID,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_BEST,
            0x5421_0000,
            f2_exp.len() as u64,
            crc32(f2_exp),
            &c2,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].2, f1_exp);
        assert_eq!(entries[1].2, f2_exp);
    }

    #[test]
    fn rar_vm_custom_bytecode_filter_in_lzss_and_step_limit() {
        // Custom RAR VM bytecode filter: XORs every byte in [0..r4] with 0x5A,
        // writes output address = 0 to [0x3C020] and length = r4 to [0x3C024], then RET!
        //
        // Instructions:
        //   0: MOV r0, 0
        //   1: CMP r0, r4
        //   2: JAE 6  (abs target = 256 + 6)
        //   3: XOR.B [r0], 0x5A
        //   4: INC r0
        //   5: JMP 1  (abs target = 256 + 1)
        //   6: MOV [0x3C020], 0
        //   7: MOV [0x3C024], r4
        //   8: RET
        let xor_bc = build_vm_bytecode(None, |bw| {
            // 0: MOV r0, 0
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_reg(bw, 0);
            write_vm_int(bw, 0, false);
            // 1: CMP r0, r4
            write_vm_op(bw, VmOp::Cmp, false);
            write_vm_reg(bw, 0);
            write_vm_reg(bw, 4);
            // 2: JAE 6
            write_vm_op(bw, VmOp::Jae, false);
            write_vm_int(bw, 256 + 6, false);
            // 3: XOR.B [r0], 0x5A
            write_vm_op(bw, VmOp::Xor, true);
            write_vm_regmem(bw, 0, None);
            write_vm_int(bw, 0x5A, true);
            // 4: INC r0
            write_vm_op(bw, VmOp::Inc, false);
            write_vm_reg(bw, 0);
            // 5: JMP 1
            write_vm_op(bw, VmOp::Jmp, false);
            write_vm_int(bw, 256 + 1, false);
            // 6: MOV [0x3C020], 0
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x20) as u32);
            write_vm_int(bw, 0, false);
            // 7: MOV [0x3C01C], r4
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x1C) as u32);
            write_vm_reg(bw, 4);
            // 8: RET
            write_vm_op(bw, VmOp::Ret, false);
        });

        let expected = b"HELLO_RAR_VM";
        let raw_xored: Vec<u8> = expected.iter().map(|&b| b ^ 0x5A).collect();

        let (f_flags, f_desc) = build_filter_descriptor(
            Some(0),
            0,
            Some(raw_xored.len() as u32),
            &[],
            Some(&xor_bc),
            None,
        );

        let mut active: Vec<usize> = raw_xored.iter().map(|&b| usize::from(b)).collect();
        active.push(256);
        active.push(257);
        active.sort_unstable();
        active.dedup();
        let m_lens = make_lengths_for_active(MAINCODE_SIZE, &active);
        let mut tbl = [0u8; HUFFMAN_TABLE_SIZE];
        tbl[0..MAINCODE_SIZE].copy_from_slice(&m_lens);
        let mc = canonical_codes(&m_lens);

        let mut bw = BitWriter::new();
        write_v29_table(&mut bw, false, &tbl);
        write_filter_to_lzss(&mut bw, mc[257], f_flags, &f_desc);
        for &b in &raw_xored {
            bw.write_bits(mc[usize::from(b)].0, mc[usize::from(b)].1);
        }
        bw.write_bits(mc[256].0, mc[256].1);
        bw.write_bits(0, 1);
        bw.write_bits(1, 1);
        let compressed = bw.finish();

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(0));
        arc.extend_from_slice(&make_file_block(
            b"filtered.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            expected.len() as u64,
            crc32(expected),
            &compressed,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].2, expected);

        // Now verify infinite-loop VM bytecode hits step bound cleanly!
        let loop_bc = build_vm_bytecode(None, |bw| {
            // 0: JMP 0 (abs target = 256)
            write_vm_op(bw, VmOp::Jmp, false);
            write_vm_int(bw, 256, false);
        });
        let mut prog = compile_program(&loop_bc).expect("compile infinite loop");
        let mut vm = RarVirtualMachine::default();
        let mut flt = RarFilter {
            id: 0,
            prog_index: 0,
            initial_registers: [
                0,
                0,
                0,
                PROGRAM_SYSTEM_GLOBAL_ADDRESS as u32,
                4,
                0,
                0,
                VM_MEMORY_SIZE as u32,
            ],
            global_data: vec![0u8; PROGRAM_SYSTEM_GLOBAL_SIZE],
            block_start_pos: 0,
            block_length: 4,
            filtered_block_address: 0,
            filtered_block_length: 0,
        };
        let err = vm
            .execute_bytecode(&mut prog, &mut flt, 0, 1000)
            .unwrap_err();
        assert!(
            err.message().contains("maximum step limit"),
            "unexpected error: {}",
            err.message()
        );
    }

    #[test]
    fn standard_vm_filters_delta_e8_rgb_audio() {
        // Delta filter (2 channels)
        let mut vm = RarVirtualMachine::default();
        let orig = [10u8, 20, 13, 25, 16, 30];
        // Delta encode: channel 0 (10, 13, 16) -> deltas (-10, -3, -3); channel 1 (20, 25, 30) -> (-20, -5, -5)
        let encoded = [
            0u8.wrapping_sub(10),
            10u8.wrapping_sub(13),
            13u8.wrapping_sub(16),
            0u8.wrapping_sub(20),
            20u8.wrapping_sub(25),
            25u8.wrapping_sub(30),
        ];
        vm.memory[..encoded.len()].copy_from_slice(&encoded);
        let mut f = RarFilter {
            id: 0,
            prog_index: 0,
            initial_registers: [
                2,
                0,
                0,
                0,
                encoded.len() as u32,
                0,
                0,
                VM_MEMORY_SIZE as u32,
            ],
            global_data: vec![0u8; PROGRAM_SYSTEM_GLOBAL_SIZE],
            block_start_pos: 0,
            block_length: encoded.len() as u32,
            filtered_block_address: 0,
            filtered_block_length: 0,
        };
        assert!(execute_filter_delta(&mut f, &mut vm));
        let a = f.filtered_block_address as usize;
        let l = f.filtered_block_length as usize;
        assert_eq!(&vm.memory[a..a + l], &orig);

        // E8 filter: 0xE8 at offset 0 with encoded absolute address 0x100 -> decoded relative = 0x100 - (0 + 0 + 1) = 0xFF
        let mut vm_e8 = RarVirtualMachine::default();
        vm_e8.memory[0] = 0xE8;
        le32enc(&mut vm_e8.memory[1..5], 0x100);
        vm_e8.memory[5] = 0x90;
        let mut f_e8 = RarFilter {
            id: 0,
            prog_index: 0,
            initial_registers: [0, 0, 0, 0, 6, 0, 0, VM_MEMORY_SIZE as u32],
            global_data: vec![0u8; PROGRAM_SYSTEM_GLOBAL_SIZE],
            block_start_pos: 0,
            block_length: 6,
            filtered_block_address: 0,
            filtered_block_length: 0,
        };
        assert!(execute_filter_e8(&mut f_e8, &mut vm_e8, 0, false));
        assert_eq!(vm_e8.read_u32(1), 0xFF);
        assert_eq!(vm_e8.memory[5], 0x90);

        // RGB filter smoke check (3 bytes, stride=3, byteoffset=0)
        let mut vm_rgb = RarVirtualMachine::default();
        // Encoded channel deltas: ch0 = -10, ch1 = -20, ch2 = -5 => after sub: (10, 20, 5), then add g=20 to r&b => (30, 20, 25)
        vm_rgb.memory[0] = 0u8.wrapping_sub(10);
        vm_rgb.memory[1] = 0u8.wrapping_sub(20);
        vm_rgb.memory[2] = 0u8.wrapping_sub(5);
        let mut f_rgb = RarFilter {
            id: 0,
            prog_index: 0,
            initial_registers: [3, 0, 0, 0, 3, 0, 0, VM_MEMORY_SIZE as u32],
            global_data: vec![0u8; PROGRAM_SYSTEM_GLOBAL_SIZE],
            block_start_pos: 0,
            block_length: 3,
            filtered_block_address: 0,
            filtered_block_length: 0,
        };
        assert!(execute_filter_rgb(&mut f_rgb, &mut vm_rgb));
        assert_eq!(&vm_rgb.memory[3..6], &[30, 20, 25]);

        // Audio filter smoke check (1 channel, zero deltas -> zeros)
        let mut vm_aud = RarVirtualMachine::default();
        vm_aud.memory[0..4].copy_from_slice(&[0u8.wrapping_sub(5), 0, 0, 0]);
        let mut f_aud = RarFilter {
            id: 0,
            prog_index: 0,
            initial_registers: [1, 0, 0, 0, 4, 0, 0, VM_MEMORY_SIZE as u32],
            global_data: vec![0u8; PROGRAM_SYSTEM_GLOBAL_SIZE],
            block_start_pos: 0,
            block_length: 4,
            filtered_block_address: 0,
            filtered_block_length: 0,
        };
        assert!(execute_filter_audio(&mut f_aud, &mut vm_aud));
        assert_eq!(f_aud.filtered_block_length, 4);
    }

    #[test]
    fn ppmd7_with_rar_vm_filter_escape_3() {
        // Test PPMd7 escape code 3 invoking a custom RAR VM bytecode filter (XOR 0xFF)!
        let not_bc = build_vm_bytecode(None, |bw| {
            // 0: MOV r0, 0
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_reg(bw, 0);
            write_vm_int(bw, 0, false);
            // 1: CMP r0, r4
            write_vm_op(bw, VmOp::Cmp, false);
            write_vm_reg(bw, 0);
            write_vm_reg(bw, 4);
            // 2: JAE 6
            write_vm_op(bw, VmOp::Jae, false);
            write_vm_int(bw, 256 + 6, false);
            // 3: NOT.B [r0]
            write_vm_op(bw, VmOp::Not, true);
            write_vm_regmem(bw, 0, None);
            // 4: INC r0
            write_vm_op(bw, VmOp::Inc, false);
            write_vm_reg(bw, 0);
            // 5: JMP 1
            write_vm_op(bw, VmOp::Jmp, false);
            write_vm_int(bw, 256 + 1, false);
            // 6: MOV [0x3C020], 0
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x20) as u32);
            write_vm_int(bw, 0, false);
            // 7: MOV [0x3C01C], r4
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x1C) as u32);
            write_vm_reg(bw, 4);
            // 8: RET
            write_vm_op(bw, VmOp::Ret, false);
        });

        let expected = b"PPMDVM";
        let raw_inv: Vec<u8> = expected.iter().map(|&b| !b).collect();
        let (f_flags, f_desc) = build_filter_descriptor(
            Some(0),
            0,
            Some(raw_inv.len() as u32),
            &[],
            Some(&not_bc),
            None,
        );

        let esc = 0x02u8;
        let order = 3u32;
        let mut syms = vec![esc, 3, f_flags];
        let low = f_flags & 7;
        if low == 6 {
            syms.push((f_desc.len() - 7) as u8);
        } else if low == 7 {
            syms.push((f_desc.len() >> 8) as u8);
            syms.push((f_desc.len() & 0xFF) as u8);
        }
        syms.extend_from_slice(&f_desc);
        syms.extend_from_slice(&raw_inv);
        syms.extend_from_slice(&[esc, 2]);

        let encoded = encode_rar_ppmd_blocks(&[&syms], order, esc);
        let mut bw = BitWriter::new();
        bw.write_bits(1, 1);
        bw.write_bits(0x20 | 0x40 | (order - 1), 7);
        bw.write_bits(0, 8);
        bw.write_bits(u32::from(esc), 8);
        let mut compressed = bw.finish();
        compressed.extend_from_slice(&encoded[0]);

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(0));
        arc.extend_from_slice(&make_file_block(
            b"ppmd_vm.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_BEST,
            0x5421_0000,
            expected.len() as u64,
            crc32(expected),
            &compressed,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].2, expected);
    }

    #[test]
    fn malformed_inputs_return_errors_without_panicking() {
        let cases: Vec<Vec<u8>> = vec![
            // Truncated main header
            {
                let mut v = RAR_SIGNATURE.to_vec();
                v.extend_from_slice(&[0x00, 0x00, MAIN_HEAD, 0x00, 0x00, 0x08, 0x00, 0x00]);
                v
            },
            // Unknown block type
            {
                let mut v = RAR_SIGNATURE.to_vec();
                v.extend_from_slice(&make_main_block(0));
                v.extend_from_slice(&[0x00, 0x00, 0xFF, 0x00, 0x00, 0x07, 0x00]);
                v
            },
            // File header with invalid host OS
            {
                let mut v = RAR_SIGNATURE.to_vec();
                v.extend_from_slice(&make_main_block(0));
                v.extend_from_slice(&make_file_block(
                    b"bad_os",
                    0,
                    99,
                    0,
                    29,
                    COMPRESS_METHOD_STORE,
                    0,
                    0,
                    0,
                    &[],
                    &[],
                ));
                v
            },
            // Truncated compressed v29 stream
            {
                let mut v = RAR_SIGNATURE.to_vec();
                v.extend_from_slice(&make_main_block(0));
                v.extend_from_slice(&make_file_block(
                    b"trunc.bin",
                    0,
                    OS_UNIX,
                    AE_IFREG | 0o644,
                    29,
                    COMPRESS_METHOD_NORMAL,
                    0,
                    100,
                    0,
                    &[0x00, 0xFF],
                    &[],
                ));
                v
            },
        ];

        for bad in cases {
            let mut reader = ArchiveReader::new();
            support_format_rar(&mut reader).unwrap();
            if reader.open_memory(&bad).is_ok() {
                while let Ok(Some(_)) = reader.next_header() {
                    let mut buf = [0u8; 64];
                    if reader.read_data(&mut buf).is_err() {
                        break;
                    }
                }
            }
        }

        // Invalid hdrcharset option (empty value)
        let mut reader = ArchiveReader::new();
        support_format_rar(&mut reader).unwrap();
        assert!(reader
            .set_format_option(Some("rar"), Some("hdrcharset"), Some(""))
            .is_err());
        assert!(reader
            .set_format_option(Some("rar"), Some("hdrcharset"), Some("CP437"))
            .is_ok());
    }

    #[test]
    fn solid_state_preserved_across_dir_symlink_and_stored_entries() {
        // 1. Solid LZSS v29 archive with directory, symlink, empty stored, and non-empty stored
        //    entries between two compressed entries sharing LZSS history and Huffman tables.
        let f1_exp = b"HELLO_SOLID_";
        let f2_exp = b"HELLO_SOLID_WORLD";
        let stored_exp = b"STORED_BETWEEN";
        let sym_target = b"../target.txt";

        let main1_active: Vec<usize> = vec![
            usize::from(b'H'),
            usize::from(b'E'),
            usize::from(b'L'),
            usize::from(b'O'),
            usize::from(b'_'),
            usize::from(b'S'),
            usize::from(b'I'),
            usize::from(b'D'),
            usize::from(b'W'),
            usize::from(b'R'),
            256,
            271 + 8, // len base 11 + 1 extra bit => 12
        ];
        let m1_lens = make_lengths_for_active(MAINCODE_SIZE, &main1_active);
        let o1_lens = make_lengths_for_active(OFFSETCODE_SIZE, &[6]); // base 9 + 2 extra bits => 12
        let mut tbl1 = [0u8; HUFFMAN_TABLE_SIZE];
        tbl1[0..MAINCODE_SIZE].copy_from_slice(&m1_lens);
        tbl1[MAINCODE_SIZE..MAINCODE_SIZE + OFFSETCODE_SIZE].copy_from_slice(&o1_lens);
        let mc1 = canonical_codes(&m1_lens);
        let oc1 = canonical_codes(&o1_lens);

        let mut bw1 = BitWriter::new();
        write_v29_table(&mut bw1, false, &tbl1);
        for &b in f1_exp {
            bw1.write_bits(mc1[usize::from(b)].0, mc1[usize::from(b)].1);
        }
        // End of file 1 -> newfile=0 (next file), newtable=0 (reuse table across solid entries!)
        bw1.write_bits(mc1[256].0, mc1[256].1);
        bw1.write_bits(0, 1);
        bw1.write_bits(0, 1);
        let c1 = bw1.finish();

        // File 2 (FHD_SOLID): reuses File 1's Huffman table AND LZSS window!
        let mut bw2 = BitWriter::new();
        bw2.write_bits(mc1[271 + 8].0, mc1[271 + 8].1);
        bw2.write_bits(1, 1); // len = 12
        bw2.write_bits(oc1[6].0, oc1[6].1);
        bw2.write_bits(3, 2); // offs = 12
        for &b in b"WORLD" {
            bw2.write_bits(mc1[usize::from(b)].0, mc1[usize::from(b)].1);
        }
        bw2.write_bits(mc1[256].0, mc1[256].1);
        bw2.write_bits(0, 1);
        bw2.write_bits(1, 1);
        let c2 = bw2.finish();

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(MHD_SOLID));
        arc.extend_from_slice(&make_file_block(
            b"first.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f1_exp.len() as u64,
            crc32(f1_exp),
            &c1,
            &[],
        ));
        // Intervening directory (no FHD_SOLID, method 0x30)
        arc.extend_from_slice(&make_file_block(
            b"subdir",
            FILE_IS_DIRECTORY,
            OS_UNIX,
            AE_IFDIR | 0o755,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            0,
            0,
            &[],
            &[],
        ));
        // Intervening symlink (no FHD_SOLID, method 0x30)
        arc.extend_from_slice(&make_file_block(
            b"link",
            0,
            OS_UNIX,
            AE_IFLNK | 0o777,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            sym_target.len() as u64,
            crc32(sym_target),
            sym_target,
            &[],
        ));
        // Intervening empty stored file (no FHD_SOLID, method 0x30)
        arc.extend_from_slice(&make_file_block(
            b"empty.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            0,
            0,
            &[],
            &[],
        ));
        // Intervening non-empty stored file (no FHD_SOLID, method 0x30)
        arc.extend_from_slice(&make_file_block(
            b"stored.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            stored_exp.len() as u64,
            crc32(stored_exp),
            stored_exp,
            &[],
        ));
        // Solid continuation entry referencing first.txt's window and table!
        arc.extend_from_slice(&make_file_block(
            b"second.txt",
            FHD_SOLID,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f2_exp.len() as u64,
            crc32(f2_exp),
            &c2,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 6);
        assert_eq!(entries[0].2, f1_exp);
        assert_eq!(entries[1].1 & AE_IFMT, AE_IFDIR);
        assert_eq!(entries[2].1 & AE_IFMT, AE_IFLNK);
        assert_eq!(entries[2].3.as_deref(), Some("../target.txt"));
        assert_eq!(entries[3].2, b"");
        assert_eq!(entries[4].2, stored_exp);
        assert_eq!(entries[5].2, f2_exp);

        // 2. Solid PPMd7 archive with directory + symlink + stored entry between two PPMd7 files
        //    where file 1 ends with `(esc, 2)` and file 2 reuses file 1's PPMd7 model (ppmd_flags & 0x20 == 0).
        let esc: u8 = 0x02;
        let order: u32 = 4;
        let b1: Vec<u8> = vec![b'P', b'P', b'M', b'D', b'!', esc, 5, 2, esc, 2];
        let b2: Vec<u8> = vec![b'S', b'O', b'L', b'I', b'D', esc, 2];
        let encoded = encode_rar_ppmd_blocks(&[&b1, &b2], order, esc);

        let mut pbw1 = BitWriter::new();
        pbw1.write_bits(1, 1);
        pbw1.write_bits(0x20 | 0x40 | (order - 1), 7);
        pbw1.write_bits(0, 8);
        pbw1.write_bits(u32::from(esc), 8);
        let mut pc1 = pbw1.finish();
        pc1.extend_from_slice(&encoded[0]);

        let mut pbw2 = BitWriter::new();
        pbw2.write_bits(1, 1);
        pbw2.write_bits(0, 7);
        let mut pc2 = pbw2.finish();
        pc2.extend_from_slice(&encoded[1]);

        let mut parc = RAR_SIGNATURE.to_vec();
        parc.extend_from_slice(&make_main_block(MHD_SOLID));
        parc.extend_from_slice(&make_file_block(
            b"ppmd1.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_BEST,
            0x5421_0000,
            11,
            crc32(b"PPMD!!!!!!!"),
            &pc1,
            &[],
        ));
        parc.extend_from_slice(&make_file_block(
            b"dir_in_ppmd",
            FILE_IS_DIRECTORY,
            OS_UNIX,
            AE_IFDIR | 0o755,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            0,
            0,
            &[],
            &[],
        ));
        parc.extend_from_slice(&make_file_block(
            b"ppmd2.txt",
            FHD_SOLID,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_BEST,
            0x5421_0000,
            5,
            crc32(b"SOLID"),
            &pc2,
            &[],
        ));
        parc.extend_from_slice(&make_endarc_block());

        let pentries = read_all_entries(&parc);
        assert_eq!(pentries.len(), 3);
        assert_eq!(pentries[0].2, b"PPMD!!!!!!!");
        assert_eq!(pentries[1].1 & AE_IFMT, AE_IFDIR);
        assert_eq!(pentries[2].2, b"SOLID");
    }

    #[test]
    fn unpack15_buf60_dynamic_short_len_and_far_match_place_14() {
        fn encode_v15_num(
            bw: &mut BitWriter,
            target: u32,
            start_pos: u32,
            dec_tab: &[u32],
            pos_tab: &[u32],
        ) {
            for i in 0..dec_tab.len() {
                let bits = start_pos + i as u32;
                let prev = if i == 0 { 0 } else { dec_tab[i - 1] };
                let hi = dec_tab[i];
                if hi <= prev {
                    continue;
                }
                let hi_lim = if hi == 0xFFFF { 0xFFF0 } else { hi - 1 };
                let shift = 16 - bits;
                let base = pos_tab[bits as usize];
                let max_val = base + ((hi_lim - prev) >> shift);
                if target >= base && target <= max_val {
                    let num = prev + ((target - base) << shift);
                    bw.write_bits(num >> (16 - bits), bits);
                    return;
                }
            }
            panic!("cannot encode v15 num {target}");
        }

        // Build a RAR 1.5 stream that:
        // 1. Emits "MAGIC" (5 literals) + 'X' (1 literal)
        // 2. Uses ShortLZ len_place=10 with length 0x101 (len_val=0xFF) to toggle buf60 = 1
        // 3. Uses ShortLZ len_place=1 (0xA0, now 4 bits because buf60 == 1!) for a 3-byte match
        //    (dist=1 -> "XXX"), verifying 4 bits are consumed without bitstream desync
        // 4. Emits a far match via ShortLZ len_place=14 (0xB0, 4 bits, only reachable when
        //    buf60 == 1!) with len_val=0 (length=5) and dist_bits=0x0005 (distance=0x8005)
        //    after filling the window so "MAGIC" sits at distance 0x8005.
        let mut sim = Unpack15State::default();
        let mut bw = BitWriter::new();
        let mut expected = Vec::new();

        let write_flag = |sim: &mut Unpack15State, bw: &mut BitWriter, byte: u8| {
            let fp = sim
                .ch_set_c
                .iter()
                .position(|&x| (x >> 8) == u16::from(byte))
                .unwrap();
            encode_v15_num(bw, fp as u32, START_HF2, &DEC_HF2, &POS_HF2);
            Unpack15State::bump_place(&mut sim.ch_set_c, &mut sim.n_to_pl_c, fp);
        };

        let write_lit = |sim: &mut Unpack15State, bw: &mut BitWriter, lit: u8| {
            let place = sim
                .ch_set
                .iter()
                .position(|&x| (x >> 8) == u16::from(lit))
                .unwrap() as u32;
            let (sp, dt, pt): (u32, &[u32], &[u32]) = if sim.avr_plc > 0x75FF {
                (START_HF4, &DEC_HF4, &POS_HF4)
            } else if sim.avr_plc > 0x5DFF {
                (START_HF3, &DEC_HF3, &POS_HF3)
            } else if sim.avr_plc > 0x35FF {
                (START_HF2, &DEC_HF2, &POS_HF2)
            } else if sim.avr_plc > 0x0DFF {
                (START_HF1, &DEC_HF1, &POS_HF1)
            } else {
                (START_HF0, &DEC_HF0, &POS_HF0)
            };
            encode_v15_num(bw, place, sp, dt, pt);
            sim.avr_plc = (sim.avr_plc + place).wrapping_sub(sim.avr_plc >> 8);
            sim.nhfb += 16;
            if sim.nhfb > 0xFF {
                sim.nhfb = 0x90;
                sim.nlzb >>= 1;
            }
            Unpack15State::bump_place(&mut sim.ch_set, &mut sim.n_to_pl, place as usize);
        };

        // Flag byte 0xFC = 0b1111_1100: 6 literals ("MAGICX") + 1 ShortLZ (dist=1, len=2 -> "XX")
        // This also seeds old_dist with distance=1 so len_place=10 can repeat 'X'!
        write_flag(&mut sim, &mut bw, 0xFC);
        for &lit in b"MAGICX" {
            write_lit(&mut sim, &mut bw, lit);
            expected.push(lit);
        }
        // ShortLZ len_place=0 (bit 0, len=2), dist=1 (distance_val=0 -> ch_set_a[0]=0)
        bw.write_bits(0, 1);
        let d0 = sim.ch_set_a.iter().position(|&x| x == 0).unwrap();
        encode_v15_num(&mut bw, d0 as u32, START_HF2, &DEC_HF2, &POS_HF2);
        expected.extend_from_slice(b"XX");

        // Now fill the window with 0x8000 - 3 - 3 = 32762 more 'X' bytes via ShortLZ len_place=10
        // (repeating old_dist=1) in chunks of 256 (len_val=254 -> length=256).
        // We emit 127 * 256 = 32512, then 250 (len_val=248 -> length=250) => total 'X's = 3 + 32762 = 32765.
        // Wait: after len_place=1 (+3 'X's), total 'X's will be 32768 (0x8000), putting "MAGIC" at distance 0x8005!
        let mut rle_chunks: Vec<u32> = vec![254; 127];
        rle_chunks.push(248);
        // Each flag byte 0x00 gives 4 ShortLZs (since nlzb <= nhfb: each '00' -> ShortLZ).
        let mut idx = 0usize;
        while idx < rle_chunks.len() {
            write_flag(&mut sim, &mut bw, 0x00);
            for _ in 0..4 {
                if idx < rle_chunks.len() {
                    // len_place=10: 0x80 (4 bits = 0b1000), len_val from DEC_L1
                    bw.write_bits(0b1000, 4);
                    encode_v15_num(&mut bw, rle_chunks[idx], START_L1, &DEC_L1, &POS_L1);
                    let run = (rle_chunks[idx] + 2) as usize;
                    expected.resize(expected.len() + run, b'X');
                    idx += 1;
                }
            }
        }
        assert_eq!(expected.len(), 5 + 0x8000 - 3);

        // Final flag byte 0x00 -> 4 ShortLZs:
        //   Slot 1: len_place=10 (0b1000) + len_val=255 (length=0x101) => toggles buf60 from 0 to 1!
        //   Slot 2: len_place=1  (0b1010, 4 bits because buf60==1!) + dist=1 (len=3 -> "XXX")
        //   Slot 3: len_place=14 (0b1011, 4 bits, only reachable when buf60==1!) + len_val=0 (len=5)
        //           + 15-bit dist=5 => distance = 0x8005 => copies "MAGIC"!
        //   (Slot 4 unused because unp_size is reached after Slot 3.)
        write_flag(&mut sim, &mut bw, 0x00);

        // Slot 1: toggle buf60 -> 1
        bw.write_bits(0b1000, 4);
        encode_v15_num(&mut bw, 255, START_L1, &DEC_L1, &POS_L1);

        // Slot 2: len_place=1 with buf60=1 => 4 bits 0b1010 (0xA0..=0xAF), dist=1 -> "XXX"
        bw.write_bits(0b1010, 4);
        let d1 = sim.ch_set_a.iter().position(|&x| x == 0).unwrap();
        encode_v15_num(&mut bw, d1 as u32, START_HF2, &DEC_HF2, &POS_HF2);
        expected.extend_from_slice(b"XXX");
        assert_eq!(expected.len(), 5 + 0x8000);

        // Slot 3: len_place=14 with buf60=1 => 4 bits 0b1011 (0xB0..=0xBF), len_val=0 (len=5), dist_bits=5 (dist=0x8005)
        bw.write_bits(0b1011, 4);
        encode_v15_num(&mut bw, 0, START_L2, &DEC_L2, &POS_L2);
        bw.write_bits(5, 15);
        expected.extend_from_slice(b"MAGIC");

        let comp = bw.finish();

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(0));
        arc.extend_from_slice(&make_file_block(
            b"v15_buf60.bin",
            0,
            OS_MSDOS,
            0,
            UNP_VER_15,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            expected.len() as u64,
            crc32(&expected),
            &comp,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].2, expected);

        // Also test the avr_ln1 >= 37 branch (SHORT_LEN2[3] = 3 + buf60 = 4 bits, len_place=14 = 0xB0):
        // Drive avr_ln1 >= 37 by emitting len_place=8 (0xFF, 8 bits) repeatedly until avr_ln1 >= 37,
        // wait: avr_ln1 is updated as `avr_ln1 += lp; avr_ln1 -= avr_ln1 >> 4`, max steady-state for lp=8 is 128 (> 37)!
        let mut sim2 = Unpack15State::default();
        let mut bw2 = BitWriter::new();
        let mut exp2 = Vec::new();
        write_flag(&mut sim2, &mut bw2, 0xFC);
        for &lit in b"FAR15Y" {
            write_lit(&mut sim2, &mut bw2, lit);
            exp2.push(lit);
        }
        // 1 ShortLZ: len_place=0 (bit 0), dist=1 -> "YY"
        bw2.write_bits(0, 1);
        let d0_2 = sim2.ch_set_a.iter().position(|&x| x == 0).unwrap();
        encode_v15_num(&mut bw2, d0_2 as u32, START_HF2, &DEC_HF2, &POS_HF2);
        exp2.extend_from_slice(b"YY");

        // Drive avr_ln1 >= 37 with 8 iterations of len_place=8 (8 * 10 = 80 'Y's).
        // Under SHORT_LEN1: len_place=8 is 0xFF (8 bits). Under SHORT_LEN2: len_place=8 is 0xFC (6 bits = 0b111111).
        for _ in 0..2 {
            write_flag(&mut sim2, &mut bw2, 0x00);
            for _ in 0..4 {
                if sim2.avr_ln1 < 37 {
                    bw2.write_bits(0xFF, 8);
                } else {
                    bw2.write_bits(0b111111, 6);
                }
                sim2.avr_ln1 += 8;
                sim2.avr_ln1 -= sim2.avr_ln1 >> 4;
                let dp = sim2.ch_set_a.iter().position(|&x| x == 0).unwrap();
                encode_v15_num(&mut bw2, dp as u32, START_HF2, &DEC_HF2, &POS_HF2);
                exp2.extend_from_slice(&[b'Y'; 10]);
            }
        }
        assert!(sim2.avr_ln1 >= 37);

        // Fill remaining 'Y's up to 5 + 0x8000 - 5 (leaving room for len_place=3 -> length=5).
        let target_before_lp3 = 5 + 0x8000 - 5;
        let mut need = target_before_lp3 - exp2.len();
        let mut chunks2 = Vec::new();
        while need > 0 {
            let run = need.min(256);
            chunks2.push((run - 2) as u32);
            need -= run;
        }
        let mut idx2 = 0usize;
        while idx2 < chunks2.len() {
            write_flag(&mut sim2, &mut bw2, 0x00);
            for _ in 0..4 {
                if idx2 < chunks2.len() {
                    bw2.write_bits(0b1000, 4);
                    encode_v15_num(&mut bw2, chunks2[idx2], START_L1, &DEC_L1, &POS_L1);
                    let run = (chunks2[idx2] + 2) as usize;
                    exp2.resize(exp2.len() + run, b'Y');
                    idx2 += 1;
                }
            }
        }
        assert_eq!(exp2.len(), target_before_lp3);

        // Final flag byte 0x00:
        //   Slot 1: len_place=10 + len_val=255 => buf60 = 1
        //   Slot 2: len_place=3 (SHORT_LEN2[3] = 4 bits 0b1010 because avr_ln1 >= 37 && buf60 == 1!), dist=1 -> 5 'Y's
        //   Slot 3: len_place=14 (0b1011, 4 bits), len_val=0 (len=5), dist=0x8005 -> "FAR15"!
        write_flag(&mut sim2, &mut bw2, 0x00);
        bw2.write_bits(0b1000, 4);
        encode_v15_num(&mut bw2, 255, START_L1, &DEC_L1, &POS_L1);

        bw2.write_bits(0b1010, 4);
        let dp3 = sim2.ch_set_a.iter().position(|&x| x == 0).unwrap();
        encode_v15_num(&mut bw2, dp3 as u32, START_HF2, &DEC_HF2, &POS_HF2);
        exp2.extend_from_slice(&[b'Y'; 5]);
        assert_eq!(exp2.len(), 5 + 0x8000);

        bw2.write_bits(0b1011, 4);
        encode_v15_num(&mut bw2, 0, START_L2, &DEC_L2, &POS_L2);
        bw2.write_bits(5, 15);
        exp2.extend_from_slice(b"FAR15");

        let comp2 = bw2.finish();
        let mut arc2 = RAR_SIGNATURE.to_vec();
        arc2.extend_from_slice(&make_main_block(0));
        arc2.extend_from_slice(&make_file_block(
            b"v15_buf60_tbl2.bin",
            0,
            OS_MSDOS,
            0,
            UNP_VER_15,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            exp2.len() as u64,
            crc32(&exp2),
            &comp2,
            &[],
        ));
        arc2.extend_from_slice(&make_endarc_block());

        let entries2 = read_all_entries(&arc2);
        assert_eq!(entries2.len(), 1);
        assert_eq!(entries2[0].2, exp2);
    }

    #[test]
    fn solid_trailing_eob_with_long_huffman_code_over_10_bits() {
        // Build a complete canonical maincode where symbol 256 has bit length 12 (> 10-bit table):
        // lengths 1..=11 for 'A'..='K' (11 symbols), length 12 for 'L' and symbol 256.
        // Kraft sum = 1/2 + 1/4 + ... + 1/2048 + 2/4096 = 1.
        let mut m1_lens = [0u8; MAINCODE_SIZE];
        for i in 0..11usize {
            m1_lens[usize::from(b'A') + i] = (i + 1) as u8;
        }
        m1_lens[usize::from(b'L')] = 12;
        m1_lens[256] = 12;
        let mut tbl1 = [0u8; HUFFMAN_TABLE_SIZE];
        tbl1[0..MAINCODE_SIZE].copy_from_slice(&m1_lens);
        let mc1 = canonical_codes(&m1_lens);
        assert_eq!(mc1[256].1, 12);

        // Case 1: Entry 1 ends at unp_size with trailing 12-bit sym 256 + bit0=0 (newfile) + bit1=1 (newtable).
        // Entry 2 (FHD_SOLID) starts with a new Huffman table emitting "NEW_OK".
        let f1_exp = b"ABCDEFGHIJKL";
        let f2_exp = b"NEW_OK";

        let mut bw1 = BitWriter::new();
        write_v29_table(&mut bw1, false, &tbl1);
        for &b in f1_exp {
            bw1.write_bits(mc1[usize::from(b)].0, mc1[usize::from(b)].1);
        }
        // Trailing EOB marker after unp_size bytes: 12-bit sym 256 + 0 + 1
        bw1.write_bits(mc1[256].0, mc1[256].1);
        bw1.write_bits(0, 1);
        bw1.write_bits(1, 1);
        let c1 = bw1.finish();

        let main2_active: Vec<usize> = vec![
            usize::from(b'N'),
            usize::from(b'E'),
            usize::from(b'W'),
            usize::from(b'_'),
            usize::from(b'O'),
            usize::from(b'K'),
            256,
        ];
        let m2_lens = make_lengths_for_active(MAINCODE_SIZE, &main2_active);
        let mut tbl2 = [0u8; HUFFMAN_TABLE_SIZE];
        tbl2[0..MAINCODE_SIZE].copy_from_slice(&m2_lens);
        let mc2 = canonical_codes(&m2_lens);

        let mut bw2 = BitWriter::new();
        write_v29_table(&mut bw2, false, &tbl2);
        for &b in f2_exp {
            bw2.write_bits(mc2[usize::from(b)].0, mc2[usize::from(b)].1);
        }
        bw2.write_bits(mc2[256].0, mc2[256].1);
        bw2.write_bits(0, 1);
        bw2.write_bits(1, 1);
        let c2 = bw2.finish();

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(MHD_SOLID));
        arc.extend_from_slice(&make_file_block(
            b"long256_1.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f1_exp.len() as u64,
            crc32(f1_exp),
            &c1,
            &[],
        ));
        arc.extend_from_slice(&make_file_block(
            b"long256_2.txt",
            FHD_SOLID,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f2_exp.len() as u64,
            crc32(f2_exp),
            &c2,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].2, f1_exp);
        assert_eq!(entries[1].2, f2_exp);

        // Case 2: Entry 1 ends with a 12-bit non-256 symbol ('L') as trailing garbage;
        // probe must NOT set start_new_table=true, so Entry 2 reuses Entry 1's table directly.
        let mut bw1_reuse = BitWriter::new();
        write_v29_table(&mut bw1_reuse, false, &tbl1);
        for &b in f1_exp {
            bw1_reuse.write_bits(mc1[usize::from(b)].0, mc1[usize::from(b)].1);
        }
        bw1_reuse.write_bits(mc1[usize::from(b'L')].0, mc1[usize::from(b'L')].1);
        let c1_reuse = bw1_reuse.finish();

        let f2_reuse_exp = b"LKJ";
        let mut bw2_reuse = BitWriter::new();
        for &b in f2_reuse_exp {
            bw2_reuse.write_bits(mc1[usize::from(b)].0, mc1[usize::from(b)].1);
        }
        let c2_reuse = bw2_reuse.finish();

        let mut arc2 = RAR_SIGNATURE.to_vec();
        arc2.extend_from_slice(&make_main_block(MHD_SOLID));
        arc2.extend_from_slice(&make_file_block(
            b"reuse1.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f1_exp.len() as u64,
            crc32(f1_exp),
            &c1_reuse,
            &[],
        ));
        arc2.extend_from_slice(&make_file_block(
            b"reuse2.txt",
            FHD_SOLID,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f2_reuse_exp.len() as u64,
            crc32(f2_reuse_exp),
            &c2_reuse,
            &[],
        ));
        arc2.extend_from_slice(&make_endarc_block());

        let entries2 = read_all_entries(&arc2);
        assert_eq!(entries2.len(), 2);
        assert_eq!(entries2[0].2, f1_exp);
        assert_eq!(entries2[1].2, f2_reuse_exp);
    }

    #[test]
    fn ppmd7_bytes_uncopied_drained_across_unp_buffer_boundary() {
        // Construct a PPMd7 stream whose RLE match straddles the 128 KiB UNP_BUFFER_SIZE
        // boundary (filling the last 8 bytes of unp_buffer and leaving 12 bytes in
        // bytes_uncopied), tested both WITH trailing escape+2 EOD and WITHOUT EOD.
        let esc = 0x02u8;
        let order = 3u32;
        let target_before_straddle = UNP_BUFFER_SIZE - 8;
        let straddle_len = 20usize; // 8 bytes finish unp_buffer, 12 bytes remain in bytes_uncopied
        let total_len = target_before_straddle + straddle_len;
        let expected = vec![b'Q'; total_len];

        let mut base_syms = vec![b'Q'];
        let mut emitted = 1usize;
        while emitted + 259 <= target_before_straddle {
            base_syms.extend_from_slice(&[esc, 5, 255]); // length 255 + 4 = 259
            emitted += 259;
        }
        let rem_before = target_before_straddle - emitted;
        assert!((4..=259).contains(&rem_before));
        base_syms.extend_from_slice(&[esc, 5, (rem_before - 4) as u8]);
        emitted += rem_before;
        assert_eq!(emitted, target_before_straddle);

        // Final straddling RLE match of length 20 (code 5, param 16).
        base_syms.extend_from_slice(&[esc, 5, (straddle_len - 4) as u8]);

        for with_eod in [true, false] {
            let mut syms = base_syms.clone();
            if with_eod {
                syms.extend_from_slice(&[esc, 2]);
            }
            let encoded = encode_rar_ppmd_blocks(&[&syms], order, esc);
            let mut bw = BitWriter::new();
            bw.write_bits(1, 1);
            bw.write_bits(0x20 | 0x40 | (order - 1), 7);
            bw.write_bits(0, 8);
            bw.write_bits(u32::from(esc), 8);
            let mut compressed = bw.finish();
            compressed.extend_from_slice(&encoded[0]);

            let mut arc = RAR_SIGNATURE.to_vec();
            arc.extend_from_slice(&make_main_block(0));
            arc.extend_from_slice(&make_file_block(
                b"ppmd_boundary.bin",
                0,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_BEST,
                0x5421_0000,
                total_len as u64,
                crc32(&expected),
                &compressed,
                &[],
            ));
            arc.extend_from_slice(&make_endarc_block());

            let entries = read_all_entries(&arc);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].2.len(), total_len);
            assert_eq!(entries[0].2, expected);
        }
    }

    #[test]
    fn ppmd7_filter_match_crossing_start_and_overshooting_expected_end() {
        let not_bc = build_vm_bytecode(None, |bw| {
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_reg(bw, 0);
            write_vm_int(bw, 0, false);
            write_vm_op(bw, VmOp::Cmp, false);
            write_vm_reg(bw, 0);
            write_vm_reg(bw, 4);
            write_vm_op(bw, VmOp::Jae, false);
            write_vm_int(bw, 256 + 6, false);
            write_vm_op(bw, VmOp::Not, true);
            write_vm_regmem(bw, 0, None);
            write_vm_op(bw, VmOp::Inc, false);
            write_vm_reg(bw, 0);
            write_vm_op(bw, VmOp::Jmp, false);
            write_vm_int(bw, 256 + 1, false);
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x20) as u32);
            write_vm_int(bw, 0, false);
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x24) as u32);
            write_vm_reg(bw, 4);
            write_vm_op(bw, VmOp::Ret, false);
        });

        let push_filter_esc = |syms: &mut Vec<u8>, esc: u8, f_flags: u8, f_desc: &[u8]| {
            syms.extend_from_slice(&[esc, 3, f_flags]);
            let low = f_flags & 7;
            if low == 6 {
                syms.push((f_desc.len() - 7) as u8);
            } else if low == 7 {
                syms.push((f_desc.len() >> 8) as u8);
                syms.push((f_desc.len() & 0xFF) as u8);
            }
            syms.extend_from_slice(f_desc);
        };

        let esc = 0x02u8;
        let order = 3u32;

        // Subtest 1: A single PPMd RLE match starts BEFORE filter_start (pos 5),
        // crosses filter_start (pos 10), and overshoots expected_end (pos 18) to pos 25!
        {
            let (f_flags, f_desc) =
                build_filter_descriptor(Some(0), 9, Some(8), &[], Some(&not_bc), None);
            let mut syms = vec![b'A']; // pos 0 -> 1
            push_filter_esc(&mut syms, esc, f_flags, &f_desc); // filter [10..18)
            syms.extend_from_slice(b"BCDE"); // pos 1 -> 5
            syms.extend_from_slice(&[esc, 5, 16]); // 20 x 'E': pos 5 -> 25
            syms.extend_from_slice(b"12345"); // pos 25 -> 30
            syms.extend_from_slice(&[esc, 2]);

            let mut expected = Vec::new();
            expected.extend_from_slice(b"ABCDE"); // [0..5)
            expected.extend_from_slice(&[b'E'; 5]); // [5..10) raw pre-filter
            expected.extend_from_slice(&[!b'E'; 8]); // [10..18) NOT-filtered
            expected.extend_from_slice(&[b'E'; 7]); // [18..25) raw overshoot
            expected.extend_from_slice(b"12345"); // [25..30)
            assert_eq!(expected.len(), 30);

            let encoded = encode_rar_ppmd_blocks(&[&syms], order, esc);
            let mut bw = BitWriter::new();
            bw.write_bits(1, 1);
            bw.write_bits(0x20 | 0x40 | (order - 1), 7);
            bw.write_bits(0, 8);
            bw.write_bits(u32::from(esc), 8);
            let mut compressed = bw.finish();
            compressed.extend_from_slice(&encoded[0]);

            let mut arc = RAR_SIGNATURE.to_vec();
            arc.extend_from_slice(&make_main_block(0));
            arc.extend_from_slice(&make_file_block(
                b"ppmd_cross.bin",
                0,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_BEST,
                0x5421_0000,
                expected.len() as u64,
                crc32(&expected),
                &compressed,
                &[],
            ));
            arc.extend_from_slice(&make_endarc_block());

            let entries = read_all_entries(&arc);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].2, expected);
        }

        // Subtest 2: Inside `run_filters` for filter 1 ([4..10)), a PPMd RLE match overshoots
        // expected_end (10) all the way to pos 20, spanning 4 raw bytes [10..14), a second
        // queued filter 2 ([14..18)), and 2 raw bytes [18..20), followed by "END" [20..23).
        {
            let (f1_flags, f1_desc) =
                build_filter_descriptor(Some(0), 0, Some(6), &[], Some(&not_bc), None);
            // Reuse prog 0 (existing filter) at rel_start = 10 from pos 4 => block_start_pos = 14, len = 4.
            let (f2_flags, f2_desc) = build_filter_descriptor(None, 10, Some(4), &[], None, None);

            let mut syms = b"ABX".to_vec(); // pos 0 -> 3
            syms.push(b'X'); // pos 3 -> 4
            push_filter_esc(&mut syms, esc, f1_flags, &f1_desc); // filter 1: [4..10)
            push_filter_esc(&mut syms, esc, f2_flags, &f2_desc); // filter 2: [14..18)
            syms.extend_from_slice(&[esc, 5, 12]); // 16 x 'X': pos 4 -> 20
            syms.extend_from_slice(b"END"); // pos 20 -> 23
            syms.extend_from_slice(&[esc, 2]);

            let mut expected = Vec::new();
            expected.extend_from_slice(b"ABXX"); // [0..4)
            expected.extend_from_slice(&[!b'X'; 6]); // [4..10) filter 1
            expected.extend_from_slice(&[b'X'; 4]); // [10..14) raw overshoot before filter 2
            expected.extend_from_slice(&[!b'X'; 4]); // [14..18) filter 2
            expected.extend_from_slice(&[b'X'; 2]); // [18..20) raw overshoot after filter 2
            expected.extend_from_slice(b"END"); // [20..23)
            assert_eq!(expected.len(), 23);

            let encoded = encode_rar_ppmd_blocks(&[&syms], order, esc);
            let mut bw = BitWriter::new();
            bw.write_bits(1, 1);
            bw.write_bits(0x20 | 0x40 | (order - 1), 7);
            bw.write_bits(0, 8);
            bw.write_bits(u32::from(esc), 8);
            let mut compressed = bw.finish();
            compressed.extend_from_slice(&encoded[0]);

            let mut arc = RAR_SIGNATURE.to_vec();
            arc.extend_from_slice(&make_main_block(0));
            arc.extend_from_slice(&make_file_block(
                b"ppmd_overshoot_chained.bin",
                0,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_BEST,
                0x5421_0000,
                expected.len() as u64,
                crc32(&expected),
                &compressed,
                &[],
            ));
            arc.extend_from_slice(&make_endarc_block());

            let entries = read_all_entries(&arc);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].2, expected);
        }
    }

    #[test]
    fn non_solid_entries_zero_lzss_window_without_leaking_prior_entry() {
        // Entry 1 fills the entire 64 KiB LZSS window with 'S' (0x53) via 1 literal +
        // repeated v29 matches (symbol 271 + length sym -> 255 bytes each).
        // Entry 2 is a second non-solid entry whose desired window size (64 KiB) is <=
        // the already-allocated window. It starts at position 0 with short back-reference
        // matches (symbol 263: offset=1, len=2) referencing `window[65535]`.
        // Per C `parse_codes`, the window MUST be zeroed for non-solid entries so Entry 2
        // reads zeroes instead of leaking Entry 1's 'S' bytes.
        let fill_size = DICTIONARY_MIN_SIZE;
        let f1_exp = vec![b'S'; fill_size];

        // Build Entry 1 using symbol 'S', symbol 298 (len_idx = 27 -> base 255 + 3 = 258?
        // Actually LENGTH_BASES[27] = 255? Let's use sym 263 (offs=1, len=2) + sym 259 (old_offset[0]=1)
        // with length sym 16 (base 32 + 2 = 34, 3 extra bits -> +7 = 41) or simpler: sym 271 (len=3)
        // + sym 259 with length sym 24 (base 128 + 2 = 130, 5 extra bits -> up to 161) or
        // sym 259 with length sym 27 (base 224 + 2 = 226, 5 extra bits -> up to 257).
        // Let's use sym 263 (sets old_offset[0] = 1, emits 2 'S's) then sym 259 with len_sym 24 (130 bytes)
        // and len_sym 0 (2 bytes).
        let active_m1 = vec![usize::from(b'S'), 256, 259, 263];
        let m1_lens = make_lengths_for_active(MAINCODE_SIZE, &active_m1);
        let active_l1 = vec![0usize, 24];
        let l1_lens = make_lengths_for_active(LENGTHCODE_SIZE, &active_l1);
        let mut tbl1 = [0u8; HUFFMAN_TABLE_SIZE];
        tbl1[0..MAINCODE_SIZE].copy_from_slice(&m1_lens);
        tbl1[MAINCODE_SIZE + OFFSETCODE_SIZE + LOWOFFSETCODE_SIZE..HUFFMAN_TABLE_SIZE]
            .copy_from_slice(&l1_lens);
        let mc1 = canonical_codes(&m1_lens);
        let lc1 = canonical_codes(&l1_lens);

        let mut bw1 = BitWriter::new();
        write_v29_table(&mut bw1, false, &tbl1);
        // 1 literal 'S' + 1 short match (sym 263 + 2 extra bits 0 => offs=1, len=2) -> 3 bytes, old_offset[0]=1
        bw1.write_bits(mc1[usize::from(b'S')].0, mc1[usize::from(b'S')].1);
        bw1.write_bits(mc1[263].0, mc1[263].1);
        bw1.write_bits(0, 2);
        let mut emitted = 3usize;
        // Emit 161-byte chunks via sym 259 + len_sym 24 (base 128 + 2 = 130, 5 extra bits = 31 => 161)
        while emitted + 161 <= fill_size {
            bw1.write_bits(mc1[259].0, mc1[259].1);
            bw1.write_bits(lc1[24].0, lc1[24].1);
            bw1.write_bits(31, 5);
            emitted += 161;
        }
        // Finish remainder with 2-byte matches (len_sym 0 -> len=2) + literal 'S' if odd.
        while emitted + 2 <= fill_size {
            bw1.write_bits(mc1[259].0, mc1[259].1);
            bw1.write_bits(lc1[0].0, lc1[0].1);
            emitted += 2;
        }
        while emitted < fill_size {
            bw1.write_bits(mc1[usize::from(b'S')].0, mc1[usize::from(b'S')].1);
            emitted += 1;
        }
        bw1.write_bits(mc1[256].0, mc1[256].1);
        bw1.write_bits(0, 1);
        bw1.write_bits(1, 1);
        let c1 = bw1.finish();

        // Entry 2 (non-solid): immediately emits 4 x (sym 263 + 2 extra bits 0 => offs=1, len=2) = 8 zero bytes.
        let f2_exp = [0u8; 8];
        let active_m2 = vec![256usize, 263];
        let m2_lens = make_lengths_for_active(MAINCODE_SIZE, &active_m2);
        let mut tbl2 = [0u8; HUFFMAN_TABLE_SIZE];
        tbl2[0..MAINCODE_SIZE].copy_from_slice(&m2_lens);
        let mc2 = canonical_codes(&m2_lens);

        let mut bw2 = BitWriter::new();
        write_v29_table(&mut bw2, false, &tbl2);
        for _ in 0..4 {
            bw2.write_bits(mc2[263].0, mc2[263].1);
            bw2.write_bits(0, 2);
        }
        bw2.write_bits(mc2[256].0, mc2[256].1);
        bw2.write_bits(0, 1);
        bw2.write_bits(1, 1);
        let c2 = bw2.finish();

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(0));
        arc.extend_from_slice(&make_file_block(
            b"secret.bin",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f1_exp.len() as u64,
            crc32(&f1_exp),
            &c1,
            &[],
        ));
        arc.extend_from_slice(&make_file_block(
            b"fresh.bin",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f2_exp.len() as u64,
            crc32(&f2_exp),
            &c2,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].2, f1_exp);
        assert_eq!(entries[1].2, f2_exp);
    }

    #[test]
    fn run_filters_rejects_filter_stack_reset_during_expansion() {
        let not_bc = build_vm_bytecode(None, |bw| {
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_reg(bw, 0);
            write_vm_int(bw, 0, false);
            write_vm_op(bw, VmOp::Cmp, false);
            write_vm_reg(bw, 0);
            write_vm_reg(bw, 4);
            write_vm_op(bw, VmOp::Jae, false);
            write_vm_int(bw, 256 + 6, false);
            write_vm_op(bw, VmOp::Not, true);
            write_vm_regmem(bw, 0, None);
            write_vm_op(bw, VmOp::Inc, false);
            write_vm_reg(bw, 0);
            write_vm_op(bw, VmOp::Jmp, false);
            write_vm_int(bw, 256 + 1, false);
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x20) as u32);
            write_vm_int(bw, 0, false);
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x24) as u32);
            write_vm_reg(bw, 4);
            write_vm_op(bw, VmOp::Ret, false);
        });

        // Filter 1 starts at pos 0 with block_len 8.
        let (f1_flags, f1_desc) =
            build_filter_descriptor(Some(0), 0, Some(8), &[], Some(&not_bc), None);
        // Filter 2 uses new_prog_idx = Some(0) ((flags & 0x80) != 0, n == 0), which
        // clears `self.filters.stack` and pushes a replacement filter at rel_start = 4
        // (block_start_pos = 8, block_len = 4).
        let (f2_flags, f2_desc) =
            build_filter_descriptor(Some(0), 4, Some(4), &[], Some(&not_bc), None);

        // 1. LZSS v29 path
        {
            let mut active: Vec<usize> = b"ABCDEFGH".iter().map(|&b| usize::from(b)).collect();
            active.push(256);
            active.push(257);
            active.sort_unstable();
            active.dedup();
            let m_lens = make_lengths_for_active(MAINCODE_SIZE, &active);
            let mut tbl = [0u8; HUFFMAN_TABLE_SIZE];
            tbl[0..MAINCODE_SIZE].copy_from_slice(&m_lens);
            let mc = canonical_codes(&m_lens);

            let mut bw = BitWriter::new();
            write_v29_table(&mut bw, false, &tbl);
            write_filter_to_lzss(&mut bw, mc[257], f1_flags, &f1_desc);
            for &b in b"ABCD" {
                bw.write_bits(mc[usize::from(b)].0, mc[usize::from(b)].1);
            }
            // Mid-expansion reset of filter stack!
            write_filter_to_lzss(&mut bw, mc[257], f2_flags, &f2_desc);
            for &b in b"EFGH" {
                bw.write_bits(mc[usize::from(b)].0, mc[usize::from(b)].1);
            }
            bw.write_bits(mc[256].0, mc[256].1);
            bw.write_bits(0, 1);
            bw.write_bits(1, 1);
            let compressed = bw.finish();

            let mut arc = RAR_SIGNATURE.to_vec();
            arc.extend_from_slice(&make_main_block(0));
            arc.extend_from_slice(&make_file_block(
                b"reset_lzss.bin",
                0,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_NORMAL,
                0x5421_0000,
                8,
                0,
                &compressed,
                &[],
            ));
            arc.extend_from_slice(&make_endarc_block());

            let mut reader = ArchiveReader::new();
            reader
                .register_format_factory(&Rar4ReadFormatFactory)
                .unwrap();
            reader.open_memory(&arc).unwrap();
            assert!(reader.next_header().unwrap().is_some());
            let mut buf = [0u8; 32];
            let err = reader.read_data(&mut buf).unwrap_err();
            assert!(
                err.message().contains("filter stack was modified"),
                "unexpected error: {}",
                err.message()
            );
        }

        // 2. PPMd7 escape-3 path
        {
            let esc = 0x02u8;
            let order = 3u32;
            let push_filter_esc = |syms: &mut Vec<u8>, f_flags: u8, f_desc: &[u8]| {
                syms.extend_from_slice(&[esc, 3, f_flags]);
                let low = f_flags & 7;
                if low == 6 {
                    syms.push((f_desc.len() - 7) as u8);
                } else if low == 7 {
                    syms.push((f_desc.len() >> 8) as u8);
                    syms.push((f_desc.len() & 0xFF) as u8);
                }
                syms.extend_from_slice(f_desc);
            };
            let mut syms = Vec::new();
            push_filter_esc(&mut syms, f1_flags, &f1_desc);
            syms.extend_from_slice(b"ABCD");
            push_filter_esc(&mut syms, f2_flags, &f2_desc);
            syms.extend_from_slice(b"EFGH");
            syms.extend_from_slice(&[esc, 2]);

            let encoded = encode_rar_ppmd_blocks(&[&syms], order, esc);
            let mut bw = BitWriter::new();
            bw.write_bits(1, 1);
            bw.write_bits(0x20 | 0x40 | (order - 1), 7);
            bw.write_bits(0, 8);
            bw.write_bits(u32::from(esc), 8);
            let mut compressed = bw.finish();
            compressed.extend_from_slice(&encoded[0]);

            let mut arc = RAR_SIGNATURE.to_vec();
            arc.extend_from_slice(&make_main_block(0));
            arc.extend_from_slice(&make_file_block(
                b"reset_ppmd.bin",
                0,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_BEST,
                0x5421_0000,
                8,
                0,
                &compressed,
                &[],
            ));
            arc.extend_from_slice(&make_endarc_block());

            let mut reader = ArchiveReader::new();
            reader
                .register_format_factory(&Rar4ReadFormatFactory)
                .unwrap();
            reader.open_memory(&arc).unwrap();
            assert!(reader.next_header().unwrap().is_some());
            let mut buf = [0u8; 32];
            let err = reader.read_data(&mut buf).unwrap_err();
            assert!(
                err.message().contains("filter stack was modified"),
                "unexpected error: {}",
                err.message()
            );
        }
    }

    #[test]
    fn vm_decode_arg_regmem_disp_and_branch_operands() {
        // Exercises UnRAR `DecodeArg` modes:
        // - `010 rrr` ([r0])
        // - `0110 rrr <disp>` ([r0 + 2])
        // - `0111 <addr>` ([0x3C020] / [0x3C024])
        // - `1 rrr` (register, including register-indirect `Jmp r1`)
        // - `00 <num>` (immediate, including relative forward/backward jumps and `Call`/`Ret`)
        //
        // Program layout:
        //   0: MOV r0, 0
        //   1: MOV r1, 4          (register target for `Jmp r1`)
        //   2: CALL 256 + 7       (subroutine at pc=7: XOR.B [r0 + 2], 0x11; RET)
        //   3: JMP r1             (register-indirect jump to pc=4)
        //   4: MOV [0x3C020], 0
        //   5: MOV [0x3C024], r4
        //   6: RET
        //   7: XOR.B [r0 + 2], 0x11
        //   8: RET
        let bc = build_vm_bytecode(None, |bw| {
            // 0: MOV r0, 0
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_reg(bw, 0);
            write_vm_int(bw, 0, false);
            // 1: MOV r1, 4
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_reg(bw, 1);
            write_vm_int(bw, 4, false);
            // 2: CALL 7 (relative forward distance: +5 => raw_dist = 5 since 5 < 8)
            write_vm_op(bw, VmOp::Call, false);
            write_vm_int(bw, 5, false);
            // 3: JMP r1 (register-indirect jump!)
            write_vm_op(bw, VmOp::Jmp, false);
            write_vm_reg(bw, 1);
            // 4: MOV [0x3C020], 0
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x20) as u32);
            write_vm_int(bw, 0, false);
            // 5: MOV [0x3C01C], r4
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x1C) as u32);
            write_vm_reg(bw, 4);
            // 6: RET
            write_vm_op(bw, VmOp::Ret, false);
            // 7: XOR.B [r0 + 2], 0x11
            write_vm_op(bw, VmOp::Xor, true);
            write_vm_regmem(bw, 0, Some(2));
            write_vm_int(bw, 0x11, true);
            // 8: RET
            write_vm_op(bw, VmOp::Ret, false);
        });

        let mut prog = compile_program(&bc).expect("compile VM program");
        let mut vm = RarVirtualMachine::default();
        vm.memory[0..4].copy_from_slice(&[0x10, 0x20, 0x30, 0x40]);
        let mut flt = RarFilter {
            id: 0,
            prog_index: 0,
            initial_registers: [
                0,
                0,
                0,
                PROGRAM_SYSTEM_GLOBAL_ADDRESS as u32,
                4,
                0,
                0,
                VM_MEMORY_SIZE as u32,
            ],
            global_data: vec![0u8; PROGRAM_SYSTEM_GLOBAL_SIZE],
            block_start_pos: 0,
            block_length: 4,
            filtered_block_address: 0,
            filtered_block_length: 0,
        };
        vm.execute_bytecode(&mut prog, &mut flt, 0, 1000).unwrap();
        assert_eq!(flt.filtered_block_address, 0);
        assert_eq!(flt.filtered_block_length, 4);
        assert_eq!(&vm.memory[0..4], &[0x10, 0x20, 0x30 ^ 0x11, 0x40]);
    }

    #[test]
    fn ppmd7_solid_trailing_eod_and_table_switch_sync() {
        let esc: u8 = 0x02;
        let order: u32 = 4;

        // 1. 3-file solid PPMd7 archive where every file emits trailing `(esc, 2)` after
        //    reaching `unp_size`, and subsequent files resume with `(ppmd_flags & 0x20) == 0`.
        //    Verify both sequential extraction AND skipping earlier solid entries.
        {
            let b1: Vec<u8> = vec![b'P', b'P', b'M', b'D', b'!', esc, 5, 2, esc, 2];
            let b2: Vec<u8> = vec![b'S', b'O', b'L', b'I', b'D', b'2', esc, 2];
            let b3: Vec<u8> = vec![b'T', b'H', b'I', b'R', b'D', esc, 2];
            let encoded = encode_rar_ppmd_blocks(&[&b1, &b2, &b3], order, esc);

            let mut bw1 = BitWriter::new();
            bw1.write_bits(1, 1);
            bw1.write_bits(0x20 | 0x40 | (order - 1), 7);
            bw1.write_bits(0, 8);
            bw1.write_bits(u32::from(esc), 8);
            let mut c1 = bw1.finish();
            c1.extend_from_slice(&encoded[0]);

            let make_cont = |payload: &[u8]| {
                let mut bw = BitWriter::new();
                bw.write_bits(1, 1);
                bw.write_bits(0, 7);
                let mut out = bw.finish();
                out.extend_from_slice(payload);
                out
            };
            let c2 = make_cont(&encoded[1]);
            let c3 = make_cont(&encoded[2]);

            let f1_exp = b"PPMD!!!!!!!";
            let f2_exp = b"SOLID2";
            let f3_exp = b"THIRD";

            let mut arc = RAR_SIGNATURE.to_vec();
            arc.extend_from_slice(&make_main_block(MHD_SOLID));
            arc.extend_from_slice(&make_file_block(
                b"f1.txt",
                0,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_BEST,
                0x5421_0000,
                f1_exp.len() as u64,
                crc32(f1_exp),
                &c1,
                &[],
            ));
            arc.extend_from_slice(&make_file_block(
                b"f2.txt",
                FHD_SOLID,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_BEST,
                0x5421_0000,
                f2_exp.len() as u64,
                crc32(f2_exp),
                &c2,
                &[],
            ));
            arc.extend_from_slice(&make_file_block(
                b"f3.txt",
                FHD_SOLID,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_BEST,
                0x5421_0000,
                f3_exp.len() as u64,
                crc32(f3_exp),
                &c3,
                &[],
            ));
            arc.extend_from_slice(&make_endarc_block());

            // Sequential read
            let entries = read_all_entries(&arc);
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[0].2, f1_exp);
            assert_eq!(entries[1].2, f2_exp);
            assert_eq!(entries[2].2, f3_exp);

            // Skip f1 and f2 via read_data_skip, then extract f3
            let mut reader = ArchiveReader::new();
            reader
                .register_format_factory(&Rar4ReadFormatFactory)
                .unwrap();
            reader.open_memory(&arc).unwrap();
            assert_eq!(
                reader
                    .next_header()
                    .unwrap()
                    .unwrap()
                    .0
                    .pathname_utf8(None)
                    .unwrap(),
                Some("f1.txt")
            );
            assert_eq!(
                reader
                    .next_header()
                    .unwrap()
                    .unwrap()
                    .0
                    .pathname_utf8(None)
                    .unwrap(),
                Some("f2.txt")
            );
            assert_eq!(
                reader
                    .next_header()
                    .unwrap()
                    .unwrap()
                    .0
                    .pathname_utf8(None)
                    .unwrap(),
                Some("f3.txt")
            );
            let mut data3 = Vec::new();
            let mut tmp = [0u8; 64];
            loop {
                let n = reader.read_data(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                data3.extend_from_slice(&tmp[..n]);
            }
            assert_eq!(data3, f3_exp);
        }

        // 2. Solid PPMd7 archive with an intervening `(esc, 0)` table-switch escape after
        //    File 1's output, followed by a continuation PPMd7 block containing `(esc, 2)`.
        {
            let b1_a: Vec<u8> = vec![b'H', b'E', b'L', b'L', b'O', esc, 0];
            let b1_b: Vec<u8> = vec![esc, 2];
            let b2: Vec<u8> = vec![b'W', b'O', b'R', b'L', b'D', esc, 2];
            let encoded = encode_rar_ppmd_blocks(&[&b1_a, &b1_b, &b2], order, esc);

            let mut bw1 = BitWriter::new();
            bw1.write_bits(1, 1);
            bw1.write_bits(0x20 | 0x40 | (order - 1), 7);
            bw1.write_bits(0, 8);
            bw1.write_bits(u32::from(esc), 8);
            let mut c1 = bw1.finish();
            c1.extend_from_slice(&encoded[0]);
            // Intervening PPMd7 block header (reusing model) + `(esc, 2)`
            c1.push(0x80); // bit 1 (is_ppmd) | 7-bit flags 0x00
            c1.extend_from_slice(&encoded[1]);

            let mut c2 = vec![0x80];
            c2.extend_from_slice(&encoded[2]);

            let mut arc = RAR_SIGNATURE.to_vec();
            arc.extend_from_slice(&make_main_block(MHD_SOLID));
            arc.extend_from_slice(&make_file_block(
                b"sw1.txt",
                0,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_BEST,
                0x5421_0000,
                5,
                crc32(b"HELLO"),
                &c1,
                &[],
            ));
            arc.extend_from_slice(&make_file_block(
                b"sw2.txt",
                FHD_SOLID,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_BEST,
                0x5421_0000,
                5,
                crc32(b"WORLD"),
                &c2,
                &[],
            ));
            arc.extend_from_slice(&make_endarc_block());

            let entries = read_all_entries(&arc);
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].2, b"HELLO");
            assert_eq!(entries[1].2, b"WORLD");
        }

        // 3. Solid PPMd7 File 1 ends with `(esc, 0)` switching into an LZSS table followed
        //    by `sym 256 (newfile=0, newtable=0)`; File 2 (`FHD_SOLID`) reuses that LZSS table.
        {
            let b1: Vec<u8> = vec![b'A', b'B', b'C', esc, 0];
            let encoded = encode_rar_ppmd_blocks(&[&b1], order, esc);

            let active_m = vec![usize::from(b'X'), usize::from(b'Y'), usize::from(b'Z'), 256];
            let m_lens = make_lengths_for_active(MAINCODE_SIZE, &active_m);
            let mut tbl = [0u8; HUFFMAN_TABLE_SIZE];
            tbl[0..MAINCODE_SIZE].copy_from_slice(&m_lens);
            let mc = canonical_codes(&m_lens);

            let mut bw_lz = BitWriter::new();
            write_v29_table(&mut bw_lz, false, &tbl);
            bw_lz.write_bits(mc[256].0, mc[256].1);
            bw_lz.write_bits(0, 1); // newfile
            bw_lz.write_bits(0, 1); // reuse table in next solid entry
            let lz_tail = bw_lz.finish();

            let mut bw1 = BitWriter::new();
            bw1.write_bits(1, 1);
            bw1.write_bits(0x20 | 0x40 | (order - 1), 7);
            bw1.write_bits(0, 8);
            bw1.write_bits(u32::from(esc), 8);
            let mut c1 = bw1.finish();
            c1.extend_from_slice(&encoded[0]);
            c1.extend_from_slice(&lz_tail);

            // File 2 starts directly with LZSS symbols using the reused table!
            let mut bw2 = BitWriter::new();
            for &ch in b"XYZ" {
                bw2.write_bits(mc[usize::from(ch)].0, mc[usize::from(ch)].1);
            }
            bw2.write_bits(mc[256].0, mc[256].1);
            bw2.write_bits(0, 1);
            bw2.write_bits(1, 1);
            let c2 = bw2.finish();

            let mut arc = RAR_SIGNATURE.to_vec();
            arc.extend_from_slice(&make_main_block(MHD_SOLID));
            arc.extend_from_slice(&make_file_block(
                b"ppmd_to_lz1.txt",
                0,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_BEST,
                0x5421_0000,
                3,
                crc32(b"ABC"),
                &c1,
                &[],
            ));
            arc.extend_from_slice(&make_file_block(
                b"ppmd_to_lz2.txt",
                FHD_SOLID,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_BEST,
                0x5421_0000,
                3,
                crc32(b"XYZ"),
                &c2,
                &[],
            ));
            arc.extend_from_slice(&make_endarc_block());

            let entries = read_all_entries(&arc);
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].2, b"ABC");
            assert_eq!(entries[1].2, b"XYZ");
        }
    }

    #[test]
    fn v20_repeat_last_match_sym256_preserves_old_dist() {
        // Emit "ABCDEFGH" (8 bytes), then:
        // 1. Short match (sym 262: base=4, 2 bits=3 -> dist=8, len=2) => "AB"
        //    old_dist = [8, 0, 0, 0], ptr = 1, last = (8, 2)
        // 2. Short match (sym 262: base=4, 2 bits=1 -> dist=6, len=2) => "EF"
        //    old_dist = [8, 6, 0, 0], ptr = 2, last = (6, 2)
        // 3. Repeat last match (sym 256): emits dist=6, len=2 => "GH"
        //    MUST NOT push 6 into old_dist (old_dist stays [8, 6, 0, 0], ptr = 2)!
        // 4. Repeat old_dist[-2] (sym 258, rd=1 -> len=3): reads old_dist[0] = 8!
        //    At pos 14, dist=8 copies [6..9] = "GHA" (with buggy push, it would read dist=6 -> "ABE").
        //    old_dist = [8, 6, 8, 0], ptr = 3
        // 5. Repeat old_dist[-2] (sym 258, rd=0 -> len=2): reads old_dist[1] = 6!
        //    At pos 17, dist=6 copies [11..13] = "FG".
        let expected = b"ABCDEFGHABEFGHGHAFG";

        let ld_active = vec![
            usize::from(b'A'),
            usize::from(b'B'),
            usize::from(b'C'),
            usize::from(b'D'),
            usize::from(b'E'),
            usize::from(b'F'),
            usize::from(b'G'),
            usize::from(b'H'),
            256, // repeat last_dist/last_length without mutating old_dist
            258, // repeat old_dist[(ptr - 2) & 3]
            262, // short match: SHORT_BASES[1]=4, SHORT_BITS[1]=2 -> dist = 5..=8, len=2
        ];
        let dd_active = vec![0];
        let rd_active = vec![0, 1]; // len = 2, 3

        let ld_lens = make_lengths_for_active(NC20, &ld_active);
        let dd_lens = make_lengths_for_active(DC20, &dd_active);
        let rd_lens = make_lengths_for_active(RC20, &rd_active);
        let mut tbl = Vec::with_capacity(HUFFMAN20_TABLE_SIZE);
        tbl.extend_from_slice(&ld_lens);
        tbl.extend_from_slice(&dd_lens);
        tbl.extend_from_slice(&rd_lens);

        let ld_c = canonical_codes(&ld_lens);
        let rd_c = canonical_codes(&rd_lens);

        let mut bw = BitWriter::new();
        write_v20_table(&mut bw, false, false, 1, &tbl);
        for &ch in b"ABCDEFGH" {
            bw.write_bits(ld_c[usize::from(ch)].0, ld_c[usize::from(ch)].1);
        }
        // 1. Short match dist=8 (base 4 + 1 + 3), len=2 -> "AB"
        bw.write_bits(ld_c[262].0, ld_c[262].1);
        bw.write_bits(3, 2);
        // 2. Short match dist=6 (base 4 + 1 + 1), len=2 -> "EF"
        bw.write_bits(ld_c[262].0, ld_c[262].1);
        bw.write_bits(1, 2);
        // 3. Repeat last match (sym 256) -> dist=6, len=2 -> "GH"
        bw.write_bits(ld_c[256].0, ld_c[256].1);
        // 4. Repeat old_dist[-2] (sym 258, rd=1 -> len=3) -> dist=8 -> "GHA"
        bw.write_bits(ld_c[258].0, ld_c[258].1);
        bw.write_bits(rd_c[1].0, rd_c[1].1);
        // 5. Repeat old_dist[-2] (sym 258, rd=0 -> len=2) -> dist=6 -> "FG"
        bw.write_bits(ld_c[258].0, ld_c[258].1);
        bw.write_bits(rd_c[0].0, rd_c[0].1);
        let comp = bw.finish();

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(0));
        arc.extend_from_slice(&make_file_block(
            b"v20_repeat.bin",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            UNP_VER_20,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            expected.len() as u64,
            crc32(expected),
            &comp,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].2, expected);
    }

    #[test]
    fn v15_repeat_and_st_mode_preserve_old_dist_and_last_match() {
        fn encode_v15_num(
            bw: &mut BitWriter,
            target: u32,
            start_pos: u32,
            dec_tab: &[u32],
            pos_tab: &[u32],
        ) {
            for i in 0..dec_tab.len() {
                let bits = start_pos + i as u32;
                let prev = if i == 0 { 0 } else { dec_tab[i - 1] };
                let hi = dec_tab[i];
                if hi <= prev {
                    continue;
                }
                let hi_lim = if hi == 0xFFFF { 0xFFF0 } else { hi - 1 };
                let shift = 16 - bits;
                let base = pos_tab[bits as usize];
                let max_val = base + ((hi_lim - prev) >> shift);
                if target >= base && target <= max_val {
                    let num = prev + ((target - base) << shift);
                    bw.write_bits(num >> (16 - bits), bits);
                    return;
                }
            }
            panic!("cannot encode v15 num {target}");
        }

        let write_flag = |sim: &mut Unpack15State, bw: &mut BitWriter, byte: u8| {
            let place = sim
                .ch_set_c
                .iter()
                .position(|&x| (x >> 8) == u16::from(byte))
                .unwrap();
            encode_v15_num(bw, place as u32, START_HF2, &DEC_HF2, &POS_HF2);
            Unpack15State::bump_place(&mut sim.ch_set_c, &mut sim.n_to_pl_c, place);
        };

        let write_lit = |sim: &mut Unpack15State, bw: &mut BitWriter, lit: u8, st_mode: bool| {
            let place = sim
                .ch_set
                .iter()
                .position(|&x| (x >> 8) == u16::from(lit))
                .unwrap() as u32;
            let (sp, dt, pt): (u32, &[u32], &[u32]) = if sim.avr_plc > 0x75FF {
                (START_HF4, &DEC_HF4, &POS_HF4)
            } else if sim.avr_plc > 0x5DFF {
                (START_HF3, &DEC_HF3, &POS_HF3)
            } else if sim.avr_plc > 0x35FF {
                (START_HF2, &DEC_HF2, &POS_HF2)
            } else if sim.avr_plc > 0x0DFF {
                (START_HF1, &DEC_HF1, &POS_HF1)
            } else {
                (START_HF0, &DEC_HF0, &POS_HF0)
            };
            let sym = if st_mode { place + 1 } else { place };
            encode_v15_num(bw, sym, sp, dt, pt);
            sim.avr_plc = (sim.avr_plc + place).wrapping_sub(sim.avr_plc >> 8);
            Unpack15State::bump_place(&mut sim.ch_set, &mut sim.n_to_pl, place as usize);
        };

        let write_st_zero = |sim: &Unpack15State, bw: &mut BitWriter| {
            let (sp, dt, pt): (u32, &[u32], &[u32]) = if sim.avr_plc > 0x75FF {
                (START_HF4, &DEC_HF4, &POS_HF4)
            } else if sim.avr_plc > 0x5DFF {
                (START_HF3, &DEC_HF3, &POS_HF3)
            } else if sim.avr_plc > 0x35FF {
                (START_HF2, &DEC_HF2, &POS_HF2)
            } else if sim.avr_plc > 0x0DFF {
                (START_HF1, &DEC_HF1, &POS_HF1)
            } else {
                (START_HF0, &DEC_HF0, &POS_HF0)
            };
            encode_v15_num(bw, 0, sp, dt, pt);
        };

        let write_short_lp = |bw: &mut BitWriter, lp: usize| {
            let bits = SHORT_LEN1[lp];
            bw.write_bits(SHORT_XOR1[lp] >> (8 - bits), bits);
        };

        let mut sim = Unpack15State::default();
        let mut bw = BitWriter::new();
        let mut expected = Vec::new();

        // Flag byte 1: 0xFF (8 literals: "ABCDEFGH")
        write_flag(&mut sim, &mut bw, 0xFF);
        for &b in b"ABCDEFGH" {
            write_lit(&mut sim, &mut bw, b, false);
            expected.push(b);
        }

        // Flag byte 2: 0x00 (4 ShortLZ ops):
        //   Op 1: len_place=0 (len=2), dist=8 (ch_set_a value 7) -> "AB"
        //         old_dist = [8, 0, 0, 0], ptr = 1, last = (8, 2)
        //   Op 2: len_place=0 (len=2), dist=6 (ch_set_a value 5) -> "EF"
        //         old_dist = [8, 6, 0, 0], ptr = 2, last = (6, 2)
        //   Op 3: len_place=9 (repeat last=(6,2), l_count 0->1) -> "GH"
        //         MUST NOT mutate old_dist!
        //   Op 4: len_place=9 (repeat last=(6,2), l_count 1->2) -> "AB"
        //         MUST NOT mutate old_dist!
        write_flag(&mut sim, &mut bw, 0x00);
        // Op 1
        write_short_lp(&mut bw, 0);
        let dp1 = sim.ch_set_a.iter().position(|&x| x == 7).unwrap();
        encode_v15_num(&mut bw, dp1 as u32, START_HF2, &DEC_HF2, &POS_HF2);
        sim.ch_set_a.swap(dp1, dp1 - 1);
        expected.extend_from_slice(b"AB"); // pos 8..10
                                           // Op 2
        write_short_lp(&mut bw, 0);
        let dp2 = sim.ch_set_a.iter().position(|&x| x == 5).unwrap();
        encode_v15_num(&mut bw, dp2 as u32, START_HF2, &DEC_HF2, &POS_HF2);
        sim.ch_set_a.swap(dp2, dp2 - 1);
        expected.extend_from_slice(b"EF"); // pos 10..12
                                           // Op 3: len_place=9 repeat (dist=6, len=2 -> expected[6..8] = "GH")
        write_short_lp(&mut bw, 9);
        expected.extend_from_slice(b"GH"); // pos 12..14
                                           // Op 4: len_place=9 repeat (dist=6, len=2 -> expected[8..10] = "AB")
        write_short_lp(&mut bw, 9);
        expected.extend_from_slice(b"AB"); // pos 14..16

        // Flag byte 3: 0x0F (2 ShortLZs, then 4 HuffDecode literals):
        //   Op 1: l_count == 2 -> leading bit 1 repeats last=(6,2) -> expected[10..12] = "EF"
        //         MUST NOT mutate old_dist (still [8, 6, 0, 0], ptr = 2)!
        //   Op 2: l_count == 2 -> leading bit 0 cancels l_count, then len_place=11 (old_dist[-2] = 8!),
        //         len_val=1 -> length = 3 -> expected[10..13] = "EFG"
        //         old_dist becomes [8, 6, 8, 0], ptr = 3, last = (8, 3).
        //   Ops 3..6: 4 literals "1234" (num_huf becomes 4)
        write_flag(&mut sim, &mut bw, 0x0F);
        // Op 1: l_count==2 repeat bit 1
        bw.write_bits(1, 1);
        expected.extend_from_slice(b"EF"); // pos 16..18
                                           // Op 2: l_count==2 bit 0, then len_place=11, len_val=1 (len=3, dist=8 -> expected[10..13] = "EFG")
        bw.write_bits(0, 1);
        write_short_lp(&mut bw, 11);
        encode_v15_num(&mut bw, 1, START_L1, &DEC_L1, &POS_L1);
        expected.extend_from_slice(b"EFG"); // pos 18..21
                                            // 4 literals
        for &b in b"1234" {
            write_lit(&mut sim, &mut bw, b, false);
            expected.push(b);
        }

        // Flag bytes 4 & 5: 0xFF, 0xFF -> 16 more literals (total 20 consecutive HuffDecodes;
        // on the 20th literal, prev num_huf=19 >= 16 and flags_cnt == 0 => enters st_mode!).
        write_flag(&mut sim, &mut bw, 0xFF);
        for &b in b"ijklmnop" {
            write_lit(&mut sim, &mut bw, b, false);
            expected.push(b);
        }
        write_flag(&mut sim, &mut bw, 0xFF);
        for &b in b"qrstuvwx" {
            write_lit(&mut sim, &mut bw, b, false);
            expected.push(b);
        }

        // Now in st_mode!
        // Emit an st_mode match: cur_byte=0, exit_bit=0, len_bit=0 (len=3), dist = (0 << 5) | 5 = 5
        // Copies expected[len-5..len-2] = "tuv".
        // MUST NOT mutate old_dist ([8, 6, 8, 0], ptr=3) OR last_dist/last_length ((8, 3))!
        write_st_zero(&sim, &mut bw);
        bw.write_bits(0, 1); // stay in st_mode, emit match
        bw.write_bits(0, 1); // len = 3
        encode_v15_num(&mut bw, 0, START_HF2, &DEC_HF2, &POS_HF2); // dist_hi = 0
        bw.write_bits(5, 5); // dist_lo = 5 => distance = 5
        let st_start = expected.len() - 5;
        let st_slice = expected[st_start..st_start + 3].to_vec();
        expected.extend_from_slice(&st_slice);

        // Exit st_mode: cur_byte=0, exit_bit=1
        write_st_zero(&sim, &mut bw);
        bw.write_bits(1, 1);

        // Flag byte 6: 0x00 (2 ShortLZs used to reach unp_size):
        //   Op 1: len_place=9 (repeat last_dist/last_length -> MUST still be (8, 3), NOT (5, 3)!)
        //   Op 2: len_place=10 (old_dist[-1] -> MUST still be 8, NOT 5!), len_val=0 -> len=2
        write_flag(&mut sim, &mut bw, 0x00);
        // Op 1: len_place=9 repeat (dist=8, len=3)
        write_short_lp(&mut bw, 9);
        let r1_start = expected.len() - 8;
        let r1_slice = expected[r1_start..r1_start + 3].to_vec();
        expected.extend_from_slice(&r1_slice);
        // Op 2: len_place=10 (old_dist[-1] = 8), len_val=0 -> len=2
        write_short_lp(&mut bw, 10);
        encode_v15_num(&mut bw, 0, START_L1, &DEC_L1, &POS_L1);
        let r2_start = expected.len() - 8;
        let r2_slice = expected[r2_start..r2_start + 2].to_vec();
        expected.extend_from_slice(&r2_slice);

        let comp = bw.finish();
        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(0));
        arc.extend_from_slice(&make_file_block(
            b"v15_repeat_stmode.bin",
            0,
            OS_MSDOS,
            0,
            UNP_VER_15,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            expected.len() as u64,
            crc32(&expected),
            &comp,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].2, expected);
    }

    #[test]
    fn v15_bump_place_corr_huff_no_double_step_and_flags_wrap() {
        // 1. Direct verification that `bump_place` calls `corr_huff` on 8-bit frequency
        //    wrap and returns immediately without performing an extra increment or swap.
        let mut sim = Unpack15State::default();
        for _ in 0..255 {
            Unpack15State::bump_place(&mut sim.ch_set, &mut sim.n_to_pl, 0);
        }
        assert_eq!(sim.ch_set[0], 0x00FF);
        // 256th bump wraps frequency 0xFF -> 0x00 and triggers corr_huff.
        Unpack15State::bump_place(&mut sim.ch_set, &mut sim.n_to_pl, 0);
        assert_eq!(sim.ch_set[0], 0x0007);
        assert_eq!(sim.n_to_pl[7], 0);
        let mut seen = [false; 256];
        for &entry in &sim.ch_set {
            seen[(entry >> 8) as usize] = true;
        }
        assert!(seen.iter().all(|&b| b));

        // 2. End-to-end RAR 1.5 decompression exceeding 256 occurrences of both a flag byte
        //    and a literal symbol (triggering `corr_huff` on both `ch_set_c` and `ch_set`).
        fn encode_v15_num(
            bw: &mut BitWriter,
            target: u32,
            start_pos: u32,
            dec_tab: &[u32],
            pos_tab: &[u32],
        ) {
            for i in 0..dec_tab.len() {
                let bits = start_pos + i as u32;
                let prev = if i == 0 { 0 } else { dec_tab[i - 1] };
                let hi = dec_tab[i];
                if hi <= prev {
                    continue;
                }
                let hi_lim = if hi == 0xFFFF { 0xFFF0 } else { hi - 1 };
                let shift = 16 - bits;
                let base = pos_tab[bits as usize];
                let max_val = base + ((hi_lim - prev) >> shift);
                if target >= base && target <= max_val {
                    let num = prev + ((target - base) << shift);
                    bw.write_bits(num >> (16 - bits), bits);
                    return;
                }
            }
            panic!("cannot encode v15 num {target}");
        }

        // Independent UnRAR reference bump (no double-step on CorrHuff wrap).
        fn ref_bump(char_set: &mut [u16; 256], num_to_place: &mut [u8; 256], place: usize) {
            let mut entry = char_set[place];
            let freq = (entry & 0xFF) as usize;
            let new_place = num_to_place[freq] as usize;
            num_to_place[freq] = num_to_place[freq].wrapping_add(1);
            entry = entry.wrapping_add(1);
            if (entry & 0xFF) == 0 {
                Unpack15State::corr_huff(char_set, num_to_place);
            } else {
                char_set[place] = char_set[new_place];
                char_set[new_place] = entry;
            }
        }

        let mut enc = Unpack15State::default();
        let mut bw = BitWriter::new();
        let mut expected = Vec::new();

        // Repeat 260 cycles of flag byte 0xFC (6 literals 'A' + 1 ShortLZ len=2 dist=1).
        // This crosses the 256-count CorrHuff wrap for both `ch_set_c` and `ch_set`, while
        // resetting `num_huf` every cycle so the stream stays out of `st_mode`.
        for _ in 0..260 {
            let flag_place = enc.ch_set_c.iter().position(|&x| (x >> 8) == 0xFC).unwrap();
            encode_v15_num(&mut bw, flag_place as u32, START_HF2, &DEC_HF2, &POS_HF2);
            ref_bump(&mut enc.ch_set_c, &mut enc.n_to_pl_c, flag_place);

            for _ in 0..6 {
                let place = enc
                    .ch_set
                    .iter()
                    .position(|&x| (x >> 8) == u16::from(b'A'))
                    .unwrap() as u32;
                let (sp, dt, pt): (u32, &[u32], &[u32]) = if enc.avr_plc > 0x75FF {
                    (START_HF4, &DEC_HF4, &POS_HF4)
                } else if enc.avr_plc > 0x5DFF {
                    (START_HF3, &DEC_HF3, &POS_HF3)
                } else if enc.avr_plc > 0x35FF {
                    (START_HF2, &DEC_HF2, &POS_HF2)
                } else if enc.avr_plc > 0x0DFF {
                    (START_HF1, &DEC_HF1, &POS_HF1)
                } else {
                    (START_HF0, &DEC_HF0, &POS_HF0)
                };
                encode_v15_num(&mut bw, place, sp, dt, pt);
                enc.avr_plc = (enc.avr_plc + place).wrapping_sub(enc.avr_plc >> 8);
                ref_bump(&mut enc.ch_set, &mut enc.n_to_pl, place as usize);
            }
            expected.extend_from_slice(&[b'A'; 6]);

            // ShortLZ: len_place = 0 (len = 2), dist = 1 (ch_set_a entry == 0)
            let (sl, sx) = if enc.avr_ln1 < 37 {
                (SHORT_LEN1[0], SHORT_XOR1[0])
            } else {
                (SHORT_LEN2[0], SHORT_XOR2[0])
            };
            bw.write_bits(sx >> (8 - sl), sl);
            enc.avr_ln1 -= enc.avr_ln1 >> 4;
            let dplace = enc.ch_set_a.iter().position(|&x| x == 0).unwrap();
            encode_v15_num(&mut bw, dplace as u32, START_HF2, &DEC_HF2, &POS_HF2);
            if dplace > 0 {
                enc.ch_set_a.swap(dplace, dplace - 1);
            }
            expected.extend_from_slice(b"AA");
        }

        // Emit a distinct tail ("WRAP_OK!") to verify table synchronization after wrap.
        let tail_flag = enc.ch_set_c.iter().position(|&x| (x >> 8) == 0xFF).unwrap();
        encode_v15_num(&mut bw, tail_flag as u32, START_HF2, &DEC_HF2, &POS_HF2);
        ref_bump(&mut enc.ch_set_c, &mut enc.n_to_pl_c, tail_flag);
        for &b in b"WRAP_OK!" {
            let place = enc
                .ch_set
                .iter()
                .position(|&x| (x >> 8) == u16::from(b))
                .unwrap() as u32;
            let (sp, dt, pt): (u32, &[u32], &[u32]) = if enc.avr_plc > 0x75FF {
                (START_HF4, &DEC_HF4, &POS_HF4)
            } else if enc.avr_plc > 0x5DFF {
                (START_HF3, &DEC_HF3, &POS_HF3)
            } else if enc.avr_plc > 0x35FF {
                (START_HF2, &DEC_HF2, &POS_HF2)
            } else if enc.avr_plc > 0x0DFF {
                (START_HF1, &DEC_HF1, &POS_HF1)
            } else {
                (START_HF0, &DEC_HF0, &POS_HF0)
            };
            encode_v15_num(&mut bw, place, sp, dt, pt);
            enc.avr_plc = (enc.avr_plc + place).wrapping_sub(enc.avr_plc >> 8);
            ref_bump(&mut enc.ch_set, &mut enc.n_to_pl, place as usize);
            expected.push(b);
        }

        let comp = bw.finish();
        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(0));
        arc.extend_from_slice(&make_file_block(
            b"v15_wrap.bin",
            0,
            OS_MSDOS,
            0,
            UNP_VER_15,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            expected.len() as u64,
            crc32(&expected),
            &comp,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].2, expected);
    }

    #[test]
    fn rar3_vm_file_pos_and_persistent_user_globals() {
        // 1. Direct VM test verifying 64-bit `file_pos` is populated in R6, [0x3C024], and [0x3C028],
        //    and default output length comes from [0x3C01C] without overwriting [0x3C024].
        let pos_bc = build_vm_bytecode(None, |bw| {
            // 0: XOR.B [0], r6
            write_vm_op(bw, VmOp::Xor, true);
            write_vm_mem(bw, 0);
            write_vm_reg(bw, 6);
            // 1: MOV r0, [0x3C024]
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_reg(bw, 0);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x24) as u32);
            // 2: XOR.B [1], r0
            write_vm_op(bw, VmOp::Xor, true);
            write_vm_mem(bw, 1);
            write_vm_reg(bw, 0);
            // 3: MOV r1, [0x3C028]
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_reg(bw, 1);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x28) as u32);
            // 4: XOR.B [2], r1
            write_vm_op(bw, VmOp::Xor, true);
            write_vm_mem(bw, 2);
            write_vm_reg(bw, 1);
            // 5: RET
            write_vm_op(bw, VmOp::Ret, false);
        });
        let mut pos_prog = compile_program(&pos_bc).expect("compile pos_bc");
        let mut vm = RarVirtualMachine::default();
        vm.memory[0..4].copy_from_slice(&[0x10, 0x20, 0x30, 0x40]);
        let mut sys_globals = vec![0u8; PROGRAM_SYSTEM_GLOBAL_SIZE];
        le32enc(&mut sys_globals[0x1C..0x20], 4);
        let mut flt = RarFilter {
            id: 0,
            prog_index: 0,
            initial_registers: [
                0,
                0,
                0,
                PROGRAM_SYSTEM_GLOBAL_ADDRESS as u32,
                4,
                0,
                0,
                VM_MEMORY_SIZE as u32,
            ],
            global_data: sys_globals,
            block_start_pos: 0,
            block_length: 4,
            filtered_block_address: 0,
            filtered_block_length: 0,
        };
        let test_pos: u64 = 0x0000_0005_0000_0012;
        vm.execute_bytecode(&mut pos_prog, &mut flt, test_pos, 1000)
            .unwrap();
        assert_eq!(flt.filtered_block_address, 0);
        assert_eq!(flt.filtered_block_length, 4);
        assert_eq!(
            &vm.memory[0..4],
            &[0x10 ^ 0x12, 0x20 ^ 0x12, 0x30 ^ 0x05, 0x40]
        );

        // 2. End-to-end RAR3 archive test exercising BOTH:
        //    (a) `file_pos` passed from `run_filters` into `execute_bytecode` after 10 raw prefix bytes;
        //    (b) user globals persisted on `self.filters.progs[prog_index]` across two invocations
        //        where invocation 1 supplies user global `[0x21]` via `(flags & 0x08) != 0`, mutates it
        //        to `0x22`, and invocation 2 runs with `(flags & 0x08) == 0` and observes `0x22`!
        let stateful_bc = build_vm_bytecode(None, |bw| {
            // 0: MOV.B r1, [0x3C040]      (load persistent key from user global)
            write_vm_op(bw, VmOp::Mov, true);
            write_vm_reg(bw, 1);
            write_vm_mem(bw, PROGRAM_USER_GLOBAL_ADDRESS as u32);
            // 1: MOV r2, [0x3C024]        (load WrittenFileSize low word)
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_reg(bw, 2);
            write_vm_mem(bw, (PROGRAM_SYSTEM_GLOBAL_ADDRESS + 0x24) as u32);
            // 2: ADD.B r1, r6             (mix R6 == file_pos into key)
            write_vm_op(bw, VmOp::Add, true);
            write_vm_reg(bw, 1);
            write_vm_reg(bw, 6);
            // 3: ADD.B r1, r2             (mix [0x3C024] == file_pos into key)
            write_vm_op(bw, VmOp::Add, true);
            write_vm_reg(bw, 1);
            write_vm_reg(bw, 2);
            // 4: MOV r0, 0
            write_vm_op(bw, VmOp::Mov, false);
            write_vm_reg(bw, 0);
            write_vm_int(bw, 0, false);
            // 5: CMP r0, r4
            write_vm_op(bw, VmOp::Cmp, false);
            write_vm_reg(bw, 0);
            write_vm_reg(bw, 4);
            // 6: JAE 10
            write_vm_op(bw, VmOp::Jae, false);
            write_vm_int(bw, 256 + 10, false);
            // 7: XOR.B [r0], r1
            write_vm_op(bw, VmOp::Xor, true);
            write_vm_regmem(bw, 0, None);
            write_vm_reg(bw, 1);
            // 8: INC r0
            write_vm_op(bw, VmOp::Inc, false);
            write_vm_reg(bw, 0);
            // 9: JMP 5
            write_vm_op(bw, VmOp::Jmp, false);
            write_vm_int(bw, 256 + 5, false);
            // 10: INC.B [0x3C040]         (mutate user global for next invocation!)
            write_vm_op(bw, VmOp::Inc, true);
            write_vm_mem(bw, PROGRAM_USER_GLOBAL_ADDRESS as u32);
            // 11: RET
            write_vm_op(bw, VmOp::Ret, false);
        });

        let prefix = b"0123456789"; // 10 raw bytes => block1 file_pos = 10
        let block1_plain = b"FIRST"; // 5 bytes => block2 file_pos = 15
        let block2_plain = b"SECOND"; // 6 bytes

        // Key for block1: initial user global 0x21 + file_pos(10) + file_pos(10) = 0x21 + 20 = 0x35
        let key1 = 0x21u8.wrapping_add(10).wrapping_add(10);
        // Key for block2: persisted user global 0x22 + file_pos(15) + file_pos(15) = 0x22 + 30 = 0x40
        let key2 = 0x22u8.wrapping_add(15).wrapping_add(15);

        let block1_enc: Vec<u8> = block1_plain.iter().map(|&b| b ^ key1).collect();
        let block2_enc: Vec<u8> = block2_plain.iter().map(|&b| b ^ key2).collect();

        let (f1_flags, f1_desc) = build_filter_descriptor(
            Some(0),
            0,
            Some(block1_enc.len() as u32),
            &[],
            Some(&stateful_bc),
            Some(&[0x21]),
        );
        // Invocation 2: reuses prog 0 with `(flags & 0x08) == 0` (no user globals in descriptor).
        let (f2_flags, f2_desc) =
            build_filter_descriptor(None, 0, Some(block2_enc.len() as u32), &[], None, None);

        let mut active: Vec<usize> = prefix
            .iter()
            .chain(block1_enc.iter())
            .chain(block2_enc.iter())
            .map(|&b| usize::from(b))
            .collect();
        active.push(256);
        active.push(257);
        active.sort_unstable();
        active.dedup();
        let m_lens = make_lengths_for_active(MAINCODE_SIZE, &active);
        let mut tbl = [0u8; HUFFMAN_TABLE_SIZE];
        tbl[0..MAINCODE_SIZE].copy_from_slice(&m_lens);
        let mc = canonical_codes(&m_lens);

        let mut bw = BitWriter::new();
        write_v29_table(&mut bw, false, &tbl);
        for &b in prefix {
            bw.write_bits(mc[usize::from(b)].0, mc[usize::from(b)].1);
        }
        write_filter_to_lzss(&mut bw, mc[257], f1_flags, &f1_desc);
        for &b in &block1_enc {
            bw.write_bits(mc[usize::from(b)].0, mc[usize::from(b)].1);
        }
        write_filter_to_lzss(&mut bw, mc[257], f2_flags, &f2_desc);
        for &b in &block2_enc {
            bw.write_bits(mc[usize::from(b)].0, mc[usize::from(b)].1);
        }
        bw.write_bits(mc[256].0, mc[256].1);
        bw.write_bits(0, 1);
        bw.write_bits(1, 1);
        let compressed = bw.finish();

        let mut expected = Vec::new();
        expected.extend_from_slice(prefix);
        expected.extend_from_slice(block1_plain);
        expected.extend_from_slice(block2_plain);

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(0));
        arc.extend_from_slice(&make_file_block(
            b"stateful_vm.bin",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            expected.len() as u64,
            crc32(&expected),
            &compressed,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].2, expected);
    }

    #[test]
    fn solid_zero_unp_size_with_packed_bytes_drains_on_read_and_skip() {
        // Entry 1: "HELLO_SOLID_" (12 bytes, v29 normal)
        // Entry 2: empty file with unp_size == 0 but packed_size > 0 in solid archive
        // Entry 3 (FHD_SOLID): references Entry 1 from LZSS window + "WORLD" -> "HELLO_SOLID_WORLD"
        let f1_exp = b"HELLO_SOLID_";
        let f3_exp = b"HELLO_SOLID_WORLD";

        let main1_active: Vec<usize> = vec![
            usize::from(b'H'),
            usize::from(b'E'),
            usize::from(b'L'),
            usize::from(b'O'),
            usize::from(b'_'),
            usize::from(b'S'),
            usize::from(b'I'),
            usize::from(b'D'),
            256,
        ];
        let m1_lens = make_lengths_for_active(MAINCODE_SIZE, &main1_active);
        let mut tbl1 = [0u8; HUFFMAN_TABLE_SIZE];
        tbl1[0..MAINCODE_SIZE].copy_from_slice(&m1_lens);
        let mc1 = canonical_codes(&m1_lens);

        let mut bw1 = BitWriter::new();
        write_v29_table(&mut bw1, false, &tbl1);
        for &b in f1_exp {
            bw1.write_bits(mc1[usize::from(b)].0, mc1[usize::from(b)].1);
        }
        bw1.write_bits(mc1[256].0, mc1[256].1);
        bw1.write_bits(0, 1);
        bw1.write_bits(1, 1);
        let c1 = bw1.finish();

        let main3_active: Vec<usize> = vec![
            usize::from(b'W'),
            usize::from(b'O'),
            usize::from(b'R'),
            usize::from(b'L'),
            usize::from(b'D'),
            256,
            271 + 8,
        ];
        let m3_lens = make_lengths_for_active(MAINCODE_SIZE, &main3_active);
        let o3_lens = make_lengths_for_active(OFFSETCODE_SIZE, &[6]);
        let mut tbl3 = [0u8; HUFFMAN_TABLE_SIZE];
        tbl3[0..MAINCODE_SIZE].copy_from_slice(&m3_lens);
        tbl3[MAINCODE_SIZE..MAINCODE_SIZE + OFFSETCODE_SIZE].copy_from_slice(&o3_lens);
        let mc3 = canonical_codes(&m3_lens);
        let oc3 = canonical_codes(&o3_lens);

        let mut bw3 = BitWriter::new();
        write_v29_table(&mut bw3, false, &tbl3);
        bw3.write_bits(mc3[271 + 8].0, mc3[271 + 8].1);
        bw3.write_bits(1, 1);
        bw3.write_bits(oc3[6].0, oc3[6].1);
        bw3.write_bits(3, 2);
        for &b in b"WORLD" {
            bw3.write_bits(mc3[usize::from(b)].0, mc3[usize::from(b)].1);
        }
        bw3.write_bits(mc3[256].0, mc3[256].1);
        bw3.write_bits(0, 1);
        bw3.write_bits(1, 1);
        let c3 = bw3.finish();

        let mut arc = RAR_SIGNATURE.to_vec();
        arc.extend_from_slice(&make_main_block(MHD_SOLID));
        arc.extend_from_slice(&make_file_block(
            b"first.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f1_exp.len() as u64,
            crc32(f1_exp),
            &c1,
            &[],
        ));
        arc.extend_from_slice(&make_file_block(
            b"empty_packed.txt",
            FHD_SOLID,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            0,
            0,
            b"UNCONSUMED_PACKED_PAYLOAD",
            &[],
        ));
        arc.extend_from_slice(&make_file_block(
            b"third.txt",
            FHD_SOLID,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            f3_exp.len() as u64,
            crc32(f3_exp),
            &c3,
            &[],
        ));
        arc.extend_from_slice(&make_endarc_block());

        // 1. Sequential read of all three entries must drain empty_packed.txt and extract third.txt.
        let entries = read_all_entries(&arc);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0, "first.txt");
        assert_eq!(entries[0].2, f1_exp);
        assert_eq!(entries[1].0, "empty_packed.txt");
        assert!(entries[1].2.is_empty());
        assert_eq!(entries[2].0, "third.txt");
        assert_eq!(entries[2].2, f3_exp);

        // 2. Skipping first.txt and empty_packed.txt via read_data_skip must drain empty_packed.txt
        //    and keep solid state synchronized for third.txt.
        let mut reader = ArchiveReader::new();
        support_format_rar(&mut reader).unwrap();
        reader.open_memory(&arc).unwrap();
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("first.txt"));
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("empty_packed.txt"));
        let (e3, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e3.pathname(), Some("third.txt"));
        let mut got3 = Vec::new();
        let mut tmp = [0u8; 64];
        loop {
            let n = reader.read_data(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            got3.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(got3, f3_exp);
        assert!(reader.next_header().unwrap().is_none());

        // 3. Leading zero-unp-size compressed entry in solid archive skipped directly.
        let mut arc2 = RAR_SIGNATURE.to_vec();
        arc2.extend_from_slice(&make_main_block(MHD_SOLID));
        arc2.extend_from_slice(&make_file_block(
            b"zero_first.bin",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_NORMAL,
            0x5421_0000,
            0,
            0,
            b"\xAA\xBB\xCC\xDD\xEE\xFF",
            &[],
        ));
        arc2.extend_from_slice(&make_file_block(
            b"after.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            5,
            crc32(b"AFTER"),
            b"AFTER",
            &[],
        ));
        arc2.extend_from_slice(&make_endarc_block());

        let mut reader2 = ArchiveReader::new();
        support_format_rar(&mut reader2).unwrap();
        reader2.open_memory(&arc2).unwrap();
        let (z, _) = reader2.next_header().unwrap().unwrap();
        assert_eq!(z.pathname(), Some("zero_first.bin"));
        let (a, _) = reader2.next_header().unwrap().unwrap();
        assert_eq!(a.pathname(), Some("after.txt"));
        let mut after_buf = [0u8; 16];
        let n = reader2.read_data(&mut after_buf).unwrap();
        assert_eq!(&after_buf[..n], b"AFTER");
    }

    #[test]
    fn multivolume_read_data_skip_iterative_and_bounded() {
        // 1. Valid multivolume archive split across 5 volumes followed by another file:
        //    skipping the split entry must iteratively consume all continuation volumes.
        let parts: [&[u8]; 5] = [b"AAAA", b"BBBB", b"CCCC", b"DDDD", b"EEEE"];
        let full: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        let mut valid_arc = Vec::new();
        for (idx, part) in parts.iter().enumerate() {
            let flags = match idx {
                0 => FHD_SPLIT_AFTER,
                4 => FHD_SPLIT_BEFORE,
                _ => FHD_SPLIT_BEFORE | FHD_SPLIT_AFTER,
            };
            valid_arc.extend_from_slice(RAR_SIGNATURE);
            valid_arc.extend_from_slice(&make_main_block(MHD_VOLUME));
            valid_arc.extend_from_slice(&make_file_block(
                b"multi.bin",
                flags,
                OS_UNIX,
                AE_IFREG | 0o644,
                29,
                COMPRESS_METHOD_STORE,
                0x5421_0000,
                full.len() as u64,
                crc32(&full),
                part,
                &[],
            ));
            if idx < 4 {
                valid_arc.extend_from_slice(&make_endarc_block());
            }
        }
        valid_arc.extend_from_slice(&make_file_block(
            b"tail.txt",
            0,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            7,
            crc32(b"TAIL_OK"),
            b"TAIL_OK",
            &[],
        ));
        valid_arc.extend_from_slice(&make_endarc_block());

        let mut reader = ArchiveReader::new();
        support_format_rar(&mut reader).unwrap();
        reader.open_memory(&valid_arc).unwrap();
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("multi.bin"));
        // Skip all 5 volumes of multi.bin and advance straight to tail.txt.
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("tail.txt"));
        let mut buf = [0u8; 16];
        let n = reader.read_data(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"TAIL_OK");
        assert!(reader.next_header().unwrap().is_none());

        // 2. Crafted multivolume archive with thousands of minimal matching-name continuation
        //    FILE_HEAD blocks (FHD_SPLIT_BEFORE | FHD_SPLIT_AFTER, packed_size = 0):
        //    must NOT stack-overflow and must fail cleanly at MAX_MULTIVOLUME_CONTINUATIONS.
        let mut bomb = RAR_SIGNATURE.to_vec();
        bomb.extend_from_slice(&make_main_block(MHD_VOLUME));
        bomb.extend_from_slice(&make_file_block(
            b"x",
            FHD_SPLIT_AFTER,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            10,
            0,
            &[],
            &[],
        ));
        let cont_block = make_file_block(
            b"x",
            FHD_SPLIT_BEFORE | FHD_SPLIT_AFTER,
            OS_UNIX,
            AE_IFREG | 0o644,
            29,
            COMPRESS_METHOD_STORE,
            0x5421_0000,
            10,
            0,
            &[],
            &[],
        );
        for _ in 0..5000 {
            bomb.extend_from_slice(&cont_block);
        }
        bomb.extend_from_slice(&make_endarc_block());

        // Trigger via read_data_skip (direct and via next_header).
        let mut skip_reader = ArchiveReader::new();
        support_format_rar(&mut skip_reader).unwrap();
        skip_reader.open_memory(&bomb).unwrap();
        let (first, _) = skip_reader.next_header().unwrap().unwrap();
        assert_eq!(first.pathname(), Some("x"));
        let err = skip_reader
            .read_data_skip()
            .expect_err("excessive continuation headers must fail");
        assert!(
            err.to_string().contains("continuation"),
            "unexpected error: {err}"
        );

        // Also trigger via read_data (advance_multivolume path).
        let mut data_reader = ArchiveReader::new();
        support_format_rar(&mut data_reader).unwrap();
        data_reader.open_memory(&bomb).unwrap();
        let _ = data_reader.next_header().unwrap().unwrap();
        let mut out = [0u8; 16];
        let err = data_reader
            .read_data(&mut out)
            .expect_err("excessive continuation headers on read_data must fail");
        assert!(
            err.to_string().contains("continuation"),
            "unexpected error: {err}"
        );
    }
}
