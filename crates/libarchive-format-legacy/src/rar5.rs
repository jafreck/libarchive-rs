//! Streaming RAR5 read-only archive format reader (`#![forbid(unsafe_code)]`).
//!
//! Mirrors `libarchive/archive_read_support_format_rar5.c` (libarchive 3.8.12)
//! in 100% safe Rust:
//! - Standard RAR5 signature bidding (64 bits) and PE/ELF SFX bidding (30 bits)
//! - Variable-length integer decoding with overflow protection and bounded
//!   header parsing (2 MiB cap, CRC32 header integrity checks)
//! - Main, file, service, encryption, unknown-skippable, and end-of-archive
//!   blocks, plus multivolume continuation and block merging
//! - File extra records: BLAKE2sp hashes (`EX_HASH`), Unix/NTFS nanosecond
//!   timestamps (`EX_HTIME`), file version suffixes (`EX_VERSION`), Unix/Windows
//!   symlinks and hardlinks (`EX_REDIR`), Unix owner/group metadata (`EX_UOWNER`),
//!   and encryption flags (`EX_CRYPT`)
//! - Store (`method = 0`) and LZSS + canonical Huffman decompression
//!   (`methods 1..=5`) with bounded circular dictionary windows (up to 64 MiB),
//!   solid streams (including solid-aware skipping and window growth), and
//!   RAR5 post-processing filters (`Delta`, `E8`, `E8E9`, `ARM`)
//! - Streaming CRC32 and BLAKE2sp file integrity verification.

use std::collections::VecDeque;

use libarchive_core::codes::{EncryptionStatus, FormatCode, ReadFormatCaps};
use libarchive_core::endian::{le16dec, le32dec, le32enc, le64dec};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
    ARCHIVE_ERRNO_PROGRAMMER,
};
use libarchive_core::time::ntfs_to_unix;
use libarchive_crypto::{crc32, crc32_update, Blake2sp};
use libarchive_engine::{ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory, ReadStream};
use libarchive_entry::{ArchiveEntry, SymlinkType, AE_IFDIR, AE_IFLNK, AE_IFREG};

// ---------------------------------------------------------------------------
// RAR5 constants
// ---------------------------------------------------------------------------

/// RAR5 magic (`52 61 72 21 1a 07 01 00`) XOR-encoded with `0xA1` so binaries
/// linking this crate do not contain a raw RAR5 signature for SFX scanners.
const RAR5_SIGNATURE_XOR: [u8; 8] = [243, 192, 211, 128, 187, 166, 160, 161];
const RAR5_SIGNATURE_LEN: usize = RAR5_SIGNATURE_XOR.len();
const RAR5_SIGNATURE_BID: i32 = (8 * RAR5_SIGNATURE_LEN) as i32; // 64
const RAR5_SFX_BID: i32 = 30;

/// Base dictionary window size (128 KiB).
const BASE_UNPACK_WINDOW_SIZE: usize = 0x2_0000;
/// Maximum permitted RAR5 dictionary window size (64 MiB).
const MAX_UNPACK_WINDOW_SIZE: u64 = 64 * 1024 * 1024;
/// Maximum RAR5 base header size (2 MiB).
const MAX_HEADER_SIZE: usize = 2 * 1024 * 1024;
/// Smallest valid RAR5 base block size (bytes after CRC32).
const SMALLEST_RAR5_BLOCK_SIZE: usize = 3;
/// Maximum filename / link target length in characters (`MAX_NAME_IN_CHARS`).
const MAX_NAME_IN_CHARS: usize = 2048;
/// Maximum owner/group name length (`OWNER_MAXNAMELEN`).
const OWNER_MAX_NAME_LEN: usize = 256;
/// Maximum SFX readahead window (512 KiB).
const SFX_MAX_READAHEAD: usize = 1024 * 512;
/// Maximum queued filter descriptors (matches `cdeque_init(..., 8192)`).
const MAX_QUEUED_FILTERS: usize = 8192;
/// Maximum filter block length (4 MiB).
const MAX_FILTER_BLOCK_LEN: u32 = 0x40_0000;
/// Maximum stored read chunk size per `read_data` call (64 KiB).
const UNSTORE_CHUNK_SIZE: usize = 64 * 1024;

// Huffman alphabet sizes
const HUFF_BC: usize = 20;
const HUFF_NC: usize = 306;
const HUFF_DC: usize = 64;
const HUFF_LDC: usize = 16;
const HUFF_RC: usize = 44;
const HUFF_TABLE_SIZE: usize = HUFF_NC + HUFF_DC + HUFF_RC + HUFF_LDC;

// Base block header types
const HEAD_MARK: u64 = 0x00;
const HEAD_MAIN: u64 = 0x01;
const HEAD_FILE: u64 = 0x02;
const HEAD_SERVICE: u64 = 0x03;
const HEAD_CRYPT: u64 = 0x04;
const HEAD_ENDARC: u64 = 0x05;

// Base block header flags
const HFL_EXTRA_DATA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;
const HFL_SKIP_IF_UNKNOWN: u64 = 0x0004;
const HFL_SPLIT_BEFORE: u64 = 0x0008;
const HFL_SPLIT_AFTER: u64 = 0x0010;

// Main header flags & extra types
const MAIN_FLAG_VOLUME: u64 = 0x0001;
const MAIN_FLAG_VOLUME_NUMBER: u64 = 0x0002;
const MAIN_FLAG_SOLID: u64 = 0x0004;
const MAIN_EXTRA_LOCATOR: u64 = 0x01;
const LOCATOR_FLAG_QLIST: u64 = 0x01;
const LOCATOR_FLAG_RECOVERY: u64 = 0x02;

// File header flags, attributes, compression flags, host OS
const FILE_FLAG_DIRECTORY: u64 = 0x0001;
const FILE_FLAG_UTIME: u64 = 0x0002;
const FILE_FLAG_CRC32: u64 = 0x0004;
const FILE_FLAG_UNKNOWN_UNPACKED_SIZE: u64 = 0x0008;

const FILE_ATTR_READONLY: u64 = 0x01;
const FILE_ATTR_HIDDEN: u64 = 0x02;
const FILE_ATTR_SYSTEM: u64 = 0x04;
const FILE_ATTR_DIRECTORY: u64 = 0x10;

const COMP_INFO_SOLID: u64 = 0x0040;
const COMP_STORE: u8 = 0;

const HOST_WINDOWS: u64 = 0;
const HOST_UNIX: u64 = 1;

// File extra field IDs
const EX_CRYPT: u64 = 0x01;
const EX_HASH: u64 = 0x02;
const EX_HTIME: u64 = 0x03;
const EX_VERSION: u64 = 0x04;
const EX_REDIR: u64 = 0x05;
const EX_UOWNER: u64 = 0x06;
const EX_SUBDATA: u64 = 0x07;

// Extra hash types
const HASH_TYPE_BLAKE2SP: u64 = 0x00;

// Extra htime flags
const HTIME_IS_UNIX: u64 = 0x01;
const HTIME_HAS_MTIME: u64 = 0x02;
const HTIME_HAS_CTIME: u64 = 0x04;
const HTIME_HAS_ATIME: u64 = 0x08;
const HTIME_HAS_UNIX_NS: u64 = 0x10;

// Extra redirection types & flags
const REDIR_TYPE_NONE: u64 = 0;
const REDIR_TYPE_UNIXSYMLINK: u64 = 1;
const REDIR_TYPE_WINSYMLINK: u64 = 2;
const REDIR_TYPE_HARDLINK: u64 = 4;
const REDIR_SYMLINK_IS_DIR: u64 = 1;

// Extra owner flags
const OWNER_USER_NAME: u64 = 0x01;
const OWNER_GROUP_NAME: u64 = 0x02;
const OWNER_USER_UID: u64 = 0x04;
const OWNER_GROUP_GID: u64 = 0x08;

// Post-processing filter types
const FILTER_DELTA: u8 = 0;
const FILTER_E8: u8 = 1;
const FILTER_E8E9: u8 = 2;
const FILTER_ARM: u8 = 3;

#[inline]
fn rar5_signature() -> [u8; RAR5_SIGNATURE_LEN] {
    let mut sig = [0u8; RAR5_SIGNATURE_LEN];
    for (dst, &src) in sig.iter_mut().zip(RAR5_SIGNATURE_XOR.iter()) {
        *dst = src ^ 0xA1;
    }
    sig
}

// ---------------------------------------------------------------------------
// Internal decoder structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
struct CompressedBlockHeader {
    block_flags_u8: u8,
    block_cksum: u8,
}

impl CompressedBlockHeader {
    #[inline]
    const fn bit_size(self) -> u8 {
        self.block_flags_u8 & 7
    }

    #[inline]
    const fn byte_count(self) -> u8 {
        (self.block_flags_u8 >> 3) & 7
    }

    #[inline]
    const fn is_last_block(self) -> bool {
        ((self.block_flags_u8 >> 6) & 1) != 0
    }

    #[inline]
    const fn is_table_present(self) -> bool {
        ((self.block_flags_u8 >> 7) & 1) != 0
    }
}

#[derive(Debug, Clone, Copy)]
struct FilterInfo {
    kind: u8,
    channels: usize,
    block_start: i64,
    block_length: usize,
}

#[derive(Debug, Clone, Copy)]
enum ReadySource {
    Window { start: usize, len: usize },
    Filtered { len: usize },
}

#[derive(Debug, Clone, Copy)]
struct DataReady {
    source: ReadySource,
    offset: i64,
}

#[derive(Debug, Clone)]
struct DecodeTable {
    size: usize,
    decode_len: [u32; 16],
    decode_pos: [u32; 16],
    quick_bits: u32,
    quick_len: [u8; 1 << 10],
    quick_num: [u16; 1 << 10],
    decode_num: [u16; HUFF_NC],
}

impl Default for DecodeTable {
    fn default() -> Self {
        Self {
            size: 0,
            decode_len: [0; 16],
            decode_pos: [0; 16],
            quick_bits: 0,
            quick_len: [0; 1 << 10],
            quick_num: [0; 1 << 10],
            decode_num: [0; HUFF_NC],
        }
    }
}

impl DecodeTable {
    fn reset(&mut self) {
        self.size = 0;
        self.decode_len = [0; 16];
        self.decode_pos = [0; 16];
        self.quick_bits = 0;
        self.quick_len.fill(0);
        self.quick_num.fill(0);
        self.decode_num.fill(0);
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct BitReader {
    bit_addr: u8,
    in_addr: usize,
}

#[derive(Debug, Default, Clone, Copy)]
struct MainHeader {
    solid: bool,
    volume: bool,
    endarc: bool,
    vol_no: u32,
}

#[derive(Debug, Default, Clone, Copy)]
struct GenericHeader {
    split_after: bool,
    split_before: bool,
    size: usize,
    last_header_id: u64,
}

#[derive(Debug)]
struct FileHeader {
    bytes_remaining: u64,
    unpacked_size: i64,
    last_offset: i64,
    last_size: i64,

    solid: bool,
    service: bool,
    eof: bool,
    dir: bool,
    failed: bool,
    checksum_verified: bool,

    e_mtime: i64,
    e_ctime: i64,
    e_atime: i64,
    e_mtime_ns: u32,
    e_ctime_ns: u32,
    e_atime_ns: u32,

    has_crc32: bool,
    stored_crc32: u32,
    calculated_crc32: u32,
    blake2sp: [u8; 32],
    b2state: Blake2sp,
    has_blake2: bool,

    redir_type: u64,
    redir_flags: u64,
}

impl Default for FileHeader {
    fn default() -> Self {
        Self {
            bytes_remaining: 0,
            unpacked_size: 0,
            last_offset: 0,
            last_size: 0,
            solid: false,
            service: false,
            eof: false,
            dir: false,
            failed: false,
            checksum_verified: false,
            e_mtime: 0,
            e_ctime: 0,
            e_atime: 0,
            e_mtime_ns: 0,
            e_ctime_ns: 0,
            e_atime_ns: 0,
            has_crc32: false,
            stored_crc32: 0,
            calculated_crc32: 0,
            blake2sp: [0; 32],
            b2state: Blake2sp::new_256(),
            has_blake2: false,
            redir_type: REDIR_TYPE_NONE,
            redir_flags: 0,
        }
    }
}

#[derive(Debug, Default)]
struct CompState {
    initialized: bool,
    all_filters_applied: bool,
    switch_multivolume: bool,
    block_parsing_finished: bool,
    data_encrypted: bool,

    method: u8,
    version: u8,
    window_size: usize,
    window_mask: usize,
    window_buf: Vec<u8>,
    filtered_buf: Vec<u8>,
    block_buf: Vec<u8>,

    write_ptr: i64,
    last_write_ptr: i64,
    last_unstore_ptr: i64,
    solid_offset: i64,
    cur_block_size: usize,
    last_len: usize,

    bd: DecodeTable,
    ld: DecodeTable,
    dd: DecodeTable,
    ldd: DecodeTable,
    rd: DecodeTable,

    filters: VecDeque<FilterInfo>,
    last_block_start: i64,
    last_block_length: usize,

    dist_cache: [usize; 4],
    dready: VecDeque<DataReady>,
}

// ---------------------------------------------------------------------------
// Public Rar5ReadFormat & Factory
// ---------------------------------------------------------------------------

/// Streaming RAR5 read-only archive format reader.
#[derive(Debug)]
pub struct Rar5ReadFormat {
    header_initialized: bool,
    skipped_magic: bool,
    skip_mode: u32,
    merge_mode: u32,

    qlist_offset: u64,
    rr_offset: u64,

    generic: GenericHeader,
    main: MainHeader,
    cstate: CompState,
    file: FileHeader,
    bits: BitReader,
    expected_vol_no: u32,

    last_block_hdr: CompressedBlockHeader,

    has_encrypted_entries: EncryptionStatus,
    headers_are_encrypted: bool,
}

impl Default for Rar5ReadFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl Rar5ReadFormat {
    /// Create a fresh RAR5 format reader instance.
    pub fn new() -> Self {
        Self {
            header_initialized: false,
            skipped_magic: false,
            skip_mode: 0,
            merge_mode: 0,
            qlist_offset: 0,
            rr_offset: 0,
            generic: GenericHeader::default(),
            main: MainHeader::default(),
            cstate: CompState::default(),
            file: FileHeader::default(),
            bits: BitReader::default(),
            expected_vol_no: 0,
            last_block_hdr: CompressedBlockHeader::default(),
            has_encrypted_entries: EncryptionStatus::DontKnow,
            headers_are_encrypted: false,
        }
    }

    // -----------------------------------------------------------------------
    // Stream reading primitives
    // -----------------------------------------------------------------------

    /// Read a RAR5 variable-length unsigned integer without consuming it.
    ///
    /// Returns `Ok(None)` at clean EOF (0 bytes available), `Ok(Some((val, len)))`
    /// on success, or `Err(Fatal)` on overflow or truncated/unterminated varint.
    fn peek_var(ctx: &mut ReadContext<'_>) -> ArchiveResult<Option<(u64, usize)>> {
        let p = ctx.peek(10)?;
        if p.is_empty() {
            return Ok(None);
        }
        let max_bytes = p.len().min(10);
        let mut result: u64 = 0;

        for (i, &b) in p[..max_bytes].iter().enumerate() {
            let low = u64::from(b & 0x7F);
            let shift = (i * 7) as u32;
            if i == 9 && low > 1 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Number too large",
                ));
            }
            let val = low << shift;
            result = result.checked_add(val).ok_or_else(|| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Number too large")
            })?;

            if (b & 0x80) == 0 {
                return Ok(Some((result, i + 1)));
            }
        }

        Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_FILE_FORMAT,
            "Truncated or invalid number",
        ))
    }

    /// Read and consume a RAR5 varint. Returns `Ok(None)` on clean EOF.
    fn read_var(ctx: &mut ReadContext<'_>) -> ArchiveResult<Option<u64>> {
        let Some((val, len)) = Self::peek_var(ctx)? else {
            return Ok(None);
        };
        ctx.consume(len as u64)?;
        Ok(Some(val))
    }

    /// Read a RAR5 varint that must fit in `usize`, without consuming it.
    fn peek_var_sized(ctx: &mut ReadContext<'_>) -> ArchiveResult<Option<(usize, usize)>> {
        let Some((val, len)) = Self::peek_var(ctx)? else {
            return Ok(None);
        };
        let sized = usize::try_from(val)
            .map_err(|_| ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Number too large"))?;
        Ok(Some((sized, len)))
    }

    /// Read and consume a RAR5 varint that must fit in `usize`.
    fn read_var_sized(ctx: &mut ReadContext<'_>) -> ArchiveResult<Option<usize>> {
        let Some((val, len)) = Self::peek_var_sized(ctx)? else {
            return Ok(None);
        };
        ctx.consume(len as u64)?;
        Ok(Some(val))
    }

    fn read_u32_le(ctx: &mut ReadContext<'_>) -> ArchiveResult<Option<u32>> {
        let Some(p) = ctx.peek_exact(4)? else {
            return Ok(None);
        };
        let v = le32dec(p).unwrap_or(0);
        ctx.consume(4)?;
        Ok(Some(v))
    }

    fn read_u64_le(ctx: &mut ReadContext<'_>) -> ArchiveResult<Option<u64>> {
        let Some(p) = ctx.peek_exact(8)? else {
            return Ok(None);
        };
        let v = le64dec(p).unwrap_or(0);
        ctx.consume(8)?;
        Ok(Some(v))
    }

    /// Read `exact` bytes from `ctx` appending them to `dst` in bounded chunks,
    /// returning `Ok(true)` if all `exact` bytes were read or `Ok(false)` if EOF
    /// occurred before `exact` bytes were available.
    fn read_exact_append(
        ctx: &mut ReadContext<'_>,
        dst: &mut Vec<u8>,
        exact: usize,
    ) -> ArchiveResult<bool> {
        let mut remaining = exact;
        let mut chunk = [0u8; 8192];
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            let n = ctx.read_into(&mut chunk[..want])?;
            if n == 0 {
                return Ok(false);
            }
            dst.extend_from_slice(&chunk[..n]);
            remaining -= n;
        }
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Bidding & SFX scanning
    // -----------------------------------------------------------------------

    fn bid_standard(ctx: &mut ReadContext<'_>) -> ArchiveResult<i32> {
        let sig = rar5_signature();
        let Some(h) = ctx.peek_exact(RAR5_SIGNATURE_LEN)? else {
            return Ok(-1);
        };
        if h[..RAR5_SIGNATURE_LEN] == sig {
            Ok(RAR5_SIGNATURE_BID)
        } else {
            Ok(-1)
        }
    }

    fn bid_sfx(ctx: &mut ReadContext<'_>) -> ArchiveResult<i32> {
        let Some(h) = ctx.peek_exact(7)? else {
            return Ok(-1);
        };
        let is_pe_or_elf = (h[0] == b'M' && h[1] == b'Z') || &h[..4] == b"\x7FELF";
        if !is_pe_or_elf {
            return Ok(0);
        }

        let sig = rar5_signature();
        let mut offset: usize = 0x1_0000;
        let window: usize = 4096;

        while offset + RAR5_SIGNATURE_LEN <= SFX_MAX_READAHEAD {
            let req = (offset + window).min(SFX_MAX_READAHEAD);
            let buf = ctx.peek(req)?;
            let avail = buf.len().min(SFX_MAX_READAHEAD);
            if avail < offset + RAR5_SIGNATURE_LEN {
                return Ok(0);
            }
            while offset + RAR5_SIGNATURE_LEN <= avail {
                if buf[offset..offset + RAR5_SIGNATURE_LEN] == sig {
                    return Ok(RAR5_SFX_BID);
                }
                offset += 0x10;
            }
            if buf.len() < req {
                return Ok(0);
            }
        }
        Ok(0)
    }

    fn try_skip_sfx(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let Some(p) = ctx.peek_exact(7)? else {
            return Ok(ArchiveStatus::Eof);
        };
        let is_pe_or_elf = (p[0] == b'M' && p[1] == b'Z') || &p[..4] == b"\x7FELF";
        if !is_pe_or_elf {
            return Ok(ArchiveStatus::Ok);
        }

        let sig = rar5_signature();
        let mut total: usize = 0;
        let mut window: usize = 4096;

        while total + window <= SFX_MAX_READAHEAD {
            let buf = ctx.peek(window)?;
            if buf.len() < window {
                if buf.len() >= RAR5_SIGNATURE_LEN {
                    // Scan the remaining tail directly before failing.
                    let mut pos = 0usize;
                    while pos + RAR5_SIGNATURE_LEN <= buf.len() {
                        if buf[pos..pos + RAR5_SIGNATURE_LEN] == sig {
                            ctx.consume(pos as u64)?;
                            return Ok(ArchiveStatus::Ok);
                        }
                        pos += 0x10;
                    }
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Couldn't find out RAR header",
                    ));
                }
                window >>= 1;
                if window < 0x40 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Couldn't find out RAR header",
                    ));
                }
                continue;
            }

            let mut pos = 0usize;
            while pos + RAR5_SIGNATURE_LEN < buf.len() {
                if buf[pos..pos + RAR5_SIGNATURE_LEN] == sig {
                    ctx.consume(pos as u64)?;
                    return Ok(ArchiveStatus::Ok);
                }
                pos += 0x10;
            }
            ctx.consume(pos as u64)?;
            total += pos;
        }

        Ok(ArchiveStatus::Ok)
    }

    fn scan_for_signature(ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        const CHUNK_SIZE: usize = 512;
        let sig = rar5_signature();

        loop {
            let p = ctx.peek(CHUNK_SIZE)?;
            if p.len() < RAR5_SIGNATURE_LEN {
                return Ok(ArchiveStatus::Eof);
            }
            let scan_len = p.len().min(CHUNK_SIZE);
            if let Some(pos) = p[..scan_len]
                .windows(RAR5_SIGNATURE_LEN)
                .position(|w| w == sig)
            {
                ctx.consume((pos + RAR5_SIGNATURE_LEN) as u64)?;
                return Ok(ArchiveStatus::Ok);
            }
            if p.len() < CHUNK_SIZE {
                return Ok(ArchiveStatus::Eof);
            }
            ctx.consume((CHUNK_SIZE - (RAR5_SIGNATURE_LEN - 1)) as u64)?;
        }
    }

    // -----------------------------------------------------------------------
    // Window / filter / state helpers
    // -----------------------------------------------------------------------

    #[inline]
    fn init_window_mask(&mut self) {
        self.cstate.window_mask = if self.cstate.window_size > 0 {
            self.cstate.window_size - 1
        } else {
            0
        };
    }

    fn free_filters(&mut self) {
        self.cstate.filters.clear();
        self.cstate.last_block_start = 0;
        self.cstate.last_block_length = 0;
    }

    fn clear_data_ready_stack(&mut self) {
        self.cstate.dready.clear();
    }

    fn reset_file_context(&mut self) {
        self.file = FileHeader::default();

        if self.main.solid {
            self.cstate.solid_offset = self.cstate.solid_offset.wrapping_add(self.cstate.write_ptr);
        } else {
            self.cstate.solid_offset = 0;
        }

        self.cstate.write_ptr = 0;
        self.cstate.last_write_ptr = 0;
        self.cstate.last_unstore_ptr = 0;

        self.free_filters();
    }

    fn init_unpack(&mut self) {
        self.file.calculated_crc32 = 0;
        self.init_window_mask();

        self.cstate.window_buf.clear();
        self.cstate.filtered_buf.clear();

        if self.cstate.window_size > 0 {
            self.cstate.window_buf.resize(self.cstate.window_size, 0);
        }

        self.clear_data_ready_stack();
        self.cstate.write_ptr = 0;
        self.cstate.last_write_ptr = 0;
        self.cstate.dist_cache = [0; 4];
        self.cstate.last_len = 0;

        self.cstate.bd.reset();
        self.cstate.ld.reset();
        self.cstate.dd.reset();
        self.cstate.ldd.reset();
        self.cstate.rd.reset();
    }

    #[inline]
    fn dist_cache_push(&mut self, value: usize) {
        let q = &mut self.cstate.dist_cache;
        q[3] = q[2];
        q[2] = q[1];
        q[1] = q[0];
        q[0] = value;
    }

    #[inline]
    fn dist_cache_touch(&mut self, idx: usize) -> usize {
        let q = &mut self.cstate.dist_cache;
        let dist = q[idx];
        for i in (1..=idx).rev() {
            q[i] = q[i - 1];
        }
        q[0] = dist;
        dist
    }

    fn update_crc_bytes(&mut self, data: &[u8]) {
        if self.skip_mode > 0 || data.is_empty() {
            return;
        }
        if self.file.has_crc32 {
            self.file.calculated_crc32 = crc32_update(self.file.calculated_crc32, data);
        }
        if self.file.has_blake2 {
            self.file.b2state.update(data);
        }
    }

    fn verify_global_checksums(&mut self) -> ArchiveResult<()> {
        if self.skip_mode > 0 {
            return Ok(());
        }

        if self.file.has_crc32 && self.file.calculated_crc32 != self.file.stored_crc32 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Checksum error: CRC32",
            ));
        }

        if self.file.has_blake2 {
            let mut digest = [0u8; 32];
            self.file
                .b2state
                .finalize_into_ref(&mut digest)
                .map_err(|_| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_PROGRAMMER, "Failed to finalize BLAKE2sp")
                })?;
            if digest != self.file.blake2sp {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Checksum error: BLAKE2",
                ));
            }
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Bit reader over `self.cstate.block_buf` (which has 8 trailing 0 bytes)
    // -----------------------------------------------------------------------

    #[inline]
    fn read_bits_32(&self) -> ArchiveResult<u32> {
        if self.bits.in_addr >= self.cstate.cur_block_size {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Premature end of stream during extraction of data (#1)",
            ));
        }
        let p = &self.cstate.block_buf;
        let idx = self.bits.in_addr;
        let mut bits = u32::from_be_bytes([p[idx], p[idx + 1], p[idx + 2], p[idx + 3]]);
        let ba = u32::from(self.bits.bit_addr);
        bits <<= ba;
        if ba > 0 {
            bits |= u32::from(p[idx + 4]) >> (8 - ba);
        }
        Ok(bits)
    }

    #[inline]
    fn read_bits_16(&self) -> ArchiveResult<u16> {
        if self.bits.in_addr >= self.cstate.cur_block_size {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Premature end of stream during extraction of data (#2)",
            ));
        }
        let p = &self.cstate.block_buf;
        let idx = self.bits.in_addr;
        let bits = (u32::from(p[idx]) << 16) | (u32::from(p[idx + 1]) << 8) | u32::from(p[idx + 2]);
        Ok(((bits >> (8 - u32::from(self.bits.bit_addr))) & 0xFFFF) as u16)
    }

    #[inline]
    fn skip_bits(&mut self, bits: usize) {
        let new_bits = usize::from(self.bits.bit_addr) + bits;
        self.bits.in_addr += new_bits >> 3;
        self.bits.bit_addr = (new_bits & 7) as u8;
    }

    #[inline]
    fn read_consume_bits(&mut self, n: u32) -> ArchiveResult<u32> {
        if n == 0 || n > 16 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Invalid bit count requested",
            ));
        }
        let v = self.read_bits_16()?;
        let num = u32::from(v) >> (16 - n);
        self.skip_bits(n as usize);
        Ok(num)
    }

    // -----------------------------------------------------------------------
    // Canonical Huffman tables & decoding
    // -----------------------------------------------------------------------

    fn create_decode_tables(bit_length: &[u8], table: &mut DecodeTable, size: usize) -> bool {
        let mut lc = [0u32; 16];
        for &bl in &bit_length[..size] {
            lc[usize::from(bl & 15)] += 1;
        }
        lc[0] = 0;

        // Verify code-length distribution is not over-subscribed before mutating.
        let mut upper_limit: u32 = 0;
        for &count in &lc[1..16] {
            upper_limit = (upper_limit + count) << 1;
        }
        if upper_limit > 65536 {
            return false;
        }

        table.decode_num.fill(0);
        table.size = size;
        table.quick_bits = if size == HUFF_NC { 10 } else { 7 };
        table.decode_pos[0] = 0;
        table.decode_len[0] = 0;

        upper_limit = 0;
        for i in 1..16 {
            upper_limit += lc[i];
            table.decode_len[i] = upper_limit << (16 - i);
            table.decode_pos[i] = table.decode_pos[i - 1] + lc[i - 1];
            upper_limit <<= 1;
        }

        let mut decode_pos_clone = table.decode_pos;
        for (i, &bl) in bit_length[..size].iter().enumerate() {
            let clen = usize::from(bl & 15);
            if clen > 0 {
                let last_pos = decode_pos_clone[clen] as usize;
                table.decode_num[last_pos] = i as u16;
                decode_pos_clone[clen] += 1;
            }
        }

        let quick_data_size = 1usize << table.quick_bits;
        let mut cur_len: usize = 1;
        for code in 0..quick_data_size {
            let bit_field = (code as u32) << (16 - table.quick_bits);
            while cur_len < 16 && bit_field >= table.decode_len[cur_len] {
                cur_len += 1;
            }

            table.quick_len[code] = cur_len as u8;
            if cur_len < 16 {
                let dist = bit_field.wrapping_sub(table.decode_len[cur_len - 1]) >> (16 - cur_len);
                let pos = (table.decode_pos[cur_len] + dist) as usize;
                if pos < size {
                    table.quick_num[code] = table.decode_num[pos];
                } else {
                    table.quick_num[code] = 0;
                }
            } else {
                table.quick_num[code] = 0;
            }
        }

        true
    }

    #[inline]
    fn decode_number_with(
        bits: &mut BitReader,
        block_buf: &[u8],
        cur_block_size: usize,
        table: &DecodeTable,
    ) -> ArchiveResult<u16> {
        if bits.in_addr >= cur_block_size {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Premature end of stream during extraction of data (#2)",
            ));
        }
        let idx = bits.in_addr;
        let raw = (u32::from(block_buf[idx]) << 16)
            | (u32::from(block_buf[idx + 1]) << 8)
            | u32::from(block_buf[idx + 2]);
        let bitfield = (raw >> (8 - u32::from(bits.bit_addr))) & 0xFFFE;

        if bitfield < table.decode_len[table.quick_bits as usize] {
            let code = (bitfield >> (16 - table.quick_bits)) as usize;
            let new_bits = usize::from(bits.bit_addr) + usize::from(table.quick_len[code]);
            bits.in_addr += new_bits >> 3;
            bits.bit_addr = (new_bits & 7) as u8;
            return Ok(table.quick_num[code]);
        }

        let mut bit_len = 15usize;
        for (i, &limit) in table
            .decode_len
            .iter()
            .enumerate()
            .take(15)
            .skip(table.quick_bits as usize + 1)
        {
            if bitfield < limit {
                bit_len = i;
                break;
            }
        }

        let new_bits = usize::from(bits.bit_addr) + bit_len;
        bits.in_addr += new_bits >> 3;
        bits.bit_addr = (new_bits & 7) as u8;

        let dist = bitfield.wrapping_sub(table.decode_len[bit_len - 1]) >> (16 - bit_len);
        let mut pos = (table.decode_pos[bit_len].wrapping_add(dist)) as usize;
        if pos >= table.size {
            pos = 0;
        }
        Ok(table.decode_num[pos])
    }

    fn parse_tables(&mut self) -> ArchiveResult<()> {
        const ESCAPE: u8 = 15;

        let mut bit_length = [0u8; HUFF_BC];
        let mut table = [0u8; HUFF_TABLE_SIZE];
        let mut nibble_mask: u8 = 0xF0;
        let mut nibble_shift: u8 = 4;

        let mut w = 0usize;
        let mut i = 0usize;
        while w < HUFF_BC {
            if i >= self.cstate.cur_block_size {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated data in huffman tables",
                ));
            }

            let value = (self.cstate.block_buf[i] & nibble_mask) >> nibble_shift;
            if nibble_mask == 0x0F {
                i += 1;
            }
            nibble_mask ^= 0xFF;
            nibble_shift ^= 4;

            if value == ESCAPE {
                if i >= self.cstate.cur_block_size {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Truncated data in huffman tables",
                    ));
                }
                let esc_val = (self.cstate.block_buf[i] & nibble_mask) >> nibble_shift;
                if nibble_mask == 0x0F {
                    i += 1;
                }
                nibble_mask ^= 0xFF;
                nibble_shift ^= 4;

                if esc_val == 0 {
                    bit_length[w] = ESCAPE;
                    w += 1;
                } else {
                    let count = usize::from(esc_val) + 2;
                    for _ in 0..count {
                        if w >= HUFF_BC {
                            break;
                        }
                        bit_length[w] = 0;
                        w += 1;
                    }
                }
            } else {
                bit_length[w] = value;
                w += 1;
            }
        }

        self.bits.in_addr = i;
        self.bits.bit_addr = nibble_shift ^ 4;

        if !Self::create_decode_tables(&bit_length, &mut self.cstate.bd, HUFF_BC) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Decoding huffman tables failed",
            ));
        }

        let mut idx = 0usize;
        while idx < HUFF_TABLE_SIZE {
            let num = Self::decode_number_with(
                &mut self.bits,
                &self.cstate.block_buf,
                self.cstate.cur_block_size,
                &self.cstate.bd,
            )
            .map_err(|_| {
                ArchiveError::failed(ARCHIVE_ERRNO_FILE_FORMAT, "Decoding huffman tables failed")
            })?;

            if num < 16 {
                table[idx] = num as u8;
                idx += 1;
            } else if num < 18 {
                let raw = self.read_bits_16()?;
                let n = if num == 16 {
                    self.skip_bits(3);
                    usize::from(raw >> 13) + 3
                } else {
                    self.skip_bits(7);
                    usize::from(raw >> 9) + 11
                };
                if idx == 0 {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Unexpected error when decoding huffman tables",
                    ));
                }
                let prev = table[idx - 1];
                for _ in 0..n {
                    if idx >= HUFF_TABLE_SIZE {
                        break;
                    }
                    table[idx] = prev;
                    idx += 1;
                }
            } else {
                let raw = self.read_bits_16()?;
                let n = if num == 18 {
                    self.skip_bits(3);
                    usize::from(raw >> 13) + 3
                } else {
                    self.skip_bits(7);
                    usize::from(raw >> 9) + 11
                };
                for _ in 0..n {
                    if idx >= HUFF_TABLE_SIZE {
                        break;
                    }
                    table[idx] = 0;
                    idx += 1;
                }
            }
        }

        let mut off = 0usize;
        if !Self::create_decode_tables(&table[off..], &mut self.cstate.ld, HUFF_NC) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Failed to create literal table",
            ));
        }
        off += HUFF_NC;

        if !Self::create_decode_tables(&table[off..], &mut self.cstate.dd, HUFF_DC) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Failed to create distance table",
            ));
        }
        off += HUFF_DC;

        if !Self::create_decode_tables(&table[off..], &mut self.cstate.ldd, HUFF_LDC) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Failed to create lower bits of distances table",
            ));
        }
        off += HUFF_LDC;

        if !Self::create_decode_tables(&table[off..], &mut self.cstate.rd, HUFF_RC) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Failed to create repeating distances table",
            ));
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // RAR5 Post-processing filters (Delta, E8, E8E9, ARM)
    // -----------------------------------------------------------------------

    fn circular_copy(dst: &mut [u8], window: &[u8], mask: usize, start: i64) {
        let len = dst.len();
        if len == 0 || window.is_empty() {
            return;
        }
        let wsize = mask + 1;
        let s = (start as usize) & mask;
        if s + len <= wsize {
            dst.copy_from_slice(&window[s..s + len]);
        } else {
            let len1 = wsize - s;
            dst[..len1].copy_from_slice(&window[s..wsize]);
            let len2 = len - len1;
            dst[len1..].copy_from_slice(&window[..len2]);
        }
    }

    #[inline]
    fn read_filter_data(window: &[u8], mask: usize, offset: i64) -> u32 {
        let mut linear = [0u8; 4];
        Self::circular_copy(&mut linear, window, mask, offset);
        u32::from_le_bytes(linear)
    }

    #[inline]
    fn write_filter_data(filtered: &mut [u8], offset: usize, value: u32) {
        let _ = le32enc(&mut filtered[offset..offset + 4], value);
    }

    fn run_delta_filter(&mut self, flt: &FilterInfo) {
        let mask = self.cstate.window_mask;
        let solid_offset = self.cstate.solid_offset;
        let mut src_pos: i64 = 0;

        for ch in 0..flt.channels {
            let mut prev_byte: u8 = 0;
            let mut dest_pos = ch;
            while dest_pos < flt.block_length {
                let idx = (solid_offset
                    .wrapping_add(flt.block_start)
                    .wrapping_add(src_pos)) as usize
                    & mask;
                let byte = self.cstate.window_buf[idx];
                prev_byte = prev_byte.wrapping_sub(byte);
                self.cstate.filtered_buf[dest_pos] = prev_byte;
                src_pos += 1;
                dest_pos += flt.channels;
            }
        }
    }

    fn run_e8e9_filter(&mut self, flt: &FilterInfo, extended: bool) {
        const FILE_SIZE: u32 = 0x0100_0000;
        let mask = self.cstate.window_mask;
        let base = self.cstate.solid_offset.wrapping_add(flt.block_start);

        Self::circular_copy(
            &mut self.cstate.filtered_buf[..flt.block_length],
            &self.cstate.window_buf,
            mask,
            base,
        );

        let mut i: usize = 0;
        while i + 4 < flt.block_length {
            let b = self.cstate.window_buf[(base.wrapping_add(i as i64)) as usize & mask];
            i += 1;

            if b == 0xE8 || (extended && b == 0xE9) {
                let offset =
                    ((i as u64).wrapping_add(flt.block_start as u64) % u64::from(FILE_SIZE)) as u32;
                let addr = Self::read_filter_data(
                    &self.cstate.window_buf,
                    mask,
                    base.wrapping_add(i as i64),
                );

                if (addr & 0x8000_0000) != 0 {
                    if (addr.wrapping_add(offset) & 0x8000_0000) == 0 {
                        Self::write_filter_data(
                            &mut self.cstate.filtered_buf,
                            i,
                            addr.wrapping_add(FILE_SIZE),
                        );
                    }
                } else if (addr.wrapping_sub(FILE_SIZE) & 0x8000_0000) != 0 {
                    let naddr = addr.wrapping_sub(offset);
                    Self::write_filter_data(&mut self.cstate.filtered_buf, i, naddr);
                }

                i += 4;
            }
        }
    }

    fn run_arm_filter(&mut self, flt: &FilterInfo) {
        let mask = self.cstate.window_mask;
        let base = self.cstate.solid_offset.wrapping_add(flt.block_start);

        Self::circular_copy(
            &mut self.cstate.filtered_buf[..flt.block_length],
            &self.cstate.window_buf,
            mask,
            base,
        );

        let mut i: usize = 0;
        while i + 3 < flt.block_length {
            let b = self.cstate.window_buf
                [(base.wrapping_add(i as i64).wrapping_add(3)) as usize & mask];
            if b == 0xEB {
                let mut offset = Self::read_filter_data(
                    &self.cstate.window_buf,
                    mask,
                    base.wrapping_add(i as i64),
                ) & 0x00FF_FFFF;
                offset = offset
                    .wrapping_sub(((i as u64).wrapping_add(flt.block_start as u64) / 4) as u32);
                offset = (offset & 0x00FF_FFFF) | 0xEB00_0000;
                Self::write_filter_data(&mut self.cstate.filtered_buf, i, offset);
            }
            i += 4;
        }
    }

    fn run_filter(&mut self, flt: &FilterInfo) -> ArchiveResult<()> {
        self.clear_data_ready_stack();
        self.cstate.filtered_buf.resize(flt.block_length, 0);

        match flt.kind {
            FILTER_DELTA => self.run_delta_filter(flt),
            FILTER_E8 => self.run_e8e9_filter(flt, false),
            FILTER_E8E9 => self.run_e8e9_filter(flt, true),
            FILTER_ARM => self.run_arm_filter(flt),
            other => {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Unsupported filter type: 0x{other:x}"),
                ));
            }
        }

        let offset = self.cstate.last_write_ptr;
        self.push_data_ready(
            ReadySource::Filtered {
                len: flt.block_length,
            },
            offset,
        )?;
        self.cstate.last_write_ptr += flt.block_length as i64;
        Ok(())
    }

    fn parse_filter_data(&mut self) -> ArchiveResult<u32> {
        let bytes = self.read_consume_bits(2)? + 1;
        let mut data: u32 = 0;
        for i in 0..bytes {
            let word = self.read_bits_16()?;
            data |= (u32::from(word) >> 8) << (i * 8);
            self.skip_bits(8);
        }
        Ok(data)
    }

    fn is_valid_filter_block_start(&self, start: u32) -> bool {
        let Some(block_start) = self.cstate.write_ptr.checked_add(i64::from(start)) else {
            return false;
        };
        let last_bs = self.cstate.last_block_start;
        let last_bl = self.cstate.last_block_length;

        if last_bs == 0 || last_bl == 0 {
            return true;
        }
        match last_bs.checked_add(last_bl as i64) {
            Some(prev_end) => block_start >= prev_end,
            None => false,
        }
    }

    fn parse_filter(&mut self) -> ArchiveResult<()> {
        let block_start_rel = self.parse_filter_data()?;
        let block_length = self.parse_filter_data()?;
        let filter_type = self.read_consume_bits(3)? as u8;

        if !(4..=MAX_FILTER_BLOCK_LEN).contains(&block_length)
            || !self.is_valid_filter_block_start(block_start_rel)
            || (self.cstate.window_size > 0
                && (block_length as usize) > (self.cstate.window_size >> 1))
        {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid filter encountered",
            ));
        }

        if self.cstate.filters.len() >= MAX_QUEUED_FILTERS {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Can't allocate memory for a filter descriptor",
            ));
        }

        let block_start = self
            .cstate
            .write_ptr
            .checked_add(i64::from(block_start_rel))
            .ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid filter encountered")
            })?;

        let channels = if filter_type == FILTER_DELTA {
            (self.read_consume_bits(5)? + 1) as usize
        } else {
            0
        };

        let flt = FilterInfo {
            kind: filter_type,
            channels,
            block_start,
            block_length: block_length as usize,
        };
        self.cstate.last_block_start = flt.block_start;
        self.cstate.last_block_length = flt.block_length;
        self.cstate.filters.push_back(flt);
        Ok(())
    }

    fn apply_filters(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.cstate.all_filters_applied = false;

        if let Some(&flt) = self.cstate.filters.front() {
            if flt.block_start < self.cstate.last_write_ptr {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Invalid filter encountered",
                ));
            }
            let flt_end = flt
                .block_start
                .checked_add(flt.block_length as i64)
                .ok_or_else(|| {
                    ArchiveError::failed(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid filter encountered")
                })?;

            if self.cstate.write_ptr > flt.block_start && self.cstate.write_ptr >= flt_end {
                if self.cstate.last_write_ptr == flt.block_start {
                    self.run_filter(&flt)?;
                    let _ = self.cstate.filters.pop_front();
                } else {
                    self.push_window_data(self.cstate.last_write_ptr, flt.block_start)?;
                }
                return Ok(ArchiveStatus::Retry);
            }
        }

        self.cstate.all_filters_applied = true;
        Ok(ArchiveStatus::Ok)
    }

    // -----------------------------------------------------------------------
    // Data-ready FIFO queue
    // -----------------------------------------------------------------------

    fn push_data_ready(&mut self, source: ReadySource, offset: i64) -> ArchiveResult<()> {
        if self.skip_mode > 0 {
            return Ok(());
        }

        let size = match source {
            ReadySource::Window { len, .. } | ReadySource::Filtered { len } => len,
        };

        if offset != self.file.last_offset.wrapping_add(self.file.last_size) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Sanity check error: output stream is not continuous",
            ));
        }

        if self.cstate.dready.len() >= 2 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Premature end of data_ready stack",
            ));
        }

        self.file.last_offset = offset;
        self.file.last_size = size as i64;

        // Update running CRC32 and BLAKE2sp over the emitted slice.
        if self.file.has_crc32 || self.file.has_blake2 {
            let slice = match source {
                ReadySource::Window { start, len } => &self.cstate.window_buf[start..start + len],
                ReadySource::Filtered { len } => &self.cstate.filtered_buf[..len],
            };
            if self.file.has_crc32 {
                self.file.calculated_crc32 = crc32_update(self.file.calculated_crc32, slice);
            }
            if self.file.has_blake2 {
                self.file.b2state.update(slice);
            }
        }

        self.cstate.dready.push_back(DataReady { source, offset });
        Ok(())
    }

    fn push_window_data(&mut self, idx_begin: i64, idx_end: i64) -> ArchiveResult<()> {
        if idx_end <= idx_begin {
            return Ok(());
        }
        let wmask = self.cstate.window_mask;
        let wsize = self.cstate.window_size;
        let solid_write_ptr = (self
            .cstate
            .solid_offset
            .wrapping_add(self.cstate.last_write_ptr)) as usize
            & wmask;

        let b = (idx_begin.wrapping_add(self.cstate.solid_offset)) as usize & wmask;
        let e = (idx_end.wrapping_add(self.cstate.solid_offset)) as usize & wmask;

        if b > e {
            let frag1_size = wsize - b;
            let frag2_size = e;
            let off1 = self.cstate.last_write_ptr;

            self.push_data_ready(
                ReadySource::Window {
                    start: solid_write_ptr,
                    len: frag1_size,
                },
                off1,
            )?;
            if frag2_size > 0 {
                self.push_data_ready(
                    ReadySource::Window {
                        start: 0,
                        len: frag2_size,
                    },
                    off1 + frag1_size as i64,
                )?;
            }
            self.cstate.last_write_ptr += (frag1_size + frag2_size) as i64;
        } else {
            let len = (idx_end - idx_begin) as usize;
            let off = self.cstate.last_write_ptr;
            self.push_data_ready(
                ReadySource::Window {
                    start: solid_write_ptr,
                    len,
                },
                off,
            )?;
            self.cstate.last_write_ptr += len as i64;
        }
        Ok(())
    }

    fn pop_data_ready(&mut self, out: &mut Vec<u8>) -> Option<ReadDataStatus> {
        let item = self.cstate.dready.pop_front()?;
        let slice = match item.source {
            ReadySource::Window { start, len } => &self.cstate.window_buf[start..start + len],
            ReadySource::Filtered { len } => &self.cstate.filtered_buf[..len],
        };
        out.clear();
        out.extend_from_slice(slice);
        Some(ReadDataStatus::Data {
            offset: item.offset,
            len: slice.len(),
        })
    }

    // -----------------------------------------------------------------------
    // LZSS block decompression
    // -----------------------------------------------------------------------

    fn decode_code_length(&mut self, code: u16) -> ArchiveResult<usize> {
        let (lbits, mut length) = if code < 8 {
            (0u32, 2usize + usize::from(code))
        } else {
            let lb = u32::from(code / 4 - 1);
            let base = 2usize + ((4usize | usize::from(code & 3)) << lb);
            (lb, base)
        };
        if lbits > 0 {
            let add = self.read_consume_bits(lbits)?;
            length += add as usize;
        }
        Ok(length)
    }

    fn copy_string(&mut self, len: usize, dist: usize) -> ArchiveResult<()> {
        if self.cstate.window_buf.is_empty() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Window buffer not initialized",
            ));
        }

        if self.cstate.write_ptr > self.file.unpacked_size
            || (len as i64) > (self.file.unpacked_size - self.cstate.write_ptr)
        {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Uncompressed data exceeds declared size",
            ));
        }

        let cmask = self.cstate.window_mask;
        let base_ptr = (self.cstate.solid_offset.wrapping_add(self.cstate.write_ptr)) as usize;
        let write_start = base_ptr & cmask;
        let read_start = base_ptr.wrapping_sub(dist) & cmask;

        // Fast path when neither source nor destination wraps around the window
        // and source/destination ranges do not overlap.
        let wsize = self.cstate.window_size;
        if dist >= len
            && write_start + len <= wsize
            && read_start + len <= wsize
            && (read_start + len <= write_start || write_start + len <= read_start)
        {
            self.cstate
                .window_buf
                .copy_within(read_start..read_start + len, write_start);
        } else {
            for i in 0..len {
                let write_idx = base_ptr.wrapping_add(i) & cmask;
                let read_idx = base_ptr.wrapping_add(i).wrapping_sub(dist) & cmask;
                self.cstate.window_buf[write_idx] = self.cstate.window_buf[read_idx];
            }
        }

        self.cstate.write_ptr += len as i64;
        Ok(())
    }

    fn do_uncompress_block(&mut self) -> ArchiveResult<ArchiveStatus> {
        let cmask = self.cstate.window_mask;
        let bit_size = 1 + self.last_block_hdr.bit_size();
        let half_window = (self.cstate.window_size >> 1) as i64;

        loop {
            if self.cstate.write_ptr - self.cstate.last_write_ptr > half_window {
                break;
            }

            if self.cstate.cur_block_size == 0
                || self.bits.in_addr > self.cstate.cur_block_size - 1
                || (self.bits.in_addr == self.cstate.cur_block_size - 1
                    && self.bits.bit_addr >= bit_size)
            {
                self.cstate.block_parsing_finished = true;
                break;
            }

            let num = match Self::decode_number_with(
                &mut self.bits,
                &self.cstate.block_buf,
                self.cstate.cur_block_size,
                &self.cstate.ld,
            ) {
                Ok(n) => n,
                Err(_) => return Ok(ArchiveStatus::Eof),
            };

            if num < 256 {
                if self.cstate.write_ptr >= self.file.unpacked_size {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Uncompressed data exceeds declared size",
                    ));
                }
                let write_idx =
                    (self.cstate.solid_offset.wrapping_add(self.cstate.write_ptr)) as usize & cmask;
                self.cstate.window_buf[write_idx] = num as u8;
                self.cstate.write_ptr += 1;
            } else if num >= 262 {
                let mut len = self.decode_code_length(num - 262).map_err(|_| {
                    ArchiveError::failed(
                        ARCHIVE_ERRNO_PROGRAMMER,
                        "Failed to decode the code length",
                    )
                })?;

                let dist_slot = Self::decode_number_with(
                    &mut self.bits,
                    &self.cstate.block_buf,
                    self.cstate.cur_block_size,
                    &self.cstate.dd,
                )
                .map_err(|_| {
                    ArchiveError::failed(
                        ARCHIVE_ERRNO_PROGRAMMER,
                        "Failed to decode the distance slot",
                    )
                })?;

                let mut dist: u64 = 1;
                let dbits: u32 = if dist_slot < 4 {
                    dist += u64::from(dist_slot);
                    0
                } else {
                    let db = u32::from(dist_slot / 2 - 1);
                    dist += (2u64 | u64::from(dist_slot & 1)) << db;
                    db
                };

                if dbits > 0 {
                    if dbits >= 4 {
                        if dbits > 4 {
                            let raw_add = self.read_bits_32()?;
                            self.skip_bits((dbits - 4) as usize);
                            let add = u64::from((raw_add >> (36 - dbits)) << 4);
                            dist += add;
                        }

                        let low_dist = Self::decode_number_with(
                            &mut self.bits,
                            &self.cstate.block_buf,
                            self.cstate.cur_block_size,
                            &self.cstate.ldd,
                        )
                        .map_err(|_| {
                            ArchiveError::failed(
                                ARCHIVE_ERRNO_PROGRAMMER,
                                "Failed to decode the distance slot",
                            )
                        })?;

                        if dist >= (i32::MAX as u64).saturating_sub(u64::from(low_dist) + 1) {
                            return Err(ArchiveError::failed(
                                ARCHIVE_ERRNO_FILE_FORMAT,
                                "Distance pointer overflow",
                            ));
                        }
                        dist += u64::from(low_dist);
                    } else {
                        let add = self.read_consume_bits(dbits)?;
                        dist += u64::from(add);
                    }
                }

                if dist > 0x100 {
                    len += 1;
                    if dist > 0x2000 {
                        len += 1;
                        if dist > 0x4_0000 {
                            len += 1;
                        }
                    }
                }

                let dist_usize = dist as usize;
                self.dist_cache_push(dist_usize);
                self.cstate.last_len = len;
                self.copy_string(len, dist_usize)?;
            } else if num == 256 {
                self.parse_filter()?;
            } else if num == 257 {
                if self.cstate.last_len != 0 {
                    let last_len = self.cstate.last_len;
                    let last_dist = self.cstate.dist_cache[0];
                    self.copy_string(last_len, last_dist)?;
                }
            } else {
                // num in 258..=261: repeat from distance cache
                let idx = usize::from(num - 258);
                let dist = self.dist_cache_touch(idx);

                let len_slot = Self::decode_number_with(
                    &mut self.bits,
                    &self.cstate.block_buf,
                    self.cstate.cur_block_size,
                    &self.cstate.rd,
                )
                .map_err(|_| {
                    ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Failed to decode repeat length slot",
                    )
                })?;

                let len = self.decode_code_length(len_slot).map_err(|_| {
                    ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Failed to decode repeat code length",
                    )
                })?;

                self.cstate.last_len = len;
                self.copy_string(len, dist)?;
            }
        }

        Ok(ArchiveStatus::Ok)
    }

    fn parse_block_header(
        ctx: &mut ReadContext<'_>,
    ) -> ArchiveResult<Option<(CompressedBlockHeader, usize, usize)>> {
        let Some(prefix) = ctx.peek_exact(2)? else {
            return Ok(None);
        };
        let hdr = CompressedBlockHeader {
            block_flags_u8: prefix[0],
            block_cksum: prefix[1],
        };

        let byte_count = hdr.byte_count();
        if byte_count > 2 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Unsupported block header size (was {byte_count}, max is 2)"),
            ));
        }

        let header_len = 2 + usize::from(byte_count) + 1;
        let Some(p) = ctx.peek_exact(header_len)? else {
            return Ok(None);
        };

        let block_size: usize = match byte_count {
            0 => usize::from(p[2]),
            1 => usize::from(le16dec(&p[2..4]).unwrap_or(0)),
            2 => usize::from(p[2]) | (usize::from(p[3]) << 8) | (usize::from(p[4]) << 16),
            _ => unreachable!(),
        };

        let calculated_cksum = 0x5A
            ^ hdr.block_flags_u8
            ^ (block_size as u8)
            ^ ((block_size >> 8) as u8)
            ^ ((block_size >> 16) as u8);

        if calculated_cksum != hdr.block_cksum {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Block checksum error: got 0x{:x}, expected 0x{:x}",
                    hdr.block_cksum, calculated_cksum
                ),
            ));
        }

        Ok(Some((hdr, block_size, header_len)))
    }

    fn truncated_multivolume_error() -> ArchiveError {
        ArchiveError::fatal(
            ARCHIVE_ERRNO_FILE_FORMAT,
            "Truncated RAR5 archive: file continues in a subsequent volume that is not available",
        )
    }

    fn skip_base_block(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let mut scratch_entry = ArchiveEntry::new();
        let ret = self.process_base_block(ctx, &mut scratch_entry);
        match ret {
            Err(err) => {
                if err.is_fatal() {
                    return Err(err);
                }
                Err(err)
            }
            Ok(status) => {
                if self.generic.last_header_id == HEAD_FILE && self.generic.split_before {
                    return Ok(ArchiveStatus::Ok);
                }
                if status == ArchiveStatus::Ok {
                    Ok(ArchiveStatus::Retry)
                } else {
                    Ok(status)
                }
            }
        }
    }

    fn advance_multivolume(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        loop {
            if self.main.endarc {
                self.main.endarc = false;
                loop {
                    match self.skip_base_block(ctx)? {
                        ArchiveStatus::Retry => continue,
                        ArchiveStatus::Ok => break,
                        other => return Ok(other),
                    }
                }
                break;
            } else {
                match self.skip_base_block(ctx)? {
                    ArchiveStatus::Retry => continue,
                    other => {
                        if !self.main.endarc {
                            return Ok(other);
                        }
                    }
                }
            }
        }
        Ok(ArchiveStatus::Ok)
    }

    fn merge_block(&mut self, ctx: &mut ReadContext<'_>, block_size: usize) -> ArchiveResult<()> {
        if self.merge_mode > 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Recursive merge is not allowed",
            ));
        }

        self.cstate.switch_multivolume = true;
        self.cstate.block_buf.clear();

        let mut partial_offset: usize = 0;

        loop {
            let cur_chunk = self
                .file
                .bytes_remaining
                .min((block_size - partial_offset) as u64) as usize;
            if cur_chunk < 1 {
                self.cstate.switch_multivolume = false;
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Encountered invalid block size during block merge",
                ));
            }

            if !Self::read_exact_append(ctx, &mut self.cstate.block_buf, cur_chunk)? {
                self.cstate.switch_multivolume = false;
                return Err(Self::truncated_multivolume_error());
            }

            partial_offset += cur_chunk;
            self.file.bytes_remaining -= cur_chunk as u64;

            if partial_offset == block_size {
                break;
            }

            if self.file.bytes_remaining == 0 {
                self.merge_mode += 1;
                let adv = self.advance_multivolume(ctx);
                self.merge_mode -= 1;

                match adv {
                    Ok(ArchiveStatus::Ok) => {}
                    Ok(ArchiveStatus::Eof) => {
                        self.cstate.switch_multivolume = false;
                        return Err(Self::truncated_multivolume_error());
                    }
                    Ok(_) => {
                        self.cstate.switch_multivolume = false;
                        return Err(Self::truncated_multivolume_error());
                    }
                    Err(err) => {
                        self.cstate.switch_multivolume = false;
                        return Err(err);
                    }
                }
            }
        }

        // Pad 8 zero bytes for safe lookahead by read_bits_16 / read_bits_32.
        self.cstate.block_buf.extend_from_slice(&[0u8; 8]);
        self.cstate.switch_multivolume = false;
        Ok(())
    }

    fn process_block(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if self.main.volume && self.file.bytes_remaining == 0 && self.cstate.block_parsing_finished
        {
            let split_after = self.generic.split_after;
            self.cstate.switch_multivolume = true;
            let adv = self.advance_multivolume(ctx);
            self.cstate.switch_multivolume = false;

            match adv? {
                ArchiveStatus::Ok => {}
                ArchiveStatus::Eof if split_after => {
                    return Err(Self::truncated_multivolume_error());
                }
                other => return Ok(other),
            }
        }

        if self.cstate.block_parsing_finished {
            let Some((hdr, block_size, to_skip)) = Self::parse_block_header(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            self.last_block_hdr = hdr;

            if (to_skip as u64) > self.file.bytes_remaining {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Block header size exceeds remaining file data",
                ));
            }

            ctx.consume(to_skip as u64)?;
            self.file.bytes_remaining -= to_skip as u64;

            let cur_block_size = if (block_size as u64) > self.file.bytes_remaining {
                self.merge_block(ctx, block_size)?;
                block_size
            } else {
                self.cstate.switch_multivolume = false;
                self.cstate.block_buf.clear();
                if !Self::read_exact_append(ctx, &mut self.cstate.block_buf, block_size)? {
                    return Ok(ArchiveStatus::Eof);
                }
                self.file.bytes_remaining -= block_size as u64;
                self.cstate.block_buf.extend_from_slice(&[0u8; 8]);
                block_size
            };

            self.cstate.cur_block_size = cur_block_size;
            self.cstate.block_parsing_finished = false;
            self.bits.in_addr = 0;
            self.bits.bit_addr = 0;

            if self.last_block_hdr.is_table_present() {
                self.parse_tables()?;
            }
        }

        self.do_uncompress_block()
    }

    fn do_uncompress_file(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if !self.cstate.initialized {
            if !self.main.solid || self.cstate.window_buf.is_empty() {
                self.init_unpack();
            }
            self.cstate.initialized = true;
        }

        if self.cstate.window_size == 0 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid window size declaration in this file",
            ));
        }

        if self.cstate.all_filters_applied {
            loop {
                match self.process_block(ctx)? {
                    ArchiveStatus::Ok => {}
                    other => return Ok(other),
                }

                if self.cstate.last_write_ptr == self.cstate.write_ptr {
                    if self.last_block_hdr.is_last_block() && self.cstate.block_parsing_finished {
                        return Ok(ArchiveStatus::Eof);
                    }
                    continue;
                }
                break;
            }
        }

        match self.apply_filters()? {
            ArchiveStatus::Retry => return Ok(ArchiveStatus::Ok),
            ArchiveStatus::Ok => {}
            other => return Ok(other),
        }

        let max_end_pos = if let Some(flt) = self.cstate.filters.front() {
            flt.block_start.min(self.cstate.write_ptr)
        } else {
            self.cstate.write_ptr
        };

        if max_end_pos == self.cstate.last_write_ptr {
            return Ok(ArchiveStatus::Retry);
        }

        self.push_window_data(self.cstate.last_write_ptr, max_end_pos)?;
        self.cstate.last_write_ptr = max_end_pos;
        Ok(ArchiveStatus::Ok)
    }

    fn uncompress_file(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        loop {
            match self.do_uncompress_file(ctx)? {
                ArchiveStatus::Retry => continue,
                other => return Ok(other),
            }
        }
    }

    // -----------------------------------------------------------------------
    // Stored-file extraction
    // -----------------------------------------------------------------------

    fn do_unstore_file(
        &mut self,
        ctx: &mut ReadContext<'_>,
        out_buf: Option<&mut Vec<u8>>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.file.bytes_remaining == 0 && self.main.volume && self.generic.split_after {
            self.cstate.switch_multivolume = true;
            let adv = self.advance_multivolume(ctx);
            self.cstate.switch_multivolume = false;

            match adv? {
                ArchiveStatus::Ok => {}
                ArchiveStatus::Eof => return Err(Self::truncated_multivolume_error()),
                _ => return Err(Self::truncated_multivolume_error()),
            }
        }

        let to_read = self.file.bytes_remaining.min(UNSTORE_CHUNK_SIZE as u64) as usize;
        if to_read == 0 {
            if !self.file.service && !self.file.checksum_verified {
                self.file.checksum_verified = true;
                self.verify_global_checksums()?;
            }
            self.file.eof = true;
            return Ok(ReadDataStatus::Eof {
                offset: self.cstate.last_unstore_ptr,
            });
        }

        let p = ctx.peek(to_read)?;
        if p.len() < to_read {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "I/O error when unstoring file",
            ));
        }

        let data = &p[..to_read];
        let offset = self.cstate.last_unstore_ptr;

        if let Some(buf) = out_buf {
            buf.clear();
            buf.extend_from_slice(data);
        }
        self.update_crc_bytes(data);
        ctx.consume(to_read as u64)?;

        self.file.bytes_remaining -= to_read as u64;
        self.cstate.last_unstore_ptr += to_read as i64;

        if !self.file.service
            && self.file.bytes_remaining == 0
            && !(self.main.volume && self.generic.split_after)
            && self.cstate.last_unstore_ptr == self.file.unpacked_size
        {
            self.file.eof = true;
            self.file.checksum_verified = true;
            self.verify_global_checksums()?;
        }

        Ok(ReadDataStatus::Data {
            offset,
            len: to_read,
        })
    }

    // -----------------------------------------------------------------------
    // Header & Extra-field parsing
    // -----------------------------------------------------------------------

    fn process_main_locator_extra_block(
        &mut self,
        ctx: &mut ReadContext<'_>,
    ) -> ArchiveResult<ArchiveStatus> {
        let Some(locator_flags) = Self::read_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };

        if (locator_flags & LOCATOR_FLAG_QLIST) != 0 {
            let Some(qlist) = Self::read_var(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            self.qlist_offset = qlist;
        }

        if (locator_flags & LOCATOR_FLAG_RECOVERY) != 0 {
            let Some(rr) = Self::read_var(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            self.rr_offset = rr;
        }

        Ok(ArchiveStatus::Ok)
    }

    fn process_head_main(
        &mut self,
        ctx: &mut ReadContext<'_>,
        block_flags: u64,
    ) -> ArchiveResult<ArchiveStatus> {
        let extra_data_size = if (block_flags & HFL_EXTRA_DATA) != 0 {
            let Some(v) = Self::read_var(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            v
        } else {
            0
        };

        let Some(archive_flags) = Self::read_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };

        self.main.volume = (archive_flags & MAIN_FLAG_VOLUME) != 0;
        self.main.solid = (archive_flags & MAIN_FLAG_SOLID) != 0;

        if (archive_flags & MAIN_FLAG_VOLUME_NUMBER) != 0 {
            let Some(v) = Self::read_var(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            self.main.vol_no = u32::try_from(v).map_err(|_| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid volume number")
            })?;
        } else {
            self.main.vol_no = 0;
        }

        if self.expected_vol_no > 0 && self.main.vol_no != self.expected_vol_no {
            return Ok(ArchiveStatus::Eof);
        }

        if extra_data_size == 0 {
            return Ok(ArchiveStatus::Ok);
        }

        let Some(extra_field_size) = Self::read_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        let Some(extra_field_id) = Self::read_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };

        if extra_field_size == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid extra field size",
            ));
        }

        match extra_field_id {
            MAIN_EXTRA_LOCATOR => self.process_main_locator_extra_block(ctx),
            other => Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Unsupported extra type (0x{other:x})"),
            )),
        }
    }

    fn parse_file_extra_hash(
        &mut self,
        ctx: &mut ReadContext<'_>,
        extra_data_size: &mut i64,
        extra_field_size: i64,
    ) -> ArchiveResult<ArchiveStatus> {
        let Some((hash_type, value_len)) = Self::peek_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        *extra_data_size -= value_len as i64;
        ctx.consume(value_len as u64)?;

        if hash_type == HASH_TYPE_BLAKE2SP {
            const HASH_SIZE: usize = 32;
            if extra_field_size >= 0 && ((value_len + HASH_SIZE) as i64) > extra_field_size {
                let err = if self.main.solid {
                    ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Extra data size is too small for file hash",
                    )
                } else {
                    ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Extra data size is too small for file hash",
                    )
                };
                return Err(err);
            }

            let Some(p) = ctx.peek_exact(HASH_SIZE)? else {
                return Ok(ArchiveStatus::Eof);
            };
            self.file.blake2sp.copy_from_slice(&p[..HASH_SIZE]);
            self.file.has_blake2 = true;
            ctx.consume(HASH_SIZE as u64)?;
            *extra_data_size -= HASH_SIZE as i64;
            Ok(ArchiveStatus::Ok)
        } else {
            Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Unsupported hash type (0x{hash_type:x})"),
            ))
        }
    }

    fn parse_htime_item(
        ctx: &mut ReadContext<'_>,
        unix_time: bool,
        sec: &mut i64,
        nsec: &mut u32,
        extra_data_size: &mut i64,
    ) -> ArchiveResult<ArchiveStatus> {
        if unix_time {
            let Some(time_val) = Self::read_u32_le(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            *extra_data_size -= 4;
            *sec = i64::from(time_val);
        } else {
            let Some(win_time) = Self::read_u64_le(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            let (s, ns) = ntfs_to_unix(win_time);
            *sec = s;
            *nsec = ns;
            *extra_data_size -= 8;
        }
        Ok(ArchiveStatus::Ok)
    }

    fn parse_file_extra_htime(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        extra_data_size: &mut i64,
        extra_field_size: i64,
    ) -> ArchiveResult<ArchiveStatus> {
        let Some((flags, value_len)) = Self::peek_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        *extra_data_size -= value_len as i64;
        ctx.consume(value_len as u64)?;

        let unix_time = (flags & HTIME_IS_UNIX) != 0;
        let has_unix_ns = unix_time && (flags & HTIME_HAS_UNIX_NS) != 0;
        let has_mtime = (flags & HTIME_HAS_MTIME) != 0;
        let has_ctime = (flags & HTIME_HAS_CTIME) != 0;
        let has_atime = (flags & HTIME_HAS_ATIME) != 0;

        self.file.e_mtime_ns = 0;
        self.file.e_ctime_ns = 0;
        self.file.e_atime_ns = 0;

        let item_size: i64 = if unix_time { 4 } else { 8 };
        let mut needed: i64 = value_len as i64;
        if has_mtime {
            needed += item_size;
        }
        if has_ctime {
            needed += item_size;
        }
        if has_atime {
            needed += item_size;
        }
        if has_unix_ns {
            if has_mtime {
                needed += 4;
            }
            if has_ctime {
                needed += 4;
            }
            if has_atime {
                needed += 4;
            }
        }

        if extra_field_size >= 0 && needed > extra_field_size {
            let err = if self.main.solid {
                ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Extra data size is too small for file times",
                )
            } else {
                ArchiveError::failed(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Extra data size is too small for file times",
                )
            };
            return Err(err);
        }

        if has_mtime {
            let mut sec = 0i64;
            let mut nsec = 0u32;
            let st = Self::parse_htime_item(ctx, unix_time, &mut sec, &mut nsec, extra_data_size)?;
            if st != ArchiveStatus::Ok {
                return Ok(st);
            }
            self.file.e_mtime = sec;
            self.file.e_mtime_ns = nsec;
        }
        if has_ctime {
            let mut sec = 0i64;
            let mut nsec = 0u32;
            let st = Self::parse_htime_item(ctx, unix_time, &mut sec, &mut nsec, extra_data_size)?;
            if st != ArchiveStatus::Ok {
                return Ok(st);
            }
            self.file.e_ctime = sec;
            self.file.e_ctime_ns = nsec;
        }
        if has_atime {
            let mut sec = 0i64;
            let mut nsec = 0u32;
            let st = Self::parse_htime_item(ctx, unix_time, &mut sec, &mut nsec, extra_data_size)?;
            if st != ArchiveStatus::Ok {
                return Ok(st);
            }
            self.file.e_atime = sec;
            self.file.e_atime_ns = nsec;
        }

        if has_mtime && has_unix_ns {
            let Some(ns) = Self::read_u32_le(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            self.file.e_mtime_ns = ns;
            *extra_data_size -= 4;
        }
        if has_ctime && has_unix_ns {
            let Some(ns) = Self::read_u32_le(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            self.file.e_ctime_ns = ns;
            *extra_data_size -= 4;
        }
        if has_atime && has_unix_ns {
            let Some(ns) = Self::read_u32_le(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            self.file.e_atime_ns = ns;
            *extra_data_size -= 4;
        }

        if has_mtime {
            entry.set_mtime(self.file.e_mtime, i64::from(self.file.e_mtime_ns));
        }
        if has_ctime {
            entry.set_ctime(self.file.e_ctime, i64::from(self.file.e_ctime_ns));
        }
        if has_atime {
            entry.set_atime(self.file.e_atime, i64::from(self.file.e_atime_ns));
        }

        Ok(ArchiveStatus::Ok)
    }

    fn parse_file_extra_version(
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        extra_data_size: &mut i64,
    ) -> ArchiveResult<ArchiveStatus> {
        let Some((_flags, flags_len)) = Self::peek_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        *extra_data_size -= flags_len as i64;
        ctx.consume(flags_len as u64)?;

        let Some((version, ver_len)) = Self::peek_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        *extra_data_size -= ver_len as i64;
        ctx.consume(ver_len as u64)?;

        let Some(cur_bytes) = entry.pathname_bytes().map(|b| b.to_vec()) else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Version entry without file name",
            ));
        };

        let suffix = format!(";{version}");
        if let Ok(cur_str) = std::str::from_utf8(&cur_bytes) {
            let mut updated = String::with_capacity(cur_str.len() + suffix.len());
            updated.push_str(cur_str);
            updated.push_str(&suffix);
            entry.set_pathname_utf8(&updated);
        } else {
            let mut updated = cur_bytes;
            updated.extend_from_slice(suffix.as_bytes());
            entry.set_pathname_bytes(&updated);
        }

        Ok(ArchiveStatus::Ok)
    }

    fn parse_file_extra_redir(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        extra_data_size: &mut i64,
    ) -> ArchiveResult<ArchiveStatus> {
        let Some((redir_type, rt_len)) = Self::peek_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        self.file.redir_type = redir_type;
        ctx.consume(rt_len as u64)?;
        *extra_data_size -= rt_len as i64;

        let Some((redir_flags, rf_len)) = Self::peek_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        self.file.redir_flags = redir_flags;
        ctx.consume(rf_len as u64)?;
        *extra_data_size -= rf_len as i64;

        let Some((target_size, varint_len)) = Self::peek_var_sized(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        ctx.consume(varint_len as u64)?;

        if target_size > MAX_NAME_IN_CHARS - 1 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Link target is too long",
            ));
        }
        if target_size == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "No link target specified",
            ));
        }
        if ((target_size + varint_len) as i64) > *extra_data_size {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Extra data size is too small for link target",
            ));
        }

        *extra_data_size -= (target_size + varint_len) as i64;

        let Some(p) = ctx.peek_exact(target_size)? else {
            return Ok(ArchiveStatus::Eof);
        };
        let target_bytes = p[..target_size].to_vec();
        ctx.consume(target_size as u64)?;

        match self.file.redir_type {
            REDIR_TYPE_UNIXSYMLINK | REDIR_TYPE_WINSYMLINK => {
                entry.set_filetype(AE_IFLNK);
                match std::str::from_utf8(&target_bytes) {
                    Ok(s) => entry.set_symlink_utf8(s),
                    Err(_) => entry.set_symlink_bytes(&target_bytes),
                }
                if (self.file.redir_flags & REDIR_SYMLINK_IS_DIR) != 0 {
                    entry.set_symlink_type(SymlinkType::Directory);
                } else {
                    entry.set_symlink_type(SymlinkType::File);
                }
            }
            REDIR_TYPE_HARDLINK => {
                entry.set_filetype(AE_IFREG);
                match std::str::from_utf8(&target_bytes) {
                    Ok(s) => entry.set_hardlink_utf8(s),
                    Err(_) => entry.set_hardlink_bytes(&target_bytes),
                }
            }
            _ => {}
        }

        Ok(ArchiveStatus::Ok)
    }

    fn parse_file_extra_owner(
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        extra_data_size: &mut i64,
    ) -> ArchiveResult<ArchiveStatus> {
        let Some((flags, flags_len)) = Self::peek_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        ctx.consume(flags_len as u64)?;
        *extra_data_size -= flags_len as i64;

        if (flags & OWNER_USER_NAME) != 0 {
            let Some((name_size, varint_len)) = Self::peek_var_sized(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            if *extra_data_size < 0 || (name_size as u64) > (*extra_data_size as u64) {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Owner name is too long",
                ));
            }
            ctx.consume(varint_len as u64)?;
            *extra_data_size -= (name_size + varint_len) as i64;

            let Some(p) = ctx.peek_exact(name_size)? else {
                return Ok(ArchiveStatus::Eof);
            };
            let clamped = name_size.min(OWNER_MAX_NAME_LEN - 1);
            let name_bytes = p[..clamped].to_vec();
            ctx.consume(name_size as u64)?;
            match std::str::from_utf8(&name_bytes) {
                Ok(s) => entry.set_uname(s),
                Err(_) => entry.set_uname_bytes(&name_bytes),
            }
        }

        if (flags & OWNER_GROUP_NAME) != 0 {
            let Some((name_size, varint_len)) = Self::peek_var_sized(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            if *extra_data_size < 0 || (name_size as u64) > (*extra_data_size as u64) {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Group name is too long",
                ));
            }
            ctx.consume(varint_len as u64)?;
            *extra_data_size -= (name_size + varint_len) as i64;

            let Some(p) = ctx.peek_exact(name_size)? else {
                return Ok(ArchiveStatus::Eof);
            };
            let clamped = name_size.min(OWNER_MAX_NAME_LEN - 1);
            let name_bytes = p[..clamped].to_vec();
            ctx.consume(name_size as u64)?;
            match std::str::from_utf8(&name_bytes) {
                Ok(s) => entry.set_gname(s),
                Err(_) => entry.set_gname_bytes(&name_bytes),
            }
        }

        if (flags & OWNER_USER_UID) != 0 {
            let Some((id, id_len)) = Self::peek_var(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            ctx.consume(id_len as u64)?;
            *extra_data_size -= id_len as i64;
            entry.set_uid(id as i64);
        }

        if (flags & OWNER_GROUP_GID) != 0 {
            let Some((id, id_len)) = Self::peek_var(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            ctx.consume(id_len as u64)?;
            *extra_data_size -= id_len as i64;
            entry.set_gid(id as i64);
        }

        Ok(ArchiveStatus::Ok)
    }

    fn skip_extra_field(
        ctx: &mut ReadContext<'_>,
        extra_data_size: &mut i64,
        extra_field_size: i64,
    ) -> ArchiveResult<ArchiveStatus> {
        if extra_field_size < 0 || extra_field_size > *extra_data_size {
            Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "RAR5 extra-field size exceeds remaining extra-field data",
            ))
        } else {
            *extra_data_size -= extra_field_size;
            ctx.consume(extra_field_size as u64)?;
            Ok(ArchiveStatus::Ok)
        }
    }

    fn process_head_file_extra(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        mut extra_data_size: i64,
    ) -> ArchiveResult<ArchiveStatus> {
        while extra_data_size > 0 {
            let Some((raw_field_size, fsize_len)) = Self::peek_var(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            extra_data_size -= fsize_len as i64;
            ctx.consume(fsize_len as u64)?;

            let Some((extra_field_id, fid_len)) = Self::peek_var(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            let extra_field_size: i64 = i64::try_from(raw_field_size)
                .map_err(|_| {
                    ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "RAR5 extra-field size exceeds remaining extra-field data",
                    )
                })?
                .wrapping_sub(fid_len as i64);
            extra_data_size -= fid_len as i64;
            ctx.consume(fid_len as u64)?;

            let res: ArchiveResult<ArchiveStatus> = match extra_field_id {
                EX_HASH => self.parse_file_extra_hash(ctx, &mut extra_data_size, extra_field_size),
                EX_HTIME => {
                    self.parse_file_extra_htime(ctx, entry, &mut extra_data_size, extra_field_size)
                }
                EX_REDIR => self.parse_file_extra_redir(ctx, entry, &mut extra_data_size),
                EX_UOWNER => Self::parse_file_extra_owner(ctx, entry, &mut extra_data_size),
                EX_VERSION => Self::parse_file_extra_version(ctx, entry, &mut extra_data_size),
                EX_CRYPT => {
                    entry.set_is_data_encrypted(true);
                    self.has_encrypted_entries = EncryptionStatus::Encrypted;
                    self.cstate.data_encrypted = true;
                    Self::skip_extra_field(ctx, &mut extra_data_size, extra_field_size)
                }
                EX_SUBDATA => Self::skip_extra_field(ctx, &mut extra_data_size, extra_field_size),
                _ => Self::skip_extra_field(ctx, &mut extra_data_size, extra_field_size),
            };

            match res {
                Ok(ArchiveStatus::Ok) => {}
                Ok(other) => return Ok(other),
                Err(err) => {
                    // On recoverable Failed, advance to the start of entry data
                    // so subsequent headers can still be parsed cleanly.
                    if err.status() == ArchiveStatus::Failed && extra_data_size > 0 {
                        ctx.consume(extra_data_size as u64)?;
                    }
                    return Err(err);
                }
            }
        }

        if extra_data_size != 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "unsupported structure of file header extra data",
            ));
        }

        Ok(ArchiveStatus::Ok)
    }

    fn file_entry_sanity_checks(
        block_flags: u64,
        is_dir: bool,
        unpacked_size: u64,
        packed_size: u64,
    ) -> ArchiveResult<()> {
        if is_dir {
            if unpacked_size != 0 || packed_size != 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "directory entries cannot have any data",
                ));
            }
        } else if (block_flags & HFL_DATA) == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "no data found in file/service block",
            ));
        }
        Ok(())
    }

    fn process_head_file(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        block_flags: u64,
    ) -> ArchiveResult<ArchiveStatus> {
        entry.clear();

        if !self.cstate.switch_multivolume {
            self.reset_file_context();
        }

        let extra_data_size: i64 = if (block_flags & HFL_EXTRA_DATA) != 0 {
            let Some(edata) = Self::read_var(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            if edata > MAX_HEADER_SIZE as u64 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "File extra data size is too large",
                ));
            }
            edata as i64
        } else {
            0
        };

        let data_size: u64 = if (block_flags & HFL_DATA) != 0 {
            let Some(ds) = Self::read_var(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            if ds > i64::MAX as u64 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "File data size is too large",
                ));
            }
            self.file.bytes_remaining = ds;
            ds
        } else {
            self.file.bytes_remaining = 0;
            0
        };

        let Some(file_flags) = Self::read_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        let Some(unpacked_size) = Self::read_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };

        if (file_flags & FILE_FLAG_UNKNOWN_UNPACKED_SIZE) != 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Files with unknown unpacked size are not supported",
            ));
        }
        if unpacked_size > i64::MAX as u64 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "File unpacked size is too large",
            ));
        }

        self.file.dir = (file_flags & FILE_FLAG_DIRECTORY) != 0;
        Self::file_entry_sanity_checks(block_flags, self.file.dir, unpacked_size, data_size)?;

        let Some(file_attr) = Self::read_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };

        let mut mtime: u32 = 0;
        if (file_flags & FILE_FLAG_UTIME) != 0 {
            let Some(t) = Self::read_u32_le(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            mtime = t;
        }

        let mut crc: u32 = 0;
        if (file_flags & FILE_FLAG_CRC32) != 0 {
            let Some(c) = Self::read_u32_le(ctx)? else {
                return Ok(ArchiveStatus::Eof);
            };
            crc = c;
        }

        let Some(compression_info) = Self::read_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };

        let c_method = ((compression_info >> 7) & 0x7) as u8;
        let c_version = (compression_info & 0x3F) as u8;
        let dict_shift = ((compression_info >> 10) & 0x0F) as u32;
        let mut window_size: u64 = if self.file.dir {
            0
        } else {
            (BASE_UNPACK_WINDOW_SIZE as u64) << dict_shift
        };

        self.cstate.method = c_method;
        self.cstate.version = c_version + 50;
        self.file.solid = (compression_info & COMP_INFO_SOLID) != 0;

        if self.file.solid && !self.cstate.data_encrypted && self.cstate.window_buf.is_empty() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Declared solid file, but no window buffer initialized yet",
            ));
        }

        if window_size > MAX_UNPACK_WINDOW_SIZE || (!self.file.dir && window_size == 0) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Declared dictionary size is not supported",
            ));
        }

        if !self.file.solid {
            self.cstate.data_encrypted = false;
        }

        // In a solid archive, never shrink the dictionary window: history
        // positions are masked with window_mask.
        if self.main.solid
            && !self.cstate.window_buf.is_empty()
            && (window_size as usize) < self.cstate.window_buf.len()
        {
            window_size = self.cstate.window_buf.len() as u64;
        }

        // Grow the window buffer if a larger dictionary is requested.
        if !self.cstate.window_buf.is_empty() && self.cstate.window_buf.len() < window_size as usize
        {
            self.clear_data_ready_stack();
            let new_len = window_size as usize;
            let mut new_window_buf = vec![0u8; new_len];

            if self.main.solid {
                let pos = (self.cstate.solid_offset.wrapping_add(self.cstate.write_ptr)) as u64;
                let old_len = self.cstate.window_buf.len() as u64;
                let old_mask = old_len - 1;
                let new_mask = (new_len as u64) - 1;

                for i in 1..=old_len {
                    let p = pos.wrapping_sub(i);
                    new_window_buf[(p & new_mask) as usize] =
                        self.cstate.window_buf[(p & old_mask) as usize];
                }
            }

            self.cstate.window_buf = new_window_buf;
        }

        self.cstate.window_size = window_size as usize;
        self.init_window_mask();
        self.file.service = false;

        let Some(host_os) = Self::read_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };

        if host_os == HOST_WINDOWS {
            let mode = if (file_attr & FILE_ATTR_DIRECTORY) != 0 {
                if (file_attr & FILE_ATTR_READONLY) != 0 {
                    0o555 | AE_IFDIR
                } else {
                    0o755 | AE_IFDIR
                }
            } else if (file_attr & FILE_ATTR_READONLY) != 0 {
                0o444 | AE_IFREG
            } else {
                0o644 | AE_IFREG
            };
            entry.set_mode(mode);

            if (file_attr & (FILE_ATTR_READONLY | FILE_ATTR_HIDDEN | FILE_ATTR_SYSTEM)) != 0 {
                let mut fflags = String::new();
                if (file_attr & FILE_ATTR_READONLY) != 0 {
                    fflags.push_str("rdonly");
                }
                if (file_attr & FILE_ATTR_HIDDEN) != 0 {
                    if !fflags.is_empty() {
                        fflags.push(',');
                    }
                    fflags.push_str("hidden");
                }
                if (file_attr & FILE_ATTR_SYSTEM) != 0 {
                    if !fflags.is_empty() {
                        fflags.push(',');
                    }
                    fflags.push_str("system");
                }
                let _ = entry.copy_fflags_text(&fflags);
            }
        } else if host_os == HOST_UNIX {
            entry.set_mode(file_attr as u32);
        } else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Unsupported Host OS: 0x{host_os:x}"),
            ));
        }

        let Some(name_size) = Self::read_var_sized(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        if name_size > MAX_NAME_IN_CHARS - 1 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Filename is too long",
            ));
        }
        if name_size == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "No filename specified",
            ));
        }

        let Some(p) = ctx.peek_exact(name_size)? else {
            return Ok(ArchiveStatus::Eof);
        };
        let name_bytes = p[..name_size].to_vec();
        ctx.consume(name_size as u64)?;

        match std::str::from_utf8(&name_bytes) {
            Ok(s) => entry.set_pathname_utf8(s),
            Err(_) => entry.set_pathname_bytes(&name_bytes),
        }

        if extra_data_size > 0 {
            let st = self.process_head_file_extra(ctx, entry, extra_data_size)?;
            if st != ArchiveStatus::Ok {
                return Ok(st);
            }
        }

        self.file.unpacked_size = unpacked_size as i64;
        if self.file.redir_type == REDIR_TYPE_NONE {
            entry.set_size(unpacked_size as i64);
        }

        if (file_flags & FILE_FLAG_UTIME) != 0 {
            entry.set_mtime(i64::from(mtime), 0);
        }

        if (file_flags & FILE_FLAG_CRC32) != 0 {
            self.file.has_crc32 = true;
            self.file.stored_crc32 = crc;
        }

        if !self.cstate.switch_multivolume {
            self.cstate.block_parsing_finished = true;
            self.cstate.all_filters_applied = true;
            self.cstate.initialized = false;
        }

        if self.generic.split_before {
            Ok(ArchiveStatus::Retry)
        } else {
            Ok(ArchiveStatus::Ok)
        }
    }

    fn process_head_service(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        block_flags: u64,
    ) -> ArchiveResult<ArchiveStatus> {
        let st = self.process_head_file(ctx, entry, block_flags)?;
        if st != ArchiveStatus::Ok {
            return Ok(st);
        }

        self.file.service = true;

        let skip_st = self.rar5_read_data_skip(ctx)?;
        if skip_st != ArchiveStatus::Ok {
            return Ok(skip_st);
        }

        Ok(ArchiveStatus::Retry)
    }

    fn skip_unprocessed_bytes(
        &mut self,
        ctx: &mut ReadContext<'_>,
    ) -> ArchiveResult<ArchiveStatus> {
        if self.file.bytes_remaining > 0
            || !self.cstate.block_parsing_finished
            || (!self.cstate.switch_multivolume
                && !self.file.eof
                && self.main.volume
                && self.generic.split_after)
        {
            if self.merge_mode > 0 {
                if self.file.bytes_remaining > 0 {
                    ctx.consume(self.file.bytes_remaining)?;
                    self.file.bytes_remaining = 0;
                }
                self.cstate.block_parsing_finished = true;
            } else {
                return self.rar5_read_data_skip(ctx);
            }
        }
        Ok(ArchiveStatus::Ok)
    }

    fn skip_remaining_block(
        ctx: &mut ReadContext<'_>,
        body_start_pos: u64,
        raw_hdr_size: usize,
    ) -> ArchiveResult<()> {
        let body_used = ctx.position().saturating_sub(body_start_pos);
        if body_used < raw_hdr_size as u64 {
            let rem = (raw_hdr_size as u64) - body_used;
            // Only consume if bytes remain in the stream.
            let _ = ctx.skip(rem)?;
        }
        Ok(())
    }

    fn process_base_block(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        let skip_st = self.skip_unprocessed_bytes(ctx)?;
        if skip_st != ArchiveStatus::Ok {
            return Ok(skip_st);
        }

        let Some(hdr_crc) = Self::read_u32_le(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };

        let Some((raw_hdr_size, hdr_size_len)) = Self::peek_var_sized(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };

        if raw_hdr_size > MAX_HEADER_SIZE.saturating_sub(hdr_size_len) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Base block header is too large",
            ));
        }

        let hdr_size = raw_hdr_size + hdr_size_len;
        if raw_hdr_size == 0 || hdr_size_len == 0 || hdr_size < SMALLEST_RAR5_BLOCK_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Too small block encountered ({raw_hdr_size} bytes)"),
            ));
        }

        let Some(p) = ctx.peek_exact(hdr_size)? else {
            return Ok(ArchiveStatus::Eof);
        };

        let computed_crc = crc32(&p[..hdr_size]);
        if computed_crc != hdr_crc {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Header CRC error",
            ));
        }

        let body_start_pos = ctx.position() + (hdr_size_len as u64);
        ctx.consume(hdr_size_len as u64)?;

        let Some(header_id) = Self::read_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };
        let Some(header_flags) = Self::read_var(ctx)? else {
            return Ok(ArchiveStatus::Eof);
        };

        self.generic.split_after = (header_flags & HFL_SPLIT_AFTER) != 0;
        self.generic.split_before = (header_flags & HFL_SPLIT_BEFORE) != 0;
        self.generic.size = hdr_size;
        self.generic.last_header_id = header_id;
        self.main.endarc = false;

        match header_id {
            HEAD_MAIN => {
                let st = self.process_head_main(ctx, header_flags)?;
                if st == ArchiveStatus::Ok {
                    Self::skip_remaining_block(ctx, body_start_pos, raw_hdr_size)?;
                    return Ok(ArchiveStatus::Retry);
                }
                Ok(st)
            }
            HEAD_SERVICE => self.process_head_service(ctx, entry, header_flags),
            HEAD_FILE => self.process_head_file(ctx, entry, header_flags),
            HEAD_CRYPT => {
                entry.set_is_metadata_encrypted(true);
                entry.set_is_data_encrypted(true);
                self.has_encrypted_entries = EncryptionStatus::Encrypted;
                self.headers_are_encrypted = true;
                Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Encryption is not supported",
                ))
            }
            HEAD_ENDARC => {
                self.main.endarc = true;
                if self.main.volume {
                    match Self::scan_for_signature(ctx) {
                        Ok(ArchiveStatus::Ok) => {
                            if self.expected_vol_no == u32::MAX {
                                return Err(ArchiveError::fatal(
                                    ARCHIVE_ERRNO_FILE_FORMAT,
                                    "Header error",
                                ));
                            }
                            self.expected_vol_no =
                                self.main.vol_no.checked_add(1).ok_or_else(|| {
                                    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Header error")
                                })?;
                            Ok(ArchiveStatus::Ok)
                        }
                        _ => Ok(ArchiveStatus::Eof),
                    }
                } else {
                    Ok(ArchiveStatus::Eof)
                }
            }
            HEAD_MARK => Ok(ArchiveStatus::Eof),
            _ => {
                if (header_flags & HFL_SKIP_IF_UNKNOWN) == 0 {
                    Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Header type error",
                    ))
                } else {
                    Self::skip_remaining_block(ctx, body_start_pos, raw_hdr_size)?;
                    Ok(ArchiveStatus::Retry)
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Core data reading & solid-aware skipping
    // -----------------------------------------------------------------------

    fn read_data_internal(
        &mut self,
        ctx: &mut ReadContext<'_>,
        mut out_buf: Option<&mut Vec<u8>>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.has_encrypted_entries == EncryptionStatus::DontKnow {
            self.has_encrypted_entries = EncryptionStatus::Unencrypted;
        }

        if self.headers_are_encrypted || self.cstate.data_encrypted {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Reading encrypted data is not currently supported",
            ));
        }

        if self.file.dir {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Can't decompress an entry marked as a directory",
            ));
        }

        if self.skip_mode == 0 && self.cstate.last_write_ptr > self.file.unpacked_size {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_PROGRAMMER,
                "Unpacker has written too many bytes",
            ));
        }

        if self.file.failed {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Can't continue reading an entry after a decompression error",
            ));
        }

        if let Some(buf) = out_buf.as_deref_mut() {
            if let Some(status) = self.pop_data_ready(buf) {
                return Ok(status);
            }
        }

        if self.file.eof {
            let offset = if self.file.service || self.cstate.method == COMP_STORE {
                self.cstate.last_unstore_ptr
            } else {
                self.cstate.last_write_ptr
            };
            return Ok(ReadDataStatus::Eof { offset });
        }

        // Stored or service entry
        if self.file.service || self.cstate.method == COMP_STORE {
            return self.do_unstore_file(ctx, out_buf);
        }

        // Compressed entry (methods 1..=5)
        if self.cstate.method > 5 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Compression method not supported: 0x{:x}",
                    self.cstate.method
                ),
            ));
        }

        loop {
            let res = self.uncompress_file(ctx);
            match res {
                Err(err) => {
                    if err.status() == ArchiveStatus::Failed {
                        if self.main.solid {
                            return Err(err.with_status(ArchiveStatus::Fatal));
                        }
                        self.file.failed = true;
                    }
                    return Err(err);
                }
                Ok(ArchiveStatus::Eof) => {
                    if !self.file.checksum_verified
                        && self.file.bytes_remaining == 0
                        && self.cstate.last_write_ptr == self.file.unpacked_size
                    {
                        self.file.checksum_verified = true;
                        self.verify_global_checksums()?;
                    }
                    self.file.eof = true;
                    return Ok(ReadDataStatus::Eof {
                        offset: self.cstate.last_write_ptr,
                    });
                }
                Ok(ArchiveStatus::Ok) => {
                    if self.file.bytes_remaining == 0
                        && self.cstate.last_write_ptr == self.file.unpacked_size
                    {
                        self.file.eof = true;
                        self.file.checksum_verified = true;
                        self.verify_global_checksums()?;
                    }

                    if let Some(buf) = out_buf.as_deref_mut() {
                        if let Some(status) = self.pop_data_ready(buf) {
                            return Ok(status);
                        }
                        if self.file.eof {
                            return Ok(ReadDataStatus::Eof {
                                offset: self.cstate.last_write_ptr,
                            });
                        }
                        // No bytes emitted yet; continue decompressing.
                        continue;
                    } else {
                        return Ok(ReadDataStatus::Data {
                            offset: self.cstate.last_write_ptr,
                            len: 0,
                        });
                    }
                }
                Ok(_) => continue,
            }
        }
    }

    fn rar5_read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if self.main.solid && !self.cstate.data_encrypted {
            // In solid archives, skipping an entry must decompress it so the
            // circular window retains its history for subsequent entries.
            self.clear_data_ready_stack();
            while !self.file.eof
                && (self.file.bytes_remaining > 0
                    || !self.cstate.block_parsing_finished
                    || (self.main.volume && self.generic.split_after))
            {
                self.skip_mode += 1;
                let res = self.read_data_internal(ctx, None);
                self.skip_mode -= 1;

                match res {
                    Ok(ReadDataStatus::Data { .. } | ReadDataStatus::StreamSlice { .. }) => {
                        continue
                    }
                    Ok(ReadDataStatus::Warn { .. }) => return Ok(ArchiveStatus::Warn),
                    Ok(ReadDataStatus::Eof { .. }) => {
                        if self.file.bytes_remaining == 0 && self.cstate.block_parsing_finished {
                            return Ok(ArchiveStatus::Ok);
                        }
                        return Ok(ArchiveStatus::Eof);
                    }
                    Err(err) => return Err(err),
                }
            }
        } else {
            self.clear_data_ready_stack();
            if self.file.bytes_remaining > 0 {
                ctx.consume(self.file.bytes_remaining)?;
                self.file.bytes_remaining = 0;
            }
            self.cstate.block_parsing_finished = true;
        }
        Ok(ArchiveStatus::Ok)
    }
}

impl ReadFormat for Rar5ReadFormat {
    fn name(&self) -> &str {
        "rar5"
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, best_bid: i32) -> ArchiveResult<i32> {
        if best_bid >= RAR5_SIGNATURE_BID {
            return Ok(-1);
        }

        let bid = Self::bid_standard(ctx)?;
        if bid > -1 {
            return Ok(bid);
        }

        let sfx_bid = Self::bid_sfx(ctx)?;
        if sfx_bid > -1 {
            return Ok(sfx_bid);
        }

        Ok(-1)
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        if self.has_encrypted_entries == EncryptionStatus::DontKnow {
            self.has_encrypted_entries = EncryptionStatus::Unencrypted;
        }

        if !self.header_initialized {
            ctx.set_format(FormatCode::RAR_V5, "RAR5");
            match self.try_skip_sfx(ctx)? {
                ArchiveStatus::Ok => {}
                other => return Ok(other),
            }
            self.header_initialized = true;
        }

        if !self.skipped_magic {
            let Some(_) = ctx.peek_exact(RAR5_SIGNATURE_LEN)? else {
                return Ok(ArchiveStatus::Eof);
            };
            ctx.consume(RAR5_SIGNATURE_LEN as u64)?;
            self.skipped_magic = true;
        }

        loop {
            let status = self.process_base_block(ctx, entry)?;
            if status == ArchiveStatus::Retry || (self.main.endarc && status == ArchiveStatus::Ok) {
                continue;
            }
            return Ok(status);
        }
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        self.read_data_internal(ctx, Some(buf))
    }

    fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.rar5_read_data_skip(ctx)
    }

    fn seek_data(
        &mut self,
        _ctx: &mut ReadContext<'_>,
        _offset: i64,
        _whence: libarchive_filters::traits::SeekWhence,
    ) -> ArchiveResult<i64> {
        Err(ArchiveError::failed(
            ARCHIVE_ERRNO_MISC,
            "Seeking of RAR5 files is unsupported",
        ))
    }

    fn capabilities(&self) -> ReadFormatCaps {
        ReadFormatCaps::ENCRYPT_DATA | ReadFormatCaps::ENCRYPT_METADATA
    }

    fn has_encrypted_entries(&self) -> EncryptionStatus {
        self.has_encrypted_entries
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.cstate.window_buf.clear();
        self.cstate.window_buf.shrink_to_fit();
        self.cstate.filtered_buf.clear();
        self.cstate.filtered_buf.shrink_to_fit();
        self.cstate.block_buf.clear();
        self.cstate.block_buf.shrink_to_fit();
        self.clear_data_ready_stack();
        self.free_filters();
        Ok(())
    }
}

/// Stateless factory for [`Rar5ReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct Rar5ReadFormatFactory;

impl ReadFormatFactory for Rar5ReadFormatFactory {
    fn name(&self) -> &'static str {
        "rar5"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::RAR_V5
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(Rar5ReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<Rar5ReadFormat>(), "rar5"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        if best_bid >= RAR5_SIGNATURE_BID {
            return Ok(Some(-1));
        }
        let bid = Rar5ReadFormat::bid_standard(ctx)?;
        if bid > -1 {
            return Ok(Some(bid));
        }
        let sfx_bid = Rar5ReadFormat::bid_sfx(ctx)?;
        if sfx_bid > -1 {
            return Ok(Some(sfx_bid));
        }
        Ok(Some(-1))
    }
}

/// Construct a boxed [`ReadFormatFactory`] for RAR5 archives.
pub fn rar5_read_factory() -> Box<dyn ReadFormatFactory> {
    Box::new(Rar5ReadFormatFactory)
}

// ---------------------------------------------------------------------------
// Comprehensive unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_core::endian::le64enc;
    use libarchive_core::time::unix_to_ntfs;
    use libarchive_crypto::blake2sp_256;
    use libarchive_engine::ArchiveReader;

    // -- Synthetic RAR5 archive & LZSS bitstream builders --

    fn push_var(out: &mut Vec<u8>, mut val: u64) {
        loop {
            let mut byte = (val & 0x7F) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    fn push_base_block(out: &mut Vec<u8>, header_id: u64, flags: u64, body: &[u8]) {
        let mut inner = Vec::new();
        push_var(&mut inner, header_id);
        push_var(&mut inner, flags);
        inner.extend_from_slice(body);

        let mut sized = Vec::new();
        push_var(&mut sized, inner.len() as u64);
        sized.extend_from_slice(&inner);

        let crc = crc32(&sized);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&sized);
    }

    fn push_main_header(out: &mut Vec<u8>, archive_flags: u64, vol_no: Option<u32>, extra: &[u8]) {
        let mut hflags = 0u64;
        let mut body = Vec::new();
        if !extra.is_empty() {
            hflags |= HFL_EXTRA_DATA;
            push_var(&mut body, extra.len() as u64);
        }
        push_var(&mut body, archive_flags);
        if let Some(vn) = vol_no {
            push_var(&mut body, u64::from(vn));
        }
        body.extend_from_slice(extra);
        push_base_block(out, HEAD_MAIN, hflags, &body);
    }

    fn push_endarc(out: &mut Vec<u8>, end_flags: u64) {
        let mut body = Vec::new();
        push_var(&mut body, end_flags);
        push_base_block(out, HEAD_ENDARC, 0, &body);
    }

    fn make_extra_record(id: u64, payload: &[u8]) -> Vec<u8> {
        let mut rec = Vec::new();
        let mut id_bytes = Vec::new();
        push_var(&mut id_bytes, id);
        push_var(&mut rec, (id_bytes.len() + payload.len()) as u64);
        rec.extend_from_slice(&id_bytes);
        rec.extend_from_slice(payload);
        rec
    }

    struct FileSpec<'a> {
        name: &'a [u8],
        header_id: u64,
        block_flags: u64,
        file_flags: u64,
        unpacked_size: u64,
        file_attr: u64,
        mtime: Option<u32>,
        crc32: Option<u32>,
        comp_info: u64,
        host_os: u64,
        extra: Vec<u8>,
        packed_data: Vec<u8>,
    }

    impl<'a> FileSpec<'a> {
        fn stored(name: &'a str, data: &[u8]) -> Self {
            Self {
                name: name.as_bytes(),
                header_id: HEAD_FILE,
                block_flags: HFL_DATA,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: data.len() as u64,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(data)),
                comp_info: 0, // method 0 (store), dict 128 KiB
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: data.to_vec(),
            }
        }
    }

    fn push_file_block(out: &mut Vec<u8>, spec: &FileSpec<'_>) {
        let mut hflags = spec.block_flags;
        if !spec.extra.is_empty() {
            hflags |= HFL_EXTRA_DATA;
        }
        let mut body = Vec::new();
        if !spec.extra.is_empty() {
            push_var(&mut body, spec.extra.len() as u64);
        }
        if (hflags & HFL_DATA) != 0 {
            push_var(&mut body, spec.packed_data.len() as u64);
        }
        push_var(&mut body, spec.file_flags);
        push_var(&mut body, spec.unpacked_size);
        push_var(&mut body, spec.file_attr);
        if (spec.file_flags & FILE_FLAG_UTIME) != 0 {
            body.extend_from_slice(&spec.mtime.unwrap_or(0).to_le_bytes());
        }
        if (spec.file_flags & FILE_FLAG_CRC32) != 0 {
            body.extend_from_slice(&spec.crc32.unwrap_or(0).to_le_bytes());
        }
        push_var(&mut body, spec.comp_info);
        push_var(&mut body, spec.host_os);
        push_var(&mut body, spec.name.len() as u64);
        body.extend_from_slice(spec.name);
        body.extend_from_slice(&spec.extra);

        push_base_block(out, spec.header_id, hflags, &body);
        if (hflags & HFL_DATA) != 0 {
            out.extend_from_slice(&spec.packed_data);
        }
    }

    // -- Bit writer & canonical Huffman encoder for constructing real RAR5 compressed streams --

    struct BitWriter {
        bytes: Vec<u8>,
        cur: u8,
        bits_used: u8, // 0..8
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                bits_used: 0,
            }
        }

        fn write_bits(&mut self, value: u32, count: u8) {
            for i in (0..count).rev() {
                let bit = ((value >> i) & 1) as u8;
                self.cur = (self.cur << 1) | bit;
                self.bits_used += 1;
                if self.bits_used == 8 {
                    self.bytes.push(self.cur);
                    self.cur = 0;
                    self.bits_used = 0;
                }
            }
        }

        /// Finish stream and return `(bytes, bit_size_field)` where
        /// `bit_size_field = valid_bits_in_last_byte - 1` (0..=7).
        fn finish(mut self) -> (Vec<u8>, u8) {
            if self.bits_used > 0 {
                let valid = self.bits_used;
                self.cur <<= 8 - valid;
                self.bytes.push(self.cur);
                (self.bytes, valid - 1)
            } else if self.bytes.is_empty() {
                (self.bytes, 0)
            } else {
                (self.bytes, 7)
            }
        }
    }

    /// Build canonical codes `(code, bit_len)` for a given array of symbol bit lengths.
    fn canonical_codes(lengths: &[u8]) -> Vec<(u32, u8)> {
        let mut bl_count = [0u32; 16];
        for &l in lengths {
            if l > 0 {
                bl_count[usize::from(l)] += 1;
            }
        }
        let mut next_code = [0u32; 16];
        let mut code = 0u32;
        for bits in 1..16 {
            code = (code + bl_count[bits - 1]) << 1;
            next_code[bits] = code;
        }
        let mut out = vec![(0u32, 0u8); lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let c = next_code[usize::from(l)];
                next_code[usize::from(l)] += 1;
                out[sym] = (c, l);
            }
        }
        out
    }

    /// Simple fixed-width Huffman table set usable for all RAR5 symbols:
    /// - `ld` (306 symbols): 9-bit code for symbols 0..306 (306 < 512, valid prefix-free!)
    /// - `dd` (64 symbols): 6-bit code for all 64 symbols
    /// - `ldd` (16 symbols): 4-bit code for all 16 symbols
    /// - `rd` (44 symbols): 6-bit code for all 44 symbols
    struct SimpleRar5Tables {
        ld: Vec<(u32, u8)>,
        dd: Vec<(u32, u8)>,
        ldd: Vec<(u32, u8)>,
        rd: Vec<(u32, u8)>,
    }

    impl SimpleRar5Tables {
        fn new() -> Self {
            let ld_len = [9u8; HUFF_NC];
            let dd_len = [6u8; HUFF_DC];
            let ldd_len = [4u8; HUFF_LDC];
            let rd_len = [6u8; HUFF_RC];
            Self {
                ld: canonical_codes(&ld_len),
                dd: canonical_codes(&dd_len),
                ldd: canonical_codes(&ldd_len),
                rd: canonical_codes(&rd_len),
            }
        }

        /// Emit the RAR5 Huffman table header into `bw`.
        fn write_table_header(&self, bw: &mut BitWriter) {
            // BD table (20 symbols): assign 5-bit lengths to all 20 symbols
            // (20 < 32, prefix-free, no escape codes needed).
            let bd_len = [5u8; HUFF_BC];
            for &l in &bd_len {
                bw.write_bits(u32::from(l), 4);
            }
            let bd_codes = canonical_codes(&bd_len);

            // Emit 430 symbol lengths directly (0..15) using BD codes:
            // 306 * (9), 64 * (6), 16 * (4), 44 * (6)
            for _ in 0..HUFF_NC {
                let (c, l) = bd_codes[9];
                bw.write_bits(c, l);
            }
            for _ in 0..HUFF_DC {
                let (c, l) = bd_codes[6];
                bw.write_bits(c, l);
            }
            for _ in 0..HUFF_LDC {
                let (c, l) = bd_codes[4];
                bw.write_bits(c, l);
            }
            for _ in 0..HUFF_RC {
                let (c, l) = bd_codes[6];
                bw.write_bits(c, l);
            }
        }

        fn emit_literal(&self, bw: &mut BitWriter, byte: u8) {
            let (c, l) = self.ld[usize::from(byte)];
            bw.write_bits(c, l);
        }

        fn emit_repeat_last(&self, bw: &mut BitWriter) {
            let (c, l) = self.ld[257];
            bw.write_bits(c, l);
        }

        fn emit_dist_cache_match(&self, bw: &mut BitWriter, cache_idx: usize, length: usize) {
            let (c, l) = self.ld[258 + cache_idx];
            bw.write_bits(c, l);
            let (len_code, extra_bits, extra_val) = encode_length(length);
            let (rc, rl) = self.rd[len_code];
            bw.write_bits(rc, rl);
            if extra_bits > 0 {
                bw.write_bits(extra_val, extra_bits);
            }
        }

        fn emit_match(&self, bw: &mut BitWriter, length: usize, dist: usize) {
            // Adjust base length before distance bonus
            let mut base_len = length;
            if dist > 0x100 {
                base_len -= 1;
                if dist > 0x2000 {
                    base_len -= 1;
                    if dist > 0x4_0000 {
                        base_len -= 1;
                    }
                }
            }
            let (len_code, len_ebits, len_eval) = encode_length(base_len);
            let (lc, ll) = self.ld[262 + len_code];
            bw.write_bits(lc, ll);
            if len_ebits > 0 {
                bw.write_bits(len_eval, len_ebits);
            }

            // Encode distance (dist >= 1)
            let d0 = dist - 1;
            if d0 < 4 {
                let (dc, dl) = self.dd[d0];
                bw.write_bits(dc, dl);
            } else {
                let mut dbits = 1u8;
                while (4usize << dbits) <= d0 {
                    dbits += 1;
                }
                let half_bit = (d0 >> dbits) & 1;
                let slot = ((usize::from(dbits) + 1) * 2) + half_bit;
                let base = (2usize | half_bit) << dbits;
                let rem = d0 - base;

                let (dc, dl) = self.dd[slot];
                bw.write_bits(dc, dl);

                if dbits >= 4 {
                    if dbits > 4 {
                        bw.write_bits((rem >> 4) as u32, dbits - 4);
                    }
                    let low = rem & 0xF;
                    let (ldc, ldl) = self.ldd[low];
                    bw.write_bits(ldc, ldl);
                } else {
                    bw.write_bits(rem as u32, dbits);
                }
            }
        }

        fn emit_filter(
            &self,
            bw: &mut BitWriter,
            start_rel: u32,
            length: u32,
            filter_type: u8,
            delta_channels: Option<u8>,
        ) {
            let (fc, fl) = self.ld[256];
            bw.write_bits(fc, fl);
            write_filter_data_bits(bw, start_rel);
            write_filter_data_bits(bw, length);
            bw.write_bits(u32::from(filter_type), 3);
            if filter_type == FILTER_DELTA {
                let ch = delta_channels.unwrap_or(1) - 1;
                bw.write_bits(u32::from(ch), 5);
            }
        }
    }

    fn write_filter_data_bits(bw: &mut BitWriter, value: u32) {
        let bytes: u8 = if value <= 0xFF {
            1
        } else if value <= 0xFFFF {
            2
        } else if value <= 0x00FF_FFFF {
            3
        } else {
            4
        };
        bw.write_bits(u32::from(bytes - 1), 2);
        for i in 0..bytes {
            bw.write_bits((value >> (i * 8)) & 0xFF, 8);
        }
    }

    fn encode_length(length: usize) -> (usize, u8, u32) {
        let v = length - 2;
        if v < 8 {
            return (v, 0, 0);
        }
        for code in 8..44usize {
            let lbits = (code / 4 - 1) as u8;
            let base = (4 | (code & 3)) << lbits;
            let max = base + (1usize << lbits) - 1;
            if v >= base && v <= max {
                return (code, lbits, (v - base) as u32);
            }
        }
        panic!("length {length} out of RAR5 range");
    }

    fn wrap_compressed_block(
        payload: &[u8],
        bit_size: u8,
        table_present: bool,
        last_block: bool,
    ) -> Vec<u8> {
        let block_size = payload.len();
        let byte_count: u8 = if block_size <= 0xFF {
            0
        } else if block_size <= 0xFFFF {
            1
        } else {
            2
        };
        let flags: u8 = (bit_size & 7)
            | ((byte_count & 7) << 3)
            | (if last_block { 1 << 6 } else { 0 })
            | (if table_present { 1 << 7 } else { 0 });
        let cksum = 0x5A
            ^ flags
            ^ (block_size as u8)
            ^ ((block_size >> 8) as u8)
            ^ ((block_size >> 16) as u8);

        let mut out = Vec::with_capacity(2 + usize::from(byte_count) + 1 + block_size);
        out.push(flags);
        out.push(cksum);
        match byte_count {
            0 => out.push(block_size as u8),
            1 => out.extend_from_slice(&(block_size as u16).to_le_bytes()),
            2 => {
                out.push(block_size as u8);
                out.push((block_size >> 8) as u8);
                out.push((block_size >> 16) as u8);
            }
            _ => unreachable!(),
        }
        out.extend_from_slice(payload);
        out
    }

    fn open_rar5(data: &[u8]) -> ArchiveReader<'_> {
        let mut reader = ArchiveReader::new();
        reader
            .register_format_factory(&Rar5ReadFormatFactory)
            .unwrap();
        reader.open_memory(data).unwrap();
        reader
    }

    fn read_all_entry_data(reader: &mut ArchiveReader<'_>) -> ArchiveResult<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = reader.read_data(&mut buf)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }

    // -- Tests --

    #[test]
    fn bid_standard_sfx_and_rejects_non_rar5() {
        // Standard RAR5 magic bids 64.
        let mut archive = rar5_signature().to_vec();
        push_main_header(&mut archive, 0, None, &[]);
        push_endarc(&mut archive, 0);

        let mut reader = open_rar5(&archive);
        assert!(reader.next_header().unwrap().is_none());
        assert_eq!(reader.format(), FormatCode::RAR_V5);
        assert_eq!(reader.format_name(), Some("RAR5"));

        // PE ("MZ") SFX with RAR5 archive at offset 0x10000 bids 30 and reads cleanly.
        let mut pe_sfx = vec![0u8; 0x1_0000];
        pe_sfx[0] = b'M';
        pe_sfx[1] = b'Z';
        pe_sfx.extend_from_slice(&rar5_signature());
        push_main_header(&mut pe_sfx, 0, None, &[]);
        push_file_block(&mut pe_sfx, &FileSpec::stored("sfx.txt", b"hello sfx"));
        push_endarc(&mut pe_sfx, 0);

        let mut reader = open_rar5(&pe_sfx);
        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("sfx.txt"));
        assert_eq!(read_all_entry_data(&mut reader).unwrap(), b"hello sfx");
        assert!(reader.next_header().unwrap().is_none());

        // ELF SFX with RAR5 archive at offset 0x10020 bids 30 and reads cleanly.
        let mut elf_sfx = vec![0u8; 0x1_0020];
        elf_sfx[..4].copy_from_slice(b"\x7FELF");
        elf_sfx.extend_from_slice(&rar5_signature());
        push_main_header(&mut elf_sfx, 0, None, &[]);
        push_file_block(&mut elf_sfx, &FileSpec::stored("elf.bin", b"elf payload"));
        push_endarc(&mut elf_sfx, 0);

        let mut reader = open_rar5(&elf_sfx);
        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("elf.bin"));
        assert_eq!(read_all_entry_data(&mut reader).unwrap(), b"elf payload");

        // Non-RAR5 input fails format bidding.
        let mut bad = ArchiveReader::new();
        bad.register_format_factory(&Rar5ReadFormatFactory).unwrap();
        assert!(bad.open_memory(b"NOT A RAR5 FILE").is_err());
    }

    #[test]
    fn sfx_bid_chunked_large_offsets_and_tail_window() {
        struct ChunkedReader<'a> {
            data: &'a [u8],
            pos: usize,
            max_chunk: usize,
        }

        impl std::io::Read for ChunkedReader<'_> {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let n = out
                    .len()
                    .min(self.max_chunk)
                    .min(self.data.len() - self.pos);
                out[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        let make_sfx = |magic: &[u8], offset: usize, name: &str, body: &[u8]| -> Vec<u8> {
            let mut sfx = vec![0u8; offset];
            sfx[..magic.len()].copy_from_slice(magic);
            sfx.extend_from_slice(&rar5_signature());
            push_main_header(&mut sfx, 0, None, &[]);
            push_file_block(&mut sfx, &FileSpec::stored(name, body));
            push_endarc(&mut sfx, 0);
            sfx
        };

        // 1. PE SFX with signature at 0x30000 (192 KiB > 128 KiB), both memory and chunked stream.
        let pe_far = make_sfx(b"MZ", 0x3_0000, "far.txt", b"far sfx payload");
        let mut r_mem = open_rar5(&pe_far);
        let (e, _) = r_mem.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("far.txt"));
        assert_eq!(read_all_entry_data(&mut r_mem).unwrap(), b"far sfx payload");

        let mut r_chunked = ArchiveReader::new();
        r_chunked
            .register_format_factory(&Rar5ReadFormatFactory)
            .unwrap();
        r_chunked
            .open_reader(ChunkedReader {
                data: &pe_far,
                pos: 0,
                max_chunk: 1024,
            })
            .unwrap();
        let (e, _) = r_chunked.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("far.txt"));
        assert_eq!(
            read_all_entry_data(&mut r_chunked).unwrap(),
            b"far sfx payload"
        );

        // 2. ELF SFX with signature at 0x7FFF0 (last aligned slot inside 512 KiB window) via
        //    non-power-of-two chunked stream.
        let elf_tail = make_sfx(b"\x7FELF", 0x7_FFF0, "edge.txt", b"edge sfx");
        let mut r_edge = ArchiveReader::new();
        r_edge
            .register_format_factory(&Rar5ReadFormatFactory)
            .unwrap();
        r_edge
            .open_reader(ChunkedReader {
                data: &elf_tail,
                pos: 0,
                max_chunk: 1500,
            })
            .unwrap();
        let (e, _) = r_edge.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("edge.txt"));
        assert_eq!(read_all_entry_data(&mut r_edge).unwrap(), b"edge sfx");

        // 3. PE SFX shorter than 0x11000 bytes (tail window where avail < offset + window).
        let pe_short = make_sfx(b"MZ", 0x1_0010, "short.txt", b"hi");
        assert!(pe_short.len() < 0x1_1000);
        let mut r_short = ArchiveReader::new();
        r_short
            .register_format_factory(&Rar5ReadFormatFactory)
            .unwrap();
        r_short
            .open_reader(ChunkedReader {
                data: &pe_short,
                pos: 0,
                max_chunk: 512,
            })
            .unwrap();
        let (e, _) = r_short.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("short.txt"));
        assert_eq!(read_all_entry_data(&mut r_short).unwrap(), b"hi");
    }

    #[test]
    fn stored_metadata_extras_symlinks_hardlinks_service_and_unknown_blocks() {
        let mut archive = rar5_signature().to_vec();

        // MAIN header with LOCATOR extra block (QLIST + RECOVERY)
        let mut loc_payload = Vec::new();
        push_var(&mut loc_payload, LOCATOR_FLAG_QLIST | LOCATOR_FLAG_RECOVERY);
        push_var(&mut loc_payload, 0x1234);
        push_var(&mut loc_payload, 0x5678);
        let main_extra = make_extra_record(MAIN_EXTRA_LOCATOR, &loc_payload);
        push_main_header(&mut archive, 0, None, &main_extra);

        // Unknown skippable header block with trailing unconsumed bytes (GHSA-9h2c-464f-j3hj)
        push_base_block(
            &mut archive,
            0x2A,
            HFL_SKIP_IF_UNKNOWN,
            &[0xDE, 0xAD, 0xBE, 0xEF],
        );

        // Directory entry (Windows host OS with rdonly + hidden + system)
        let dir_spec = FileSpec {
            name: b"win_dir",
            header_id: HEAD_FILE,
            block_flags: HFL_DATA,
            file_flags: FILE_FLAG_DIRECTORY | FILE_FLAG_UTIME,
            unpacked_size: 0,
            file_attr: FILE_ATTR_DIRECTORY
                | FILE_ATTR_READONLY
                | FILE_ATTR_HIDDEN
                | FILE_ATTR_SYSTEM,
            mtime: Some(1_700_000_000),
            crc32: None,
            comp_info: 0,
            host_os: HOST_WINDOWS,
            extra: Vec::new(),
            packed_data: Vec::new(),
        };
        push_file_block(&mut archive, &dir_spec);

        // Regular file with BLAKE2sp, Unix HTIME+ns, UOWNER, VERSION
        let payload = b"RAR5 stored file verified with BLAKE2sp and CRC32!";
        let mut extras = Vec::new();
        // EX_HASH (BLAKE2sp)
        let mut hash_payload = Vec::new();
        push_var(&mut hash_payload, HASH_TYPE_BLAKE2SP);
        hash_payload.extend_from_slice(&blake2sp_256(payload));
        extras.extend_from_slice(&make_extra_record(EX_HASH, &hash_payload));

        // EX_HTIME (Unix sec + nsec for mtime/ctime/atime)
        let mut htime_payload = Vec::new();
        push_var(
            &mut htime_payload,
            HTIME_IS_UNIX | HTIME_HAS_MTIME | HTIME_HAS_CTIME | HTIME_HAS_ATIME | HTIME_HAS_UNIX_NS,
        );
        htime_payload.extend_from_slice(&1_700_000_100u32.to_le_bytes()); // mtime
        htime_payload.extend_from_slice(&1_700_000_200u32.to_le_bytes()); // ctime
        htime_payload.extend_from_slice(&1_700_000_300u32.to_le_bytes()); // atime
        htime_payload.extend_from_slice(&123_456_789u32.to_le_bytes()); // mtime_ns
        htime_payload.extend_from_slice(&234_567_890u32.to_le_bytes()); // ctime_ns
        htime_payload.extend_from_slice(&345_678_901u32.to_le_bytes()); // atime_ns
        extras.extend_from_slice(&make_extra_record(EX_HTIME, &htime_payload));

        // EX_UOWNER
        let mut owner_payload = Vec::new();
        push_var(
            &mut owner_payload,
            OWNER_USER_NAME | OWNER_GROUP_NAME | OWNER_USER_UID | OWNER_GROUP_GID,
        );
        push_var(&mut owner_payload, 5);
        owner_payload.extend_from_slice(b"alice");
        push_var(&mut owner_payload, 5);
        owner_payload.extend_from_slice(b"staff");
        push_var(&mut owner_payload, 1001);
        push_var(&mut owner_payload, 2002);
        extras.extend_from_slice(&make_extra_record(EX_UOWNER, &owner_payload));

        // EX_VERSION (appends ";7")
        let mut ver_payload = Vec::new();
        push_var(&mut ver_payload, 0);
        push_var(&mut ver_payload, 7);
        extras.extend_from_slice(&make_extra_record(EX_VERSION, &ver_payload));

        let mut file_spec = FileSpec::stored("report.txt", payload);
        file_spec.extra = extras;
        push_file_block(&mut archive, &file_spec);

        // Windows NTFS HTIME file
        let mut ntfs_extra = Vec::new();
        let mut ntfs_payload = Vec::new();
        push_var(&mut ntfs_payload, HTIME_HAS_MTIME);
        let mut ntfs_buf = [0u8; 8];
        le64enc(&mut ntfs_buf, unix_to_ntfs(1_650_000_000, 500_000_000));
        ntfs_payload.extend_from_slice(&ntfs_buf);
        ntfs_extra.extend_from_slice(&make_extra_record(EX_HTIME, &ntfs_payload));
        let mut win_file = FileSpec::stored("ntfs.txt", b"win");
        win_file.host_os = HOST_WINDOWS;
        win_file.file_attr = FILE_ATTR_READONLY;
        win_file.extra = ntfs_extra;
        push_file_block(&mut archive, &win_file);

        // Unix symlink (directory target)
        let mut sym_payload = Vec::new();
        push_var(&mut sym_payload, REDIR_TYPE_UNIXSYMLINK);
        push_var(&mut sym_payload, REDIR_SYMLINK_IS_DIR);
        push_var(&mut sym_payload, 7);
        sym_payload.extend_from_slice(b"win_dir");
        let sym_spec = FileSpec {
            name: b"dir_link",
            header_id: HEAD_FILE,
            block_flags: HFL_DATA,
            file_flags: 0,
            unpacked_size: 0,
            file_attr: 0o120777,
            mtime: None,
            crc32: None,
            comp_info: 0,
            host_os: HOST_UNIX,
            extra: make_extra_record(EX_REDIR, &sym_payload),
            packed_data: Vec::new(),
        };
        push_file_block(&mut archive, &sym_spec);

        // Hardlink entry
        let mut hl_payload = Vec::new();
        push_var(&mut hl_payload, REDIR_TYPE_HARDLINK);
        push_var(&mut hl_payload, 0);
        push_var(&mut hl_payload, 12);
        hl_payload.extend_from_slice(b"report.txt;7");
        let hl_spec = FileSpec {
            name: b"report_hardlink",
            header_id: HEAD_FILE,
            block_flags: HFL_DATA,
            file_flags: 0,
            unpacked_size: 0,
            file_attr: 0o100644,
            mtime: None,
            crc32: None,
            comp_info: 0,
            host_os: HOST_UNIX,
            extra: make_extra_record(EX_REDIR, &hl_payload),
            packed_data: Vec::new(),
        };
        push_file_block(&mut archive, &hl_spec);

        // SERVICE block (should be skipped transparently)
        let mut svc_spec = FileSpec::stored("CMT", b"archive comment");
        svc_spec.header_id = HEAD_SERVICE;
        push_file_block(&mut archive, &svc_spec);

        push_endarc(&mut archive, 0);

        let mut reader = open_rar5(&archive);

        // 1. Directory
        let (mut e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("win_dir"));
        assert_eq!(e1.mode(), 0o555 | AE_IFDIR);
        assert_eq!(e1.fflags_text(), Some("rdonly,hidden,system"));
        assert_eq!(e1.mtime(), 1_700_000_000);
        // Reading data from a directory fails with fatal error (matching C).
        assert!(read_all_entry_data(&mut reader).is_err());

        // Re-open to traverse all entries without fatal dir-read error.
        let mut reader = open_rar5(&archive);
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("win_dir"));

        // 2. Regular file with all extras
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("report.txt;7"));
        assert_eq!(e2.size(), payload.len() as i64);
        assert_eq!(e2.mtime(), 1_700_000_100);
        assert_eq!(e2.mtime_nsec(), 123_456_789);
        assert_eq!(e2.ctime(), 1_700_000_200);
        assert_eq!(e2.ctime_nsec(), 234_567_890);
        assert_eq!(e2.atime(), 1_700_000_300);
        assert_eq!(e2.atime_nsec(), 345_678_901);
        assert_eq!(e2.uname(), Some("alice"));
        assert_eq!(e2.gname(), Some("staff"));
        assert_eq!(e2.uid(), 1001);
        assert_eq!(e2.gid(), 2002);
        assert_eq!(read_all_entry_data(&mut reader).unwrap(), payload);

        // 3. Windows NTFS time file
        let (mut e3, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e3.pathname(), Some("ntfs.txt"));
        assert_eq!(e3.mode(), 0o444 | AE_IFREG);
        assert_eq!(e3.fflags_text(), Some("rdonly"));
        assert_eq!(e3.mtime(), 1_650_000_000);
        assert_eq!(e3.mtime_nsec(), 500_000_000);
        assert_eq!(read_all_entry_data(&mut reader).unwrap(), b"win");

        // 4. Symlink
        let (e4, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e4.pathname(), Some("dir_link"));
        assert_eq!(e4.filetype(), AE_IFLNK);
        assert_eq!(e4.symlink(), Some("win_dir"));
        assert_eq!(e4.symlink_type(), SymlinkType::Directory);

        // 5. Hardlink
        let (e5, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e5.pathname(), Some("report_hardlink"));
        assert_eq!(e5.filetype(), AE_IFREG);
        assert_eq!(e5.hardlink(), Some("report.txt;7"));

        // SERVICE skipped, then EOF
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn compressed_lzss_matches_cache_rle_multi_block_and_blake2sp() {
        let tables = SimpleRar5Tables::new();

        // Expected output:
        // Block 1 (with tables):
        //   "ABCD" (literals)                        -> [0..4]   "ABCD"
        //   match(len=4, dist=4)                     -> [4..8]   "ABCD" (dist_cache=[4,0,0,0], last_len=4)
        //   repeat_last (num=257)                    -> [8..12]  "ABCD"
        //   "XYZ" (literals)                         -> [12..15] "XYZ"
        //   match(len=9, dist=3)                     -> [15..24] "XYZXYZXYZ" (overlapping RLE; dist_cache=[3,4,0,0])
        //   dist_cache[1] (dist=4), len=4            -> [24..28] "ZXYZ" (copies [20..24]; dist_cache=[4,3,0,0])
        // Block 2 (reuses tables, table_present=false, last_block=true):
        //   dist_cache[1] (dist=3), len=6            -> [28..34] "XYZXYZ" (copies [25..28] twice)
        //   "!" (literal)                            -> [34..35] "!"
        let expected = b"ABCDABCDABCDXYZXYZXYZXYZZXYZXYZXYZ!";

        let mut bw1 = BitWriter::new();
        tables.write_table_header(&mut bw1);
        for &b in b"ABCD" {
            tables.emit_literal(&mut bw1, b);
        }
        tables.emit_match(&mut bw1, 4, 4);
        tables.emit_repeat_last(&mut bw1);
        for &b in b"XYZ" {
            tables.emit_literal(&mut bw1, b);
        }
        tables.emit_match(&mut bw1, 9, 3);
        tables.emit_dist_cache_match(&mut bw1, 1, 4);
        let (blk1_bytes, blk1_bits) = bw1.finish();
        let blk1 = wrap_compressed_block(&blk1_bytes, blk1_bits, true, false);

        let mut bw2 = BitWriter::new();
        tables.emit_dist_cache_match(&mut bw2, 1, 6);
        tables.emit_literal(&mut bw2, b'!');
        let (blk2_bytes, blk2_bits) = bw2.finish();
        let blk2 = wrap_compressed_block(&blk2_bytes, blk2_bits, false, true);

        let mut packed = Vec::new();
        packed.extend_from_slice(&blk1);
        packed.extend_from_slice(&blk2);

        let mut hash_payload = Vec::new();
        push_var(&mut hash_payload, HASH_TYPE_BLAKE2SP);
        hash_payload.extend_from_slice(&blake2sp_256(expected));

        let mut archive = rar5_signature().to_vec();
        push_main_header(&mut archive, 0, None, &[]);
        let spec = FileSpec {
            name: b"compressed.txt",
            header_id: HEAD_FILE,
            block_flags: HFL_DATA,
            file_flags: FILE_FLAG_CRC32,
            unpacked_size: expected.len() as u64,
            file_attr: 0o100644,
            mtime: None,
            crc32: Some(crc32(expected)),
            comp_info: 3 << 7, // method 3 (NORMAL), 128 KiB window
            host_os: HOST_UNIX,
            extra: make_extra_record(EX_HASH, &hash_payload),
            packed_data: packed,
        };
        push_file_block(&mut archive, &spec);
        push_endarc(&mut archive, 0);

        let mut reader = open_rar5(&archive);
        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.pathname(), Some("compressed.txt"));
        assert_eq!(entry.size(), expected.len() as i64);
        let data = read_all_entry_data(&mut reader).unwrap();
        assert_eq!(data, expected);
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn compressed_long_distance_and_circular_window_wraparound() {
        let tables = SimpleRar5Tables::new();
        // Produce > 128 KiB (window size = 131072) so the circular window wraps
        // and exercises 2-segment `dready` output + long-distance (> 0x2000) matches.
        let mut expected = Vec::new();
        // 16 KiB unique pattern seed
        let mut seed = Vec::with_capacity(16384);
        for i in 0..16384u32 {
            seed.push(((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8);
        }
        expected.extend_from_slice(&seed);
        // Repeat via 16 matches of length 1024 at distance 16384 (total 16384*10 = 163840 > 131072)
        for _ in 0..9 {
            expected.extend_from_slice(&seed);
        }

        let mut bw = BitWriter::new();
        tables.write_table_header(&mut bw);
        for &b in &seed {
            tables.emit_literal(&mut bw, b);
        }
        // 9 * 16 = 144 matches of len=1024, dist=16384 (> 0x2000 -> +2 dist bonus)
        for _ in 0..144 {
            tables.emit_match(&mut bw, 1024, 16384);
        }
        let (blk_bytes, blk_bits) = bw.finish();
        let packed = wrap_compressed_block(&blk_bytes, blk_bits, true, true);

        let mut archive = rar5_signature().to_vec();
        push_main_header(&mut archive, 0, None, &[]);
        let spec = FileSpec {
            name: b"wrap.bin",
            header_id: HEAD_FILE,
            block_flags: HFL_DATA,
            file_flags: FILE_FLAG_CRC32,
            unpacked_size: expected.len() as u64,
            file_attr: 0o100644,
            mtime: None,
            crc32: Some(crc32(&expected)),
            comp_info: 3 << 7, // method 3, 128 KiB window
            host_os: HOST_UNIX,
            extra: Vec::new(),
            packed_data: packed,
        };
        push_file_block(&mut archive, &spec);
        push_endarc(&mut archive, 0);

        let mut reader = open_rar5(&archive);
        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(entry.size(), expected.len() as i64);
        let decoded = read_all_entry_data(&mut reader).unwrap();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn solid_archive_cross_file_backref_skip_and_window_growth() {
        let tables = SimpleRar5Tables::new();

        // File 1: "HelloSolidWorld!" (16 bytes, dict = 128 KiB)
        let f1_data = b"HelloSolidWorld!";
        let mut bw1 = BitWriter::new();
        tables.write_table_header(&mut bw1);
        for &b in f1_data {
            tables.emit_literal(&mut bw1, b);
        }
        let (b1, bits1) = bw1.finish();
        let packed1 = wrap_compressed_block(&b1, bits1, true, true);

        // File 2 (solid=true, dict = 256 KiB -> tests window growth preserving history!):
        // Copies "HelloSolidWorld!" directly from File 1 at dist=16, plus " #2"
        let f2_data = b"HelloSolidWorld! #2";
        let mut bw2 = BitWriter::new();
        tables.emit_match(&mut bw2, 16, 16);
        for &b in b" #2" {
            tables.emit_literal(&mut bw2, b);
        }
        let (b2, bits2) = bw2.finish();
        let packed2 = wrap_compressed_block(&b2, bits2, false, true);

        let mut archive = rar5_signature().to_vec();
        push_main_header(&mut archive, MAIN_FLAG_SOLID, None, &[]);
        push_file_block(
            &mut archive,
            &FileSpec {
                name: b"part1.txt",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: f1_data.len() as u64,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(f1_data)),
                comp_info: 3 << 7, // method 3, dict shift 0 (128 KiB), solid=0 (first file)
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: packed1,
            },
        );
        push_file_block(
            &mut archive,
            &FileSpec {
                name: b"part2.txt",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: f2_data.len() as u64,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(f2_data)),
                comp_info: (3 << 7) | COMP_INFO_SOLID | (1 << 10), // method 3, solid, 256 KiB
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: packed2,
            },
        );
        push_endarc(&mut archive, 0);

        // Pass 1: Read both files sequentially.
        let mut reader = open_rar5(&archive);
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("part1.txt"));
        assert_eq!(read_all_entry_data(&mut reader).unwrap(), f1_data);
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("part2.txt"));
        assert_eq!(read_all_entry_data(&mut reader).unwrap(), f2_data);

        // Pass 2: Skip File 1 completely, verify File 2 still unpacks identically!
        let mut reader = open_rar5(&archive);
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("part1.txt"));
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("part2.txt"));
        assert_eq!(read_all_entry_data(&mut reader).unwrap(), f2_data);
    }

    #[test]
    fn filters_delta_e8_e8e9_and_arm() {
        let tables = SimpleRar5Tables::new();

        // --- 1. DELTA filter (3 channels, interleaved RGB) ---
        // Original 9 bytes: [10, 20, 30,  15, 25, 35,  12, 22, 32]
        // RAR5 delta filter decodes: prev_byte = prev_byte.wrapping_sub(encoded_byte).
        // So encoder writes: encoded = prev.wrapping_sub(orig).
        let orig_delta: [u8; 9] = [10, 20, 30, 15, 25, 35, 12, 22, 32];
        let mut encoded_delta = Vec::new();
        for ch in 0..3 {
            let mut prev = 0u8;
            let mut pos = ch;
            while pos < orig_delta.len() {
                let d = prev.wrapping_sub(orig_delta[pos]);
                encoded_delta.push(d);
                prev = orig_delta[pos];
                pos += 3;
            }
        }
        // Prefix 2 unfiltered bytes ("HI"), 9 delta-filtered bytes, 2 trailing unfiltered ("!!")
        let mut expected_delta_file = Vec::new();
        expected_delta_file.extend_from_slice(b"HI");
        expected_delta_file.extend_from_slice(&orig_delta);
        expected_delta_file.extend_from_slice(b"!!");

        let mut bw = BitWriter::new();
        tables.write_table_header(&mut bw);
        for &b in b"HI" {
            tables.emit_literal(&mut bw, b);
        }
        tables.emit_filter(&mut bw, 0, orig_delta.len() as u32, FILTER_DELTA, Some(3));
        for &b in &encoded_delta {
            tables.emit_literal(&mut bw, b);
        }
        for &b in b"!!" {
            tables.emit_literal(&mut bw, b);
        }
        let (blk, bits) = bw.finish();
        let packed_delta = wrap_compressed_block(&blk, bits, true, true);

        // --- 2. E8E9 filter ---
        // Block of 16 bytes at block_start=0:
        //   offset 0: 0xE8 <rel32 = 0x0000_0100>  -> at i=1, addr = rel + offset = 0x101
        //   offset 5: 0xE9 <rel32 = 0xFFFF_FFFC>  -> at i=6, addr = rel + offset = 0x0000_0002? Wait:
        //     Let's forward-encode cleanly:
        //     For E8 at byte 0 (i=1, offset=1): orig rel = 0x0000_0100 -> encoded addr = 0x0000_0101
        //       decoder: (addr & 0x80000000)==0 and (addr - 0x1000000) has sign bit set -> naddr = addr - offset = 0x100!
        //     For E9 at byte 5 (i=6, offset=6): orig rel = 0xFFFF_FFE0 (-32, negative):
        //       encoded addr = orig - 0x0100_0000? Wait:
        //       decoder: if (addr & 0x80000000)!=0 && ((addr + offset) & 0x80000000)==0 -> writes addr + 0x0100_0000.
        //       Wait: if orig rel = -4 (0xFFFF_FFFC), orig + offset = 0x0000_0002 (sign bit 0), so
        //       encoder wrote addr = orig - 0x0100_0000 = 0xFEFF_FFFC? Wait:
        //       Check decoder: addr = 0xFFFF_FFFC - 6 = 0xFFFF_FFF6? No:
        //       In RAR5 E8/E9 encoder:
        //         addr = rel32;
        //         if (addr < 0): if (addr + cur_pos >= 0) write(addr + file_size) [Wait: that's decoder!]
        //         Let's test BOTH branches directly with exact values:
        //         Branch 1 (positive addr < file_size): encoded=0x0000_0101 at i=1 -> decoded = 0x0000_0101 - 1 = 0x0000_0100.
        //         Branch 2 (negative addr where addr + offset >= 0):
        //           encoded=0xFFFF_FFFE (-2) at i=6 (offset=6):
        //           addr & 0x80000000 != 0, (addr + 6) = 4 (sign bit 0) -> decoded = addr + 0x0100_0000 = 0x00FF_FFFE!
        let mut raw_e8e9 = [0u8; 16];
        raw_e8e9[0] = 0xE8;
        le32enc(&mut raw_e8e9[1..5], 0x0000_0101);
        raw_e8e9[5] = 0xE9;
        le32enc(&mut raw_e8e9[6..10], 0xFFFF_FFFE);
        raw_e8e9[10..16].copy_from_slice(b"ABCDEF");

        let mut expected_e8e9 = raw_e8e9;
        le32enc(&mut expected_e8e9[1..5], 0x0000_0100);
        le32enc(&mut expected_e8e9[6..10], 0x00FF_FFFE);

        // Also test E8-only (leaves 0xE9 untouched):
        let mut expected_e8_only = raw_e8e9;
        le32enc(&mut expected_e8_only[1..5], 0x0000_0100);

        let build_filtered_packed = |raw: &[u8], ftype: u8| -> Vec<u8> {
            let mut bw = BitWriter::new();
            tables.write_table_header(&mut bw);
            tables.emit_filter(&mut bw, 0, raw.len() as u32, ftype, None);
            for &b in raw {
                tables.emit_literal(&mut bw, b);
            }
            let (blk, bits) = bw.finish();
            wrap_compressed_block(&blk, bits, true, true)
        };

        // --- 3. ARM filter ---
        // 8 bytes (2 ARM instructions):
        //   instr 0 (i=0): 0xEB_00_00_10 -> offset = 0x10 - (0/4) = 0x10 -> 0xEB00_0010
        //   instr 1 (i=4): 0xEB_00_00_20 -> offset = 0x20 - (4/4) = 0x1F -> 0xEB00_001F
        let mut raw_arm = [0u8; 8];
        le32enc(&mut raw_arm[0..4], 0xEB00_0010);
        le32enc(&mut raw_arm[4..8], 0xEB00_0020);
        let mut expected_arm = [0u8; 8];
        le32enc(&mut expected_arm[0..4], 0xEB00_0010);
        le32enc(&mut expected_arm[4..8], 0xEB00_001F);

        let mut archive = rar5_signature().to_vec();
        push_main_header(&mut archive, 0, None, &[]);

        for (name, expected, packed) in [
            ("delta.bin", expected_delta_file.as_slice(), packed_delta),
            (
                "e8.bin",
                expected_e8_only.as_slice(),
                build_filtered_packed(&raw_e8e9, FILTER_E8),
            ),
            (
                "e8e9.bin",
                expected_e8e9.as_slice(),
                build_filtered_packed(&raw_e8e9, FILTER_E8E9),
            ),
            (
                "arm.bin",
                expected_arm.as_slice(),
                build_filtered_packed(&raw_arm, FILTER_ARM),
            ),
        ] {
            push_file_block(
                &mut archive,
                &FileSpec {
                    name: name.as_bytes(),
                    header_id: HEAD_FILE,
                    block_flags: HFL_DATA,
                    file_flags: FILE_FLAG_CRC32,
                    unpacked_size: expected.len() as u64,
                    file_attr: 0o100644,
                    mtime: None,
                    crc32: Some(crc32(expected)),
                    comp_info: 3 << 7,
                    host_os: HOST_UNIX,
                    extra: Vec::new(),
                    packed_data: packed,
                },
            );
        }
        push_endarc(&mut archive, 0);

        let mut reader = open_rar5(&archive);
        let cases: [(&str, &[u8]); 4] = [
            ("delta.bin", &expected_delta_file),
            ("e8.bin", &expected_e8_only),
            ("e8e9.bin", &expected_e8e9),
            ("arm.bin", &expected_arm),
        ];
        for (name, expected) in cases {
            let (entry, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(entry.pathname(), Some(name));
            let decoded = read_all_entry_data(&mut reader).unwrap();
            assert_eq!(decoded, expected, "filter output mismatch for {name}");
        }
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn multivolume_stored_and_merged_compressed_block_and_truncation() {
        let tables = SimpleRar5Tables::new();
        let stored_full = b"StoredPayloadSplitAcrossTwoVolumes!";
        let comp_full = b"CompressedPayloadMergedAcrossVolumes!";

        let mut bw = BitWriter::new();
        tables.write_table_header(&mut bw);
        for &b in comp_full {
            tables.emit_literal(&mut bw, b);
        }
        let (blk_bytes, blk_bits) = bw.finish();
        let comp_packed = wrap_compressed_block(&blk_bytes, blk_bits, true, true);

        let split_s = 15;
        let split_c = comp_packed.len() / 2;

        // Build Volume 0 + Volume 1 concatenated (how ArchiveReader reads multivolume streams)
        let mut vol0 = rar5_signature().to_vec();
        push_main_header(&mut vol0, MAIN_FLAG_VOLUME, None, &[]);
        // Stored entry part 1
        push_file_block(
            &mut vol0,
            &FileSpec {
                name: b"split_store.txt",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA | HFL_SPLIT_AFTER,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: stored_full.len() as u64,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(stored_full)),
                comp_info: 0,
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: stored_full[..split_s].to_vec(),
            },
        );
        push_endarc(&mut vol0, 1);

        let mut vol1 = rar5_signature().to_vec();
        push_main_header(
            &mut vol1,
            MAIN_FLAG_VOLUME | MAIN_FLAG_VOLUME_NUMBER,
            Some(1),
            &[],
        );
        // Stored entry part 2
        push_file_block(
            &mut vol1,
            &FileSpec {
                name: b"split_store.txt",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA | HFL_SPLIT_BEFORE,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: stored_full.len() as u64,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(stored_full)),
                comp_info: 0,
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: stored_full[split_s..].to_vec(),
            },
        );
        // Compressed entry part 1 (splits mid-block into volume 2)
        push_file_block(
            &mut vol1,
            &FileSpec {
                name: b"split_comp.txt",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA | HFL_SPLIT_AFTER,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: comp_full.len() as u64,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(comp_full)),
                comp_info: 3 << 7,
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: comp_packed[..split_c].to_vec(),
            },
        );
        push_endarc(&mut vol1, 1);

        let mut vol2 = rar5_signature().to_vec();
        push_main_header(
            &mut vol2,
            MAIN_FLAG_VOLUME | MAIN_FLAG_VOLUME_NUMBER,
            Some(2),
            &[],
        );
        // Compressed entry part 2
        push_file_block(
            &mut vol2,
            &FileSpec {
                name: b"split_comp.txt",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA | HFL_SPLIT_BEFORE,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: comp_full.len() as u64,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(comp_full)),
                comp_info: 3 << 7,
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: comp_packed[split_c..].to_vec(),
            },
        );
        push_endarc(&mut vol2, 0);

        let mut combined = Vec::new();
        combined.extend_from_slice(&vol0);
        combined.extend_from_slice(&vol1);
        combined.extend_from_slice(&vol2);

        let mut reader = open_rar5(&combined);
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("split_store.txt"));
        assert_eq!(read_all_entry_data(&mut reader).unwrap(), stored_full);

        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("split_comp.txt"));
        assert_eq!(read_all_entry_data(&mut reader).unwrap(), comp_full);

        assert!(reader.next_header().unwrap().is_none());

        // Truncated multivolume (only vol0 supplied): must return Fatal error!
        let mut trunc_reader = open_rar5(&vol0);
        let (e1, _) = trunc_reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("split_store.txt"));
        let err = read_all_entry_data(&mut trunc_reader).unwrap_err();
        assert!(err.is_fatal());
    }

    #[test]
    fn checksum_errors_encryption_and_security_bounds() {
        // 1. Corrupted CRC32 fails on stored file.
        let mut bad_crc = rar5_signature().to_vec();
        push_main_header(&mut bad_crc, 0, None, &[]);
        let mut spec = FileSpec::stored("bad_crc.txt", b"hello");
        spec.crc32 = Some(spec.crc32.unwrap() ^ 0xFFFF_FFFF);
        push_file_block(&mut bad_crc, &spec);
        push_endarc(&mut bad_crc, 0);

        let mut reader = open_rar5(&bad_crc);
        let _ = reader.next_header().unwrap().unwrap();
        let err = read_all_entry_data(&mut reader).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);

        // 2. Corrupted BLAKE2sp fails.
        let mut bad_b2 = rar5_signature().to_vec();
        push_main_header(&mut bad_b2, 0, None, &[]);
        let mut hash_payload = Vec::new();
        push_var(&mut hash_payload, HASH_TYPE_BLAKE2SP);
        let mut digest = blake2sp_256(b"hello");
        digest[0] ^= 0xFF;
        hash_payload.extend_from_slice(&digest);
        let mut spec = FileSpec::stored("bad_b2.txt", b"hello");
        spec.extra = make_extra_record(EX_HASH, &hash_payload);
        push_file_block(&mut bad_b2, &spec);
        push_endarc(&mut bad_b2, 0);

        let mut reader = open_rar5(&bad_b2);
        let _ = reader.next_header().unwrap().unwrap();
        let err = read_all_entry_data(&mut reader).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);

        // 3. Encrypted data entry (EX_CRYPT): header succeeds, entry marked encrypted, data fails.
        let mut enc_data = rar5_signature().to_vec();
        push_main_header(&mut enc_data, 0, None, &[]);
        let mut spec = FileSpec::stored("secret.bin", b"ciphertext");
        spec.extra = make_extra_record(EX_CRYPT, &[0, 0, 15, 0]);
        push_file_block(&mut enc_data, &spec);
        push_endarc(&mut enc_data, 0);

        let mut reader = open_rar5(&enc_data);
        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert!(entry.is_data_encrypted());
        assert_eq!(reader.has_encrypted_entries(), EncryptionStatus::Encrypted);
        assert_eq!(
            reader.format_capabilities(),
            ReadFormatCaps::ENCRYPT_DATA | ReadFormatCaps::ENCRYPT_METADATA
        );
        let err = read_all_entry_data(&mut reader).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);

        // 4. Encrypted headers (HEAD_CRYPT): returns Fatal and reports encrypted.
        let mut enc_hdr = rar5_signature().to_vec();
        push_base_block(&mut enc_hdr, HEAD_CRYPT, 0, &[0, 0, 15]);
        let mut reader = open_rar5(&enc_hdr);
        let err = reader.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert_eq!(reader.has_encrypted_entries(), EncryptionStatus::Encrypted);

        // 5. Oversized dictionary (> 64 MiB: dict_shift = 10 -> 128 KiB << 10 = 128 MiB) rejected.
        let mut huge_dict = rar5_signature().to_vec();
        push_main_header(&mut huge_dict, 0, None, &[]);
        let mut spec = FileSpec::stored("huge_dict.bin", b"x");
        spec.comp_info = (3 << 7) | (10 << 10); // 128 MiB > 64 MiB cap
        push_file_block(&mut huge_dict, &spec);
        push_endarc(&mut huge_dict, 0);

        let mut reader = open_rar5(&huge_dict);
        let err = reader.next_header().unwrap_err();
        assert!(err.is_fatal());

        // 6. Solid file without initialized window rejected.
        let mut bad_solid = rar5_signature().to_vec();
        push_main_header(&mut bad_solid, MAIN_FLAG_SOLID, None, &[]);
        let mut spec = FileSpec::stored("bad_solid.bin", b"x");
        spec.comp_info = (3 << 7) | COMP_INFO_SOLID;
        push_file_block(&mut bad_solid, &spec);
        push_endarc(&mut bad_solid, 0);

        let mut reader = open_rar5(&bad_solid);
        let err = reader.next_header().unwrap_err();
        assert!(err.is_fatal());

        // 7. Corrupted header CRC rejected.
        let mut bad_hdr_crc = rar5_signature().to_vec();
        push_main_header(&mut bad_hdr_crc, 0, None, &[]);
        bad_hdr_crc[8] ^= 0x01; // flip bit in MAIN header CRC
        let mut reader = open_rar5(&bad_hdr_crc);
        let err = reader.next_header().unwrap_err();
        assert!(err.is_fatal());

        // 8. Over-subscribed Huffman table rejected without panic.
        let mut bad_table = [1u8; HUFF_NC];
        bad_table[0] = 1;
        bad_table[1] = 1;
        bad_table[2] = 1;
        let mut dt = DecodeTable::default();
        assert!(!Rar5ReadFormat::create_decode_tables(
            &bad_table, &mut dt, HUFF_NC
        ));

        // 9. Malformed / truncated byte streams never panic.
        for trunc_len in 0..=bad_crc.len() {
            let slice = &bad_crc[..trunc_len];
            let mut r = ArchiveReader::new();
            r.register_format_factory(&Rar5ReadFormatFactory).unwrap();
            if r.open_memory(slice).is_ok() {
                while let Ok(Some(_)) = r.next_header() {
                    let _ = read_all_entry_data(&mut r);
                }
            }
        }
    }

    #[test]
    fn compressed_errors_empty_files_raw_names_and_seek_unsupported() {
        let tables = SimpleRar5Tables::new();

        // 1. Empty stored file with valid BLAKE2sp + non-UTF-8 raw filename.
        let mut hash_empty = Vec::new();
        push_var(&mut hash_empty, HASH_TYPE_BLAKE2SP);
        hash_empty.extend_from_slice(&blake2sp_256(b""));

        let mut archive = rar5_signature().to_vec();
        push_main_header(&mut archive, 0, None, &[]);
        push_file_block(
            &mut archive,
            &FileSpec {
                name: b"raw_\xFF_empty.bin",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: 0,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(b"")),
                comp_info: 0,
                host_os: HOST_UNIX,
                extra: make_extra_record(EX_HASH, &hash_empty),
                packed_data: Vec::new(),
            },
        );
        push_endarc(&mut archive, 0);

        let mut reader = open_rar5(&archive);
        let (entry, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(
            entry.pathname_bytes(),
            Some(b"raw_\xFF_empty.bin".as_slice())
        );
        assert_eq!(entry.size(), 0);
        // Seeking RAR5 data must return Failed.
        let seek_err = reader
            .seek_data(0, libarchive_filters::traits::SeekWhence::Start)
            .unwrap_err();
        assert_eq!(seek_err.status(), ArchiveStatus::Failed);
        assert!(read_all_entry_data(&mut reader).unwrap().is_empty());

        // 2. Corrupted compressed block header checksum -> Failed, followed by readable next entry.
        let mut bw = BitWriter::new();
        tables.write_table_header(&mut bw);
        for &b in b"OK" {
            tables.emit_literal(&mut bw, b);
        }
        let (blk_ok, bits_ok) = bw.finish();
        let mut bad_blk = wrap_compressed_block(&blk_ok, bits_ok, true, true);
        bad_blk[1] ^= 0xFF; // corrupt block header checksum

        let mut multi = rar5_signature().to_vec();
        push_main_header(&mut multi, 0, None, &[]);
        push_file_block(
            &mut multi,
            &FileSpec {
                name: b"corrupt_blk.bin",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: 2,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(b"OK")),
                comp_info: 3 << 7,
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: bad_blk,
            },
        );
        push_file_block(&mut multi, &FileSpec::stored("after.txt", b"survived"));
        push_endarc(&mut multi, 0);

        let mut reader = open_rar5(&multi);
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("corrupt_blk.bin"));
        let err = read_all_entry_data(&mut reader).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        // Retrying read on the same failed entry must also fail cleanly.
        let err2 = read_all_entry_data(&mut reader).unwrap_err();
        assert_eq!(err2.status(), ArchiveStatus::Failed);
        // Next entry in non-solid archive is still readable!
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("after.txt"));
        assert_eq!(read_all_entry_data(&mut reader).unwrap(), b"survived");

        // 3. Uncompressed output exceeding declared unpacked_size:
        //    Failed on non-solid, escalated to Fatal on solid!
        let mut bw_over = BitWriter::new();
        tables.write_table_header(&mut bw_over);
        for &b in b"TOOLONG" {
            tables.emit_literal(&mut bw_over, b);
        }
        let (over_blk, over_bits) = bw_over.finish();
        let over_packed = wrap_compressed_block(&over_blk, over_bits, true, true);

        for (is_solid, expect_status) in
            [(false, ArchiveStatus::Failed), (true, ArchiveStatus::Fatal)]
        {
            let mut a = rar5_signature().to_vec();
            push_main_header(
                &mut a,
                if is_solid { MAIN_FLAG_SOLID } else { 0 },
                None,
                &[],
            );
            push_file_block(
                &mut a,
                &FileSpec {
                    name: b"overflow.bin",
                    header_id: HEAD_FILE,
                    block_flags: HFL_DATA,
                    file_flags: 0,
                    unpacked_size: 3, // smaller than "TOOLONG"
                    file_attr: 0o100644,
                    mtime: None,
                    crc32: None,
                    comp_info: 3 << 7,
                    host_os: HOST_UNIX,
                    extra: Vec::new(),
                    packed_data: over_packed.clone(),
                },
            );
            push_endarc(&mut a, 0);

            let mut reader = open_rar5(&a);
            let _ = reader.next_header().unwrap().unwrap();
            let err = read_all_entry_data(&mut reader).unwrap_err();
            assert_eq!(err.status(), expect_status);
        }

        // 4. Unsupported filter type (e.g., FILTER_AUDIO = 4) fails cleanly.
        let mut bw_flt = BitWriter::new();
        tables.write_table_header(&mut bw_flt);
        tables.emit_filter(&mut bw_flt, 0, 4, 4, None);
        for &b in b"1234" {
            tables.emit_literal(&mut bw_flt, b);
        }
        let (flt_blk, flt_bits) = bw_flt.finish();
        let flt_packed = wrap_compressed_block(&flt_blk, flt_bits, true, true);

        let mut bad_flt = rar5_signature().to_vec();
        push_main_header(&mut bad_flt, 0, None, &[]);
        push_file_block(
            &mut bad_flt,
            &FileSpec {
                name: b"bad_filter.bin",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA,
                file_flags: 0,
                unpacked_size: 4,
                file_attr: 0o100644,
                mtime: None,
                crc32: None,
                comp_info: 3 << 7,
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: flt_packed,
            },
        );
        push_endarc(&mut bad_flt, 0);

        let mut reader = open_rar5(&bad_flt);
        let _ = reader.next_header().unwrap().unwrap();
        let err = read_all_entry_data(&mut reader).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
    }

    #[test]
    fn solid_multivolume_skip_at_exact_block_boundary() {
        let tables = SimpleRar5Tables::new();
        let part1 = b"ALPHA_VOL0_PART_"; // 16 bytes
        let part2 = b"BETA_VOL1_SECRET"; // 16 bytes
        let mut f1_full = Vec::new();
        f1_full.extend_from_slice(part1);
        f1_full.extend_from_slice(part2);

        // File 1 Block 1 (not last block) — fills Volume 0 to an exact compressed block boundary!
        let mut bw1 = BitWriter::new();
        tables.write_table_header(&mut bw1);
        for &b in part1 {
            tables.emit_literal(&mut bw1, b);
        }
        let (b1_bytes, b1_bits) = bw1.finish();
        let blk1 = wrap_compressed_block(&b1_bytes, b1_bits, true, false);

        // File 1 Block 2 (last block) — starts at the beginning of Volume 1 continuation!
        let mut bw2 = BitWriter::new();
        for &b in part2 {
            tables.emit_literal(&mut bw2, b);
        }
        let (b2_bytes, b2_bits) = bw2.finish();
        let blk2 = wrap_compressed_block(&b2_bytes, b2_bits, false, true);

        // File 2 (solid entry in Volume 1): back-references `part2` (16 bytes back) + "_OK"
        let mut f2_expected = Vec::new();
        f2_expected.extend_from_slice(part2);
        f2_expected.extend_from_slice(b"_OK");

        let mut bw3 = BitWriter::new();
        tables.write_table_header(&mut bw3);
        tables.emit_match(&mut bw3, part2.len(), part2.len());
        for &b in b"_OK" {
            tables.emit_literal(&mut bw3, b);
        }
        let (b3_bytes, b3_bits) = bw3.finish();
        let blk3 = wrap_compressed_block(&b3_bytes, b3_bits, true, true);

        // Build Volume 0 (MAIN_FLAG_SOLID | MAIN_FLAG_VOLUME)
        let mut vol0 = rar5_signature().to_vec();
        push_main_header(&mut vol0, MAIN_FLAG_SOLID | MAIN_FLAG_VOLUME, None, &[]);
        push_file_block(
            &mut vol0,
            &FileSpec {
                name: b"split_solid_1.txt",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA | HFL_SPLIT_AFTER,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: f1_full.len() as u64,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(&f1_full)),
                comp_info: 3 << 7,
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: blk1,
            },
        );
        push_endarc(&mut vol0, 1);

        // Build Volume 1 (continuation of File 1 + solid File 2)
        let mut vol1 = rar5_signature().to_vec();
        push_main_header(
            &mut vol1,
            MAIN_FLAG_SOLID | MAIN_FLAG_VOLUME | MAIN_FLAG_VOLUME_NUMBER,
            Some(1),
            &[],
        );
        push_file_block(
            &mut vol1,
            &FileSpec {
                name: b"split_solid_1.txt",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA | HFL_SPLIT_BEFORE,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: f1_full.len() as u64,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(&f1_full)),
                comp_info: 3 << 7,
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: blk2,
            },
        );
        push_file_block(
            &mut vol1,
            &FileSpec {
                name: b"solid_2.txt",
                header_id: HEAD_FILE,
                block_flags: HFL_DATA,
                file_flags: FILE_FLAG_CRC32,
                unpacked_size: f2_expected.len() as u64,
                file_attr: 0o100644,
                mtime: None,
                crc32: Some(crc32(&f2_expected)),
                comp_info: (3 << 7) | COMP_INFO_SOLID,
                host_os: HOST_UNIX,
                extra: Vec::new(),
                packed_data: blk3,
            },
        );
        push_endarc(&mut vol1, 0);

        let mut combined = Vec::new();
        combined.extend_from_slice(&vol0);
        combined.extend_from_slice(&vol1);

        // 1. Sequential read of both entries succeeds.
        {
            let mut reader = open_rar5(&combined);
            let (e1, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e1.pathname(), Some("split_solid_1.txt"));
            assert_eq!(read_all_entry_data(&mut reader).unwrap(), f1_full);

            let (e2, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e2.pathname(), Some("solid_2.txt"));
            assert_eq!(read_all_entry_data(&mut reader).unwrap(), f2_expected);
            assert!(reader.next_header().unwrap().is_none());
        }

        // 2. Skipping File 1 directly via `next_header()` must advance across Volume 1's
        //    continuation and populate the solid window with `part2` for File 2.
        {
            let mut reader = open_rar5(&combined);
            let (e1, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e1.pathname(), Some("split_solid_1.txt"));

            let (e2, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e2.pathname(), Some("solid_2.txt"));
            assert_eq!(read_all_entry_data(&mut reader).unwrap(), f2_expected);
            assert!(reader.next_header().unwrap().is_none());
        }

        // 3. Explicit `read_data_skip()` on File 1 followed by reading File 2.
        {
            let mut reader = open_rar5(&combined);
            let (e1, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e1.pathname(), Some("split_solid_1.txt"));
            reader.read_data_skip().unwrap();

            let (e2, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e2.pathname(), Some("solid_2.txt"));
            assert_eq!(read_all_entry_data(&mut reader).unwrap(), f2_expected);
            assert!(reader.next_header().unwrap().is_none());
        }

        // 4. Partially reading File 1 up to the exact Volume 0 block boundary (bytes_remaining == 0,
        //    block_parsing_finished == true, split_after == true, !eof) and then advancing to File 2.
        {
            let mut reader = open_rar5(&combined);
            let (e1, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e1.pathname(), Some("split_solid_1.txt"));
            let mut partial = vec![0u8; part1.len()];
            let n = reader.read_data(&mut partial).unwrap();
            assert_eq!(&partial[..n], part1);

            let (e2, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e2.pathname(), Some("solid_2.txt"));
            assert_eq!(read_all_entry_data(&mut reader).unwrap(), f2_expected);
            assert!(reader.next_header().unwrap().is_none());
        }
    }
}
