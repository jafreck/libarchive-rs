//! Streaming ISO9660 (ECMA-119) [`ReadFormat`] implementation.
//!
//! Mirrors `libarchive/archive_read_support_format_iso9660.c` in 100% safe Rust:
//! - Volume descriptor parsing and validation (PVD, SVD, Joliet SVD, EVD, Boot
//!   Record, Volume Partition Descriptor, Volume Descriptor Set Terminator).
//! - Single-pass heap-ordered traversal of directories and file extents with
//!   optional backward seeking for out-of-order files.
//! - Rock Ridge (RRIP / SUSP): `SP`, `ST`, `CE`, `PX`, `PN`, `NM`, `SL`, `TF`,
//!   `CL`, `RE`, `RR`, `PD`, `PL`, `ZF` (zisofs paged zlib), deep-directory
//!   relocation (`rr_moved` / `.rr_moved`), hardlink grouping, and cycle
//!   detection.
//! - Joliet UCS-2 / UTF-16BE extensions with locale conversion.
//! - Multi-extent files and bounded directory recursion.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, VecDeque};

use libarchive_core::codes::FormatCode;
use libarchive_core::endian::{be32dec, le16dec, le32dec};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::{mbs_nbytes, StringConv};
use libarchive_core::time::civil_to_unix_raw;
use libarchive_engine::{ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory};
use libarchive_entry::{ArchiveEntry, AE_IFDIR, AE_IFLNK, AE_IFMT, AE_IFREG};
use libarchive_filters::{InflateState, ReadStream, SeekWhence};

// ---------------------------------------------------------------------------
// ISO 9660 / ECMA-119 layout constants
// ---------------------------------------------------------------------------

const LOGICAL_BLOCK_SIZE: usize = 2048;
const SYSTEM_AREA_BLOCK: i32 = 16;
const RESERVED_AREA: usize = (SYSTEM_AREA_BLOCK as usize) * LOGICAL_BLOCK_SIZE;

// Primary Volume Descriptor (PVD) field offsets & sizes (ECMA-119 8.4)
const PVD_TYPE_OFFSET: usize = 0;
const PVD_ID_OFFSET: usize = 1;
const PVD_VERSION_OFFSET: usize = 6;
const PVD_RESERVED1_OFFSET: usize = 7;
const PVD_RESERVED2_OFFSET: usize = 72;
const PVD_RESERVED2_SIZE: usize = 8;
const PVD_VOLUME_SPACE_SIZE_OFFSET: usize = 80;
const PVD_RESERVED3_OFFSET: usize = 88;
const PVD_RESERVED3_SIZE: usize = 32;
const PVD_VOLUME_SET_SIZE_OFFSET: usize = 120;
const PVD_VOLUME_SEQUENCE_NUMBER_OFFSET: usize = 124;
const PVD_LOGICAL_BLOCK_SIZE_OFFSET: usize = 128;
const PVD_PATH_TABLE_SIZE_OFFSET: usize = 132;
const PVD_TYPE_L_PATH_TABLE_OFFSET: usize = 140;
const PVD_TYPE_M_PATH_TABLE_OFFSET: usize = 148;
const PVD_ROOT_DIRECTORY_RECORD_OFFSET: usize = 156;
const PVD_FILE_STRUCTURE_VERSION_OFFSET: usize = 881;
const PVD_RESERVED4_OFFSET: usize = 882;
const PVD_RESERVED4_SIZE: usize = 1;
const PVD_RESERVED5_OFFSET: usize = 1395;
const PVD_RESERVED5_SIZE: usize = LOGICAL_BLOCK_SIZE - PVD_RESERVED5_OFFSET;

// Supplementary Volume Descriptor (SVD) field offsets & sizes (ECMA-119 8.5)
const SVD_TYPE_OFFSET: usize = 0;
const SVD_RESERVED1_OFFSET: usize = 72;
const SVD_RESERVED1_SIZE: usize = 8;
const SVD_VOLUME_SPACE_SIZE_OFFSET: usize = 80;
const SVD_ESCAPE_SEQUENCES_OFFSET: usize = 88;
const SVD_LOGICAL_BLOCK_SIZE_OFFSET: usize = 128;
const SVD_TYPE_L_PATH_TABLE_OFFSET: usize = 140;
const SVD_TYPE_M_PATH_TABLE_OFFSET: usize = 148;
const SVD_ROOT_DIRECTORY_RECORD_OFFSET: usize = 156;
const SVD_FILE_STRUCTURE_VERSION_OFFSET: usize = 881;
const SVD_RESERVED2_OFFSET: usize = 882;
const SVD_RESERVED2_SIZE: usize = 1;
const SVD_RESERVED3_OFFSET: usize = 1395;
const SVD_RESERVED3_SIZE: usize = 653;

// Directory Record (DR) field offsets (ECMA-119 9.1)
const DR_LENGTH_OFFSET: usize = 0;
const DR_EXTENT_OFFSET: usize = 2;
const DR_SIZE_OFFSET: usize = 10;
const DR_DATE_OFFSET: usize = 18;
const DR_FLAGS_OFFSET: usize = 25;
const DR_VOLUME_SEQUENCE_NUMBER_OFFSET: usize = 28;
const DR_NAME_LEN_OFFSET: usize = 32;
const DR_NAME_OFFSET: usize = 33;

// Time presence bitmask on FileInfo
const BIRTHTIME_IS_SET: u8 = 1;
const MTIME_IS_SET: u8 = 2;
const ATIME_IS_SET: u8 = 4;
const CTIME_IS_SET: u8 = 8;

// Security and format limits
const UTF16_NAME_MAX: usize = 1024;
const MAX_DIR_DEPTH: usize = 1000;
const MAX_PATHNAME_BYTES: usize = 1024 * 1024;
const MAX_NAME_COMPONENT_BYTES: usize = 64 * 1024;
const MAX_SYMLINK_BYTES: usize = 64 * 1024;
const MAX_FILE_ENTRIES: usize = 1_000_000;
const MAX_MULTI_EXTENTS: usize = 65_536;
const MAX_CE_REQUESTS: usize = 1_000_000;
const MAX_ROOT_PEEK_BYTES: usize = 1024 * 1024;
const READ_DATA_CHUNK_MAX: usize = 64 * 1024;

/// Magic header identifying a zisofs compressed file body.
const ZISOFS_MAGIC: [u8; 8] = [0x37, 0xE4, 0x53, 0x96, 0xC9, 0xDB, 0xD6, 0x07];

// ---------------------------------------------------------------------------
// Internal structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileId(usize);

#[derive(Debug, Clone, Copy, Default)]
struct VolumeDir {
    location: i32,
    size: u32,
}

#[derive(Debug, Clone, Copy)]
struct Content {
    offset: u64,
    size: u64,
}

#[derive(Debug, Clone)]
struct FileInfo {
    parent: Option<FileId>,
    subdirs: u32,
    offset: u64,
    size: u64,
    ce_offset: u32,
    ce_size: u32,
    ce_processed_end: u64,
    rr_moved: bool,
    rr_moved_has_re_only: bool,
    re: bool,
    re_descendant: bool,
    cl_offset: u64,
    time_is_set: u8,
    birthtime: i64,
    mtime: i64,
    atime: i64,
    ctime: i64,
    rdev: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    number: i64,
    nlinks: u32,
    name: Vec<u8>,
    utf16be_name: Vec<u8>,
    name_continues: bool,
    symlink: Option<Vec<u8>>,
    symlink_continues: bool,
    pz: bool,
    pz_log2_bs: u8,
    pz_uncompressed_size: u64,
    multi_extent: bool,
    contents: Vec<Content>,
    rede_files: VecDeque<FileId>,
}

impl FileInfo {
    fn new(parent: Option<FileId>, offset: u64, size: u64) -> Self {
        Self {
            parent,
            subdirs: 0,
            offset,
            size,
            ce_offset: 0,
            ce_size: 0,
            ce_processed_end: 0,
            rr_moved: false,
            rr_moved_has_re_only: false,
            re: false,
            re_descendant: false,
            cl_offset: 0,
            time_is_set: 0,
            birthtime: 0,
            mtime: 0,
            atime: 0,
            ctime: 0,
            rdev: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            number: -1,
            nlinks: 1,
            name: Vec::new(),
            utf16be_name: Vec::new(),
            name_continues: false,
            symlink: None,
            symlink_continues: false,
            pz: false,
            pz_log2_bs: 0,
            pz_uncompressed_size: 0,
            multi_extent: false,
            contents: Vec::new(),
            rede_files: VecDeque::new(),
        }
    }
}

/// Min-heap entry ordered by `(offset, seq)` for deterministic single-pass
/// traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingHeapItem {
    offset: u64,
    seq: u64,
    file_id: FileId,
}

impl Ord for PendingHeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse ordering so `BinaryHeap` acts as a min-heap.
        other
            .offset
            .cmp(&self.offset)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for PendingHeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Min-heap entry for SUSP `CE` continuation-area requests ordered by block
/// offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CeReqItem {
    offset: u64,
    seq: u64,
    file_id: FileId,
}

impl Ord for CeReqItem {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .offset
            .cmp(&self.offset)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for CeReqItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Per-entry zisofs (paged zlib) decompression state.
struct ZisofsState {
    pz: bool,
    pz_log2_bs: u8,
    pz_uncompressed_size: u64,
    initialized: bool,
    uncompressed_buffer_size: usize,
    pz_offset: u64,
    header: [u8; 16],
    header_avail: usize,
    header_passed: bool,
    block_pointers: Vec<u8>,
    block_pointers_size: usize,
    block_pointers_avail: usize,
    block_off: usize,
    block_avail: u32,
    stream: InflateState,
    stream_finished: bool,
}

impl ZisofsState {
    fn new() -> Self {
        Self {
            pz: false,
            pz_log2_bs: 0,
            pz_uncompressed_size: 0,
            initialized: false,
            uncompressed_buffer_size: 0,
            pz_offset: 0,
            header: [0u8; 16],
            header_avail: 0,
            header_passed: false,
            block_pointers: Vec::new(),
            block_pointers_size: 0,
            block_pointers_avail: 0,
            block_off: 0,
            block_avail: 0,
            stream: InflateState::new_zlib(),
            stream_finished: false,
        }
    }

    fn reset_for_entry(&mut self, pz: bool, log2_bs: u8, uncompressed_size: u64) {
        self.pz = pz;
        self.pz_log2_bs = log2_bs;
        self.pz_uncompressed_size = uncompressed_size;
        self.initialized = false;
        self.uncompressed_buffer_size = 0;
        self.pz_offset = 0;
        self.header = [0u8; 16];
        self.header_avail = 0;
        self.header_passed = false;
        self.block_pointers_size = 0;
        self.block_pointers_avail = 0;
        self.block_off = 0;
        self.block_avail = 0;
        self.stream_finished = false;
    }

    /// Returns `true` if initialized and another zero-length sparse block
    /// pointer pair remains at the current `pz_offset`.
    fn has_pending_zero_block(&self) -> bool {
        if !self.pz || !self.initialized || self.block_avail != 0 {
            return false;
        }
        if self.block_off.saturating_add(8) > self.block_pointers_size {
            return false;
        }
        let Some(bst) = le32dec(&self.block_pointers[self.block_off..self.block_off + 4]) else {
            return false;
        };
        let Some(bed) = le32dec(&self.block_pointers[self.block_off + 4..self.block_off + 8])
        else {
            return false;
        };
        u64::from(bst) == self.pz_offset && bed == bst
    }
}

// ---------------------------------------------------------------------------
// Public Iso9660ReadFormat & Factory
// ---------------------------------------------------------------------------

/// Streaming ISO9660 (ECMA-119) archive reader supporting Rock Ridge
/// (RRIP/SUSP), Joliet UCS-2 extensions, multi-extent files, and zisofs.
pub struct Iso9660ReadFormat {
    opt_support_joliet: bool,
    opt_support_rockridge: bool,

    pathname: Vec<u8>,
    seen_rockridge: bool,
    seen_susp: bool,
    seen_joliet: u8,

    susp_offset: u8,
    rr_moved: Option<FileId>,
    read_ce_req: BinaryHeap<CeReqItem>,
    ce_seq: u64,

    previous_number: i64,
    previous_pathname: Vec<u8>,

    files: Vec<FileInfo>,
    pending_files: BinaryHeap<PendingHeapItem>,
    pending_seq: u64,
    cache_files: VecDeque<FileId>,
    re_files: VecDeque<FileId>,

    current_position: u64,
    logical_block_size: usize,
    volume_size: u64,
    volume_block: i32,

    primary: VolumeDir,
    joliet: VolumeDir,

    entry_sparse_offset: i64,
    entry_bytes_remaining: u64,
    entry_zisofs: ZisofsState,
    entry_content_file: Option<FileId>,
    entry_content_idx: usize,

    sconv_utf16be: Option<StringConv>,
    utf16be_path: Vec<u8>,
    utf16be_previous_path: Vec<u8>,
}

impl Default for Iso9660ReadFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl Iso9660ReadFormat {
    /// Construct a fresh ISO9660 reader with Joliet and Rock Ridge enabled by
    /// default (matching `archive_read_support_format_iso9660`).
    pub fn new() -> Self {
        Self {
            opt_support_joliet: true,
            opt_support_rockridge: true,
            pathname: Vec::new(),
            seen_rockridge: false,
            seen_susp: false,
            seen_joliet: 0,
            susp_offset: 0,
            rr_moved: None,
            read_ce_req: BinaryHeap::new(),
            ce_seq: 0,
            previous_number: -1,
            previous_pathname: Vec::new(),
            files: Vec::new(),
            pending_files: BinaryHeap::new(),
            pending_seq: 0,
            cache_files: VecDeque::new(),
            re_files: VecDeque::new(),
            current_position: 0,
            logical_block_size: 0,
            volume_size: 0,
            volume_block: 0,
            primary: VolumeDir::default(),
            joliet: VolumeDir::default(),
            entry_sparse_offset: 0,
            entry_bytes_remaining: 0,
            entry_zisofs: ZisofsState::new(),
            entry_content_file: None,
            entry_content_idx: 0,
            sconv_utf16be: None,
            utf16be_path: Vec::new(),
            utf16be_previous_path: Vec::new(),
        }
    }

    fn reset_bid_state(&mut self) {
        self.seen_joliet = 0;
        self.logical_block_size = 0;
        self.volume_block = 0;
        self.volume_size = 0;
        self.primary = VolumeDir::default();
        self.joliet = VolumeDir::default();
    }

    fn is_volume_partition(&self, h: &[u8]) -> bool {
        if h.len() < LOGICAL_BLOCK_SIZE {
            return false;
        }
        if h[0] != 3 || h[6] != 1 || h[7] != 0 {
            return false;
        }
        let Some(loc_le) = le32dec(&h[72..76]) else {
            return false;
        };
        let Some(loc_be) = be32dec(&h[76..80]) else {
            return false;
        };
        let location = loc_le as i32;
        if location <= SYSTEM_AREA_BLOCK || location >= self.volume_block {
            return false;
        }
        loc_le == loc_be
    }

    fn is_joliet_svd(&mut self, h: &[u8]) -> bool {
        if !is_svd(h) {
            return false;
        }
        let esc = &h[SVD_ESCAPE_SEQUENCES_OFFSET..];
        let level = if esc.len() >= 3 && esc[0] == b'%' && esc[1] == b'/' {
            match esc[2] {
                b'@' => 1,
                b'C' => 2,
                b'E' => 3,
                _ => return false,
            }
        } else {
            return false;
        };

        let Some(lbs) = le16dec(&h[SVD_LOGICAL_BLOCK_SIZE_OFFSET..]) else {
            return false;
        };
        let Some(vb_raw) = le32dec(&h[SVD_VOLUME_SPACE_SIZE_OFFSET..]) else {
            return false;
        };
        let volume_block = vb_raw as i32;
        if volume_block <= 0 {
            return false;
        }
        let p = &h[SVD_ROOT_DIRECTORY_RECORD_OFFSET..];
        let Some(loc) = le32dec(&p[DR_EXTENT_OFFSET..]) else {
            return false;
        };
        let Some(size) = le32dec(&p[DR_SIZE_OFFSET..]) else {
            return false;
        };

        self.seen_joliet = level;
        self.logical_block_size = usize::from(lbs);
        self.volume_block = volume_block;
        self.volume_size = (self.logical_block_size as u64).saturating_mul(volume_block as u64);
        self.joliet.location = loc as i32;
        self.joliet.size = size;
        true
    }

    fn is_pvd(&mut self, h: &[u8]) -> bool {
        if h.len() < LOGICAL_BLOCK_SIZE {
            return false;
        }
        if h[PVD_TYPE_OFFSET] != 1 || h[PVD_VERSION_OFFSET] != 1 || h[PVD_RESERVED1_OFFSET] != 0 {
            return false;
        }
        if !is_null(h, PVD_RESERVED2_OFFSET, PVD_RESERVED2_SIZE) {
            return false;
        }
        if !is_valid_733(&h[PVD_VOLUME_SPACE_SIZE_OFFSET..]) {
            return false;
        }
        let Some(vb_raw) = le32dec(&h[PVD_VOLUME_SPACE_SIZE_OFFSET..]) else {
            return false;
        };
        let volume_block = vb_raw as i32;
        if volume_block <= SYSTEM_AREA_BLOCK + 4 {
            return false;
        }
        if !is_null(h, PVD_RESERVED3_OFFSET, PVD_RESERVED3_SIZE) {
            return false;
        }
        if !is_valid_723(&h[PVD_VOLUME_SET_SIZE_OFFSET..])
            || !is_valid_723(&h[PVD_VOLUME_SEQUENCE_NUMBER_OFFSET..])
            || !is_valid_723(&h[PVD_LOGICAL_BLOCK_SIZE_OFFSET..])
        {
            return false;
        }
        let Some(lbs_u16) = le16dec(&h[PVD_LOGICAL_BLOCK_SIZE_OFFSET..]) else {
            return false;
        };
        let logical_block_size = usize::from(lbs_u16);
        if !is_valid_logical_block_size(logical_block_size) {
            return false;
        }
        if !is_valid_733(&h[PVD_PATH_TABLE_SIZE_OFFSET..]) {
            return false;
        }
        if h[PVD_FILE_STRUCTURE_VERSION_OFFSET] != 1 {
            return false;
        }
        let Some(loc_l_raw) = le32dec(&h[PVD_TYPE_L_PATH_TABLE_OFFSET..]) else {
            return false;
        };
        let loc_l = loc_l_raw as i32;
        if loc_l < SYSTEM_AREA_BLOCK + 2 || loc_l >= volume_block {
            return false;
        }
        let Some(loc_m_raw) = be32dec(&h[PVD_TYPE_M_PATH_TABLE_OFFSET..]) else {
            return false;
        };
        let loc_m = loc_m_raw as i32;
        if loc_m < 0 || (loc_m > 0 && loc_m < SYSTEM_AREA_BLOCK + 2) || loc_m >= volume_block {
            return false;
        }
        // Accept NetBSD/FreeBSD `makefs` images with 0x20 in reserved4.
        for &b in &h[PVD_RESERVED4_OFFSET..PVD_RESERVED4_OFFSET + PVD_RESERVED4_SIZE] {
            if b != 0 && b != 0x20 {
                return false;
            }
        }
        if !is_null(h, PVD_RESERVED5_OFFSET, PVD_RESERVED5_SIZE) {
            return false;
        }

        let root_dr = &h[PVD_ROOT_DIRECTORY_RECORD_OFFSET..];
        if !is_root_directory_record(root_dr) {
            return false;
        }

        if self.primary.location == 0 {
            let Some(root_loc) = le32dec(&root_dr[DR_EXTENT_OFFSET..]) else {
                return false;
            };
            let Some(root_size) = le32dec(&root_dr[DR_SIZE_OFFSET..]) else {
                return false;
            };
            self.logical_block_size = logical_block_size;
            self.volume_block = volume_block;
            self.volume_size = (logical_block_size as u64).saturating_mul(volume_block as u64);
            self.primary.location = root_loc as i32;
            self.primary.size = root_size;
        }
        true
    }

    fn add_pending(&mut self, file_id: FileId) {
        let offset = self.files[file_id.0].offset;
        let seq = self.pending_seq;
        self.pending_seq = self.pending_seq.wrapping_add(1);
        self.pending_files.push(PendingHeapItem {
            offset,
            seq,
            file_id,
        });
    }

    fn next_pending(&mut self) -> Option<FileId> {
        self.pending_files.pop().map(|item| item.file_id)
    }

    fn peek_pending_number(&self) -> Option<i64> {
        self.pending_files
            .peek()
            .map(|item| self.files[item.file_id.0].number)
    }

    fn choose_volume(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let mut use_primary = true;
        if !self.opt_support_joliet {
            self.seen_joliet = 0;
        }
        if self.seen_joliet != 0 && self.primary.location > self.joliet.location {
            use_primary = false;
        }

        let vd = if use_primary {
            self.primary
        } else {
            self.joliet
        };
        if vd.location < 0 {
            return Err(fatal_err(
                ctx,
                ARCHIVE_ERRNO_MISC,
                "Invalid root directory location",
            ));
        }

        let target_pos = (self.logical_block_size as u64)
            .checked_mul(vd.location as u64)
            .ok_or_else(|| fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Root directory offset overflow"))?;
        ctx.consume(target_pos)?;
        self.current_position = target_pos;

        if vd.size == 0 {
            return Err(fatal_err(
                ctx,
                ARCHIVE_ERRNO_MISC,
                "Invalid length of directory record",
            ));
        }
        let vd_size = usize::try_from(vd.size).unwrap_or(usize::MAX);
        let peek_len = vd_size.min(MAX_ROOT_PEEK_BYTES);
        let root_rec = {
            let block = ctx.peek(peek_len)?;
            if block.len() < peek_len {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_MISC,
                    "Failed to read full block when scanning ISO9660 directory list",
                ));
            }
            // Only the first directory record (at most 255 bytes) is parsed here.
            let copy_len = block.len().min(vd_size).min(256);
            block[..copy_len].to_vec()
        };

        // Temporarily clear `seen_joliet` while parsing the root record so
        // special identifier 0x00 is not decoded as UCS-2.
        let saved_joliet = self.seen_joliet;
        self.seen_joliet = 0;
        let reclen = vd_size.min(root_rec.len());
        let mut file_id = self.parse_file_info(ctx, None, &root_rec, reclen)?;
        self.seen_joliet = saved_joliet;

        // If both Rock Ridge and Joliet are present, prefer Rock Ridge.
        if use_primary && self.seen_rockridge && self.seen_joliet != 0 {
            self.seen_joliet = 0;
        }

        if use_primary && !self.seen_rockridge && self.seen_joliet != 0 {
            // Switch from primary volume descriptor to Joliet SVD.
            self.read_ce_req.clear();
            let jvd = self.joliet;
            if jvd.location < 0 {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_MISC,
                    "Invalid Joliet root directory location",
                ));
            }
            let j_pos = (self.logical_block_size as u64)
                .checked_mul(jvd.location as u64)
                .ok_or_else(|| fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Joliet root offset overflow"))?;
            let skip = j_pos.checked_sub(self.current_position).ok_or_else(|| {
                fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_MISC,
                    "Joliet root directory precedes current stream position",
                )
            })?;
            if skip > 0 {
                ctx.consume(skip)?;
                self.current_position = j_pos;
            }

            if jvd.size == 0 {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_MISC,
                    "Invalid length of directory record",
                ));
            }
            let jvd_size = usize::try_from(jvd.size).unwrap_or(usize::MAX);
            let j_peek_len = jvd_size.min(MAX_ROOT_PEEK_BYTES);
            let j_root_rec = {
                let block = ctx.peek(j_peek_len)?;
                if block.len() < j_peek_len {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_MISC,
                        "Failed to read full block when scanning ISO9660 directory list",
                    ));
                }
                let copy_len = block.len().min(jvd_size).min(256);
                block[..copy_len].to_vec()
            };

            self.seen_joliet = 0;
            let j_reclen = jvd_size.min(j_root_rec.len());
            file_id = self.parse_file_info(ctx, None, &j_root_rec, j_reclen)?;
            self.seen_joliet = saved_joliet;
        }

        self.add_pending(file_id);
        if self.seen_rockridge {
            ctx.set_format(
                FormatCode::ISO9660_ROCKRIDGE,
                "ISO9660 with Rockridge extensions",
            );
        }
        Ok(())
    }

    fn read_children(
        &mut self,
        ctx: &mut ReadContext<'_>,
        parent_id: FileId,
    ) -> ArchiveResult<ArchiveStatus> {
        let (parent_offset, parent_size, parent_name) = {
            let p = &self.files[parent_id.0];
            (p.offset, p.size, p.name.clone())
        };

        if self.current_position > parent_offset {
            ctx.set_error(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Ignoring out-of-order directory ({}) {} > {}",
                    String::from_utf8_lossy(&parent_name),
                    self.current_position,
                    parent_offset
                ),
            );
            return Ok(ArchiveStatus::Warn);
        }
        let parent_end = parent_offset.checked_add(parent_size);
        if parent_end.is_none_or(|end| end > self.volume_size) {
            ctx.set_error(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Directory is beyond end-of-media: {}",
                    String::from_utf8_lossy(&parent_name)
                ),
            );
            return Ok(ArchiveStatus::Warn);
        }

        if self.current_position < parent_offset {
            let skip = parent_offset - self.current_position;
            ctx.consume(skip)?;
            self.current_position = parent_offset;
        }

        let lbs = self.logical_block_size as u64;
        let step_u64 = parent_size
            .checked_add(lbs - 1)
            .map(|v| v & !(lbs - 1))
            .ok_or_else(|| {
                fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "Directory is too large: {}",
                        String::from_utf8_lossy(&parent_name)
                    ),
                )
            })?;

        if step_u64 == 0 {
            self.read_ce(ctx)?;
            return Ok(ArchiveStatus::Ok);
        }

        // Advance `current_position` to the end of this directory extent before
        // parsing directory records so `register_ce` validates against the post-
        // directory stream offset (matching C `read_children`).
        self.current_position = self
            .current_position
            .checked_add(step_u64)
            .ok_or_else(|| fatal_err(ctx, ARCHIVE_ERRNO_MISC, "ISO9660 stream offset overflow"))?;

        let mut remaining = step_u64;
        let mut block_buf = [0u8; LOGICAL_BLOCK_SIZE];
        let mut multi: Option<FileId> = None;

        while remaining > 0 {
            let lbs_usize = self.logical_block_size;
            let block = &mut block_buf[..lbs_usize];
            if let Err(_e) = ctx.read_exact(block) {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_MISC,
                    "Failed to read full block when scanning ISO9660 directory list",
                ));
            }
            remaining -= lbs;

            let mut pos = 0usize;
            while pos + DR_NAME_OFFSET < lbs_usize {
                let rec_len = usize::from(block[pos]);
                if rec_len == 0 || pos + rec_len > lbs_usize {
                    break;
                }
                let rec = &block[pos..pos + rec_len];
                pos += rec_len;

                // Skip '.' (0x00) and '..' (0x01) special directory identifiers.
                if rec.len() > DR_NAME_OFFSET
                    && rec[DR_NAME_LEN_OFFSET] == 1
                    && (rec[DR_NAME_OFFSET] == 0x00 || rec[DR_NAME_OFFSET] == 0x01)
                {
                    continue;
                }

                let child_id = self.parse_file_info(ctx, Some(parent_id), rec, rec.len())?;
                let (child_cl_offset, child_multi_extent, child_offset, child_size) = {
                    let c = &self.files[child_id.0];
                    (c.cl_offset, c.multi_extent, c.offset, c.size)
                };

                if child_cl_offset == 0 && (child_multi_extent || multi.is_some()) {
                    let target_id = match multi {
                        Some(m_id) => m_id,
                        None => {
                            multi = Some(child_id);
                            self.files[child_id.0].contents.clear();
                            child_id
                        }
                    };
                    if self.files[target_id.0].contents.len() >= MAX_MULTI_EXTENTS {
                        return Err(fatal_err(
                            ctx,
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Too many extents in multi-extent ISO9660 file",
                        ));
                    }
                    self.files[target_id.0].contents.push(Content {
                        offset: child_offset,
                        size: child_size,
                    });
                    if target_id == child_id {
                        self.add_pending(child_id);
                    } else {
                        let new_size = self.files[target_id.0]
                            .size
                            .checked_add(child_size)
                            .ok_or_else(|| {
                                fatal_err(
                                    ctx,
                                    ARCHIVE_ERRNO_FILE_FORMAT,
                                    "Multi-extent file size overflow",
                                )
                            })?;
                        self.files[target_id.0].size = new_size;
                        if !child_multi_extent {
                            multi = None;
                        }
                    }
                } else {
                    self.add_pending(child_id);
                }
            }
        }

        // Process any RRIP/SUSP "CE" continuation blocks immediately following
        // this directory.
        self.read_ce(ctx)?;

        Ok(ArchiveStatus::Ok)
    }

    fn parse_file_info(
        &mut self,
        ctx: &mut ReadContext<'_>,
        parent: Option<FileId>,
        isodirrec: &[u8],
        reclen: usize,
    ) -> ArchiveResult<FileId> {
        let dr_len = if reclen != 0 && !isodirrec.is_empty() {
            usize::from(isodirrec[DR_LENGTH_OFFSET])
        } else {
            0
        };
        if reclen == 0 || reclen < dr_len || isodirrec.len() < dr_len || dr_len < 34 {
            return Err(fatal_err(
                ctx,
                ARCHIVE_ERRNO_MISC,
                "Invalid length of directory record",
            ));
        }

        let name_len = usize::from(isodirrec[DR_NAME_LEN_OFFSET]);
        let location = le32dec(&isodirrec[DR_EXTENT_OFFSET..]).unwrap_or(0) as i32;
        let fsize = u64::from(le32dec(&isodirrec[DR_SIZE_OFFSET..]).unwrap_or(0));

        if dr_len - 33 < name_len || name_len == 0 {
            return Err(fatal_err(
                ctx,
                ARCHIVE_ERRNO_MISC,
                "Invalid length of file identifier",
            ));
        }

        let lbs = self.logical_block_size as u64;
        if location > 0 {
            let blocks = fsize.checked_add(lbs - 1).map(|v| v / lbs).ok_or_else(|| {
                fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_MISC,
                    "Invalid location of extent of file",
                )
            })?;
            let end_block = (location as u64).checked_add(blocks).ok_or_else(|| {
                fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_MISC,
                    "Invalid location of extent of file",
                )
            })?;
            if end_block > self.volume_block as u64 {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_MISC,
                    "Invalid location of extent of file",
                ));
            }
        }
        if fsize != 0 && location < 0 {
            return Err(fatal_err(
                ctx,
                ARCHIVE_ERRNO_MISC,
                "Invalid location of extent of file",
            ));
        }

        // Preserve C sign-extension semantics for negative locations on 0-byte
        // entries (produced by older mkisofs for symlinks/empty files).
        let offset = lbs.wrapping_mul(location as i64 as u64);

        // Sanity check that this entry does not form a directory loop.
        let mut cursor = parent;
        let mut steps = 0usize;
        while let Some(pid) = cursor {
            if self.files[pid.0].offset == offset {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Directory structure contains loop",
                ));
            }
            steps += 1;
            if steps > self.files.len() {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Directory structure contains loop",
                ));
            }
            cursor = self.files[pid.0].parent;
        }

        if self.files.len() >= MAX_FILE_ENTRIES {
            return Err(fatal_err(
                ctx,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Too many directory entries in ISO9660 image",
            ));
        }

        let mut file = FileInfo::new(parent, offset, fsize);
        let date_bytes = &isodirrec[DR_DATE_OFFSET..DR_DATE_OFFSET + 7];
        if isodate7_valid(date_bytes) {
            file.time_is_set |= MTIME_IS_SET | ATIME_IS_SET | CTIME_IS_SET;
            let t = isodate7(date_bytes);
            file.mtime = t;
            file.ctime = t;
            file.atime = t;
        }

        let name_bytes = &isodirrec[DR_NAME_OFFSET..DR_NAME_OFFSET + name_len];
        let rr_start_idx = DR_NAME_OFFSET + name_len + usize::from((name_len & 1) == 0);
        let rr_slice = if rr_start_idx < dr_len {
            &isodirrec[rr_start_idx..dr_len]
        } else {
            &[]
        };

        if self.seen_joliet != 0 {
            let mut jlen = name_len & !1;
            // Chop off trailing UTF-16BE ";1".
            if jlen > 4
                && name_bytes[jlen - 4] == 0
                && name_bytes[jlen - 3] == b';'
                && name_bytes[jlen - 2] == 0
                && name_bytes[jlen - 1] == b'1'
            {
                jlen -= 4;
            }
            file.utf16be_name = name_bytes[..jlen].to_vec();
        } else {
            let mut nlen = name_len;
            if nlen > 2 && name_bytes[nlen - 2] == b';' && name_bytes[nlen - 1] == b'1' {
                nlen -= 2;
            }
            if nlen > 1 && name_bytes[nlen - 1] == b'.' {
                nlen -= 1;
            }
            // Match C `archive_strncpy`: stop at the first NUL byte (in
            // particular, the root directory's 0x00 identifier becomes empty).
            let c_len = mbs_nbytes(&name_bytes[..nlen]);
            file.name = name_bytes[..c_len].to_vec();
        }

        let flags = isodirrec[DR_FLAGS_OFFSET];
        if (flags & 0x02) != 0 {
            file.mode = AE_IFDIR | 0o700;
        } else {
            file.mode = AE_IFREG | 0o400;
        }
        file.multi_extent = (flags & 0x80) != 0;

        if file.size == 0 && location >= 0 {
            file.number = -1;
            file.offset = u64::MAX;
        } else {
            file.number = i64::from(location as u32);
        }

        let file_id = FileId(self.files.len());
        self.files.push(file);

        // Rock Ridge / SUSP extensions overwrite basic ISO9660 metadata.
        if self.opt_support_rockridge {
            let mut rr = rr_slice;
            if parent.is_none() && rr.len() >= 7 && &rr[..6] == b"SP\x07\x01\xbe\xef" {
                self.susp_offset = rr[6];
                self.seen_susp = true;
                rr = &rr[7..];
            }
            if self.seen_susp {
                self.files[file_id.0].name_continues = false;
                self.files[file_id.0].symlink_continues = false;
                let skip = usize::from(self.susp_offset);
                let rr = rr.get(skip..).unwrap_or(&[]);
                let r = self.parse_rockridge(ctx, file_id, rr)?;
                if r != ArchiveStatus::Ok {
                    return Err(ArchiveError::fatal(
                        ctx.errno(),
                        ctx.error_string()
                            .unwrap_or("Failed to parse Rockridge extensions")
                            .to_owned(),
                    ));
                }
                // Work around `makefs` symlink records having non-zero size.
                let f = &mut self.files[file_id.0];
                if f.size > 0 && (f.mode & AE_IFMT) == AE_IFLNK {
                    f.size = 0;
                    f.number = -1;
                    f.offset = u64::MAX;
                }
            } else {
                self.opt_support_rockridge = false;
            }
        }

        self.files[file_id.0].nlinks = 1;
        if let Some(pid) = parent {
            if (flags & 0x02) != 0 {
                self.files[pid.0].subdirs = self.files[pid.0].subdirs.saturating_add(1);
            }
        }

        if self.seen_rockridge {
            let is_dir = (flags & 0x02) != 0;
            let parent_is_root = parent.is_some_and(|p| self.files[p.0].parent.is_none());
            let parent_is_rr_moved = parent.is_some_and(|p| self.files[p.0].rr_moved);
            let parent_is_re_or_desc =
                parent.is_some_and(|p| self.files[p.0].re || self.files[p.0].re_descendant);
            let is_rr_moved_name = {
                let name = &self.files[file_id.0].name;
                name == b"rr_moved" || name == b".rr_moved"
            };
            let file_re = self.files[file_id.0].re;
            let file_cl_offset = self.files[file_id.0].cl_offset;

            if parent_is_root && is_dir && self.rr_moved.is_none() && is_rr_moved_name {
                self.rr_moved = Some(file_id);
                let f = &mut self.files[file_id.0];
                f.rr_moved = true;
                f.rr_moved_has_re_only = true;
                f.re = false;
                if let Some(pid) = parent {
                    self.files[pid.0].subdirs = self.files[pid.0].subdirs.saturating_sub(1);
                }
            } else if file_re {
                if !parent_is_rr_moved {
                    return Err(fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Invalid Rockridge RE"));
                }
                if file_cl_offset != 0 {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_MISC,
                        "Invalid Rockridge RE and CL",
                    ));
                }
                if !is_dir {
                    return Err(fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Invalid Rockridge RE"));
                }
            } else if parent_is_rr_moved {
                if let Some(pid) = parent {
                    self.files[pid.0].rr_moved_has_re_only = false;
                }
            } else if is_dir && parent_is_re_or_desc {
                self.files[file_id.0].re_descendant = true;
            }

            if file_cl_offset != 0 {
                let Some(pid) = parent else {
                    return Err(fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Invalid Rockridge CL"));
                };
                if self.files[pid.0].parent.is_none() || is_dir {
                    return Err(fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Invalid Rockridge CL"));
                }
                self.files[pid.0].subdirs = self.files[pid.0].subdirs.saturating_add(1);
                let cl_pos = file_cl_offset
                    .checked_add(1)
                    .ok_or_else(|| fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Invalid Rockridge CL"))?;
                {
                    let f = &mut self.files[file_id.0];
                    f.offset = cl_pos;
                    f.number = cl_pos as i64;
                }

                // Ensure CL does not point to any ancestor or itself, nor reside
                // inside `rr_moved`.
                let mut ancestor = Some(pid);
                let mut a_steps = 0usize;
                while let Some(aid) = ancestor {
                    if self.files[aid.0].offset == file_cl_offset {
                        return Err(fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Invalid Rockridge CL"));
                    }
                    a_steps += 1;
                    if a_steps > self.files.len() {
                        return Err(fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Invalid Rockridge CL"));
                    }
                    ancestor = self.files[aid.0].parent;
                }
                if file_cl_offset == self.files[file_id.0].offset || self.files[pid.0].rr_moved {
                    return Err(fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Invalid Rockridge CL"));
                }
            }
        }

        Ok(file_id)
    }

    fn parse_rockridge(
        &mut self,
        ctx: &mut ReadContext<'_>,
        file_id: FileId,
        mut p: &[u8],
    ) -> ArchiveResult<ArchiveStatus> {
        let mut entry_seen = false;

        while p.len() >= 4
            && p[0].is_ascii_uppercase()
            && p[1].is_ascii_uppercase()
            && p[2] >= 4
            && usize::from(p[2]) <= p.len()
        {
            let entry_len = usize::from(p[2]);
            let version = p[3];
            let data = &p[4..entry_len];

            match (p[0], p[1]) {
                (b'C', b'E') => {
                    if version == 1 && data.len() == 24 {
                        let location = le32dec(&data[0..4]).unwrap_or(0);
                        let ce_offset = le32dec(&data[8..12]).unwrap_or(0);
                        let ce_size = le32dec(&data[16..20]).unwrap_or(0);
                        {
                            let f = &mut self.files[file_id.0];
                            f.ce_offset = ce_offset;
                            f.ce_size = ce_size;
                        }
                        self.register_ce(ctx, location, file_id)?;
                    }
                }
                (b'C', b'L') => {
                    if version == 1 && data.len() == 8 {
                        let loc = u64::from(le32dec(&data[0..4]).unwrap_or(0));
                        let cl_offset = (self.logical_block_size as u64)
                            .checked_mul(loc)
                            .ok_or_else(|| {
                                fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Invalid Rockridge CL")
                            })?;
                        self.files[file_id.0].cl_offset = cl_offset;
                        self.seen_rockridge = true;
                    }
                }
                (b'N', b'M') => {
                    if version == 1 {
                        parse_rockridge_nm1(&mut self.files[file_id.0], data);
                        self.seen_rockridge = true;
                    }
                }
                (b'P', b'N') => {
                    if version == 1 && data.len() == 16 {
                        let hi = u64::from(le32dec(&data[0..4]).unwrap_or(0));
                        let lo = u64::from(le32dec(&data[8..12]).unwrap_or(0));
                        self.files[file_id.0].rdev = (hi << 32) | lo;
                        self.seen_rockridge = true;
                    }
                }
                (b'P', b'X') => {
                    if version == 1 {
                        let f = &mut self.files[file_id.0];
                        if data.len() >= 8 {
                            f.mode = le32dec(&data[0..4]).unwrap_or(0);
                        }
                        if data.len() >= 16 {
                            f.nlinks = le32dec(&data[8..12]).unwrap_or(0);
                        }
                        if data.len() >= 24 {
                            f.uid = le32dec(&data[16..20]).unwrap_or(0);
                        }
                        if data.len() >= 32 {
                            f.gid = le32dec(&data[24..28]).unwrap_or(0);
                        }
                        if data.len() >= 40 {
                            f.number = i64::from(le32dec(&data[32..36]).unwrap_or(0));
                        }
                        self.seen_rockridge = true;
                    }
                }
                (b'R', b'E') => {
                    if version == 1 {
                        self.files[file_id.0].re = true;
                        self.seen_rockridge = true;
                    }
                }
                (b'R', b'R') => {
                    // Obsolete RRIP field; ignored.
                }
                (b'S', b'L') => {
                    if version == 1 {
                        parse_rockridge_sl1(&mut self.files[file_id.0], data);
                        self.seen_rockridge = true;
                    }
                }
                (b'S', b'T') => {
                    if version == 1 && data.is_empty() {
                        self.seen_susp = false;
                        self.seen_rockridge = false;
                        return Ok(ArchiveStatus::Ok);
                    }
                }
                (b'T', b'F') => {
                    if version == 1 {
                        parse_rockridge_tf1(&mut self.files[file_id.0], data);
                        self.seen_rockridge = true;
                    }
                }
                (b'Z', b'F') if version == 1 => {
                    parse_rockridge_zf1(&mut self.files[file_id.0], data);
                }
                _ => {}
            }

            p = &p[entry_len..];
            entry_seen = true;
        }

        if entry_seen {
            Ok(ArchiveStatus::Ok)
        } else {
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Tried to parse Rockridge extensions, but none found",
            );
            Ok(ArchiveStatus::Warn)
        }
    }

    fn register_ce(
        &mut self,
        ctx: &mut ReadContext<'_>,
        location: u32,
        file_id: FileId,
    ) -> ArchiveResult<()> {
        let f = &self.files[file_id.0];
        let lbs = self.logical_block_size as u64;
        let ce_span = u64::from(f.ce_offset) + u64::from(f.ce_size);
        let offset = u64::from(location).checked_mul(lbs);
        let ce_end = offset.and_then(|o| o.checked_add(ce_span));

        let invalid = match (offset, ce_end) {
            (Some(off), Some(end)) => {
                ((f.mode & AE_IFMT) == AE_IFREG && off >= f.offset)
                    || off < self.current_position
                    || ce_span > lbs
                    || end > self.volume_size
            }
            _ => true,
        };

        if invalid {
            return Err(fatal_err(
                ctx,
                ARCHIVE_ERRNO_MISC,
                "Invalid parameter in SUSP \"CE\" extension",
            ));
        }

        if self.read_ce_req.len() >= MAX_CE_REQUESTS {
            return Err(fatal_err(
                ctx,
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Too many SUSP \"CE\" continuation requests",
            ));
        }

        let seq = self.ce_seq;
        self.ce_seq = self.ce_seq.wrapping_add(1);
        self.read_ce_req.push(CeReqItem {
            offset: offset.unwrap_or(0),
            seq,
            file_id,
        });
        Ok(())
    }

    fn read_ce(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let step = self.logical_block_size;
        let mut block_buf = [0u8; LOGICAL_BLOCK_SIZE];

        while self
            .read_ce_req
            .peek()
            .is_some_and(|req| req.offset == self.current_position)
        {
            {
                let peeked = ctx.peek(step)?;
                if peeked.len() < step {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_MISC,
                        "Failed to read full block when scanning ISO9660 directory list",
                    ));
                }
                block_buf[..step].copy_from_slice(&peeked[..step]);
            }

            while let Some(req) = self.read_ce_req.peek().copied() {
                if req.offset != self.current_position {
                    break;
                }
                let (ce_off, ce_sz, ce_prev_end) = {
                    let f = &self.files[req.file_id.0];
                    (
                        usize::try_from(f.ce_offset).unwrap_or(usize::MAX),
                        usize::try_from(f.ce_size).unwrap_or(usize::MAX),
                        f.ce_processed_end,
                    )
                };
                let Some(ce_local_end) = ce_off.checked_add(ce_sz) else {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Malformed CE information",
                    ));
                };
                if ce_local_end > step {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Malformed CE information",
                    ));
                }
                let ce_start = req.offset.saturating_add(ce_off as u64);
                let ce_end = ce_start.saturating_add(ce_sz as u64);
                if ce_start < ce_prev_end {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_MISC,
                        "Invalid parameter in SUSP \"CE\" extension",
                    ));
                }

                self.files[req.file_id.0].ce_processed_end = ce_end;
                self.read_ce_req.pop();

                let r = self.parse_rockridge(ctx, req.file_id, &block_buf[ce_off..ce_local_end])?;
                if r != ArchiveStatus::Ok {
                    return Err(ArchiveError::fatal(
                        ctx.errno(),
                        ctx.error_string()
                            .unwrap_or("Failed to parse Rockridge CE extension")
                            .to_owned(),
                    ));
                }
            }

            // Consume only after all CE entries in this block are parsed so
            // nested CE registrations check the correct `current_position`.
            ctx.consume(step as u64)?;
            self.current_position =
                self.current_position
                    .checked_add(step as u64)
                    .ok_or_else(|| {
                        fatal_err(ctx, ARCHIVE_ERRNO_MISC, "ISO9660 stream offset overflow")
                    })?;
        }

        Ok(())
    }

    fn rede_add_entry(&mut self, file_id: FileId) -> Result<(), ()> {
        // Floyd's cycle detection over the `parent` chain while searching for
        // the enclosing `RE` ancestor.
        let mut re = self.files[file_id.0].parent;
        let mut slow = re;
        let mut slow_turn = false;

        while let Some(r_id) = re {
            if self.files[r_id.0].re {
                self.files[r_id.0].rede_files.push_back(file_id);
                return Ok(());
            }
            re = self.files[r_id.0].parent;
            if slow_turn {
                slow = slow.and_then(|s| self.files[s.0].parent);
                if re == slow {
                    return Err(());
                }
            }
            slow_turn = !slow_turn;
        }
        Err(())
    }

    fn next_cache_entry(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<NextEntryOutcome> {
        if let Some(fid) = self.cache_files.pop_front() {
            return Ok(NextEntryOutcome::Entry(fid));
        }

        let mut file_id: FileId;
        loop {
            let Some(next_id) = self.next_pending() else {
                // Expose any unresolved `RE` directories and `rr_moved` at EOF.
                if !self.re_files.is_empty() {
                    if let Some(rrm) = self.rr_moved {
                        if self.files[rrm.0].rr_moved_has_re_only {
                            self.cache_files.push_back(rrm);
                        }
                    }
                }
                while let Some(re_id) = self.re_files.pop_front() {
                    while let Some(d_id) = self.files[re_id.0].rede_files.pop_front() {
                        self.cache_files.push_back(d_id);
                    }
                }
                if let Some(fid) = self.cache_files.pop_front() {
                    return Ok(NextEntryOutcome::Entry(fid));
                }
                return Ok(NextEntryOutcome::Eof);
            };
            file_id = next_id;

            let cl_offset = self.files[file_id.0].cl_offset;
            if cl_offset != 0 {
                let cl_parent = self.files[file_id.0].parent;
                let mut nested_re = false;
                let re_count = self.re_files.len();

                for _ in 0..re_count {
                    let Some(re_id) = self.re_files.pop_front() else {
                        break;
                    };
                    if self.files[re_id.0].offset == cl_offset {
                        if let Some(old_parent) = self.files[re_id.0].parent {
                            self.files[old_parent.0].subdirs =
                                self.files[old_parent.0].subdirs.saturating_sub(1);
                        }
                        self.files[re_id.0].parent = cl_parent;
                        self.files[re_id.0].re = false;

                        let parent_re_desc = cl_parent
                            .is_some_and(|p| self.files[p.0].re || self.files[p.0].re_descendant);
                        if parent_re_desc {
                            nested_re = true;
                            self.files[re_id.0].re_descendant = true;
                            if self.rede_add_entry(re_id).is_err() {
                                return Err(fatal_err(
                                    ctx,
                                    ARCHIVE_ERRNO_MISC,
                                    format!(
                                        "Failed to connect 'CL' pointer to 'RE' rr_moved pointer of Rockridge extensions: current position = {}, CL offset = {}",
                                        self.current_position, cl_offset
                                    ),
                                ));
                            }
                            while let Some(d_id) = self.files[re_id.0].rede_files.pop_front() {
                                if self.rede_add_entry(d_id).is_err() {
                                    return Err(fatal_err(
                                        ctx,
                                        ARCHIVE_ERRNO_MISC,
                                        format!(
                                            "Failed to connect 'CL' pointer to 'RE' rr_moved pointer of Rockridge extensions: current position = {}, CL offset = {}",
                                            self.current_position, cl_offset
                                        ),
                                    ));
                                }
                            }
                            break;
                        }

                        // Replace CL placeholder with the relocated RE directory
                        // and release its deferred descendants.
                        file_id = re_id;
                        while let Some(d_id) = self.files[file_id.0].rede_files.pop_front() {
                            self.cache_files.push_back(d_id);
                        }
                        break;
                    } else {
                        self.re_files.push_back(re_id);
                    }
                }
                if nested_re {
                    continue;
                }
            } else if (self.files[file_id.0].mode & AE_IFMT) == AE_IFDIR {
                let r = self.read_children(ctx, file_id)?;
                if r != ArchiveStatus::Ok {
                    return Ok(NextEntryOutcome::Warn);
                }

                let (is_rr_moved, has_re_only, is_re, is_re_desc) = {
                    let f = &self.files[file_id.0];
                    (f.rr_moved, f.rr_moved_has_re_only, f.re, f.re_descendant)
                };
                if is_rr_moved {
                    if has_re_only {
                        continue;
                    }
                } else if is_re {
                    self.re_files.push_back(file_id);
                    continue;
                } else if is_re_desc && self.rede_add_entry(file_id).is_ok() {
                    continue;
                }
            }
            break;
        }

        let (mode, number) = {
            let f = &self.files[file_id.0];
            (f.mode, f.number)
        };
        if (mode & AE_IFMT) != AE_IFREG || number == -1 {
            return Ok(NextEntryOutcome::Entry(file_id));
        }

        // Group regular files sharing the same serial/extent number so hardlink
        // counts (`nlinks`) are exact before emitting the first link.
        let mut count = 0u32;
        self.cache_files.clear();
        let mut empty_files: VecDeque<FileId> = VecDeque::new();

        while let Some(peek_num) = self.peek_pending_number() {
            if peek_num != -1 && peek_num != number {
                break;
            }
            if self.files[file_id.0].number == -1 {
                empty_files.push_back(file_id);
            } else {
                count = count.saturating_add(1);
                self.cache_files.push_back(file_id);
            }
            let Some(next_id) = self.next_pending() else {
                break;
            };
            file_id = next_id;
        }

        if count == 0 {
            return Ok(NextEntryOutcome::Entry(file_id));
        }

        if self.files[file_id.0].number == -1 {
            empty_files.push_back(file_id);
        } else {
            count = count.saturating_add(1);
            self.cache_files.push_back(file_id);
        }

        if count > 1 {
            for &cid in &self.cache_files {
                self.files[cid.0].nlinks = count;
            }
        }

        self.cache_files.extend(empty_files);
        match self.cache_files.pop_front() {
            Some(fid) => Ok(NextEntryOutcome::Entry(fid)),
            None => Ok(NextEntryOutcome::Eof),
        }
    }

    fn next_entry_seek(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<NextEntryOutcome> {
        let fid = match self.next_cache_entry(ctx)? {
            NextEntryOutcome::Entry(fid) => fid,
            other => return Ok(other),
        };

        // Do not seek for zero-length entries.
        if self.files[fid.0].size == 0 {
            self.files[fid.0].offset = self.current_position;
        }

        let target_offset = self.files[fid.0].offset;
        if self.current_position < target_offset {
            let step = target_offset - self.current_position;
            ctx.consume(step)?;
            self.current_position = target_offset;
        }

        Ok(NextEntryOutcome::Entry(fid))
    }

    fn build_pathname(&self, file_id: FileId, out: &mut Vec<u8>) -> Result<(), ()> {
        out.clear();
        let mut chain = Vec::new();
        let mut cur = Some(file_id);
        let mut depth = 0usize;

        while let Some(id) = cur {
            if depth > MAX_DIR_DEPTH {
                return Err(());
            }
            chain.push(id);
            let parent = self.files[id.0].parent;
            if let Some(pid) = parent {
                if !self.files[pid.0].name.is_empty() {
                    cur = Some(pid);
                    depth += 1;
                    continue;
                }
            }
            break;
        }

        for (idx, &id) in chain.iter().rev().enumerate() {
            if idx > 0 {
                if out.len() + 1 > MAX_PATHNAME_BYTES {
                    return Err(());
                }
                out.push(b'/');
            }
            let name = &self.files[id.0].name;
            if name.is_empty() {
                if out.len() + 1 > MAX_PATHNAME_BYTES {
                    return Err(());
                }
                out.push(b'.');
            } else {
                if out
                    .len()
                    .checked_add(name.len())
                    .is_none_or(|n| n > MAX_PATHNAME_BYTES)
                {
                    return Err(());
                }
                out.extend_from_slice(name);
            }
        }
        Ok(())
    }

    fn build_pathname_utf16be(&self, file_id: FileId, out: &mut Vec<u8>) -> Result<(), ()> {
        out.clear();
        let mut chain = Vec::new();
        let mut cur = Some(file_id);
        let mut depth = 0usize;

        while let Some(id) = cur {
            if depth > MAX_DIR_DEPTH {
                return Err(());
            }
            chain.push(id);
            let parent = self.files[id.0].parent;
            if let Some(pid) = parent {
                if !self.files[pid.0].utf16be_name.is_empty() {
                    cur = Some(pid);
                    depth += 1;
                    continue;
                }
            }
            break;
        }

        for (idx, &id) in chain.iter().rev().enumerate() {
            if idx > 0 {
                if out.len() + 2 > UTF16_NAME_MAX {
                    return Err(());
                }
                out.push(0);
                out.push(b'/');
            }
            let name = &self.files[id.0].utf16be_name;
            if name.is_empty() {
                if out.len() + 2 > UTF16_NAME_MAX {
                    return Err(());
                }
                out.push(0);
                out.push(b'.');
            } else {
                if out
                    .len()
                    .checked_add(name.len())
                    .is_none_or(|n| n > UTF16_NAME_MAX)
                {
                    return Err(());
                }
                out.extend_from_slice(name);
            }
        }
        Ok(())
    }

    fn zisofs_read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        // Phase 1: initialize zisofs header (16 bytes) and block pointer table.
        while !self.entry_zisofs.initialized {
            let log2_bs = self.entry_zisofs.pz_log2_bs;
            let block_size = 1usize << usize::from(log2_bs);
            let uncomp_size = self.entry_zisofs.pz_uncompressed_size;
            let ceil = uncomp_size
                .checked_add((block_size as u64) - 1)
                .map(|v| v >> u32::from(log2_bs))
                .ok_or_else(|| {
                    fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Illegal zisofs uncompressed size",
                    )
                })?;
            let xsize = ceil
                .checked_add(1)
                .and_then(|v| v.checked_mul(4))
                .and_then(|v| usize::try_from(v).ok())
                .ok_or_else(|| {
                    fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Illegal zisofs block pointer table size",
                    )
                })?;

            self.entry_zisofs.block_pointers_size = xsize;
            if self.entry_zisofs.block_pointers.len() < xsize {
                self.entry_zisofs.block_pointers.resize(xsize, 0);
            }
            self.entry_zisofs.uncompressed_buffer_size = block_size;

            if self.entry_bytes_remaining == 0 {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated zisofs file body",
                ));
            }

            let consumed_now = {
                let avail_slice = ctx.peek(1)?;
                if avail_slice.is_empty() {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Truncated zisofs file body",
                    ));
                }
                let max_take = avail_slice
                    .len()
                    .min(usize::try_from(self.entry_bytes_remaining).unwrap_or(usize::MAX));
                let mut p = &avail_slice[..max_take];
                let mut consumed = 0usize;

                if self.entry_zisofs.header_avail < self.entry_zisofs.header.len() {
                    let need = self.entry_zisofs.header.len() - self.entry_zisofs.header_avail;
                    let take = p.len().min(need);
                    self.entry_zisofs.header
                        [self.entry_zisofs.header_avail..self.entry_zisofs.header_avail + take]
                        .copy_from_slice(&p[..take]);
                    self.entry_zisofs.header_avail += take;
                    p = &p[take..];
                    consumed += take;
                }

                if !self.entry_zisofs.header_passed
                    && self.entry_zisofs.header_avail == self.entry_zisofs.header.len()
                {
                    let h = &self.entry_zisofs.header;
                    let bad = h[0..8] != ZISOFS_MAGIC
                        || u64::from(le32dec(&h[8..12]).unwrap_or(0))
                            != self.entry_zisofs.pz_uncompressed_size
                        || h[12] != 4
                        || h[13] != self.entry_zisofs.pz_log2_bs;
                    if bad {
                        return Err(fatal_err(
                            ctx,
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Illegal zisofs file body",
                        ));
                    }
                    self.entry_zisofs.header_passed = true;
                }

                if self.entry_zisofs.header_passed
                    && self.entry_zisofs.block_pointers_avail
                        < self.entry_zisofs.block_pointers_size
                {
                    let need = self.entry_zisofs.block_pointers_size
                        - self.entry_zisofs.block_pointers_avail;
                    let take = p.len().min(need);
                    let dst_start = self.entry_zisofs.block_pointers_avail;
                    self.entry_zisofs.block_pointers[dst_start..dst_start + take]
                        .copy_from_slice(&p[..take]);
                    self.entry_zisofs.block_pointers_avail += take;
                    consumed += take;
                    if self.entry_zisofs.block_pointers_avail
                        == self.entry_zisofs.block_pointers_size
                    {
                        self.entry_zisofs.block_off = 0;
                        self.entry_zisofs.block_avail = 0;
                        self.entry_zisofs.initialized = true;
                    }
                }
                consumed
            };

            if consumed_now > 0 {
                ctx.consume(consumed_now as u64)?;
                self.entry_bytes_remaining -= consumed_now as u64;
                self.current_position += consumed_now as u64;
                self.entry_zisofs.pz_offset += consumed_now as u64;
            }
        }

        // Phase 2: decode compressed or sparse-zero blocks.
        loop {
            if self.entry_zisofs.block_avail == 0 {
                if self.entry_zisofs.block_off + 4 >= self.entry_zisofs.block_pointers_size {
                    if self.entry_bytes_remaining == 0 {
                        buf.clear();
                        return Ok(ReadDataStatus::Eof {
                            offset: self.entry_sparse_offset,
                        });
                    }
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Illegal zisofs block pointers",
                    ));
                }
                let bo = self.entry_zisofs.block_off;
                let bst = le32dec(&self.entry_zisofs.block_pointers[bo..bo + 4]).unwrap_or(0);
                let bed = le32dec(&self.entry_zisofs.block_pointers[bo + 4..bo + 8]).unwrap_or(0);
                if u64::from(bst) != self.entry_zisofs.pz_offset {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Illegal zisofs block pointers(cannot seek)",
                    ));
                }
                if bed < bst {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Illegal zisofs block pointers",
                    ));
                }
                self.entry_zisofs.block_avail = bed - bst;
                self.entry_zisofs.block_off += 4;
                self.entry_zisofs.stream.reset();
                self.entry_zisofs.stream_finished = false;
            }

            // All-zero sparse zisofs block.
            if self.entry_zisofs.block_avail == 0 {
                let rem_uncomp = self
                    .entry_zisofs
                    .pz_uncompressed_size
                    .saturating_sub(self.entry_sparse_offset as u64);
                let out_len = self
                    .entry_zisofs
                    .uncompressed_buffer_size
                    .min(usize::try_from(rem_uncomp).unwrap_or(usize::MAX));
                if out_len == 0 {
                    continue;
                }
                buf.clear();
                buf.resize(out_len, 0);
                let offset = self.entry_sparse_offset;
                self.entry_sparse_offset = self.entry_sparse_offset.saturating_add(out_len as i64);
                return Ok(ReadDataStatus::Data {
                    offset,
                    len: out_len,
                });
            }

            // Compressed zisofs block: feed available input into zlib inflate.
            if self.entry_bytes_remaining == 0 {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Truncated zisofs file body",
                ));
            }

            let out_cap = self.entry_zisofs.uncompressed_buffer_size;
            buf.resize(out_cap, 0);

            let (consumed, produced, finished) = {
                let avail_slice = ctx.peek(1)?;
                if avail_slice.is_empty() {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Truncated zisofs file body",
                    ));
                }
                let take = avail_slice
                    .len()
                    .min(usize::try_from(self.entry_bytes_remaining).unwrap_or(usize::MAX))
                    .min(self.entry_zisofs.block_avail as usize);

                let step = self
                    .entry_zisofs
                    .stream
                    .decompress(&avail_slice[..take], buf, false)
                    .map_err(|err| {
                        fatal_err(
                            ctx,
                            ARCHIVE_ERRNO_MISC,
                            format!("zisofs decompression failed: {}", err.message()),
                        )
                    })?;
                (step.consumed, step.produced, step.finished)
            };

            if consumed > 0 {
                ctx.consume(consumed as u64)?;
                self.entry_bytes_remaining -= consumed as u64;
                self.current_position += consumed as u64;
                self.entry_zisofs.pz_offset += consumed as u64;
                self.entry_zisofs.block_avail -= consumed as u32;
            }
            if finished {
                self.entry_zisofs.stream_finished = true;
            }

            // Enforce per-block and per-entry uncompressed output bounds to
            // prevent crafted zisofs streams from expanding unboundedly.
            if self.entry_zisofs.stream.total_out()
                > self.entry_zisofs.uncompressed_buffer_size as u64
            {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "zisofs block exceeds declared block size",
                ));
            }
            let cur_offset = u64::try_from(self.entry_sparse_offset).unwrap_or(u64::MAX);
            if cur_offset
                .checked_add(produced as u64)
                .is_none_or(|end| end > self.entry_zisofs.pz_uncompressed_size)
            {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "zisofs decompressed data exceeds declared uncompressed size",
                ));
            }

            // Verify stream reached Z_STREAM_END once all block bytes are consumed.
            if self.entry_zisofs.block_avail == 0 && !self.entry_zisofs.stream_finished {
                let mut probe = [0u8; 1];
                let probe_step = self
                    .entry_zisofs
                    .stream
                    .decompress(&[], &mut probe, true)
                    .map_err(|err| {
                        fatal_err(
                            ctx,
                            ARCHIVE_ERRNO_MISC,
                            format!("zisofs decompression failed: {}", err.message()),
                        )
                    })?;
                if self.entry_zisofs.stream.total_out()
                    > self.entry_zisofs.uncompressed_buffer_size as u64
                {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "zisofs block exceeds declared block size",
                    ));
                }
                if probe_step.finished && probe_step.produced == 0 {
                    self.entry_zisofs.stream_finished = true;
                } else {
                    return Err(fatal_err(
                        ctx,
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Truncated zisofs block",
                    ));
                }
            }

            if produced > 0 {
                buf.truncate(produced);
                let offset = self.entry_sparse_offset;
                self.entry_sparse_offset = self.entry_sparse_offset.saturating_add(produced as i64);
                return Ok(ReadDataStatus::Data {
                    offset,
                    len: produced,
                });
            }

            if consumed == 0 {
                let msg = if self.entry_zisofs.stream_finished {
                    "Illegal zisofs block trailing data"
                } else {
                    "Truncated zisofs block"
                };
                return Err(fatal_err(ctx, ARCHIVE_ERRNO_FILE_FORMAT, msg));
            }
        }
    }
}

enum NextEntryOutcome {
    Entry(FileId),
    Warn,
    Eof,
}

impl ReadFormat for Iso9660ReadFormat {
    fn name(&self) -> &str {
        "iso9660"
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, best_bid: i32) -> ArchiveResult<i32> {
        if best_bid > 48 {
            return Ok(-1);
        }

        self.reset_bid_state();

        let peek_want = RESERVED_AREA + 8 * LOGICAL_BLOCK_SIZE;
        let buf = ctx.peek(peek_want)?;
        if buf.len() < RESERVED_AREA + 2 * LOGICAL_BLOCK_SIZE {
            return Ok(-1);
        }

        let mut rem = &buf[RESERVED_AREA..];
        let mut seen_terminator = false;

        while rem.len() >= LOGICAL_BLOCK_SIZE {
            let h = &rem[..LOGICAL_BLOCK_SIZE];
            rem = &rem[LOGICAL_BLOCK_SIZE..];

            // Undefined Volume Descriptor Type (4..=254).
            if h[0] >= 4 && h[0] <= 254 {
                return Ok(0);
            }
            // Standard Identifier must be "CD001".
            if &h[PVD_ID_OFFSET..PVD_ID_OFFSET + 5] != b"CD001" {
                return Ok(0);
            }
            if self.is_pvd(h) {
                continue;
            }
            if self.joliet.location == 0 && self.is_joliet_svd(h) {
                continue;
            }
            if is_boot_record(h) {
                continue;
            }
            if is_evd(h) {
                continue;
            }
            if is_svd(h) {
                continue;
            }
            if self.is_volume_partition(h) {
                continue;
            }
            if is_vd_set_terminator(h) {
                seen_terminator = true;
                break;
            }
            return Ok(0);
        }

        if seen_terminator && self.primary.location > SYSTEM_AREA_BLOCK {
            return Ok(48);
        }
        Ok(0)
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        if key == "joliet" {
            self.opt_support_joliet = match value {
                None | Some("off" | "ignore" | "disable" | "0") => false,
                Some(_) => true,
            };
            return Ok(OptionOutcome::Ok);
        }
        if key == "rockridge" || key == "Rockridge" {
            self.opt_support_rockridge = value.is_some();
            return Ok(OptionOutcome::Ok);
        }
        Ok(OptionOutcome::UnknownOption)
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut rd_r = ArchiveStatus::Ok;

        // Clear per-entry data/zisofs/multi-extent state before any early
        // return so unread state from a previous entry can never leak into a
        // subsequent hardlink, warned, or EOF entry.
        self.entry_zisofs.reset_for_entry(false, 0, 0);
        self.entry_content_file = None;
        self.entry_content_idx = 0;
        self.entry_bytes_remaining = 0;
        self.entry_sparse_offset = 0;

        if ctx.format() == FormatCode::NONE {
            ctx.set_format(FormatCode::ISO9660, "ISO9660");
        }

        if self.current_position == 0 {
            self.choose_volume(ctx)?;
        }

        let file_id = match self.next_entry_seek(ctx)? {
            NextEntryOutcome::Entry(fid) => fid,
            NextEntryOutcome::Warn => return Ok(ArchiveStatus::Warn),
            NextEntryOutcome::Eof => return Ok(ArchiveStatus::Eof),
        };

        if self.seen_joliet != 0 {
            if self.sconv_utf16be.is_none() {
                let sconv = StringConv::from_charset("UTF-16BE", true)?;
                self.sconv_utf16be = Some(sconv);
            }
            let mut path_buf = std::mem::take(&mut self.utf16be_path);
            let build_res = self.build_pathname_utf16be(file_id, &mut path_buf);
            self.utf16be_path = path_buf;
            if build_res.is_err() {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Pathname is too long",
                ));
            }
            if let Some(sconv) = self.sconv_utf16be.as_ref() {
                let conv = sconv.convert(&self.utf16be_path)?;
                entry.set_pathname_bytes(&conv.bytes);
                if conv.had_errors {
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Pathname cannot be converted from {} to current locale",
                            sconv.charset_name()
                        ),
                    );
                    rd_r = ArchiveStatus::Warn;
                }
            }
        } else {
            let mut path_buf = std::mem::take(&mut self.pathname);
            let build_res = self.build_pathname(file_id, &mut path_buf);
            self.pathname = path_buf;
            if build_res.is_err() {
                return Err(fatal_err(
                    ctx,
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Pathname is too long",
                ));
            }
            entry.set_pathname_bytes(&self.pathname);
        }

        let (
            file_offset,
            file_size,
            file_mode,
            file_uid,
            file_gid,
            file_nlinks,
            file_time_is_set,
            file_birthtime,
            file_mtime,
            file_ctime,
            file_atime,
            file_rdev,
            file_number,
            file_pz,
            file_pz_log2_bs,
            file_pz_uncomp,
            file_subdirs,
            has_contents,
            first_content_size,
        ) = {
            let f = &self.files[file_id.0];
            (
                f.offset,
                f.size,
                f.mode,
                f.uid,
                f.gid,
                f.nlinks,
                f.time_is_set,
                f.birthtime,
                f.mtime,
                f.ctime,
                f.atime,
                f.rdev,
                f.number,
                f.pz,
                f.pz_log2_bs,
                f.pz_uncompressed_size,
                f.subdirs,
                !f.contents.is_empty(),
                f.contents.first().map_or(0, |c| c.size),
            )
        };

        self.entry_bytes_remaining = file_size;
        self.entry_sparse_offset = 0;

        if file_offset
            .checked_add(file_size)
            .is_none_or(|end| end > self.volume_size)
        {
            ctx.set_error(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "File is beyond end-of-media: {}",
                    entry.pathname_lossy().unwrap_or_default()
                ),
            );
            self.entry_bytes_remaining = 0;
            return Ok(ArchiveStatus::Warn);
        }

        entry.set_mode(file_mode);
        entry.set_uid(i64::from(file_uid));
        entry.set_gid(i64::from(file_gid));
        entry.set_nlink(file_nlinks);

        if (file_time_is_set & BIRTHTIME_IS_SET) != 0 {
            entry.set_birthtime(file_birthtime, 0);
        } else {
            entry.unset_birthtime();
        }
        if (file_time_is_set & MTIME_IS_SET) != 0 {
            entry.set_mtime(file_mtime, 0);
        } else {
            entry.unset_mtime();
        }
        if (file_time_is_set & CTIME_IS_SET) != 0 {
            entry.set_ctime(file_ctime, 0);
        } else {
            entry.unset_ctime();
        }
        if (file_time_is_set & ATIME_IS_SET) != 0 {
            entry.set_atime(file_atime, 0);
        } else {
            entry.unset_atime();
        }

        entry.set_rdev(file_rdev);
        entry.set_size(i64::try_from(self.entry_bytes_remaining).unwrap_or(i64::MAX));
        if let Some(ref sym) = self.files[file_id.0].symlink {
            entry.set_symlink_bytes(sym);
        }

        // Duplicate serial number -> emit as hardlink to previous entry.
        if file_number != -1 && file_number == self.previous_number {
            if self.seen_joliet != 0 {
                if let Some(sconv) = self.sconv_utf16be.as_ref() {
                    let conv = sconv.convert(&self.utf16be_previous_path)?;
                    entry.set_hardlink_bytes(&conv.bytes);
                    if conv.had_errors {
                        ctx.set_error(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!(
                                "Linkname cannot be converted from {} to current locale",
                                sconv.charset_name()
                            ),
                        );
                        rd_r = ArchiveStatus::Warn;
                    }
                }
            } else {
                entry.set_hardlink_bytes(&self.previous_pathname);
            }
            entry.unset_size();
            self.entry_bytes_remaining = 0;
            self.entry_content_file = None;
            return Ok(rd_r);
        }

        // Out-of-order regular file: attempt backward seek on seekable inputs.
        if (file_mode & AE_IFMT) != AE_IFDIR && file_offset < self.current_position {
            let seek_res = i64::try_from(file_offset)
                .ok()
                .and_then(|off| ctx.seek(off, SeekWhence::Start).ok());
            match seek_res {
                Some(pos) if pos == file_offset => {
                    self.current_position = pos;
                }
                _ => {
                    ctx.set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "Ignoring out-of-order file @{:x} ({}) {} < {}",
                            file_number as u64,
                            String::from_utf8_lossy(&self.pathname),
                            file_offset,
                            self.current_position
                        ),
                    );
                    self.entry_bytes_remaining = 0;
                    self.entry_content_file = None;
                    return Ok(ArchiveStatus::Warn);
                }
            }
        }

        // Initialize zisofs state if this entry is compressed.
        self.entry_zisofs
            .reset_for_entry(file_pz, file_pz_log2_bs, file_pz_uncomp);
        if file_pz {
            entry.set_size(i64::try_from(file_pz_uncomp).unwrap_or(i64::MAX));
        }

        self.previous_number = file_number;
        if self.seen_joliet != 0 {
            self.utf16be_previous_path.clear();
            self.utf16be_previous_path
                .extend_from_slice(&self.utf16be_path);
        } else {
            self.previous_pathname.clear();
            self.previous_pathname.extend_from_slice(&self.pathname);
        }

        if has_contents {
            self.entry_content_file = Some(file_id);
            self.entry_content_idx = 0;
            self.entry_bytes_remaining = first_content_size;
        } else {
            self.entry_content_file = None;
            self.entry_content_idx = 0;
        }

        if entry.filetype() == AE_IFDIR {
            entry.set_nlink(2u32.saturating_add(file_subdirs));
            self.entry_bytes_remaining = 0;
            self.entry_content_file = None;
        }

        Ok(rd_r)
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        // Handle trailing sparse zero blocks in a zisofs entry even after all
        // compressed bytes have been consumed.
        if self.entry_bytes_remaining == 0 && self.entry_zisofs.has_pending_zero_block() {
            return self.zisofs_read_data(ctx, buf);
        }

        while self.entry_bytes_remaining == 0 {
            let Some(fid) = self.entry_content_file else {
                buf.clear();
                return Ok(ReadDataStatus::Eof {
                    offset: self.entry_sparse_offset,
                });
            };
            self.entry_content_idx += 1;
            let Some(con) = self.files[fid.0]
                .contents
                .get(self.entry_content_idx)
                .copied()
            else {
                self.entry_content_file = None;
                buf.clear();
                return Ok(ReadDataStatus::Eof {
                    offset: self.entry_sparse_offset,
                });
            };
            if self.current_position < con.offset {
                let step = con.offset - self.current_position;
                ctx.consume(step)?;
                self.current_position = con.offset;
            }
            if con.offset < self.current_position {
                ctx.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "Ignoring out-of-order file ({}) {} < {}",
                        String::from_utf8_lossy(&self.pathname),
                        con.offset,
                        self.current_position
                    ),
                );
                buf.clear();
                return Ok(ReadDataStatus::Warn {
                    offset: self.entry_sparse_offset,
                    len: 0,
                });
            }
            self.entry_bytes_remaining = con.size;
        }

        if self.entry_zisofs.pz {
            return self.zisofs_read_data(ctx, buf);
        }

        let to_read = {
            let avail = ctx.peek(1)?;
            if avail.is_empty() {
                return Err(fatal_err(ctx, ARCHIVE_ERRNO_MISC, "Truncated input file"));
            }
            let take = avail
                .len()
                .min(usize::try_from(self.entry_bytes_remaining).unwrap_or(usize::MAX))
                .min(READ_DATA_CHUNK_MAX);
            buf.clear();
            buf.extend_from_slice(&avail[..take]);
            take
        };

        ctx.consume(to_read as u64)?;
        let offset = self.entry_sparse_offset;
        self.entry_sparse_offset = self.entry_sparse_offset.saturating_add(to_read as i64);
        self.entry_bytes_remaining -= to_read as u64;
        self.current_position += to_read as u64;
        Ok(ReadDataStatus::Data {
            offset,
            len: to_read,
        })
    }

    fn read_data_skip(&mut self, _ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        // `read_header` / `next_entry_seek` explicitly advances to the next
        // entry offset, so skipping here is a no-op (matching C libarchive).
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.files.clear();
        self.pending_files.clear();
        self.read_ce_req.clear();
        self.cache_files.clear();
        self.re_files.clear();
        self.pathname.clear();
        self.previous_pathname.clear();
        self.utf16be_path.clear();
        self.utf16be_previous_path.clear();
        self.entry_zisofs.block_pointers.clear();
        Ok(())
    }
}

/// Stateless factory for [`Iso9660ReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct Iso9660ReadFormatFactory;

impl ReadFormatFactory for Iso9660ReadFormatFactory {
    fn name(&self) -> &'static str {
        "iso9660"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::ISO9660
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(Iso9660ReadFormat::new())
    }
}

// ---------------------------------------------------------------------------
// Pure helper functions (volume descriptors, Rock Ridge fields, dates)
// ---------------------------------------------------------------------------

fn fatal_err(ctx: &mut ReadContext<'_>, errno: i32, msg: impl Into<String>) -> ArchiveError {
    let message = msg.into();
    ctx.set_error(errno, message.clone());
    ArchiveError::fatal(errno, message)
}

#[inline]
fn is_null(h: &[u8], offset: usize, bytes: usize) -> bool {
    let Some(slice) = h.get(offset..offset + bytes) else {
        return false;
    };
    slice.iter().all(|&b| b == 0)
}

#[inline]
fn is_valid_logical_block_size(lbs: usize) -> bool {
    matches!(lbs, 512 | 1024 | 2048)
}

#[inline]
fn is_valid_723(p: &[u8]) -> bool {
    p.len() >= 4 && p[0] == p[3] && p[1] == p[2]
}

#[inline]
fn is_valid_733(p: &[u8]) -> bool {
    p.len() >= 8 && p[0] == p[7] && p[1] == p[6] && p[2] == p[5] && p[3] == p[4]
}

#[inline]
fn is_boot_record(h: &[u8]) -> bool {
    h.len() >= 7 && h[0] == 0 && h[6] == 1
}

#[inline]
fn is_vd_set_terminator(h: &[u8]) -> bool {
    h.len() >= LOGICAL_BLOCK_SIZE
        && h[0] == 255
        && h[6] == 1
        && is_null(h, 7, LOGICAL_BLOCK_SIZE - 7)
}

fn is_root_directory_record(p: &[u8]) -> bool {
    if p.len() < 34 {
        return false;
    }
    if p[DR_LENGTH_OFFSET] < 34 || p[DR_LENGTH_OFFSET] > 68 {
        return false;
    }
    if !is_valid_733(&p[DR_EXTENT_OFFSET..]) || !is_valid_733(&p[DR_SIZE_OFFSET..]) {
        return false;
    }
    // Bit 1: directory (1); bits 2,3,7 must be 0.
    if (p[DR_FLAGS_OFFSET] & 0x8E) != 0x02 {
        return false;
    }
    if !is_valid_723(&p[DR_VOLUME_SEQUENCE_NUMBER_OFFSET..]) {
        return false;
    }
    p[DR_NAME_LEN_OFFSET] == 1 && p[DR_NAME_OFFSET] == 0
}

fn is_svd(h: &[u8]) -> bool {
    if h.len() < LOGICAL_BLOCK_SIZE {
        return false;
    }
    if h[SVD_TYPE_OFFSET] != 2 {
        return false;
    }
    if !is_null(h, SVD_RESERVED1_OFFSET, SVD_RESERVED1_SIZE)
        || !is_null(h, SVD_RESERVED2_OFFSET, SVD_RESERVED2_SIZE)
        || !is_null(h, SVD_RESERVED3_OFFSET, SVD_RESERVED3_SIZE)
    {
        return false;
    }
    if h[SVD_FILE_STRUCTURE_VERSION_OFFSET] != 1 {
        return false;
    }
    let Some(lbs) = le16dec(&h[SVD_LOGICAL_BLOCK_SIZE_OFFSET..]) else {
        return false;
    };
    if !is_valid_logical_block_size(usize::from(lbs)) {
        return false;
    }
    let Some(vb_raw) = le32dec(&h[SVD_VOLUME_SPACE_SIZE_OFFSET..]) else {
        return false;
    };
    let volume_block = vb_raw as i32;
    if volume_block <= SYSTEM_AREA_BLOCK + 4 {
        return false;
    }
    let Some(loc_l_raw) = le32dec(&h[SVD_TYPE_L_PATH_TABLE_OFFSET..]) else {
        return false;
    };
    let loc_l = loc_l_raw as i32;
    if loc_l < SYSTEM_AREA_BLOCK + 2 || loc_l >= volume_block {
        return false;
    }
    let Some(loc_m_raw) = be32dec(&h[SVD_TYPE_M_PATH_TABLE_OFFSET..]) else {
        return false;
    };
    let loc_m = loc_m_raw as i32;
    if loc_m < 0 || (loc_m > 0 && loc_m < SYSTEM_AREA_BLOCK + 2) || loc_m >= volume_block {
        return false;
    }
    is_root_directory_record(&h[SVD_ROOT_DIRECTORY_RECORD_OFFSET..])
}

fn is_evd(h: &[u8]) -> bool {
    if h.len() < LOGICAL_BLOCK_SIZE {
        return false;
    }
    if h[PVD_TYPE_OFFSET] != 2 || h[PVD_VERSION_OFFSET] != 2 || h[PVD_RESERVED1_OFFSET] != 0 {
        return false;
    }
    if !is_null(h, PVD_RESERVED2_OFFSET, PVD_RESERVED2_SIZE)
        || !is_null(h, PVD_RESERVED3_OFFSET, PVD_RESERVED3_SIZE)
    {
        return false;
    }
    let Some(lbs) = le16dec(&h[PVD_LOGICAL_BLOCK_SIZE_OFFSET..]) else {
        return false;
    };
    if !is_valid_logical_block_size(usize::from(lbs)) {
        return false;
    }
    let Some(vb_raw) = le32dec(&h[PVD_VOLUME_SPACE_SIZE_OFFSET..]) else {
        return false;
    };
    let volume_block = vb_raw as i32;
    if volume_block <= SYSTEM_AREA_BLOCK + 4 {
        return false;
    }
    if h[PVD_FILE_STRUCTURE_VERSION_OFFSET] != 2 {
        return false;
    }
    let Some(loc_l_raw) = le32dec(&h[PVD_TYPE_L_PATH_TABLE_OFFSET..]) else {
        return false;
    };
    let loc_l = loc_l_raw as i32;
    if loc_l < SYSTEM_AREA_BLOCK + 2 || loc_l >= volume_block {
        return false;
    }
    let Some(loc_m_raw) = be32dec(&h[PVD_TYPE_M_PATH_TABLE_OFFSET..]) else {
        return false;
    };
    let loc_m = loc_m_raw as i32;
    if loc_m < 0 || (loc_m > 0 && loc_m < SYSTEM_AREA_BLOCK + 2) || loc_m >= volume_block {
        return false;
    }
    if !is_null(h, PVD_RESERVED4_OFFSET, PVD_RESERVED4_SIZE)
        || !is_null(h, PVD_RESERVED5_OFFSET, PVD_RESERVED5_SIZE)
    {
        return false;
    }
    is_root_directory_record(&h[PVD_ROOT_DIRECTORY_RECORD_OFFSET..])
}

fn append_bounded(dst: &mut Vec<u8>, src: &[u8], limit: usize) {
    let avail = limit.saturating_sub(dst.len());
    let take = src.len().min(avail);
    dst.extend_from_slice(&src[..take]);
}

fn parse_rockridge_nm1(file: &mut FileInfo, data: &[u8]) {
    if !file.name_continues {
        file.name.clear();
    }
    file.name_continues = false;
    if data.is_empty() {
        return;
    }
    match data[0] {
        0 => {
            if data.len() >= 2 {
                let s = &data[1..];
                let n = mbs_nbytes(s);
                append_bounded(&mut file.name, &s[..n], MAX_NAME_COMPONENT_BYTES);
            }
        }
        1 => {
            if data.len() >= 2 {
                let s = &data[1..];
                let n = mbs_nbytes(s);
                append_bounded(&mut file.name, &s[..n], MAX_NAME_COMPONENT_BYTES);
                file.name_continues = true;
            }
        }
        2 => append_bounded(&mut file.name, b".", MAX_NAME_COMPONENT_BYTES),
        4 => append_bounded(&mut file.name, b"..", MAX_NAME_COMPONENT_BYTES),
        _ => {}
    }
}

fn parse_rockridge_sl1(file: &mut FileInfo, data: &[u8]) {
    let sym = file.symlink.get_or_insert_with(Vec::new);
    if !file.symlink_continues || sym.is_empty() {
        sym.clear();
    }
    file.symlink_continues = false;

    if data.is_empty() {
        return;
    }
    match data[0] {
        0 => {}
        1 => file.symlink_continues = true,
        _ => return,
    }

    let mut rest = &data[1..];
    let mut separator: &[u8] = b"";

    while rest.len() >= 2 {
        let flag = rest[0];
        let nlen = usize::from(rest[1]);
        rest = &rest[2..];

        append_bounded(sym, separator, MAX_SYMLINK_BYTES);
        separator = b"/";

        match flag {
            0x00 => {
                if rest.len() < nlen {
                    return;
                }
                let n = mbs_nbytes(&rest[..nlen]);
                append_bounded(sym, &rest[..n], MAX_SYMLINK_BYTES);
            }
            0x01 => {
                if rest.len() < nlen {
                    return;
                }
                let n = mbs_nbytes(&rest[..nlen]);
                append_bounded(sym, &rest[..n], MAX_SYMLINK_BYTES);
                separator = b"";
            }
            0x02 => append_bounded(sym, b".", MAX_SYMLINK_BYTES),
            0x04 => append_bounded(sym, b"..", MAX_SYMLINK_BYTES),
            0x08 => {
                append_bounded(sym, b"/", MAX_SYMLINK_BYTES);
                separator = b"";
            }
            0x10 => {
                sym.clear();
                append_bounded(sym, b"ROOT", MAX_SYMLINK_BYTES);
            }
            0x20 => append_bounded(sym, b"hostname", MAX_SYMLINK_BYTES),
            _ => return,
        }

        if rest.len() < nlen {
            return;
        }
        rest = &rest[nlen..];
    }
}

fn parse_rockridge_tf1(file: &mut FileInfo, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let flag = data[0];
    let mut rest = &data[1..];

    if (flag & 0x80) != 0 {
        // 17-byte long-form timestamps.
        if (flag & 1) != 0 && rest.len() >= 17 {
            if isodate17_valid(&rest[..17]) {
                file.time_is_set |= BIRTHTIME_IS_SET;
                file.birthtime = isodate17(&rest[..17]);
            }
            rest = &rest[17..];
        }
        if (flag & 2) != 0 && rest.len() >= 17 {
            if isodate17_valid(&rest[..17]) {
                file.time_is_set |= MTIME_IS_SET;
                file.mtime = isodate17(&rest[..17]);
            }
            rest = &rest[17..];
        }
        if (flag & 4) != 0 && rest.len() >= 17 {
            if isodate17_valid(&rest[..17]) {
                file.time_is_set |= ATIME_IS_SET;
                file.atime = isodate17(&rest[..17]);
            }
            rest = &rest[17..];
        }
        if (flag & 8) != 0 && rest.len() >= 17 && isodate17_valid(&rest[..17]) {
            file.time_is_set |= CTIME_IS_SET;
            file.ctime = isodate17(&rest[..17]);
        }
    } else {
        // 7-byte short-form timestamps.
        if (flag & 1) != 0 && rest.len() >= 7 {
            if isodate7_valid(&rest[..7]) {
                file.time_is_set |= BIRTHTIME_IS_SET;
                file.birthtime = isodate7(&rest[..7]);
            }
            rest = &rest[7..];
        }
        if (flag & 2) != 0 && rest.len() >= 7 {
            if isodate7_valid(&rest[..7]) {
                file.time_is_set |= MTIME_IS_SET;
                file.mtime = isodate7(&rest[..7]);
            }
            rest = &rest[7..];
        }
        if (flag & 4) != 0 && rest.len() >= 7 {
            if isodate7_valid(&rest[..7]) {
                file.time_is_set |= ATIME_IS_SET;
                file.atime = isodate7(&rest[..7]);
            }
            rest = &rest[7..];
        }
        if (flag & 8) != 0 && rest.len() >= 7 && isodate7_valid(&rest[..7]) {
            file.time_is_set |= CTIME_IS_SET;
            file.ctime = isodate7(&rest[..7]);
        }
    }
}

fn parse_rockridge_zf1(file: &mut FileInfo, data: &[u8]) {
    if data.len() == 12 && data[0] == 0x70 && data[1] == 0x7a {
        let log2_bs = data[3];
        if !(15..=17).contains(&log2_bs) {
            file.pz = false;
            return;
        }
        file.pz = true;
        file.pz_log2_bs = log2_bs;
        file.pz_uncompressed_size = u64::from(le32dec(&data[4..8]).unwrap_or(0));
    }
}

fn isodate7_valid(v: &[u8]) -> bool {
    if v.len() < 7 {
        return false;
    }
    let year = v[0];
    let month = v[1];
    let day = v[2];
    let hour = v[3];
    let minute = v[4];
    let second = v[5];
    let gmt_off = v[6] as i8;

    if year == 0
        && month == 0
        && day == 0
        && hour == 0
        && minute == 0
        && second == 0
        && gmt_off == 0
    {
        return false;
    }
    (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 61
        && (-48..=52).contains(&gmt_off)
}

fn isodate7(v: &[u8]) -> i64 {
    let year = 1900 + i64::from(v[0]);
    let month = i64::from(v[1]);
    let day = i64::from(v[2]);
    let mut hour = i64::from(v[3]);
    let mut minute = i64::from(v[4]);
    let second = i64::from(v[5]);
    let offset = i64::from(v[6] as i8);
    if offset > -48 && offset < 52 {
        hour -= offset / 4;
        minute -= (offset % 4) * 15;
    }
    civil_to_unix_raw(year, month, day, hour, minute, second).unwrap_or(0)
}

fn isodate17_valid(v: &[u8]) -> bool {
    if v.len() < 17 {
        return false;
    }
    if !v[..16].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let d = |i: usize| i32::from(v[i] - b'0');
    let year = d(0) * 1000 + d(1) * 100 + d(2) * 10 + d(3);
    let month = d(4) * 10 + d(5);
    let day = d(6) * 10 + d(7);
    let hour = d(8) * 10 + d(9);
    let minute = d(10) * 10 + d(11);
    let second = d(12) * 10 + d(13);
    let hundredths = d(14) * 10 + d(15);
    let gmt_off = v[16] as i8;

    (1900..=2300).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (0..=23).contains(&hour)
        && (0..=59).contains(&minute)
        && (0..=61).contains(&second)
        && (0..=99).contains(&hundredths)
        && (-48..=52).contains(&gmt_off)
}

fn isodate17(v: &[u8]) -> i64 {
    let d = |i: usize| i64::from(v[i] - b'0');
    let year = d(0) * 1000 + d(1) * 100 + d(2) * 10 + d(3);
    let month = d(4) * 10 + d(5);
    let day = d(6) * 10 + d(7);
    let mut hour = d(8) * 10 + d(9);
    let mut minute = d(10) * 10 + d(11);
    let second = d(12) * 10 + d(13);
    let offset = i64::from(v[16] as i8);
    if offset > -48 && offset < 52 {
        hour -= offset / 4;
        minute -= (offset % 4) * 15;
    }
    civil_to_unix_raw(year, month, day, hour, minute, second).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Comprehensive unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use libarchive_core::endian::{be16enc, be32enc, le16enc, le32enc};
    use libarchive_engine::{ArchiveReader, SliceReadSource};
    use libarchive_entry::{AE_IFCHR, AE_IFDIR, AE_IFLNK, AE_IFREG};
    use libarchive_filters::zlib_compress;

    use super::*;

    fn put_723(dst: &mut [u8], val: u16) {
        le16enc(&mut dst[0..2], val).unwrap();
        be16enc(&mut dst[2..4], val).unwrap();
    }

    fn put_733(dst: &mut [u8], val: u32) {
        le32enc(&mut dst[0..4], val).unwrap();
        be32enc(&mut dst[4..8], val).unwrap();
    }

    /// Build a raw ISO9660 directory record with optional SUSP/Rock Ridge SUA.
    fn make_dr(
        extent: u32,
        size: u32,
        date: [u8; 7],
        flags: u8,
        name: &[u8],
        sua: &[u8],
    ) -> Vec<u8> {
        let pad = usize::from(name.len().is_multiple_of(2));
        let len = 33 + name.len() + pad + sua.len();
        let len = if len % 2 == 1 { len + 1 } else { len };
        assert!(len <= 255);
        let mut rec = vec![0u8; len];
        rec[DR_LENGTH_OFFSET] = len as u8;
        put_733(&mut rec[DR_EXTENT_OFFSET..], extent);
        put_733(&mut rec[DR_SIZE_OFFSET..], size);
        rec[DR_DATE_OFFSET..DR_DATE_OFFSET + 7].copy_from_slice(&date);
        rec[DR_FLAGS_OFFSET] = flags;
        put_723(&mut rec[DR_VOLUME_SEQUENCE_NUMBER_OFFSET..], 1);
        rec[DR_NAME_LEN_OFFSET] = name.len() as u8;
        rec[DR_NAME_OFFSET..DR_NAME_OFFSET + name.len()].copy_from_slice(name);
        let sua_start = DR_NAME_OFFSET + name.len() + pad;
        rec[sua_start..sua_start + sua.len()].copy_from_slice(sua);
        rec
    }

    /// Build a PVD sector (2048 bytes).
    fn make_pvd(
        volume_blocks: u32,
        path_table_l: u32,
        root_loc: u32,
        root_size: u32,
    ) -> [u8; 2048] {
        let mut sec = [0u8; 2048];
        sec[0] = 1; // PVD
        sec[1..6].copy_from_slice(b"CD001");
        sec[6] = 1; // version
        put_733(&mut sec[PVD_VOLUME_SPACE_SIZE_OFFSET..], volume_blocks);
        put_723(&mut sec[PVD_VOLUME_SET_SIZE_OFFSET..], 1);
        put_723(&mut sec[PVD_VOLUME_SEQUENCE_NUMBER_OFFSET..], 1);
        put_723(&mut sec[PVD_LOGICAL_BLOCK_SIZE_OFFSET..], 2048);
        put_733(&mut sec[PVD_PATH_TABLE_SIZE_OFFSET..], 10);
        le32enc(&mut sec[PVD_TYPE_L_PATH_TABLE_OFFSET..], path_table_l).unwrap();
        // Type M = 0 (allowed)
        let root_dr = make_dr(
            root_loc,
            root_size,
            [124, 6, 15, 12, 0, 0, 0],
            0x02,
            &[0],
            &[],
        );
        sec[PVD_ROOT_DIRECTORY_RECORD_OFFSET..PVD_ROOT_DIRECTORY_RECORD_OFFSET + 34]
            .copy_from_slice(&root_dr[..34]);
        sec[PVD_FILE_STRUCTURE_VERSION_OFFSET] = 1;
        sec
    }

    /// Build a Joliet SVD sector (level 3 = "%/E").
    fn make_joliet_svd(
        volume_blocks: u32,
        path_table_l: u32,
        root_loc: u32,
        root_size: u32,
    ) -> [u8; 2048] {
        let mut sec = [0u8; 2048];
        sec[0] = 2; // SVD
        sec[1..6].copy_from_slice(b"CD001");
        sec[6] = 1;
        put_733(&mut sec[SVD_VOLUME_SPACE_SIZE_OFFSET..], volume_blocks);
        sec[SVD_ESCAPE_SEQUENCES_OFFSET..SVD_ESCAPE_SEQUENCES_OFFSET + 3].copy_from_slice(b"%/E");
        put_723(&mut sec[PVD_VOLUME_SET_SIZE_OFFSET..], 1);
        put_723(&mut sec[PVD_VOLUME_SEQUENCE_NUMBER_OFFSET..], 1);
        put_723(&mut sec[SVD_LOGICAL_BLOCK_SIZE_OFFSET..], 2048);
        put_733(&mut sec[PVD_PATH_TABLE_SIZE_OFFSET..], 10);
        le32enc(&mut sec[SVD_TYPE_L_PATH_TABLE_OFFSET..], path_table_l).unwrap();
        let root_dr = make_dr(
            root_loc,
            root_size,
            [124, 6, 15, 12, 0, 0, 0],
            0x02,
            &[0],
            &[],
        );
        sec[SVD_ROOT_DIRECTORY_RECORD_OFFSET..SVD_ROOT_DIRECTORY_RECORD_OFFSET + 34]
            .copy_from_slice(&root_dr[..34]);
        sec[SVD_FILE_STRUCTURE_VERSION_OFFSET] = 1;
        sec
    }

    fn make_vdst() -> [u8; 2048] {
        let mut sec = [0u8; 2048];
        sec[0] = 255;
        sec[1..6].copy_from_slice(b"CD001");
        sec[6] = 1;
        sec
    }

    fn rr_sp() -> Vec<u8> {
        vec![b'S', b'P', 7, 1, 0xBE, 0xEF, 0]
    }

    fn rr_px(mode: u32, nlinks: u32, uid: u32, gid: u32, ino: u32) -> Vec<u8> {
        let mut v = vec![0u8; 44];
        v[0] = b'P';
        v[1] = b'X';
        v[2] = 44;
        v[3] = 1;
        put_733(&mut v[4..], mode);
        put_733(&mut v[12..], nlinks);
        put_733(&mut v[20..], uid);
        put_733(&mut v[28..], gid);
        put_733(&mut v[36..], ino);
        v
    }

    fn rr_nm(flags: u8, name: &[u8]) -> Vec<u8> {
        let mut v = vec![b'N', b'M', (5 + name.len()) as u8, 1, flags];
        v.extend_from_slice(name);
        v
    }

    fn rr_sl_simple(target: &[u8]) -> Vec<u8> {
        let mut v = vec![b'S', b'L', 0, 1, 0];
        let mut remaining = target;
        if let Some(rest) = remaining.strip_prefix(b"/") {
            v.push(0x08); // root
            v.push(0);
            remaining = rest;
        }
        for comp in remaining.split(|&b| b == b'/') {
            if comp.is_empty() {
                continue;
            }
            if comp == b"." {
                v.push(0x02);
                v.push(0);
            } else if comp == b".." {
                v.push(0x04);
                v.push(0);
            } else {
                v.push(0x00);
                v.push(comp.len() as u8);
                v.extend_from_slice(comp);
            }
        }
        v[2] = v.len() as u8;
        v
    }

    fn rr_pn(hi: u32, lo: u32) -> Vec<u8> {
        let mut v = vec![0u8; 20];
        v[0] = b'P';
        v[1] = b'N';
        v[2] = 20;
        v[3] = 1;
        put_733(&mut v[4..], hi);
        put_733(&mut v[12..], lo);
        v
    }

    fn rr_tf_short(flags: u8, dates: &[[u8; 7]]) -> Vec<u8> {
        let mut v = vec![b'T', b'F', (5 + dates.len() * 7) as u8, 1, flags];
        for d in dates {
            v.extend_from_slice(d);
        }
        v
    }

    fn rr_ce(location: u32, offset: u32, size: u32) -> Vec<u8> {
        let mut v = vec![0u8; 28];
        v[0] = b'C';
        v[1] = b'E';
        v[2] = 28;
        v[3] = 1;
        put_733(&mut v[4..], location);
        put_733(&mut v[12..], offset);
        put_733(&mut v[20..], size);
        v
    }

    fn rr_re() -> Vec<u8> {
        vec![b'R', b'E', 4, 1]
    }

    fn rr_cl(child_loc: u32) -> Vec<u8> {
        let mut v = vec![0u8; 12];
        v[0] = b'C';
        v[1] = b'L';
        v[2] = 12;
        v[3] = 1;
        put_733(&mut v[4..], child_loc);
        v
    }

    fn rr_zf(log2_bs: u8, uncompressed_size: u32) -> Vec<u8> {
        let mut v = vec![0u8; 16];
        v[0] = b'Z';
        v[1] = b'F';
        v[2] = 16;
        v[3] = 1;
        v[4] = b'p';
        v[5] = b'z';
        v[6] = 4; // header size in 32-bit words
        v[7] = log2_bs;
        put_733(&mut v[8..], uncompressed_size);
        v
    }

    fn encode_utf16be(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_be_bytes());
        }
        out
    }

    fn write_sector(img: &mut [u8], sector: u32, data: &[u8]) {
        let off = (sector as usize) * LOGICAL_BLOCK_SIZE;
        img[off..off + data.len()].copy_from_slice(data);
    }

    fn pack_dir_records(records: &[Vec<u8>]) -> Vec<u8> {
        let mut block = Vec::new();
        for r in records {
            let cur_in_sec = block.len() % LOGICAL_BLOCK_SIZE;
            if cur_in_sec + r.len() > LOGICAL_BLOCK_SIZE {
                block.resize(block.len() + (LOGICAL_BLOCK_SIZE - cur_in_sec), 0);
            }
            block.extend_from_slice(r);
        }
        let rem = block.len() % LOGICAL_BLOCK_SIZE;
        if rem != 0 || block.is_empty() {
            block.resize(block.len() + (LOGICAL_BLOCK_SIZE - rem), 0);
        }
        block
    }

    fn read_all_entries(
        img: &[u8],
        options: Option<&str>,
        chunk_size: Option<usize>,
    ) -> (FormatCode, String, Vec<(ArchiveEntry, Vec<u8>)>) {
        let mut reader = ArchiveReader::new();
        reader
            .register_format_factory(&Iso9660ReadFormatFactory)
            .unwrap();
        if let Some(opts) = options {
            reader.set_options(Some(opts)).unwrap();
        }
        let mut src = SliceReadSource::new(img);
        if let Some(cs) = chunk_size {
            src = src.with_chunk_size(cs);
        }
        reader.open_source(Box::new(src)).unwrap();

        let mut results = Vec::new();
        while let Some((entry, _status)) = reader.next_header().unwrap() {
            let mut body = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = reader.read_data(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            results.push((entry, body));
        }
        let fmt_code = reader.format();
        let fmt_name = reader.format_name().unwrap_or("").to_owned();
        reader.close().unwrap();
        (fmt_code, fmt_name, results)
    }

    #[test]
    fn plain_iso9660_read_and_bid() {
        // 26 sectors: 0..16 reserved, 16 PVD, 17 VDST, 18 path table, 19 root dir,
        // 20 subdir, 21 file1, 22 file2
        let mut img = vec![0u8; 26 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img, 16, &make_pvd(26, 18, 19, 2048));
        write_sector(&mut img, 17, &make_vdst());

        let d = [124, 6, 15, 12, 30, 0, 0]; // 2024-06-15 12:30:00 UTC
        let root = pack_dir_records(&[
            make_dr(19, 2048, d, 0x02, &[0], &[]),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(20, 2048, d, 0x02, b"SUBDIR", &[]),
            make_dr(21, 13, d, 0x00, b"HELLO.TXT;1", &[]),
        ]);
        write_sector(&mut img, 19, &root);

        let subdir = pack_dir_records(&[
            make_dr(20, 2048, d, 0x02, &[0], &[]),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(22, 11, d, 0x00, b"NESTED.;1", &[]),
        ]);
        write_sector(&mut img, 20, &subdir);
        write_sector(&mut img, 21, b"Hello, World!");
        write_sector(&mut img, 22, b"nested data");

        let (code, name, entries) = read_all_entries(&img, None, Some(137));
        assert_eq!(code, FormatCode::ISO9660);
        assert_eq!(name, "ISO9660");
        assert_eq!(entries.len(), 4);

        assert_eq!(entries[0].0.pathname(), Some("."));
        assert_eq!(entries[0].0.filetype(), AE_IFDIR);
        assert_eq!(entries[0].0.nlink(), 3); // 2 + 1 subdir

        assert_eq!(entries[1].0.pathname(), Some("SUBDIR"));
        assert_eq!(entries[1].0.filetype(), AE_IFDIR);
        assert_eq!(entries[1].0.nlink(), 2);

        assert_eq!(entries[2].0.pathname(), Some("HELLO.TXT"));
        assert_eq!(entries[2].0.filetype(), AE_IFREG);
        assert_eq!(entries[2].0.size(), 13);
        assert_eq!(entries[2].1, b"Hello, World!");

        assert_eq!(entries[3].0.pathname(), Some("SUBDIR/NESTED"));
        assert_eq!(entries[3].1, b"nested data");
    }

    #[test]
    fn rockridge_posix_symlinks_devices_ce_and_hardlinks() {
        // Sectors: 16 PVD, 17 VDST, 18 PT, 19 root, 20 CE block, 21 file payload
        let mut img = vec![0u8; 26 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img, 16, &make_pvd(26, 18, 19, 2048));
        write_sector(&mut img, 17, &make_vdst());

        let d = [124, 1, 2, 3, 4, 5, 0];
        let mut root_sua = rr_sp();
        root_sua.extend(rr_px(AE_IFDIR | 0o755, 2, 1000, 1000, 1));

        // Long filename split across NM(continues=1) + CE block at sector 20!
        let mut long_sua = rr_px(AE_IFREG | 0o644, 2, 501, 20, 42);
        long_sua.extend(rr_nm(1, b"very_long_"));
        let ce_nm = rr_nm(0, b"rockridge_name.txt");
        let ce_tf = rr_tf_short(
            0x02 | 0x04,
            &[[124, 7, 4, 10, 20, 30, 0], [124, 7, 4, 11, 0, 0, 0]],
        );
        let mut ce_payload = Vec::new();
        ce_payload.extend(&ce_nm);
        ce_payload.extend(&ce_tf);
        long_sua.extend(rr_ce(20, 0, ce_payload.len() as u32));

        // Hardlink sharing extent 21 and serial 42.
        let mut link_sua = rr_px(AE_IFREG | 0o644, 2, 501, 20, 42);
        link_sua.extend(rr_nm(0, b"hardlink.txt"));

        // Symlink with SL components: /usr/local/../bin/sh
        let mut sym_sua = rr_px(AE_IFLNK | 0o777, 1, 0, 0, 43);
        sym_sua.extend(rr_nm(0, b"my_symlink"));
        sym_sua.extend(rr_sl_simple(b"/usr/local/../bin/sh"));

        // Character device with PN
        let mut dev_sua = rr_px(AE_IFCHR | 0o666, 1, 0, 0, 44);
        dev_sua.extend(rr_nm(0, b"null_dev"));
        dev_sua.extend(rr_pn(0, 0x0001_0003));

        let root = pack_dir_records(&[
            make_dr(19, 2048, d, 0x02, &[0], &root_sua),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(21, 14, d, 0x00, b"LONG.TXT;1", &long_sua),
            make_dr(21, 14, d, 0x00, b"HARD.TXT;1", &link_sua),
            make_dr(0, 0, d, 0x00, b"SYM;1", &sym_sua),
            make_dr(0, 0, d, 0x00, b"DEV;1", &dev_sua),
        ]);
        write_sector(&mut img, 19, &root);
        write_sector(&mut img, 20, &ce_payload);
        write_sector(&mut img, 21, b"shared content");

        let (code, name, entries) = read_all_entries(&img, None, None);
        assert_eq!(code, FormatCode::ISO9660_ROCKRIDGE);
        assert_eq!(name, "ISO9660 with Rockridge extensions");
        assert_eq!(entries.len(), 5);

        assert_eq!(entries[0].0.pathname(), Some("."));
        assert_eq!(entries[0].0.mode(), AE_IFDIR | 0o755);
        assert_eq!(entries[0].0.uid(), 1000);

        // Regular file with CE-continued name and hardlink count 2
        assert_eq!(
            entries[1].0.pathname(),
            Some("very_long_rockridge_name.txt")
        );
        assert_eq!(entries[1].0.mode(), AE_IFREG | 0o644);
        assert_eq!(entries[1].0.uid(), 501);
        assert_eq!(entries[1].0.gid(), 20);
        assert_eq!(entries[1].0.nlink(), 2);
        assert_eq!(entries[1].1, b"shared content");
        assert_eq!(
            entries[1].0.mtime(),
            civil_to_unix_raw(2024, 7, 4, 10, 20, 30).unwrap()
        );
        assert_eq!(
            entries[1].0.atime(),
            civil_to_unix_raw(2024, 7, 4, 11, 0, 0).unwrap()
        );

        // Hardlink entry
        assert_eq!(entries[2].0.pathname(), Some("hardlink.txt"));
        assert_eq!(
            entries[2].0.hardlink(),
            Some("very_long_rockridge_name.txt")
        );
        assert!(!entries[2].0.size_is_set());
        assert!(entries[2].1.is_empty());

        // Symlink and char device (zero-size entries come last)
        let sym = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("my_symlink"))
            .expect("symlink missing");
        assert_eq!(sym.0.filetype(), AE_IFLNK);
        assert_eq!(sym.0.symlink(), Some("/usr/local/../bin/sh"));

        let dev = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("null_dev"))
            .expect("char device missing");
        assert_eq!(dev.0.filetype(), AE_IFCHR);
        assert_eq!(dev.0.rdev(), 0x0001_0003);
    }

    #[test]
    fn rockridge_deep_directory_relocation_rr_moved_re_cl() {
        // Sectors: 16 PVD, 17 VDST, 18 PT, 19 root, 20 rr_moved, 21 relocated_dir (RE),
        // 22 normal_parent (contains CL -> 21), 23 file inside relocated_dir
        let mut img = vec![0u8; 28 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img, 16, &make_pvd(28, 18, 19, 2048));
        write_sector(&mut img, 17, &make_vdst());

        let d = [124, 6, 15, 0, 0, 0, 0];
        let mut root_sua = rr_sp();
        root_sua.extend(rr_px(AE_IFDIR | 0o755, 2, 0, 0, 1));

        let mut rrm_sua = rr_px(AE_IFDIR | 0o755, 2, 0, 0, 2);
        rrm_sua.extend(rr_nm(0, b"rr_moved"));

        let mut parent_sua = rr_px(AE_IFDIR | 0o755, 2, 0, 0, 3);
        parent_sua.extend(rr_nm(0, b"deep_parent"));

        let root = pack_dir_records(&[
            make_dr(19, 2048, d, 0x02, &[0], &root_sua),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(20, 2048, d, 0x02, b"RR_MOVED", &rrm_sua),
            make_dr(22, 2048, d, 0x02, b"DEEP_PAR", &parent_sua),
        ]);
        write_sector(&mut img, 19, &root);

        // rr_moved contains relocated directory at sector 21 with RE flag
        let mut re_sua = rr_px(AE_IFDIR | 0o755, 2, 0, 0, 4);
        re_sua.extend(rr_nm(0, b"relocated"));
        re_sua.extend(rr_re());
        let rrm_dir = pack_dir_records(&[
            make_dr(20, 2048, d, 0x02, &[0], &[]),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(21, 2048, d, 0x02, b"RELOC", &re_sua),
        ]);
        write_sector(&mut img, 20, &rrm_dir);

        // Relocated directory at sector 21 contains a file at sector 23
        let mut child_sua = rr_px(AE_IFREG | 0o644, 1, 0, 0, 5);
        child_sua.extend(rr_nm(0, b"leaf.txt"));
        let reloc_dir = pack_dir_records(&[
            make_dr(21, 2048, d, 0x02, &[0], &[]),
            make_dr(20, 2048, d, 0x02, &[1], &[]),
            make_dr(23, 9, d, 0x00, b"LEAF.TXT;1", &child_sua),
        ]);
        write_sector(&mut img, 21, &reloc_dir);

        // deep_parent at sector 22 contains CL placeholder pointing to sector 21
        let mut cl_sua = rr_px(AE_IFREG | 0o644, 1, 0, 0, 6);
        cl_sua.extend(rr_nm(0, b"relocated"));
        cl_sua.extend(rr_cl(21));
        let parent_dir = pack_dir_records(&[
            make_dr(22, 2048, d, 0x02, &[0], &[]),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(0, 0, d, 0x00, b"RELOC", &cl_sua),
        ]);
        write_sector(&mut img, 22, &parent_dir);
        write_sector(&mut img, 23, b"deep leaf");

        let (_code, _name, entries) = read_all_entries(&img, None, None);
        let paths: Vec<&str> = entries.iter().filter_map(|(e, _)| e.pathname()).collect();
        // `rr_moved` must NOT be exposed when it only holds RE dirs.
        assert!(!paths.contains(&"rr_moved"));
        assert!(paths.contains(&"deep_parent"));
        assert!(paths.contains(&"deep_parent/relocated"));
        assert!(paths.contains(&"deep_parent/relocated/leaf.txt"));

        let leaf = entries
            .iter()
            .find(|(e, _)| e.pathname() == Some("deep_parent/relocated/leaf.txt"))
            .unwrap();
        assert_eq!(leaf.1, b"deep leaf");
    }

    #[test]
    fn joliet_ucs2_extensions_and_options() {
        // Sectors: 16 PVD, 17 Joliet SVD, 18 VDST, 19 PT, 20 primary root,
        // 21 joliet root, 22 file data
        let mut img = vec![0u8; 26 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img, 16, &make_pvd(26, 19, 20, 2048));
        write_sector(&mut img, 17, &make_joliet_svd(26, 19, 21, 2048));
        write_sector(&mut img, 18, &make_vdst());

        let d = [124, 6, 15, 12, 0, 0, 0];
        let p_root = pack_dir_records(&[
            make_dr(20, 2048, d, 0x02, &[0], &[]),
            make_dr(20, 2048, d, 0x02, &[1], &[]),
            make_dr(22, 6, d, 0x00, b"PLAIN.TXT;1", &[]),
        ]);
        write_sector(&mut img, 20, &p_root);

        let j_name = encode_utf16be("Joliet File Café.txt;1");
        let j_root = pack_dir_records(&[
            make_dr(21, 2048, d, 0x02, &[0], &[]),
            make_dr(21, 2048, d, 0x02, &[1], &[]),
            make_dr(22, 6, d, 0x00, &j_name, &[]),
        ]);
        write_sector(&mut img, 21, &j_root);
        write_sector(&mut img, 22, b"joliet");

        // Default: Joliet enabled
        let (code, _name, entries) = read_all_entries(&img, None, None);
        assert_eq!(code, FormatCode::ISO9660);
        assert_eq!(entries.len(), 2);
        // Note: on macOS UTF-16BE -> UTF-8 normalizes to NFD; check both forms.
        let p1 = entries[1].0.pathname().unwrap();
        assert!(
            p1 == "Joliet File Café.txt" || p1 == "Joliet File Cafe\u{0301}.txt",
            "unexpected Joliet pathname: {p1:?}"
        );
        assert_eq!(entries[1].1, b"joliet");

        // With `joliet=off`: falls back to primary ISO9660 names
        let (_code, _name, plain_entries) =
            read_all_entries(&img, Some("iso9660:joliet=off"), None);
        assert_eq!(plain_entries[1].0.pathname(), Some("PLAIN.TXT"));
        assert_eq!(plain_entries[1].1, b"joliet");
    }

    #[test]
    fn zisofs_decompression_including_sparse_zero_block() {
        // Construct a 2-block zisofs file (log2_bs = 15 => 32768-byte blocks):
        // Block 0: 32768 bytes of repeated pattern (compressed via zlib)
        // Block 1: 32768 bytes of all zeros (represented as sparse zero block bst==bed)
        // Block 2: 100 bytes tail (compressed via zlib)
        let block_size = 32768usize;
        let blk0: Vec<u8> = (0..block_size).map(|i| (i % 251) as u8).collect();
        let blk1 = vec![0u8; block_size];
        let blk2 = b"Final tail of zisofs compressed file!".repeat(3);
        let mut expected = Vec::new();
        expected.extend_from_slice(&blk0);
        expected.extend_from_slice(&blk1);
        expected.extend_from_slice(&blk2);

        let z0 = zlib_compress(&blk0, 6).unwrap();
        let z2 = zlib_compress(&blk2, 6).unwrap();

        // zisofs body: 16-byte header + (3 + 1) * 4 = 16-byte pointer table + z0 + z2
        let ptr_table_end = 16u32 + 16u32;
        let p0 = ptr_table_end;
        let p1 = p0 + z0.len() as u32;
        let p2 = p1; // sparse zero block!
        let p3 = p2 + z2.len() as u32;

        let mut zbody = Vec::new();
        zbody.extend_from_slice(&ZISOFS_MAGIC);
        zbody.extend_from_slice(&(expected.len() as u32).to_le_bytes());
        zbody.push(4); // header_size
        zbody.push(15); // log2_bs
        zbody.extend_from_slice(&[0, 0]);
        for ptr in [p0, p1, p2, p3] {
            zbody.extend_from_slice(&ptr.to_le_bytes());
        }
        zbody.extend_from_slice(&z0);
        zbody.extend_from_slice(&z2);

        let z_sectors = zbody.len().div_ceil(LOGICAL_BLOCK_SIZE) as u32;
        let total_sectors = 22 + z_sectors;
        let mut img = vec![0u8; (total_sectors as usize) * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img, 16, &make_pvd(total_sectors, 18, 19, 2048));
        write_sector(&mut img, 17, &make_vdst());

        let d = [124, 6, 15, 0, 0, 0, 0];
        let mut root_sua = rr_sp();
        root_sua.extend(rr_px(AE_IFDIR | 0o755, 2, 0, 0, 1));

        let mut z_sua = rr_px(AE_IFREG | 0o644, 1, 0, 0, 2);
        z_sua.extend(rr_nm(0, b"compressed.bin"));
        z_sua.extend(rr_zf(15, expected.len() as u32));

        let root = pack_dir_records(&[
            make_dr(19, 2048, d, 0x02, &[0], &root_sua),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(20, zbody.len() as u32, d, 0x00, b"COMP.BIN;1", &z_sua),
        ]);
        write_sector(&mut img, 19, &root);
        let z_off = 20 * LOGICAL_BLOCK_SIZE;
        img[z_off..z_off + zbody.len()].copy_from_slice(&zbody);

        // Stream with small chunk size to verify incremental header/block parsing
        let (_code, _name, entries) = read_all_entries(&img, None, Some(53));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].0.pathname(), Some("compressed.bin"));
        assert_eq!(entries[1].0.size(), expected.len() as i64);
        assert_eq!(entries[1].1, expected);
    }

    #[test]
    fn multi_extent_file_concatenates_extents() {
        let mut img = vec![0u8; 26 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img, 16, &make_pvd(26, 18, 19, 2048));
        write_sector(&mut img, 17, &make_vdst());

        let d = [124, 6, 15, 0, 0, 0, 0];
        let root = pack_dir_records(&[
            make_dr(19, 2048, d, 0x02, &[0], &[]),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(20, 2048, d, 0x80, b"BIG.BIN;1", &[]), // multi_extent = 1
            make_dr(22, 5, d, 0x00, b"BIG.BIN;1", &[]),    // final extent (gap at sector 21)
        ]);
        write_sector(&mut img, 19, &root);
        write_sector(&mut img, 20, &[b'A'; 2048]);
        write_sector(&mut img, 22, b"BBBBB");

        let (_code, _name, entries) = read_all_entries(&img, None, None);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].0.pathname(), Some("BIG.BIN"));
        assert_eq!(entries[1].0.size(), 2053);
        let mut expected = vec![b'A'; 2048];
        expected.extend_from_slice(b"BBBBB");
        assert_eq!(entries[1].1, expected);
    }

    #[test]
    fn rejects_directory_loop_and_invalid_bid_inputs() {
        // Non-ISO input fails bidding cleanly without panicking.
        let mut reader = ArchiveReader::new();
        reader
            .register_format_factory(&Iso9660ReadFormatFactory)
            .unwrap();
        let err = reader
            .open_source(Box::new(SliceReadSource::new(b"not an iso9660 image")))
            .unwrap_err();
        assert!(err.is_fatal());

        // Self-loop directory: root dir at sector 19 contains child dir pointing back to sector 19.
        let mut img = vec![0u8; 24 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img, 16, &make_pvd(24, 18, 19, 2048));
        write_sector(&mut img, 17, &make_vdst());
        let d = [124, 6, 15, 0, 0, 0, 0];
        let root = pack_dir_records(&[
            make_dr(19, 2048, d, 0x02, &[0], &[]),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(19, 2048, d, 0x02, b"LOOPDIR", &[]),
        ]);
        write_sector(&mut img, 19, &root);

        let mut reader2 = ArchiveReader::new();
        reader2
            .register_format_factory(&Iso9660ReadFormatFactory)
            .unwrap();
        reader2
            .open_source(Box::new(SliceReadSource::new(&img)))
            .unwrap();
        let err2 = reader2.next_header().unwrap_err();
        assert!(
            err2.message().contains("loop"),
            "expected directory loop error, got: {}",
            err2.message()
        );
    }

    #[test]
    fn bounded_directory_recursion_rejects_depth_over_limit() {
        let mut fmt = Iso9660ReadFormat::new();
        let mut parent = None;
        for i in 0..=MAX_DIR_DEPTH + 5 {
            let mut fi = FileInfo::new(parent, (i as u64 + 1) * 2048, 2048);
            fi.name = b"d".to_vec();
            fi.utf16be_name = vec![0, b'd'];
            let id = FileId(fmt.files.len());
            fmt.files.push(fi);
            parent = Some(id);
        }
        let leaf = parent.unwrap();
        let mut out = Vec::new();
        assert!(fmt.build_pathname(leaf, &mut out).is_err());
        assert!(fmt.build_pathname_utf16be(leaf, &mut out).is_err());
    }

    #[test]
    fn iso_date_parsing_and_timezone_offsets() {
        // 2024-06-15 12:30:45 UTC+02:00 (offset = +8 quarter-hours) -> 10:30:45 UTC
        let d7 = [124, 6, 15, 12, 30, 45, 8];
        assert!(isodate7_valid(&d7));
        assert_eq!(
            isodate7(&d7),
            civil_to_unix_raw(2024, 6, 15, 10, 30, 45).unwrap()
        );

        // All-zero 7-byte date is unspecified (invalid)
        assert!(!isodate7_valid(&[0; 7]));
        // Out-of-range month/offset rejected
        assert!(!isodate7_valid(&[124, 13, 1, 0, 0, 0, 0]));
        assert!(!isodate7_valid(&[124, 6, 1, 0, 0, 0, 60]));

        // 17-byte date: 2024-06-15 12:30:45.00 UTC-05:30 (offset = -22 quarter-hours) -> 18:00:45 UTC
        let mut d17 = *b"2024061512304500\x00";
        d17[16] = (-22i8) as u8;
        assert!(isodate17_valid(&d17));
        assert_eq!(
            isodate17(&d17),
            civil_to_unix_raw(2024, 6, 15, 18, 0, 45).unwrap()
        );
        assert!(!isodate17_valid(b"0000000000000000\x00"));
        assert!(!isodate17_valid(b"202406151230450X\x00"));
    }

    #[test]
    fn rockridge_and_joliet_precedence_and_option_toggles() {
        // Image with BOTH Rock Ridge (in PVD tree) and Joliet SVD.
        let mut img = vec![0u8; 26 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img, 16, &make_pvd(26, 19, 20, 2048));
        write_sector(&mut img, 17, &make_joliet_svd(26, 19, 21, 2048));
        write_sector(&mut img, 18, &make_vdst());

        let d = [124, 6, 15, 12, 0, 0, 0];
        let mut root_sua = rr_sp();
        root_sua.extend(rr_px(AE_IFDIR | 0o755, 2, 0, 0, 1));
        let mut rr_file_sua = rr_px(AE_IFREG | 0o644, 1, 0, 0, 2);
        rr_file_sua.extend(rr_nm(0, b"rockridge_name.txt"));
        let p_root = pack_dir_records(&[
            make_dr(20, 2048, d, 0x02, &[0], &root_sua),
            make_dr(20, 2048, d, 0x02, &[1], &[]),
            make_dr(22, 4, d, 0x00, b"PLAIN.TXT;1", &rr_file_sua),
        ]);
        write_sector(&mut img, 20, &p_root);

        let j_name = encode_utf16be("joliet_name.txt;1");
        let j_root = pack_dir_records(&[
            make_dr(21, 2048, d, 0x02, &[0], &[]),
            make_dr(21, 2048, d, 0x02, &[1], &[]),
            make_dr(22, 4, d, 0x00, &j_name, &[]),
        ]);
        write_sector(&mut img, 21, &j_root);
        write_sector(&mut img, 22, b"data");

        // Default: Rock Ridge takes precedence over Joliet.
        let (code, _, entries) = read_all_entries(&img, None, None);
        assert_eq!(code, FormatCode::ISO9660_ROCKRIDGE);
        assert_eq!(entries[1].0.pathname(), Some("rockridge_name.txt"));

        // Disable Rock Ridge -> falls back to Joliet.
        let (code, _, entries) = read_all_entries(&img, Some("iso9660:!rockridge"), None);
        assert_eq!(code, FormatCode::ISO9660);
        assert_eq!(entries[1].0.pathname(), Some("joliet_name.txt"));

        // Disable both Rock Ridge and Joliet -> plain ISO9660 names.
        let (code, _, entries) = read_all_entries(&img, Some("iso9660:!rockridge,!joliet"), None);
        assert_eq!(code, FormatCode::ISO9660);
        assert_eq!(entries[1].0.pathname(), Some("PLAIN.TXT"));
    }

    #[test]
    fn evd_boot_record_and_makefs_pvd_bid_cleanly() {
        // 16 PVD (with makefs 0x20 in reserved4), 17 Boot Record, 18 EVD, 19 VDST,
        // 20 PT, 21 root dir
        let mut img = vec![0u8; 25 * LOGICAL_BLOCK_SIZE];
        let mut pvd = make_pvd(25, 20, 21, 2048);
        pvd[PVD_RESERVED4_OFFSET] = 0x20; // FreeBSD/NetBSD makefs quirk
        write_sector(&mut img, 16, &pvd);

        let mut boot = [0u8; 2048];
        boot[0] = 0; // Boot Record
        boot[1..6].copy_from_slice(b"CD001");
        boot[6] = 1;
        write_sector(&mut img, 17, &boot);

        let mut evd = make_pvd(25, 20, 21, 2048);
        evd[PVD_TYPE_OFFSET] = 2;
        evd[PVD_VERSION_OFFSET] = 2;
        evd[PVD_FILE_STRUCTURE_VERSION_OFFSET] = 2;
        write_sector(&mut img, 18, &evd);

        write_sector(&mut img, 19, &make_vdst());

        let d = [124, 6, 15, 0, 0, 0, 0];
        let root = pack_dir_records(&[
            make_dr(21, 2048, d, 0x02, &[0], &[]),
            make_dr(21, 2048, d, 0x02, &[1], &[]),
        ]);
        write_sector(&mut img, 21, &root);

        let (code, _, entries) = read_all_entries(&img, None, None);
        assert_eq!(code, FormatCode::ISO9660);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("."));
    }

    #[test]
    fn tf_long_timestamps_and_malformed_ce_and_zisofs_rejected() {
        // Test 17-byte TF timestamps (birthtime, mtime, atime, ctime)
        let mut fi = FileInfo::new(None, 0, 0);
        let mut tf_data = vec![0x80 | 0x01 | 0x02 | 0x04 | 0x08];
        tf_data.extend_from_slice(b"2020010100000000\x00");
        tf_data.extend_from_slice(b"2021020201020300\x00");
        tf_data.extend_from_slice(b"2022030304050600\x00");
        tf_data.extend_from_slice(b"2023040407080900\x00");
        parse_rockridge_tf1(&mut fi, &tf_data);
        assert_eq!(
            fi.time_is_set,
            BIRTHTIME_IS_SET | MTIME_IS_SET | ATIME_IS_SET | CTIME_IS_SET
        );
        assert_eq!(
            fi.birthtime,
            civil_to_unix_raw(2020, 1, 1, 0, 0, 0).unwrap()
        );
        assert_eq!(fi.mtime, civil_to_unix_raw(2021, 2, 2, 1, 2, 3).unwrap());
        assert_eq!(fi.atime, civil_to_unix_raw(2022, 3, 3, 4, 5, 6).unwrap());
        assert_eq!(fi.ctime, civil_to_unix_raw(2023, 4, 4, 7, 8, 9).unwrap());

        // Malformed zisofs magic rejected cleanly
        let mut img = vec![0u8; 24 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img, 16, &make_pvd(24, 18, 19, 2048));
        write_sector(&mut img, 17, &make_vdst());
        let d = [124, 6, 15, 0, 0, 0, 0];
        let mut root_sua = rr_sp();
        root_sua.extend(rr_px(AE_IFDIR | 0o755, 2, 0, 0, 1));
        let mut bad_z_sua = rr_px(AE_IFREG | 0o644, 1, 0, 0, 2);
        bad_z_sua.extend(rr_nm(0, b"bad_zisofs"));
        bad_z_sua.extend(rr_zf(15, 100));
        let root = pack_dir_records(&[
            make_dr(19, 2048, d, 0x02, &[0], &root_sua),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(20, 32, d, 0x00, b"BAD.Z;1", &bad_z_sua),
        ]);
        write_sector(&mut img, 19, &root);
        write_sector(&mut img, 20, &[0xFF; 32]);

        let mut reader = ArchiveReader::new();
        reader
            .register_format_factory(&Iso9660ReadFormatFactory)
            .unwrap();
        reader
            .open_source(Box::new(SliceReadSource::new(&img)))
            .unwrap();
        let _root_e = reader.next_header().unwrap().unwrap();
        let _bad_e = reader.next_header().unwrap().unwrap();
        let mut out = [0u8; 64];
        let err = reader.read_data(&mut out).unwrap_err();
        assert!(err.message().contains("Illegal zisofs"));

        // Cycle in `rede_add_entry` detected via Floyd's tortoise-and-hare
        let mut fmt = Iso9660ReadFormat::new();
        fmt.files.push(FileInfo::new(Some(FileId(1)), 2048, 2048));
        fmt.files.push(FileInfo::new(Some(FileId(0)), 4096, 2048));
        assert!(fmt.rede_add_entry(FileId(0)).is_err());
    }

    #[test]
    fn stale_zisofs_and_multiextent_state_cleared_before_early_returns() {
        // Case 1: zisofs file with unread trailing sparse zero block followed by
        // a hardlink entry and a beyond-end-of-media entry.
        let block_size = 32768usize;
        let blk0 = vec![b'X'; block_size];
        let z0 = zlib_compress(&blk0, 6).unwrap();
        let total_uncomp = (2 * block_size) as u32;

        // Header (16) + 3 pointers (12) + z0
        let p0 = 28u32;
        let p1 = p0 + z0.len() as u32;
        let p2 = p1; // trailing sparse zero block
        let mut zbody = Vec::new();
        zbody.extend_from_slice(&ZISOFS_MAGIC);
        zbody.extend_from_slice(&total_uncomp.to_le_bytes());
        zbody.push(4);
        zbody.push(15);
        zbody.extend_from_slice(&[0, 0]);
        for ptr in [p0, p1, p2] {
            zbody.extend_from_slice(&ptr.to_le_bytes());
        }
        zbody.extend_from_slice(&z0);

        let z_sectors = zbody.len().div_ceil(LOGICAL_BLOCK_SIZE) as u32;
        let total_sectors = 22 + z_sectors;
        let mut img = vec![0u8; (total_sectors as usize) * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img, 16, &make_pvd(total_sectors, 18, 19, 2048));
        write_sector(&mut img, 17, &make_vdst());

        let d = [124, 6, 15, 0, 0, 0, 0];
        let mut root_sua = rr_sp();
        root_sua.extend(rr_px(AE_IFDIR | 0o755, 2, 0, 0, 1));

        let mut z1_sua = rr_px(AE_IFREG | 0o644, 2, 0, 0, 42);
        z1_sua.extend(rr_nm(0, b"zfile1"));
        z1_sua.extend(rr_zf(15, total_uncomp));

        let mut z2_sua = rr_px(AE_IFREG | 0o644, 2, 0, 0, 42);
        z2_sua.extend(rr_nm(0, b"zfile2_link"));
        z2_sua.extend(rr_zf(15, total_uncomp));

        let mut oom_sua = rr_px(AE_IFREG | 0o644, 1, 0, 0, 99);
        oom_sua.extend(rr_nm(0, b"beyond_eof"));

        let root = pack_dir_records(&[
            make_dr(19, 2048, d, 0x02, &[0], &root_sua),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(20, zbody.len() as u32, d, 0x00, b"ZFILE1;1", &z1_sua),
            make_dr(20, zbody.len() as u32, d, 0x00, b"ZFILE2;1", &z2_sua),
            // Two valid extents starting at the last sector whose combined size
            // exceeds volume_size (triggers beyond-end-of-media early return).
            make_dr(total_sectors - 1, 2048, d, 0x80, b"OOM.BIN;1", &oom_sua),
            make_dr(total_sectors - 2, 2048, d, 0x00, b"OOM.BIN;1", &oom_sua),
        ]);
        write_sector(&mut img, 19, &root);
        let z_off = 20 * LOGICAL_BLOCK_SIZE;
        img[z_off..z_off + zbody.len()].copy_from_slice(&zbody);

        let mut reader = ArchiveReader::new();
        reader
            .register_format_factory(&Iso9660ReadFormatFactory)
            .unwrap();
        reader
            .open_source(Box::new(SliceReadSource::new(&img)))
            .unwrap();

        let _root_e = reader.next_header().unwrap().unwrap();
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("zfile1"));
        // Read only block 0, leaving block 1 (trailing sparse zero block) unread.
        let mut blk_buf = vec![0u8; block_size];
        let mut got = 0usize;
        while got < block_size {
            let n = reader.read_data(&mut blk_buf[got..]).unwrap();
            assert!(n > 0);
            got += n;
        }
        assert_eq!(blk_buf, blk0);

        // Next entry is the hardlink (early return in read_header): must yield 0 bytes!
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("zfile2_link"));
        assert_eq!(e2.hardlink(), Some("zfile1"));
        let mut probe = [0u8; 64];
        assert_eq!(reader.read_data(&mut probe).unwrap(), 0);

        // Next entry is beyond-end-of-media (Warn early return): must yield 0 bytes!
        let (e3, status3) = reader.next_header().unwrap().unwrap();
        assert_eq!(status3, ArchiveStatus::Warn);
        assert_eq!(e3.pathname(), Some("beyond_eof"));
        assert_eq!(reader.read_data(&mut probe).unwrap(), 0);

        // Case 2: multi-extent file with unread second extent followed by a
        // beyond-end-of-media entry must NOT leak extent 2's bytes.
        let mut img2 = vec![0u8; 26 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img2, 16, &make_pvd(26, 18, 19, 2048));
        write_sector(&mut img2, 17, &make_vdst());
        let root2 = pack_dir_records(&[
            make_dr(19, 2048, d, 0x02, &[0], &[]),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
            make_dr(20, 2048, d, 0x80, b"MULTI.BIN;1", &[]),
            make_dr(21, 512, d, 0x00, b"MULTI.BIN;1", &[]),
            make_dr(25, 2048, d, 0x80, b"OOM2.BIN;1", &[]),
            make_dr(24, 2048, d, 0x00, b"OOM2.BIN;1", &[]),
        ]);
        write_sector(&mut img2, 19, &root2);
        write_sector(&mut img2, 20, &[b'A'; 2048]);
        write_sector(&mut img2, 21, &[b'B'; 512]);

        let mut reader2 = ArchiveReader::new();
        reader2
            .register_format_factory(&Iso9660ReadFormatFactory)
            .unwrap();
        reader2
            .open_source(Box::new(SliceReadSource::new(&img2)))
            .unwrap();
        let _r2 = reader2.next_header().unwrap().unwrap();
        let (m_e, _) = reader2.next_header().unwrap().unwrap();
        assert_eq!(m_e.pathname(), Some("MULTI.BIN"));
        // Read only 16 bytes of extent 0, leaving extent 1 unread in entry_content_file.
        let mut small = [0u8; 16];
        assert_eq!(reader2.read_data(&mut small).unwrap(), 16);

        let (oom2_e, oom2_status) = reader2.next_header().unwrap().unwrap();
        assert_eq!(oom2_status, ArchiveStatus::Warn);
        assert_eq!(oom2_e.pathname(), Some("OOM2.BIN"));
        assert_eq!(reader2.read_data(&mut probe).unwrap(), 0);
    }

    #[test]
    fn zisofs_decompression_bomb_bounds_enforced() {
        // Case A: declared pz_uncompressed_size = 16, but compressed block inflates
        // to 65536 zero bytes -> must fail immediately with ARCHIVE_ERRNO_FILE_FORMAT.
        let build_zisofs_iso = |declared_uncomp: u32, block_payload: &[u8]| -> Vec<u8> {
            let comp = zlib_compress(block_payload, 9).unwrap();
            let p0 = 24u32; // 16-byte header + 2*4 pointers
            let p1 = p0 + comp.len() as u32;
            let mut zbody = Vec::new();
            zbody.extend_from_slice(&ZISOFS_MAGIC);
            zbody.extend_from_slice(&declared_uncomp.to_le_bytes());
            zbody.push(4);
            zbody.push(15); // 32768-byte blocks
            zbody.extend_from_slice(&[0, 0]);
            if declared_uncomp <= 32768 {
                zbody.extend_from_slice(&p0.to_le_bytes());
                zbody.extend_from_slice(&p1.to_le_bytes());
            } else {
                // 2 blocks: block 0 has `comp`, block 1 is empty sparse zero
                let p0_2 = 28u32;
                let p1_2 = p0_2 + comp.len() as u32;
                zbody.extend_from_slice(&p0_2.to_le_bytes());
                zbody.extend_from_slice(&p1_2.to_le_bytes());
                zbody.extend_from_slice(&p1_2.to_le_bytes());
            }
            zbody.extend_from_slice(&comp);

            let z_sectors = zbody.len().div_ceil(LOGICAL_BLOCK_SIZE) as u32;
            let total_sectors = 22 + z_sectors;
            let mut img = vec![0u8; (total_sectors as usize) * LOGICAL_BLOCK_SIZE];
            write_sector(&mut img, 16, &make_pvd(total_sectors, 18, 19, 2048));
            write_sector(&mut img, 17, &make_vdst());

            let d = [124, 6, 15, 0, 0, 0, 0];
            let mut root_sua = rr_sp();
            root_sua.extend(rr_px(AE_IFDIR | 0o755, 2, 0, 0, 1));
            let mut bomb_sua = rr_px(AE_IFREG | 0o644, 1, 0, 0, 2);
            bomb_sua.extend(rr_nm(0, b"bomb.bin"));
            bomb_sua.extend(rr_zf(15, declared_uncomp));

            let root = pack_dir_records(&[
                make_dr(19, 2048, d, 0x02, &[0], &root_sua),
                make_dr(19, 2048, d, 0x02, &[1], &[]),
                make_dr(20, zbody.len() as u32, d, 0x00, b"BOMB.BIN;1", &bomb_sua),
            ]);
            write_sector(&mut img, 19, &root);
            let z_off = 20 * LOGICAL_BLOCK_SIZE;
            img[z_off..z_off + zbody.len()].copy_from_slice(&zbody);
            img
        };

        // Bomb A: exceeds pz_uncompressed_size (16) on first inflate call.
        let img_a = build_zisofs_iso(16, &vec![0u8; 65536]);
        let mut reader_a = ArchiveReader::new();
        reader_a
            .register_format_factory(&Iso9660ReadFormatFactory)
            .unwrap();
        reader_a
            .open_source(Box::new(SliceReadSource::new(&img_a)))
            .unwrap();
        let _ = reader_a.next_header().unwrap().unwrap();
        let _ = reader_a.next_header().unwrap().unwrap();
        let mut sink = [0u8; 4096];
        let err_a = reader_a.read_data(&mut sink).unwrap_err();
        assert!(err_a.is_fatal());
        assert_eq!(err_a.errno(), ARCHIVE_ERRNO_FILE_FORMAT);

        // Bomb B: declared 65536 bytes (2 blocks), but single block 0 inflates
        // to 40000 bytes (> uncompressed_buffer_size = 32768).
        let img_b = build_zisofs_iso(65536, &vec![0u8; 40000]);
        let mut reader_b = ArchiveReader::new();
        reader_b
            .register_format_factory(&Iso9660ReadFormatFactory)
            .unwrap();
        reader_b
            .open_source(Box::new(SliceReadSource::new(&img_b)))
            .unwrap();
        let _ = reader_b.next_header().unwrap().unwrap();
        let _ = reader_b.next_header().unwrap().unwrap();
        let mut total_read = 0usize;
        let err_b = loop {
            match reader_b.read_data(&mut sink) {
                Ok(0) => panic!("expected fatal error for oversized zisofs block"),
                Ok(n) => {
                    total_read += n;
                    assert!(
                        total_read <= 32768,
                        "bomb expanded past block bound: {total_read}"
                    );
                }
                Err(e) => break e,
            }
        };
        assert!(err_b.is_fatal());
        assert_eq!(err_b.errno(), ARCHIVE_ERRNO_FILE_FORMAT);
    }

    #[test]
    fn rejects_root_directory_record_exceeding_vd_size() {
        let d = [124, 6, 15, 12, 0, 0, 0];

        let expect_invalid_root_reclen = |img: &[u8]| {
            let mut reader = ArchiveReader::new();
            reader
                .register_format_factory(&Iso9660ReadFormatFactory)
                .unwrap();
            reader
                .open_source(Box::new(SliceReadSource::new(img)))
                .unwrap();
            let err = reader.next_header().unwrap_err();
            assert!(err.is_fatal(), "expected fatal error, got: {err:?}");
            assert_eq!(err.errno(), ARCHIVE_ERRNO_MISC);
            assert!(
                err.message().contains("Invalid length of directory record"),
                "unexpected error message: {}",
                err.message()
            );
        };

        // 1. Primary root directory with vd.size == 0.
        let mut img_p0 = vec![0u8; 24 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img_p0, 16, &make_pvd(24, 18, 19, 0));
        write_sector(&mut img_p0, 17, &make_vdst());
        let root_plain = pack_dir_records(&[
            make_dr(19, 2048, d, 0x02, &[0], &[]),
            make_dr(19, 2048, d, 0x02, &[1], &[]),
        ]);
        write_sector(&mut img_p0, 19, &root_plain);
        expect_invalid_root_reclen(&img_p0);

        // 2. Primary root directory with 0 < vd.size < dr_len (vd.size = 40,
        //    on-disk root DR has Rock Ridge SUA with dr_len > 40).
        let mut root_rr_sua = rr_sp();
        root_rr_sua.extend(rr_px(AE_IFDIR | 0o755, 2, 0, 0, 1));
        let root_rr_dr = make_dr(19, 2048, d, 0x02, &[0], &root_rr_sua);
        assert!(root_rr_dr.len() > 40);
        let mut img_p_short = vec![0u8; 24 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img_p_short, 16, &make_pvd(24, 18, 19, 40));
        write_sector(&mut img_p_short, 17, &make_vdst());
        let root_rr = pack_dir_records(&[root_rr_dr, make_dr(19, 2048, d, 0x02, &[1], &[])]);
        write_sector(&mut img_p_short, 19, &root_rr);
        expect_invalid_root_reclen(&img_p_short);

        // 3. Joliet root directory with jvd.size == 0 (primary has no Rock Ridge,
        //    so choose_volume switches to Joliet).
        let mut img_j0 = vec![0u8; 26 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img_j0, 16, &make_pvd(26, 19, 20, 2048));
        write_sector(&mut img_j0, 17, &make_joliet_svd(26, 19, 21, 0));
        write_sector(&mut img_j0, 18, &make_vdst());
        write_sector(&mut img_j0, 20, &root_plain);
        let j_root_plain = pack_dir_records(&[
            make_dr(21, 2048, d, 0x02, &[0], &[]),
            make_dr(21, 2048, d, 0x02, &[1], &[]),
        ]);
        write_sector(&mut img_j0, 21, &j_root_plain);
        expect_invalid_root_reclen(&img_j0);

        // 4. Joliet root directory with 0 < jvd.size < dr_len (jvd.size = 32,
        //    on-disk Joliet root DR has dr_len = 34).
        let mut img_j_short = vec![0u8; 26 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img_j_short, 16, &make_pvd(26, 19, 20, 2048));
        write_sector(&mut img_j_short, 17, &make_joliet_svd(26, 19, 21, 32));
        write_sector(&mut img_j_short, 18, &make_vdst());
        write_sector(&mut img_j_short, 20, &root_plain);
        write_sector(&mut img_j_short, 21, &j_root_plain);
        expect_invalid_root_reclen(&img_j_short);

        // 5. Boundary: exact vd.size == dr_len (34) succeeds.
        let mut img_exact = vec![0u8; 24 * LOGICAL_BLOCK_SIZE];
        write_sector(&mut img_exact, 16, &make_pvd(24, 18, 19, 34));
        write_sector(&mut img_exact, 17, &make_vdst());
        write_sector(&mut img_exact, 19, &root_plain);
        let (_code, _name, entries) = read_all_entries(&img_exact, None, None);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("."));
    }
}
