//! Streaming Microsoft Cabinet (`.cab`) read-only archive format reader.
//!
//! Mirrors `libarchive/archive_read_support_format_cab.c` in 100% safe Rust
//! (`#![forbid(unsafe_code)]`), extended with full Quantum decompression support:
//! - Format bidding (`MSCF\0\0\0\0`, relaxed reserved bytes, and PE `MZ` SFX scanning)
//! - `CFHEADER`, `CFFOLDER`, `CFFILE`, and `CFDATA` parsing and validation
//! - Streaming `CFDATA` checksum verification (Microsoft `CSUMCompute`)
//! - Store (`NONE`), `MSZIP` (RFC 1951 DEFLATE with 32 KiB cross-block dictionary),
//!   `LZX` (15..=21 window bits, verbatim/aligned/uncompressed blocks, E8 call
//!   translation reversal), and `Quantum` (10..=21 window bits, adaptive arithmetic
//!   coding with persistent models and sliding window across `CFDATA` blocks)
//! - `hdrcharset` option, UTF-8 filename flag (`ATTR_NAME_IS_UTF`), backslash-to-slash
//!   path separator normalization, MS-DOS timestamps, and multivolume diagnostics.

use std::borrow::Cow;

use libarchive_core::codes::FormatCode;
use libarchive_core::endian::{le16dec, le16enc, le32dec, le32enc};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::StringConv;
use libarchive_core::time::dos_to_unix;
use libarchive_engine::{ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory, ReadStream};
use libarchive_entry::{ArchiveEntry, AE_IFREG};

// ---------------------------------------------------------------------------
// CAB constants
// ---------------------------------------------------------------------------

const CFHEADER_COFF_FILES: usize = 16;
const CFHEADER_VERSION_MINOR: usize = 24;
const CFHEADER_VERSION_MAJOR: usize = 25;
const CFHEADER_C_FOLDERS: usize = 26;
const CFHEADER_C_FILES: usize = 28;
const CFHEADER_FLAGS: usize = 30;
const CFHEADER_I_CABINET: usize = 34;
const CFHEADER_CB_CFHEADER: usize = 36;
const CFHEADER_CB_CFFOLDER: usize = 38;
const CFHEADER_CB_CFDATA: usize = 39;

const PREV_CABINET: u16 = 0x0001;
const NEXT_CABINET: u16 = 0x0002;
const RESERVE_PRESENT: u16 = 0x0004;

const COMPTYPE_NONE: u16 = 0x0000;
const COMPTYPE_MSZIP: u16 = 0x0001;
const COMPTYPE_QUANTUM: u16 = 0x0002;
const COMPTYPE_LZX: u16 = 0x0003;

const IFOLD_CONTINUED_FROM_PREV: u16 = 0xFFFD;
const IFOLD_CONTINUED_TO_NEXT: u16 = 0xFFFE;
const IFOLD_CONTINUED_PREV_AND_NEXT: u16 = 0xFFFF;

const ATTR_RDONLY: u8 = 0x01;
const ATTR_NAME_IS_UTF: u8 = 0x80;

const MAX_UNCOMPRESS_SIZE: usize = 0x8000;
const MAX_COMPRESSED_CFDATA_SIZE: usize = MAX_UNCOMPRESS_SIZE + 6144;
const MAX_FILE_SIZE: u64 = (u16::MAX as u64) * (MAX_UNCOMPRESS_SIZE as u64);
const MAX_E8_TRANSLATION: i64 = 0x8000 * (MAX_UNCOMPRESS_SIZE as i64);
const SFX_MAX_READAHEAD: usize = 512 * 1024;
const MAX_CFHEADER_RESERVE: u16 = 60_000;

const COMPRESSION_NAMES: [&str; 4] = ["NONE", "MSZIP", "Quantum", "LZX"];

// ---------------------------------------------------------------------------
// CAB header / folder / file / data structures
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct CfDataState {
    sum: u32,
    compressed_size: u16,
    compressed_bytes_remaining: u16,
    uncompressed_size: u16,
    uncompressed_bytes_remaining: u16,
    uncompressed_avail: u16,
    read_offset: u16,
    header_tail: Vec<u8>, // bytes from cbData onward (4 + cbCFData if RESERVE_PRESENT)
    sum_calculated: u32,
    sum_extra: [u8; 4],
    sum_extra_avail: usize,
}

#[derive(Debug)]
struct CfFolder {
    cfdata_offset_in_cab: u32,
    cfdata_count: u16,
    comptype: u16,
    compdata: u16,
    compname: &'static str,
    cfdata: CfDataState,
    cfdata_index: usize,
    decompress_init: bool,
}

#[derive(Debug)]
struct CfFile {
    uncompressed_size: u32,
    mtime: i64,
    folder: u16,
    attr: u8,
    pathname: Vec<u8>,
}

#[derive(Debug, Default)]
struct CfHeader {
    folder_count: u16,
    flags: u16,
    major: u8,
    minor: u8,
    cfdata_reserve: u8,
    folders: Vec<CfFolder>,
    files: Vec<CfFile>,
    file_index: usize,
}

// ---------------------------------------------------------------------------
// Public CAB ReadFormat & Factory
// ---------------------------------------------------------------------------

/// Streaming Microsoft CAB read-only archive format handler.
pub struct CabReadFormat {
    entry_offset: i64,
    entry_bytes_remaining: u64,
    entry_folder_index: Option<usize>,
    entry_file_index: Option<usize>,
    entry_has_cfdata: bool,

    cab_offset: u64,
    cfheader: CfHeader,

    found_header: bool,
    end_of_archive: bool,
    end_of_entry: bool,
    read_data_invoked_for_entry: bool,
    bytes_skipped: u64,

    uncompressed_buffer: Vec<u8>,
    compressed_buffer: Vec<u8>,

    sconv: Option<StringConv>,
    sconv_utf8: Option<StringConv>,

    mszip_dec: MszipDecoder,
    lzx_dec: Option<LzxDecoder>,
    quantum_dec: Option<QuantumDecoder>,
}

impl Default for CabReadFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl CabReadFormat {
    /// Create a fresh CAB format reader instance.
    pub fn new() -> Self {
        Self {
            entry_offset: 0,
            entry_bytes_remaining: 0,
            entry_folder_index: None,
            entry_file_index: None,
            entry_has_cfdata: false,
            cab_offset: 0,
            cfheader: CfHeader::default(),
            found_header: false,
            end_of_archive: false,
            end_of_entry: false,
            read_data_invoked_for_entry: false,
            bytes_skipped: 0,
            uncompressed_buffer: Vec::new(),
            compressed_buffer: Vec::new(),
            sconv: None,
            sconv_utf8: None,
            mszip_dec: MszipDecoder::new(),
            lzx_dec: None,
            quantum_dec: None,
        }
    }
}

/// Stateless factory constructing [`CabReadFormat`] instances.
#[derive(Debug, Default, Clone, Copy)]
pub struct CabReadFormatFactory;

impl ReadFormatFactory for CabReadFormatFactory {
    fn name(&self) -> &'static str {
        "cab"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::CAB
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(CabReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<CabReadFormat>(), "cab"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        if best_bid > 64 {
            return Ok(Some(-1));
        }
        let head = ctx.peek(16)?;
        if head.len() < 16 {
            return Ok(Some(-1));
        }
        if &head[0..4] == b"MSCF" {
            if &head[4..8] == b"\0\0\0\0" {
                return Ok(Some(64));
            }
            if &head[12..16] == b"\0\0\0\0" {
                return Ok(Some(32));
            }
        }
        if head[0] == b'M' && head[1] == b'Z' {
            return Ok(None);
        }
        Ok(Some(0))
    }
}

/// Construct a boxed [`ReadFormatFactory`] for Microsoft CAB archives.
pub fn cab_read_factory() -> Box<dyn ReadFormatFactory> {
    Box::new(CabReadFormatFactory)
}

// ---------------------------------------------------------------------------
// CAB checksum helpers (Microsoft CSUMCompute)
// ---------------------------------------------------------------------------

#[inline]
fn cab_checksum_cfdata_4(data: &[u8], mut seed: u32) -> u32 {
    let (chunks, _) = data.as_chunks::<4>();
    for chunk in chunks {
        seed ^= u32::from_le_bytes(*chunk);
    }
    seed
}

fn cab_checksum_cfdata(data: &[u8], seed: u32) -> u32 {
    let mut sum = cab_checksum_cfdata_4(data, seed);
    let rem = &data[data.len() & !3..];
    let mut tail = 0u32;
    match rem.len() {
        3 => {
            tail |= u32::from(rem[0]) << 16;
            tail |= u32::from(rem[1]) << 8;
            tail |= u32::from(rem[2]);
        }
        2 => {
            tail |= u32::from(rem[0]) << 8;
            tail |= u32::from(rem[1]);
        }
        1 => {
            tail |= u32::from(rem[0]);
        }
        _ => {}
    }
    sum ^= tail;
    sum
}

impl CfDataState {
    fn checksum_update(&mut self, mut bytes: &[u8]) {
        if self.sum == 0 || bytes.is_empty() {
            return;
        }
        if self.sum_extra_avail > 0 {
            while self.sum_extra_avail < 4 && !bytes.is_empty() {
                self.sum_extra[self.sum_extra_avail] = bytes[0];
                self.sum_extra_avail += 1;
                bytes = &bytes[1..];
            }
            if self.sum_extra_avail == 4 {
                self.sum_calculated = cab_checksum_cfdata_4(&self.sum_extra, self.sum_calculated);
                self.sum_extra_avail = 0;
            }
        }
        if !bytes.is_empty() {
            let odd = bytes.len() & 3;
            let aligned = bytes.len() - odd;
            if aligned > 0 {
                self.sum_calculated = cab_checksum_cfdata_4(&bytes[..aligned], self.sum_calculated);
            }
            if odd > 0 {
                self.sum_extra[..odd].copy_from_slice(&bytes[aligned..]);
                self.sum_extra_avail = odd;
            }
        }
    }

    fn checksum_finish(&mut self, cfdata_index: usize) -> ArchiveResult<()> {
        if self.sum == 0 {
            return Ok(());
        }
        if self.sum_extra_avail > 0 {
            self.sum_calculated =
                cab_checksum_cfdata(&self.sum_extra[..self.sum_extra_avail], self.sum_calculated);
            self.sum_extra_avail = 0;
        }
        if self.header_tail.len() < 4 {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Missing CFDATA header bytes for checksum",
            ));
        }
        self.sum_calculated = cab_checksum_cfdata(&self.header_tail, self.sum_calculated);
        if self.sum_calculated != self.sum {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!(
                    "Checksum error CFDATA[{}] {:x}:{:x} in {} bytes",
                    cfdata_index.saturating_sub(1),
                    self.sum,
                    self.sum_calculated,
                    self.compressed_size
                ),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Magic scanning & path / date helpers
// ---------------------------------------------------------------------------

#[inline]
fn find_cab_magic(p: &[u8]) -> usize {
    debug_assert!(p.len() >= 8);
    match p[4] {
        0 => {
            if &p[0..8] == b"MSCF\0\0\0\0" {
                0
            } else {
                5
            }
        }
        b'F' => 1,
        b'C' => 2,
        b'S' => 3,
        b'M' => 4,
        _ => 5,
    }
}

fn cab_dos_time(bytes: &[u8; 4]) -> i64 {
    let ms_date = le16dec(&bytes[0..2]).unwrap_or(0);
    let ms_time = le16dec(&bytes[2..4]).unwrap_or(0);
    let packed = (u32::from(ms_date) << 16) | u32::from(ms_time);
    dos_to_unix(packed)
}

/// Convert `'\\'` to `'/'` in raw pathname bytes when unambiguous.
/// Returns `true` if every `'\\'` was converted directly, or `false` if a
/// potential multibyte trailing `'\\'` was encountered and requires wide-char
/// normalization after charset conversion.
fn convert_path_separator_bytes(path: &mut [u8], attr: u8) -> bool {
    let is_utf = (attr & ATTR_NAME_IS_UTF) != 0;
    let mut mb = false;
    for b in path.iter_mut() {
        if *b == b'\\' {
            if mb {
                return false;
            }
            *b = b'/';
            mb = false;
        } else {
            mb = (*b & 0x80) != 0 && !is_utf;
        }
    }
    true
}

fn convert_path_separator_wide(entry: &mut ArchiveEntry) {
    if let Ok(Some(wcs)) = entry.pathname_w() {
        if wcs.contains(&'\\') {
            let replaced: Vec<char> = wcs
                .iter()
                .map(|&ch| if ch == '\\' { '/' } else { ch })
                .collect();
            entry.copy_pathname_w(Some(&replaced));
        }
    }
}

fn truncated_cab_header() -> ArchiveError {
    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated CAB header")
}

fn invalid_cab_header() -> ArchiveError {
    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid CAB header")
}

fn invalid_cfdata() -> ArchiveError {
    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid CFDATA")
}

// ---------------------------------------------------------------------------
// CAB header & streaming implementation
// ---------------------------------------------------------------------------

impl CabReadFormat {
    fn read_nul_terminated_string(
        &mut self,
        ctx: &mut ReadContext<'_>,
        allow_empty: bool,
    ) -> ArchiveResult<Vec<u8>> {
        let buf = ctx.peek(256)?;
        if buf.is_empty() {
            return Err(truncated_cab_header());
        }
        let max_len = buf.len().min(256);
        let Some(nul_pos) = buf[..max_len].iter().position(|&b| b == 0) else {
            if buf.len() < 256 {
                return Err(truncated_cab_header());
            }
            return Err(invalid_cab_header());
        };
        if !allow_empty && nul_pos == 0 {
            return Err(invalid_cab_header());
        }
        let s = buf[..nul_pos].to_vec();
        let consume_len = (nul_pos + 1) as u64;
        ctx.consume(consume_len)?;
        self.cab_offset = self
            .cab_offset
            .checked_add(consume_len)
            .ok_or_else(invalid_cab_header)?;
        Ok(s)
    }

    fn skip_sfx(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let mut scanned: usize = 0;
        let window: usize = 4096;
        while scanned < SFX_MAX_READAHEAD {
            let remaining = SFX_MAX_READAHEAD - scanned;
            let req = window.min(remaining);
            let buf = ctx.peek(req)?;
            let buf_len = buf.len();
            if buf_len < 8 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Couldn't find out CAB header",
                ));
            }
            let scan_limit = buf_len.min(remaining);
            let mut pos = 0usize;
            while pos + 8 <= scan_limit {
                let next = find_cab_magic(&buf[pos..]);
                if next == 0 {
                    if pos > 0 {
                        ctx.consume(pos as u64)?;
                    }
                    return Ok(());
                }
                pos += next;
            }
            // Keep up to 7 trailing bytes in case the 8-byte magic spans a chunk boundary.
            let consume = scan_limit.saturating_sub(7);
            if consume == 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Couldn't find out CAB header",
                ));
            }
            ctx.consume(consume as u64)?;
            scanned += consume;
            if buf_len < req {
                // Reached EOF without finding magic.
                break;
            }
        }
        Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_FILE_FORMAT,
            "Couldn't find out CAB header",
        ))
    }

    fn read_cab_header(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        ctx.set_format(FormatCode::CAB, "CAB");

        let peek_head = ctx.peek(42)?;
        if peek_head.len() < 42 {
            return Err(truncated_cab_header());
        }

        if !self.found_header && peek_head[0] == b'M' && peek_head[1] == b'Z' {
            self.skip_sfx(ctx)?;
        }

        let head = ctx.peek(42)?;
        if head.len() < 42 {
            return Err(truncated_cab_header());
        }

        self.cab_offset = 0;

        if &head[0..4] != b"MSCF" {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Couldn't find out CAB header",
            ));
        }

        let files_offset = le32dec(&head[CFHEADER_COFF_FILES..CFHEADER_COFF_FILES + 4])
            .ok_or_else(invalid_cab_header)?;
        let minor = head[CFHEADER_VERSION_MINOR];
        let major = head[CFHEADER_VERSION_MAJOR];
        let folder_count = le16dec(&head[CFHEADER_C_FOLDERS..CFHEADER_C_FOLDERS + 2])
            .ok_or_else(invalid_cab_header)?;
        if folder_count == 0 {
            return Err(invalid_cab_header());
        }
        let file_count = le16dec(&head[CFHEADER_C_FILES..CFHEADER_C_FILES + 2])
            .ok_or_else(invalid_cab_header)?;
        if file_count == 0 {
            return Err(invalid_cab_header());
        }
        let flags =
            le16dec(&head[CFHEADER_FLAGS..CFHEADER_FLAGS + 2]).ok_or_else(invalid_cab_header)?;
        let cabinet = le16dec(&head[CFHEADER_I_CABINET..CFHEADER_I_CABINET + 2])
            .ok_or_else(invalid_cab_header)?;

        let mut used: usize = CFHEADER_I_CABINET + 2;
        let mut cffolder_reserve = 0u8;
        let mut cfdata_reserve = 0u8;
        if (flags & RESERVE_PRESENT) != 0 {
            let cb_cfheader = le16dec(&head[CFHEADER_CB_CFHEADER..CFHEADER_CB_CFHEADER + 2])
                .ok_or_else(invalid_cab_header)?;
            if cb_cfheader > MAX_CFHEADER_RESERVE {
                return Err(invalid_cab_header());
            }
            cffolder_reserve = head[CFHEADER_CB_CFFOLDER];
            cfdata_reserve = head[CFHEADER_CB_CFDATA];
            used = used
                .checked_add(4)
                .and_then(|v| v.checked_add(usize::from(cb_cfheader)))
                .ok_or_else(invalid_cab_header)?;
        }

        ctx.consume(used as u64)
            .map_err(|_| truncated_cab_header())?;
        self.cab_offset = used as u64;

        if (flags & PREV_CABINET) != 0 {
            let _sz_cabinet_prev = self.read_nul_terminated_string(ctx, false)?;
            let _sz_disk_prev = self.read_nul_terminated_string(ctx, true)?;
        }
        if (flags & NEXT_CABINET) != 0 {
            let _sz_cabinet_next = self.read_nul_terminated_string(ctx, false)?;
            let _sz_disk_next = self.read_nul_terminated_string(ctx, true)?;
        }

        // Read CFFOLDER entries.
        let folder_entry_size = 8usize
            + if (flags & RESERVE_PRESENT) != 0 {
                usize::from(cffolder_reserve)
            } else {
                0
            };
        let mut folders = Vec::with_capacity(usize::from(folder_count));
        let mut folder_buf = vec![0u8; folder_entry_size];
        let mut prev_cfdata_offset: u32 = 0;

        for _ in 0..folder_count {
            ctx.read_exact(&mut folder_buf)
                .map_err(|_| truncated_cab_header())?;
            self.cab_offset = self
                .cab_offset
                .checked_add(folder_entry_size as u64)
                .ok_or_else(invalid_cab_header)?;

            let cfdata_offset_in_cab = le32dec(&folder_buf[0..4]).ok_or_else(invalid_cab_header)?;
            let cfdata_count = le16dec(&folder_buf[4..6]).ok_or_else(invalid_cab_header)?;
            let type_compress = le16dec(&folder_buf[6..8]).ok_or_else(invalid_cab_header)?;
            let comptype = type_compress & 0x000F;
            let compdata = type_compress >> 8;
            let compname = COMPRESSION_NAMES
                .get(usize::from(comptype))
                .copied()
                .unwrap_or("UNKNOWN");

            if prev_cfdata_offset >= cfdata_offset_in_cab {
                return Err(invalid_cab_header());
            }
            prev_cfdata_offset = cfdata_offset_in_cab;

            folders.push(CfFolder {
                cfdata_offset_in_cab,
                cfdata_count,
                comptype,
                compdata,
                compname,
                cfdata: CfDataState::default(),
                cfdata_index: 0,
                decompress_init: false,
            });
        }

        // Advance to CFFILE table.
        if u64::from(files_offset) < self.cab_offset {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Invalid offset of CFFILE {} < {}",
                    files_offset, self.cab_offset
                ),
            ));
        }
        let skip = u64::from(files_offset) - self.cab_offset;
        if skip > 0 {
            ctx.consume(skip).map_err(|_| truncated_cab_header())?;
            self.cab_offset = u64::from(files_offset);
        }

        // Read CFFILE entries.
        let mut files = Vec::with_capacity(usize::from(file_count));
        let mut file_hdr = [0u8; 16];
        let mut prev_folder: i32 = -1;
        let mut expected_offset: u64 = 0;

        for i in 0..usize::from(file_count) {
            ctx.read_exact(&mut file_hdr)
                .map_err(|_| truncated_cab_header())?;
            self.cab_offset = self
                .cab_offset
                .checked_add(16)
                .ok_or_else(invalid_cab_header)?;

            let uncompressed_size = le32dec(&file_hdr[0..4]).ok_or_else(invalid_cab_header)?;
            let offset = le32dec(&file_hdr[4..8]).ok_or_else(invalid_cab_header)?;
            let folder = le16dec(&file_hdr[8..10]).ok_or_else(invalid_cab_header)?;
            let mtime = cab_dos_time(&[file_hdr[10], file_hdr[11], file_hdr[12], file_hdr[13]]);
            let attr = (le16dec(&file_hdr[14..16]).unwrap_or(0) & 0xFF) as u8;

            let pathname = self.read_nul_terminated_string(ctx, false)?;

            if u64::from(uncompressed_size) > MAX_FILE_SIZE {
                return Err(invalid_cab_header());
            }
            if u64::from(offset)
                .checked_add(u64::from(uncompressed_size))
                .is_none_or(|end| end > MAX_FILE_SIZE)
            {
                return Err(invalid_cab_header());
            }

            let cur_folder: i32 = match folder {
                IFOLD_CONTINUED_TO_NEXT => {
                    if i + 1 != usize::from(file_count) {
                        return Err(invalid_cab_header());
                    }
                    i32::from(folder_count) - 1
                }
                IFOLD_CONTINUED_PREV_AND_NEXT => {
                    if file_count != 1 || i != 0 {
                        return Err(invalid_cab_header());
                    }
                    prev_folder = 0;
                    expected_offset = u64::from(offset);
                    0
                }
                IFOLD_CONTINUED_FROM_PREV => {
                    if i != 0 {
                        return Err(invalid_cab_header());
                    }
                    prev_folder = 0;
                    expected_offset = u64::from(offset);
                    0
                }
                idx => {
                    if idx >= folder_count {
                        return Err(invalid_cab_header());
                    }
                    i32::from(idx)
                }
            };

            if cur_folder < prev_folder {
                return Err(invalid_cab_header());
            }
            if cur_folder != prev_folder {
                expected_offset = 0;
            }
            prev_folder = cur_folder;

            if expected_offset != u64::from(offset) {
                return Err(invalid_cab_header());
            }
            expected_offset = expected_offset
                .checked_add(u64::from(uncompressed_size))
                .ok_or_else(invalid_cab_header)?;

            if uncompressed_size > 0 && folders[cur_folder as usize].cfdata_count == 0 {
                return Err(invalid_cab_header());
            }

            files.push(CfFile {
                uncompressed_size,
                mtime,
                folder,
                attr,
                pathname,
            });
        }

        self.cfheader = CfHeader {
            folder_count,
            flags,
            major,
            minor,
            cfdata_reserve,
            folders,
            files,
            file_index: 0,
        };

        if cabinet != 0 || (flags & (PREV_CABINET | NEXT_CABINET)) != 0 {
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Multivolume cabinet file is unsupported",
            );
            return Ok(ArchiveStatus::Warn);
        }

        Ok(ArchiveStatus::Ok)
    }

    fn resolve_folder_index(&self, file_folder: u16) -> usize {
        match file_folder {
            IFOLD_CONTINUED_FROM_PREV | IFOLD_CONTINUED_PREV_AND_NEXT => 0,
            IFOLD_CONTINUED_TO_NEXT => usize::from(self.cfheader.folder_count).saturating_sub(1),
            idx => usize::from(idx),
        }
    }

    /// Ensure the active folder has an active CFDATA block with remaining
    /// uncompressed bytes (or zero when all CFDATA blocks are exhausted).
    fn ensure_next_cfdata(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let folder_idx = self.entry_folder_index.ok_or_else(invalid_cfdata)?;
        let file_folder = self
            .entry_file_index
            .and_then(|i| self.cfheader.files.get(i))
            .map(|f| f.folder)
            .ok_or_else(invalid_cfdata)?;

        if self.entry_has_cfdata
            && self.cfheader.folders[folder_idx]
                .cfdata
                .uncompressed_bytes_remaining
                > 0
        {
            return Ok(());
        }

        if !self.entry_has_cfdata {
            let folder_offset = u64::from(self.cfheader.folders[folder_idx].cfdata_offset_in_cab);
            self.cfheader.folders[folder_idx].cfdata_index = 0;

            if folder_offset < self.cab_offset {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    format!(
                        "Invalid offset of CFDATA in folder({}) {} < {}",
                        folder_idx, folder_offset, self.cab_offset
                    ),
                ));
            }
            let skip = folder_offset - self.cab_offset;
            if skip > 0 {
                ctx.consume(skip)?;
                self.cab_offset = folder_offset;
            }
            self.entry_has_cfdata = true;
        }

        let reserve_present = (self.cfheader.flags & RESERVE_PRESENT) != 0;
        let cfdata_reserve = usize::from(self.cfheader.cfdata_reserve);
        let folder = &mut self.cfheader.folders[folder_idx];

        if folder.cfdata_index < usize::from(folder.cfdata_count) {
            let hdr_len = 8 + if reserve_present { cfdata_reserve } else { 0 };
            let mut hdr_bytes = vec![0u8; hdr_len];
            ctx.read_exact(&mut hdr_bytes)
                .map_err(|_| truncated_cab_header())?;
            self.cab_offset = self
                .cab_offset
                .checked_add(hdr_len as u64)
                .ok_or_else(invalid_cfdata)?;

            let sum = le32dec(&hdr_bytes[0..4]).ok_or_else(invalid_cfdata)?;
            let compressed_size = le16dec(&hdr_bytes[4..6]).ok_or_else(invalid_cfdata)?;
            let uncompressed_size = le16dec(&hdr_bytes[6..8]).ok_or_else(invalid_cfdata)?;

            folder.cfdata_index += 1;

            if compressed_size == 0 || usize::from(compressed_size) > MAX_COMPRESSED_CFDATA_SIZE {
                return Err(invalid_cfdata());
            }
            if usize::from(uncompressed_size) > MAX_UNCOMPRESS_SIZE {
                return Err(invalid_cfdata());
            }
            if uncompressed_size == 0 {
                match file_folder {
                    IFOLD_CONTINUED_PREV_AND_NEXT | IFOLD_CONTINUED_TO_NEXT => {}
                    _ => return Err(invalid_cfdata()),
                }
            }
            if folder.cfdata_index < usize::from(folder.cfdata_count)
                && usize::from(uncompressed_size) != MAX_UNCOMPRESS_SIZE
            {
                return Err(invalid_cfdata());
            }
            if folder.comptype == COMPTYPE_NONE && compressed_size != uncompressed_size {
                return Err(invalid_cfdata());
            }

            folder.cfdata = CfDataState {
                sum,
                compressed_size,
                compressed_bytes_remaining: compressed_size,
                uncompressed_size,
                uncompressed_bytes_remaining: uncompressed_size,
                uncompressed_avail: 0,
                read_offset: 0,
                header_tail: hdr_bytes[4..].to_vec(),
                sum_calculated: 0,
                sum_extra: [0; 4],
                sum_extra_avail: 0,
            };
        } else {
            folder.cfdata.compressed_size = 0;
            folder.cfdata.uncompressed_size = 0;
            folder.cfdata.compressed_bytes_remaining = 0;
            folder.cfdata.uncompressed_bytes_remaining = 0;
            folder.cfdata.uncompressed_avail = 0;
            folder.cfdata.read_offset = 0;
        }

        Ok(())
    }

    /// Ensure the current CFDATA block is decompressed into `uncompressed_buffer`
    /// (for compressed folders) and return `(offset_in_uncompressed_buf, avail)`.
    fn prepare_compressed_cfdata(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        let folder_idx = self.entry_folder_index.ok_or_else(invalid_cfdata)?;
        let comptype = self.cfheader.folders[folder_idx].comptype;
        let compdata = self.cfheader.folders[folder_idx].compdata;
        let compname = self.cfheader.folders[folder_idx].compname;
        let cfdata_index = self.cfheader.folders[folder_idx].cfdata_index;
        let decompress_init = self.cfheader.folders[folder_idx].decompress_init;
        let comp_size = usize::from(self.cfheader.folders[folder_idx].cfdata.compressed_size);
        let uncomp_size = usize::from(self.cfheader.folders[folder_idx].cfdata.uncompressed_size);
        let uncomp_avail = usize::from(self.cfheader.folders[folder_idx].cfdata.uncompressed_avail);

        if uncomp_avail == uncomp_size {
            return Ok(());
        }

        if !matches!(comptype, COMPTYPE_MSZIP | COMPTYPE_LZX | COMPTYPE_QUANTUM) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Unsupported CAB compression: {compname}"),
            ));
        }

        // Read the full compressed CFDATA payload (<= 38912 bytes) and verify its checksum.
        self.compressed_buffer.resize(comp_size, 0);
        ctx.read_exact(&mut self.compressed_buffer[..comp_size])
            .map_err(|_| {
                ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated CAB file data")
            })?;
        self.cab_offset = self
            .cab_offset
            .checked_add(comp_size as u64)
            .ok_or_else(invalid_cfdata)?;

        {
            let cfdata = &mut self.cfheader.folders[folder_idx].cfdata;
            cfdata.compressed_bytes_remaining = 0;
            cfdata.checksum_update(&self.compressed_buffer[..comp_size]);
            cfdata.checksum_finish(cfdata_index)?;
        }

        self.uncompressed_buffer.clear();
        self.uncompressed_buffer.reserve(MAX_UNCOMPRESS_SIZE);

        match comptype {
            COMPTYPE_MSZIP => {
                if !decompress_init {
                    self.mszip_dec.reset_folder();
                    self.cfheader.folders[folder_idx].decompress_init = true;
                }
                self.mszip_dec.decompress_block(
                    &self.compressed_buffer[..comp_size],
                    uncomp_size,
                    &mut self.uncompressed_buffer,
                )?;
            }
            COMPTYPE_LZX => {
                if !decompress_init {
                    let dec = LzxDecoder::new(compdata)?;
                    self.lzx_dec = Some(dec);
                    self.cfheader.folders[folder_idx].decompress_init = true;
                }
                let dec = self.lzx_dec.as_mut().ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "LZX decoder not initialized")
                })?;
                let block_offset = (cfdata_index.saturating_sub(1) as i64)
                    .saturating_mul(MAX_UNCOMPRESS_SIZE as i64);
                dec.decompress_cfdata(
                    &self.compressed_buffer[..comp_size],
                    uncomp_size,
                    block_offset,
                    &mut self.uncompressed_buffer,
                )?;
            }
            COMPTYPE_QUANTUM => {
                if !decompress_init {
                    let window_bits = compdata & 0x1F;
                    let dec = QuantumDecoder::new(window_bits)?;
                    self.quantum_dec = Some(dec);
                    self.cfheader.folders[folder_idx].decompress_init = true;
                }
                let dec = self.quantum_dec.as_mut().ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Quantum decoder not initialized")
                })?;
                dec.decompress_cfdata(
                    &self.compressed_buffer[..comp_size],
                    uncomp_size,
                    &mut self.uncompressed_buffer,
                )?;
            }
            _ => unreachable!(),
        }

        self.cfheader.folders[folder_idx].cfdata.uncompressed_avail = uncomp_size as u16;
        Ok(())
    }

    /// Read one chunk of uncompressed bytes from the active folder's CFDATA stream
    /// into `dst` (at most `max_bytes` bytes), advancing CFDATA state cleanly.
    fn read_folder_chunk(
        &mut self,
        ctx: &mut ReadContext<'_>,
        max_bytes: usize,
        dst: &mut Vec<u8>,
    ) -> ArchiveResult<usize> {
        self.ensure_next_cfdata(ctx)?;

        let folder_idx = self.entry_folder_index.ok_or_else(invalid_cfdata)?;
        let comptype = self.cfheader.folders[folder_idx].comptype;
        let cfdata_index = self.cfheader.folders[folder_idx].cfdata_index;
        let uncomp_rem = usize::from(
            self.cfheader.folders[folder_idx]
                .cfdata
                .uncompressed_bytes_remaining,
        );
        if uncomp_rem == 0 {
            return Err(invalid_cfdata());
        }

        let to_read = max_bytes.min(uncomp_rem);
        if comptype == COMPTYPE_NONE {
            let chunk = ctx.peek(1)?;
            if chunk.is_empty() {
                return Err(truncated_cab_header());
            }
            let take = chunk.len().min(to_read);
            dst.clear();
            dst.extend_from_slice(&chunk[..take]);
            ctx.consume(take as u64)?;
            self.cab_offset = self
                .cab_offset
                .checked_add(take as u64)
                .ok_or_else(invalid_cfdata)?;

            let cfdata = &mut self.cfheader.folders[folder_idx].cfdata;
            cfdata.checksum_update(&dst[..take]);
            cfdata.read_offset = cfdata.read_offset.saturating_add(take as u16);
            cfdata.uncompressed_bytes_remaining = cfdata
                .uncompressed_bytes_remaining
                .saturating_sub(take as u16);
            cfdata.compressed_bytes_remaining = cfdata
                .compressed_bytes_remaining
                .saturating_sub(take as u16);
            if cfdata.compressed_bytes_remaining == 0 {
                cfdata.checksum_finish(cfdata_index)?;
            }
            Ok(take)
        } else {
            self.prepare_compressed_cfdata(ctx)?;
            let cfdata = &mut self.cfheader.folders[folder_idx].cfdata;
            let start = usize::from(cfdata.read_offset);
            let avail = usize::from(cfdata.uncompressed_avail).saturating_sub(start);
            let take = avail.min(to_read);
            if take == 0 {
                return Err(invalid_cfdata());
            }
            dst.clear();
            dst.extend_from_slice(&self.uncompressed_buffer[start..start + take]);
            cfdata.read_offset = cfdata.read_offset.saturating_add(take as u16);
            cfdata.uncompressed_bytes_remaining = cfdata
                .uncompressed_bytes_remaining
                .saturating_sub(take as u16);
            Ok(take)
        }
    }

    /// Consume `amount` uncompressed bytes from the current folder's CFDATA stream,
    /// decompressing blocks as required so subsequent files remain in sync.
    fn consume_folder_uncompressed(
        &mut self,
        ctx: &mut ReadContext<'_>,
        mut amount: u64,
    ) -> ArchiveResult<()> {
        let mut discard = Vec::new();
        while amount > 0 {
            let chunk_limit = usize::try_from(amount).unwrap_or(MAX_UNCOMPRESS_SIZE);
            let n = self.read_folder_chunk(ctx, chunk_limit, &mut discard)?;
            if n == 0 {
                return Err(invalid_cfdata());
            }
            amount -= n as u64;
        }
        Ok(())
    }
}

impl ReadFormat for CabReadFormat {
    fn name(&self) -> &str {
        "cab"
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, best_bid: i32) -> ArchiveResult<i32> {
        if best_bid > 64 {
            return Ok(-1);
        }

        let head = ctx.peek(16)?;
        if head.len() < 16 {
            return Ok(-1);
        }

        if &head[0..4] == b"MSCF" {
            if &head[4..8] == b"\0\0\0\0" {
                return Ok(64);
            }
            if &head[12..16] == b"\0\0\0\0" {
                return Ok(32);
            }
        }

        // Attempt to detect self-extracting PE archives ("MZ") containing "MSCF\0\0\0\0".
        if head[0] == b'M' && head[1] == b'Z' {
            let mut offset = 0usize;
            let mut window = 4096usize;
            while offset < SFX_MAX_READAHEAD {
                let req = (offset + window).min(SFX_MAX_READAHEAD);
                let buf = ctx.peek(req)?;
                let avail = buf.len().min(SFX_MAX_READAHEAD);
                if avail < offset + 8 {
                    return Ok(0);
                }
                while offset + 8 <= avail {
                    let next = find_cab_magic(&buf[offset..]);
                    if next == 0 {
                        return Ok(64);
                    }
                    offset += next;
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
                        "cab: hdrcharset option needs a character-set name",
                    ));
                }
                Some(charset) => {
                    let sc = StringConv::from_charset(charset, false)
                        .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
                    self.sconv = Some(sc);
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
        let mut status = ArchiveStatus::Ok;
        if !self.found_header {
            status = self.read_cab_header(ctx)?;
            self.found_header = true;
        }

        if self.cfheader.file_index >= self.cfheader.files.len() {
            self.end_of_archive = true;
            return Ok(ArchiveStatus::Eof);
        }

        let file_idx = self.cfheader.file_index;
        self.cfheader.file_index += 1;

        self.end_of_entry = false;
        self.read_data_invoked_for_entry = false;
        self.entry_file_index = Some(file_idx);

        let file_folder = self.cfheader.files[file_idx].folder;
        let folder_idx = self.resolve_folder_index(file_folder);
        if self.entry_folder_index != Some(folder_idx) {
            self.entry_folder_index = Some(folder_idx);
            self.entry_has_cfdata = false;
            self.bytes_skipped = 0;
        }

        let attr = self.cfheader.files[file_idx].attr;
        let uncompressed_size = self.cfheader.files[file_idx].uncompressed_size;
        let mtime = self.cfheader.files[file_idx].mtime;
        let mut raw_pathname = self.cfheader.files[file_idx].pathname.clone();

        let fast_sep_done = convert_path_separator_bytes(&mut raw_pathname, attr);

        if (attr & ATTR_NAME_IS_UTF) != 0 && self.sconv_utf8.is_none() {
            let sc = StringConv::from_charset("UTF-8", true)
                .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
            self.sconv_utf8 = Some(sc);
        }

        let active_sconv: Option<&StringConv> = if (attr & ATTR_NAME_IS_UTF) != 0 {
            self.sconv_utf8.as_ref()
        } else {
            self.sconv.as_ref()
        };

        let converted_cleanly = entry.copy_pathname_l(&raw_pathname, active_sconv)?;
        if !converted_cleanly {
            let charset_name = active_sconv.map_or("current locale", StringConv::charset_name);
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Pathname cannot be converted from {charset_name} to current locale"),
            );
            status = ArchiveStatus::Warn;
        }
        if !fast_sep_done {
            convert_path_separator_wide(entry);
        }

        entry.set_size(i64::from(uncompressed_size));
        if (attr & ATTR_RDONLY) != 0 {
            entry.set_mode(AE_IFREG | 0o555);
        } else {
            entry.set_mode(AE_IFREG | 0o666);
        }
        entry.set_mtime(mtime, 0);

        self.entry_bytes_remaining = u64::from(uncompressed_size);
        self.entry_offset = 0;
        if uncompressed_size == 0 {
            self.end_of_entry = true;
        }

        let compname = self.cfheader.folders[folder_idx].compname;
        let fmt_name = format!(
            "CAB {}.{} ({})",
            self.cfheader.major, self.cfheader.minor, compname
        );
        ctx.set_format(FormatCode::CAB, Cow::Owned(fmt_name));

        Ok(status)
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        let file_folder = self
            .entry_file_index
            .and_then(|i| self.cfheader.files.get(i))
            .map(|f| f.folder)
            .unwrap_or(0);

        if matches!(
            file_folder,
            IFOLD_CONTINUED_FROM_PREV | IFOLD_CONTINUED_TO_NEXT | IFOLD_CONTINUED_PREV_AND_NEXT
        ) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Cannot restore this file split in multivolume",
            ));
        }

        if !self.read_data_invoked_for_entry {
            if self.bytes_skipped > 0 {
                let to_skip = self.bytes_skipped;
                self.bytes_skipped = 0;
                self.consume_folder_uncompressed(ctx, to_skip)?;
            }
            self.read_data_invoked_for_entry = true;
        }

        if self.end_of_archive || self.end_of_entry || self.entry_bytes_remaining == 0 {
            self.end_of_entry = true;
            return Ok(ReadDataStatus::Eof {
                offset: self.entry_offset,
            });
        }

        let max_bytes = usize::try_from(self.entry_bytes_remaining).unwrap_or(MAX_UNCOMPRESS_SIZE);
        let n = self.read_folder_chunk(ctx, max_bytes, buf)?;
        let offset = self.entry_offset;
        self.entry_offset = self.entry_offset.saturating_add(n as i64);
        self.entry_bytes_remaining = self.entry_bytes_remaining.saturating_sub(n as u64);
        if self.entry_bytes_remaining == 0 {
            self.end_of_entry = true;
        }

        Ok(ReadDataStatus::Data { offset, len: n })
    }

    fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if self.end_of_archive {
            return Ok(ArchiveStatus::Eof);
        }
        if self.end_of_entry || self.entry_bytes_remaining == 0 {
            self.end_of_entry = true;
            return Ok(ArchiveStatus::Ok);
        }

        let file_folder = self
            .entry_file_index
            .and_then(|i| self.cfheader.files.get(i))
            .map(|f| f.folder)
            .unwrap_or(0);

        // Defer skipping if we have not read from this entry yet (so skipping
        // all entries in a folder skips decompressing that folder altogether).
        if !self.read_data_invoked_for_entry
            || matches!(
                file_folder,
                IFOLD_CONTINUED_FROM_PREV | IFOLD_CONTINUED_TO_NEXT | IFOLD_CONTINUED_PREV_AND_NEXT
            )
        {
            self.bytes_skipped = self
                .bytes_skipped
                .saturating_add(self.entry_bytes_remaining);
            self.entry_bytes_remaining = 0;
            self.end_of_entry = true;
            return Ok(ArchiveStatus::Ok);
        }

        let remaining = self.entry_bytes_remaining;
        self.entry_bytes_remaining = 0;
        self.consume_folder_uncompressed(ctx, remaining)?;
        self.end_of_entry = true;
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.cfheader.folders.clear();
        self.cfheader.files.clear();
        self.uncompressed_buffer.clear();
        self.compressed_buffer.clear();
        self.lzx_dec = None;
        self.quantum_dec = None;
        self.mszip_dec.reset_folder();
        Ok(())
    }
}

// ===========================================================================
// Codec 1: MSZIP (RFC 1951 raw DEFLATE with 32 KiB cross-block dictionary)
// ===========================================================================

const MSZIP_SIG: [u8; 2] = [0x43, 0x4B]; // "CK"
const DEFLATE_WINDOW_SIZE: usize = 32_768;

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// LSB-first bitstream reader for RFC 1951 DEFLATE.
struct DeflateBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_count: u32,
}

impl<'a> DeflateBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn fill(&mut self) {
        while self.bit_count <= 56 && self.pos < self.data.len() {
            self.bit_buf |= u64::from(self.data[self.pos]) << self.bit_count;
            self.pos += 1;
            self.bit_count += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> ArchiveResult<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_count < n {
            self.fill();
            if self.bit_count < n {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Deflate decompression failed (unexpected EOF)",
                ));
            }
        }
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let discard = self.bit_count & 7;
        self.bit_buf >>= discard;
        self.bit_count -= discard;
    }

    fn read_aligned_bytes(&mut self, n: usize) -> ArchiveResult<&'a [u8]> {
        self.align_to_byte();
        // Rewind whole buffered bytes back into `self.pos`.
        let buffered_bytes = (self.bit_count / 8) as usize;
        self.pos -= buffered_bytes;
        self.bit_buf = 0;
        self.bit_count = 0;
        let end = self.pos.checked_add(n).ok_or_else(|| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Deflate stored block overflow")
        })?;
        if end > self.data.len() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Deflate stored block truncated",
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
}

/// Canonical RFC 1951 Huffman table with a 9-bit direct lookup fast path.
struct DeflateHuffman {
    fast: [u16; 512], // packed: (len << 10) | sym; 0 means slow path
    count: [u16; 16],
    first_code: [u32; 16],
    first_sym: [u16; 16],
    symbols: Vec<u16>,
    max_bits: u32,
}

impl DeflateHuffman {
    fn build(lengths: &[u8], allow_incomplete_single: bool) -> ArchiveResult<Self> {
        let mut count = [0u16; 16];
        let mut max_bits = 0usize;
        for &len in lengths {
            let l = usize::from(len);
            if l > 15 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Deflate Huffman code length > 15",
                ));
            }
            if l > 0 {
                count[l] = count[l].checked_add(1).ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Deflate Huffman count overflow")
                })?;
                if l > max_bits {
                    max_bits = l;
                }
            }
        }

        if max_bits == 0 {
            if allow_incomplete_single {
                return Ok(Self {
                    fast: [0; 512],
                    count,
                    first_code: [0; 16],
                    first_sym: [0; 16],
                    symbols: Vec::new(),
                    max_bits: 0,
                });
            }
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Empty Deflate Huffman table",
            ));
        }

        // Check Kraft's inequality (reject oversubscribed; allow single-symbol incomplete).
        let mut left: i32 = 1;
        for &c in &count[1..=max_bits] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Oversubscribed Deflate Huffman table",
                ));
            }
        }
        let total_syms: usize = count[1..=max_bits].iter().map(|&c| usize::from(c)).sum();
        if left > 0 && !(allow_incomplete_single && total_syms <= 1 && max_bits == 1) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Incomplete Deflate Huffman table",
            ));
        }

        let mut first_code = [0u32; 16];
        let mut first_sym = [0u16; 16];
        let mut next_code = [0u32; 16];
        let mut next_offset = [0usize; 16];
        let mut code = 0u32;
        let mut sym_off = 0usize;
        for bits in 1..=max_bits {
            code <<= 1;
            first_code[bits] = code;
            next_code[bits] = code;
            first_sym[bits] = sym_off as u16;
            next_offset[bits] = sym_off;
            code += u32::from(count[bits]);
            sym_off += usize::from(count[bits]);
        }

        let mut symbols = vec![0u16; sym_off];
        let mut fast = [0u16; 512];

        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l == 0 {
                continue;
            }
            let pos = next_offset[l];
            symbols[pos] = sym as u16;
            next_offset[l] = pos + 1;

            let canonical = next_code[l];
            next_code[l] = canonical + 1;

            if l <= 9 {
                let rev = reverse_bits(canonical, l as u32) as usize;
                let entry = ((l as u16) << 10) | (sym as u16);
                let step = 1usize << l;
                let mut idx = rev;
                while idx < 512 {
                    fast[idx] = entry;
                    idx += step;
                }
            }
        }

        Ok(Self {
            fast,
            count,
            first_code,
            first_sym,
            symbols,
            max_bits: max_bits as u32,
        })
    }

    fn fixed_litlen() -> Self {
        let mut lengths = [0u8; 288];
        lengths[..=143].fill(8);
        lengths[144..=255].fill(9);
        lengths[256..=279].fill(7);
        lengths[280..=287].fill(8);
        Self::build(&lengths, false).expect("fixed litlen table is valid")
    }

    fn fixed_dist() -> Self {
        let lengths = [5u8; 32];
        Self::build(&lengths, false).expect("fixed dist table is valid")
    }

    #[inline]
    fn decode(&self, br: &mut DeflateBitReader<'_>) -> ArchiveResult<u16> {
        if self.max_bits == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Attempt to decode from empty Deflate Huffman table",
            ));
        }
        if br.bit_count < 15 {
            br.fill();
        }
        // Fast 9-bit lookup path.
        let peek9 = (br.bit_buf & 0x1FF) as usize;
        let fast_entry = self.fast[peek9];
        if fast_entry != 0 {
            let len = u32::from(fast_entry >> 10);
            if br.bit_count >= len {
                br.bit_buf >>= len;
                br.bit_count -= len;
                return Ok(fast_entry & 0x3FF);
            }
        }

        // Canonical bit-by-bit fallback (for lengths 10..=15 or near EOF).
        let mut code = 0u32;
        for bits in 1..=self.max_bits as usize {
            let bit = br.read_bits(1)?;
            code = (code << 1) | bit;
            let cnt = u32::from(self.count[bits]);
            if cnt > 0 && code >= self.first_code[bits] {
                let delta = code - self.first_code[bits];
                if delta < cnt {
                    let idx = usize::from(self.first_sym[bits]) + (delta as usize);
                    return Ok(self.symbols[idx]);
                }
            }
        }

        Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "Invalid Deflate Huffman code",
        ))
    }
}

#[inline]
fn reverse_bits(mut v: u32, bits: u32) -> u32 {
    let mut r = 0u32;
    for _ in 0..bits {
        r = (r << 1) | (v & 1);
        v >>= 1;
    }
    r
}

struct MszipDecoder {
    history: Vec<u8>,
    fixed_litlen: DeflateHuffman,
    fixed_dist: DeflateHuffman,
}

impl MszipDecoder {
    fn new() -> Self {
        Self {
            history: Vec::new(),
            fixed_litlen: DeflateHuffman::fixed_litlen(),
            fixed_dist: DeflateHuffman::fixed_dist(),
        }
    }

    fn reset_folder(&mut self) {
        self.history.clear();
    }

    fn decompress_block(
        &mut self,
        input: &[u8],
        expected_uncompressed: usize,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<()> {
        if input.len() < 2 || input[0..2] != MSZIP_SIG {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "CFDATA incorrect(no MSZIP signature)",
            ));
        }

        out.clear();
        let mut br = DeflateBitReader::new(&input[2..]);

        loop {
            let bfinal = br.read_bits(1)?;
            let btype = br.read_bits(2)?;

            match btype {
                0 => {
                    // Uncompressed (stored) block.
                    let hdr = br.read_aligned_bytes(4)?;
                    let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                    let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                    if len != !nlen {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Deflate stored block length mismatch",
                        ));
                    }
                    let len_usize = usize::from(len);
                    if out.len().saturating_add(len_usize) > expected_uncompressed {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Deflate output exceeds CFDATA uncompressed size",
                        ));
                    }
                    let raw = br.read_aligned_bytes(len_usize)?;
                    out.extend_from_slice(raw);
                }
                1 => {
                    self.decode_huffman_block(
                        &mut br,
                        &self.fixed_litlen,
                        &self.fixed_dist,
                        expected_uncompressed,
                        out,
                    )?;
                }
                2 => {
                    let hlit = (br.read_bits(5)? as usize) + 257;
                    let hdist = (br.read_bits(5)? as usize) + 1;
                    let hclen = (br.read_bits(4)? as usize) + 4;
                    if hlit > 286 || hdist > 30 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Invalid Deflate dynamic Huffman header",
                        ));
                    }
                    let mut cl_lengths = [0u8; 19];
                    for i in 0..hclen {
                        cl_lengths[CL_ORDER[i]] = br.read_bits(3)? as u8;
                    }
                    let cl_tree = DeflateHuffman::build(&cl_lengths, true)?;

                    let total_codes = hlit + hdist;
                    let mut code_lengths = vec![0u8; total_codes];
                    let mut idx = 0usize;
                    while idx < total_codes {
                        let sym = cl_tree.decode(&mut br)?;
                        match sym {
                            0..=15 => {
                                code_lengths[idx] = sym as u8;
                                idx += 1;
                            }
                            16 => {
                                if idx == 0 {
                                    return Err(ArchiveError::fatal(
                                        ARCHIVE_ERRNO_MISC,
                                        "Invalid Deflate repeat code at start",
                                    ));
                                }
                                let repeat = (br.read_bits(2)? as usize) + 3;
                                if idx + repeat > total_codes {
                                    return Err(ArchiveError::fatal(
                                        ARCHIVE_ERRNO_MISC,
                                        "Deflate code length repeat overflow",
                                    ));
                                }
                                let prev = code_lengths[idx - 1];
                                code_lengths[idx..idx + repeat].fill(prev);
                                idx += repeat;
                            }
                            17 => {
                                let repeat = (br.read_bits(3)? as usize) + 3;
                                if idx + repeat > total_codes {
                                    return Err(ArchiveError::fatal(
                                        ARCHIVE_ERRNO_MISC,
                                        "Deflate zero repeat overflow",
                                    ));
                                }
                                idx += repeat;
                            }
                            18 => {
                                let repeat = (br.read_bits(7)? as usize) + 11;
                                if idx + repeat > total_codes {
                                    return Err(ArchiveError::fatal(
                                        ARCHIVE_ERRNO_MISC,
                                        "Deflate zero repeat overflow",
                                    ));
                                }
                                idx += repeat;
                            }
                            _ => {
                                return Err(ArchiveError::fatal(
                                    ARCHIVE_ERRNO_MISC,
                                    "Invalid Deflate code-length symbol",
                                ));
                            }
                        }
                    }

                    if code_lengths[256] == 0 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Deflate dynamic block missing end-of-block symbol",
                        ));
                    }
                    let litlen_tree = DeflateHuffman::build(&code_lengths[..hlit], true)?;
                    let dist_tree = DeflateHuffman::build(&code_lengths[hlit..], true)?;
                    self.decode_huffman_block(
                        &mut br,
                        &litlen_tree,
                        &dist_tree,
                        expected_uncompressed,
                        out,
                    )?;
                }
                _ => {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Invalid Deflate block type",
                    ));
                }
            }

            if bfinal != 0 {
                break;
            }
        }

        if out.len() < expected_uncompressed {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!(
                    "Invalid uncompressed size ({} < {})",
                    out.len(),
                    expected_uncompressed
                ),
            ));
        }

        // Update 32 KiB preset dictionary history for the next CFDATA block in this folder.
        if out.len() >= DEFLATE_WINDOW_SIZE {
            self.history.clear();
            self.history
                .extend_from_slice(&out[out.len() - DEFLATE_WINDOW_SIZE..]);
        } else {
            let keep = DEFLATE_WINDOW_SIZE.saturating_sub(out.len());
            if self.history.len() > keep {
                let drain = self.history.len() - keep;
                self.history.drain(..drain);
            }
            self.history.extend_from_slice(out);
        }

        Ok(())
    }

    fn decode_huffman_block(
        &self,
        br: &mut DeflateBitReader<'_>,
        litlen_tree: &DeflateHuffman,
        dist_tree: &DeflateHuffman,
        expected_uncompressed: usize,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<()> {
        loop {
            let sym = litlen_tree.decode(br)?;
            match sym {
                0..=255 => {
                    if out.len() >= expected_uncompressed {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Deflate output exceeds CFDATA uncompressed size",
                        ));
                    }
                    out.push(sym as u8);
                }
                256 => return Ok(()),
                257..=285 => {
                    let len_idx = usize::from(sym - 257);
                    let extra_len = br.read_bits(u32::from(LEN_EXTRA[len_idx]))? as usize;
                    let length = usize::from(LEN_BASE[len_idx]) + extra_len;

                    let dist_sym = dist_tree.decode(br)?;
                    if dist_sym >= 30 {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Invalid Deflate distance code",
                        ));
                    }
                    let dist_idx = usize::from(dist_sym);
                    let extra_dist = br.read_bits(u32::from(DIST_EXTRA[dist_idx]))? as usize;
                    let distance = usize::from(DIST_BASE[dist_idx]) + extra_dist;

                    if distance == 0 || distance > out.len() + self.history.len() {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Invalid Deflate back-reference distance",
                        ));
                    }
                    if out.len().saturating_add(length) > expected_uncompressed {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Deflate match exceeds CFDATA uncompressed size",
                        ));
                    }

                    for _ in 0..length {
                        let byte = if distance <= out.len() {
                            out[out.len() - distance]
                        } else {
                            let hist_back = distance - out.len();
                            self.history[self.history.len() - hist_back]
                        };
                        out.push(byte);
                    }
                }
                _ => {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Invalid Deflate literal/length symbol",
                    ));
                }
            }
        }
    }
}

// ===========================================================================
// Codec 2: LZX Decompressor (ported from archive_read_support_format_cab.c)
// ===========================================================================

const LZX_SLOT_BASE: u16 = 15;
const LZX_SLOT_MAX: u16 = 21;
const LZX_SLOTS: [usize; 7] = [30, 32, 34, 36, 38, 42, 50];

const LZX_VERBATIM_BLOCK: u8 = 1;
const LZX_ALIGNED_OFFSET_BLOCK: u8 = 2;
const LZX_UNCOMPRESSED_BLOCK: u8 = 3;

const LZX_CACHE_MASKS: [u32; 33] = [
    0x0000_0000,
    0x0000_0001,
    0x0000_0003,
    0x0000_0007,
    0x0000_000F,
    0x0000_001F,
    0x0000_003F,
    0x0000_007F,
    0x0000_00FF,
    0x0000_01FF,
    0x0000_03FF,
    0x0000_07FF,
    0x0000_0FFF,
    0x0000_1FFF,
    0x0000_3FFF,
    0x0000_7FFF,
    0x0000_FFFF,
    0x0001_FFFF,
    0x0003_FFFF,
    0x0007_FFFF,
    0x000F_FFFF,
    0x001F_FFFF,
    0x003F_FFFF,
    0x007F_FFFF,
    0x00FF_FFFF,
    0x01FF_FFFF,
    0x03FF_FFFF,
    0x07FF_FFFF,
    0x0FFF_FFFF,
    0x1FFF_FFFF,
    0x3FFF_FFFF,
    0x7FFF_FFFF,
    0xFFFF_FFFF,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LzxState {
    RdTranslation,
    RdTranslationSize,
    RdBlockType,
    RdBlockSize,
    RdAlignment,
    RdR0,
    RdR1,
    RdR2,
    CopyUncomp1,
    CopyUncomp2,
    RdAlignedOffset,
    RdVerbatim,
    RdPreMainTree256,
    MainTree256,
    RdPreMainTreeRem,
    MainTreeRem,
    RdPreLengthTree,
    LengthTree,
    Main,
    Length,
    Offset,
    RealPos,
    Copy,
}

impl LzxState {
    #[inline]
    fn is_header_state(self) -> bool {
        matches!(
            self,
            Self::RdTranslation
                | Self::RdTranslationSize
                | Self::RdBlockType
                | Self::RdBlockSize
                | Self::RdAlignment
                | Self::RdR0
                | Self::RdR1
                | Self::RdR2
                | Self::CopyUncomp1
                | Self::CopyUncomp2
                | Self::RdAlignedOffset
                | Self::RdVerbatim
                | Self::RdPreMainTree256
                | Self::MainTree256
                | Self::RdPreMainTreeRem
                | Self::MainTreeRem
                | Self::RdPreLengthTree
                | Self::LengthTree
        )
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct LzxPosEntry {
    base: u32,
    footer_bits: u8,
}

#[derive(Debug, Default)]
struct LzxBitReader {
    cache_buffer: u64,
    cache_avail: usize,
    odd: u8,
    have_odd: bool,
}

impl LzxBitReader {
    #[inline]
    fn has(&self, n: usize) -> bool {
        self.cache_avail >= n
    }

    #[inline]
    fn bits(&self, n: usize) -> u32 {
        if n == 0 {
            0
        } else {
            ((self.cache_buffer >> (self.cache_avail - n)) as u32) & LZX_CACHE_MASKS[n]
        }
    }

    #[inline]
    fn bits_forced(&self, n: usize) -> u32 {
        if n == 0 {
            0
        } else {
            ((self.cache_buffer << (n - self.cache_avail)) as u32) & LZX_CACHE_MASKS[n]
        }
    }

    #[inline]
    fn consume(&mut self, n: usize) {
        self.cache_avail -= n;
    }

    #[inline]
    fn is_unaligned(&self) -> bool {
        (self.cache_avail & 0x0F) != 0
    }

    #[inline]
    fn consume_unaligned_bits(&mut self) {
        self.cache_avail &= !0x0F;
    }

    fn fixup(&mut self, input: &[u8], in_pos: &mut usize) {
        let free_bits = 64 - self.cache_avail;
        if self.have_odd && free_bits >= 16 && *in_pos < input.len() {
            let word = (u64::from(input[*in_pos]) << 8) | u64::from(self.odd);
            self.cache_buffer = (self.cache_buffer << 16) | word;
            *in_pos += 1;
            self.cache_avail += 16;
            self.have_odd = false;
        }
    }

    fn fillup(&mut self, input: &[u8], in_pos: &mut usize) -> bool {
        let mut free_bits = 64 - self.cache_avail;
        loop {
            let avail = input.len() - *in_pos;
            match free_bits >> 4 {
                4 if avail >= 8 => {
                    let s = &input[*in_pos..*in_pos + 8];
                    self.cache_buffer = (u64::from(s[1]) << 56)
                        | (u64::from(s[0]) << 48)
                        | (u64::from(s[3]) << 40)
                        | (u64::from(s[2]) << 32)
                        | (u64::from(s[5]) << 24)
                        | (u64::from(s[4]) << 16)
                        | (u64::from(s[7]) << 8)
                        | u64::from(s[6]);
                    *in_pos += 8;
                    self.cache_avail += 64;
                    return true;
                }
                3 if avail >= 6 => {
                    let s = &input[*in_pos..*in_pos + 6];
                    self.cache_buffer = (self.cache_buffer << 48)
                        | (u64::from(s[1]) << 40)
                        | (u64::from(s[0]) << 32)
                        | (u64::from(s[3]) << 24)
                        | (u64::from(s[2]) << 16)
                        | (u64::from(s[5]) << 8)
                        | u64::from(s[4]);
                    *in_pos += 6;
                    self.cache_avail += 48;
                    return true;
                }
                0 => return false,
                _ => {}
            }
            if avail < 2 {
                if avail == 1 {
                    self.odd = input[*in_pos];
                    *in_pos += 1;
                    self.have_odd = true;
                }
                return false;
            }
            let w = u16::from_le_bytes([input[*in_pos], input[*in_pos + 1]]);
            self.cache_buffer = (self.cache_buffer << 16) | u64::from(w);
            *in_pos += 2;
            self.cache_avail += 16;
            free_bits -= 16;
        }
    }

    #[inline]
    fn read_ahead(&mut self, input: &[u8], in_pos: &mut usize, n: usize) -> bool {
        if self.has(n) {
            return true;
        }
        let _ = self.fillup(input, in_pos);
        self.has(n)
    }

    fn cleanup(&mut self) {
        self.cache_avail = 0;
        self.have_odd = false;
    }
}

struct LzxHuffman {
    symbol_count: usize,
    freq: [u16; 17],
    bitlen: Vec<u8>,
    lookup_bits: u8,
    tbl_bits: u8,
    tbl: Vec<u16>,
}

impl LzxHuffman {
    fn new(symbol_count: usize, tbl_bits: u8) -> Self {
        Self {
            symbol_count,
            freq: [0; 17],
            bitlen: vec![0; symbol_count],
            lookup_bits: 0,
            tbl_bits,
            tbl: vec![0; 1usize << tbl_bits],
        }
    }

    fn make_table(&mut self) -> Result<(), ()> {
        let mut bitptn = [0u16; 17];
        let mut weight = [0u16; 17];
        let mut maxbits: u8 = 0;
        let mut ptn: u32 = 0;
        let mut w: u16 = 1 << 15;

        for i in 1..=16 {
            bitptn[i] = ptn as u16;
            weight[i] = w;
            if self.freq[i] != 0 {
                ptn = ptn
                    .checked_add(u32::from(self.freq[i]) * u32::from(w))
                    .ok_or(())?;
                maxbits = i as u8;
            }
            w >>= 1;
        }
        if ptn != 0 && ptn != 0x1_0000 {
            return Err(());
        }
        if ptn == 0 {
            self.lookup_bits = 0;
            if !self.tbl.is_empty() {
                self.tbl[0] = 0;
            }
            return Ok(());
        }

        if maxbits < 16 {
            let ebits = 16 - maxbits;
            for i in 1..=usize::from(maxbits) {
                bitptn[i] >>= ebits;
                weight[i] >>= ebits;
            }
        }

        if maxbits > self.tbl_bits {
            self.tbl_bits = 16;
            self.tbl.resize(1usize << 16, 0);
        }
        self.lookup_bits = maxbits;

        for i in 0..self.symbol_count {
            let len = self.bitlen[i];
            if len == 0 {
                continue;
            }
            if len > maxbits {
                return Err(());
            }
            let len_idx = usize::from(len);
            let start = usize::from(bitptn[len_idx]);
            let cnt = usize::from(weight[len_idx]);
            bitptn[len_idx] = bitptn[len_idx].wrapping_add(weight[len_idx]);
            let end = start.checked_add(cnt).ok_or(())?;
            if end > self.tbl.len() {
                return Err(());
            }
            self.tbl[start..end].fill(i as u16);
        }
        Ok(())
    }

    #[inline]
    fn decode(&self, rbits: u16) -> u16 {
        self.tbl[usize::from(rbits)]
    }
}

struct LzxDecoder {
    state: LzxState,
    w_size: usize,
    w_mask: usize,
    w_buff: Vec<u8>,
    w_pos: usize,
    w_filled: usize,
    copy_pos: usize,
    copy_len: usize,
    translation_size: i32,
    translation: bool,
    block_type: u8,
    block_size: usize,
    block_bytes_avail: usize,
    r0: usize,
    r1: usize,
    r2: usize,
    rbytes: [u8; 4],
    rbytes_avail: usize,
    length_header: u8,
    position_slot: u16,
    offset_bits: u8,
    pos_tbl: Vec<LzxPosEntry>,
    br: LzxBitReader,
    at: LzxHuffman,
    lt: LzxHuffman,
    mt: LzxHuffman,
    pt: LzxHuffman,
    loop_idx: usize,
    failed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LzxStep {
    NeedMore,
    BlockDone,
    ContinueToData,
    Failed,
}

impl LzxDecoder {
    fn new(w_bits: u16) -> ArchiveResult<Self> {
        if !(LZX_SLOT_BASE..=LZX_SLOT_MAX).contains(&w_bits) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Can't initialize LZX decompression",
            ));
        }

        let w_slot = LZX_SLOTS[usize::from(w_bits - LZX_SLOT_BASE)];
        let w_size = 1usize << w_bits;
        let w_mask = w_size - 1;

        let mut base_inc = [0u32; 18];
        for (footer, slot) in base_inc.iter_mut().enumerate() {
            *slot = 1u32 << footer;
        }
        let mut pos_tbl = vec![LzxPosEntry::default(); w_slot];
        let mut base: u32 = 0;
        let mut footer: u8 = 0;
        for (slot, entry) in pos_tbl.iter_mut().enumerate() {
            if footer == 0 {
                base = slot as u32;
            } else {
                base += base_inc[usize::from(footer)];
            }
            if footer < 17 {
                let mut n = base;
                let mut f = 0u8;
                while n != 0 {
                    n >>= 1;
                    f += 1;
                }
                footer = f.saturating_sub(2);
            }
            entry.base = base;
            entry.footer_bits = footer;
        }

        Ok(Self {
            state: LzxState::RdTranslation,
            w_size,
            w_mask,
            w_buff: vec![0u8; w_size],
            w_pos: 0,
            w_filled: 0,
            copy_pos: 0,
            copy_len: 0,
            translation_size: 0,
            translation: false,
            block_type: 0,
            block_size: 0,
            block_bytes_avail: 0,
            r0: 1,
            r1: 1,
            r2: 1,
            rbytes: [0; 4],
            rbytes_avail: 0,
            length_header: 0,
            position_slot: 0,
            offset_bits: 0,
            pos_tbl,
            br: LzxBitReader::default(),
            at: LzxHuffman::new(8, 8),
            pt: LzxHuffman::new(20, 10),
            mt: LzxHuffman::new(256 + (w_slot << 3), 16),
            lt: LzxHuffman::new(249, 16),
            loop_idx: 0,
            failed: false,
        })
    }

    fn decompress_cfdata(
        &mut self,
        input: &[u8],
        expected_uncomp: usize,
        block_offset: i64,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<()> {
        if self.failed {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "LZX decompression failed",
            ));
        }

        self.br.cleanup();
        out.resize(expected_uncomp, 0);

        let mut in_pos = 0usize;
        let mut out_pos = 0usize;

        while out_pos < expected_uncomp {
            let prev_in = in_pos;
            let prev_out = out_pos;
            let step = self.decode_step(input, &mut in_pos, out, &mut out_pos, true);
            match step {
                LzxStep::BlockDone | LzxStep::NeedMore => {
                    if out_pos < expected_uncomp && in_pos == prev_in && out_pos == prev_out {
                        self.failed = true;
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "LZX decompression failed (stalled)",
                        ));
                    }
                }
                LzxStep::ContinueToData => {}
                LzxStep::Failed => {
                    self.failed = true;
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "LZX decompression failed",
                    ));
                }
            }
        }

        self.apply_e8_translation(&mut out[..expected_uncomp], block_offset);
        Ok(())
    }

    fn apply_e8_translation(&self, buffer: &mut [u8], offset: i64) {
        if !self.translation || offset >= MAX_E8_TRANSLATION || buffer.len() <= 10 {
            return;
        }
        let end = buffer.len() - 10;
        let mut i = 0usize;
        while i < end {
            let Some(rel) = buffer[i..end].iter().position(|&b| b == 0xE8) else {
                break;
            };
            i += rel;
            let address =
                i32::from_le_bytes([buffer[i + 1], buffer[i + 2], buffer[i + 3], buffer[i + 4]]);
            let position = (offset as i32).wrapping_add(i as i32);
            if address >= position.wrapping_neg() && address < self.translation_size {
                let relative = if address >= 0 {
                    address.wrapping_sub(position)
                } else {
                    address.wrapping_add(self.translation_size)
                } as u32;
                le32enc(&mut buffer[i + 1..i + 5], relative);
            }
            i += 5;
        }
    }

    fn decode_step(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        last: bool,
    ) -> LzxStep {
        self.br.fixup(input, in_pos);
        loop {
            let step = if self.state.is_header_state() {
                self.read_blocks(input, in_pos, out, out_pos, last)
            } else {
                self.decode_blocks(input, in_pos, out, out_pos, last)
            };
            if step != LzxStep::ContinueToData {
                return step;
            }
        }
    }

    fn read_pre_tree(&mut self, input: &[u8], in_pos: &mut usize) -> bool {
        if self.loop_idx == 0 {
            self.pt.freq.fill(0);
        }
        while self.loop_idx < self.pt.symbol_count {
            if !self.br.read_ahead(input, in_pos, 4) {
                return false;
            }
            let bl = self.br.bits(4) as u8;
            self.pt.bitlen[self.loop_idx] = bl;
            self.pt.freq[usize::from(bl)] += 1;
            self.br.consume(4);
            self.loop_idx += 1;
        }
        true
    }

    fn read_bitlen_into(
        br: &mut LzxBitReader,
        pt: &LzxHuffman,
        d: &mut LzxHuffman,
        loop_idx: &mut usize,
        input: &[u8],
        in_pos: &mut usize,
        end_opt: usize,
    ) -> Result<bool, ()> {
        let mut i = *loop_idx;
        if i == 0 {
            d.freq.fill(0);
        }
        let end = if end_opt == 0 {
            d.symbol_count
        } else {
            end_opt
        };
        let pt_lookup = usize::from(pt.lookup_bits);
        if pt_lookup == 0 {
            return Err(());
        }
        while i < end {
            *loop_idx = i;
            if !br.read_ahead(input, in_pos, pt_lookup) {
                return Ok(false);
            }
            let rbits = br.bits(pt_lookup) as u16;
            let c = pt.decode(rbits);
            let c_bl = usize::from(pt.bitlen[usize::from(c)]);
            match c {
                17 => {
                    if !br.read_ahead(input, in_pos, c_bl + 4) {
                        return Ok(false);
                    }
                    br.consume(c_bl);
                    let same = (br.bits(4) as usize) + 4;
                    if same > end - i {
                        return Err(());
                    }
                    br.consume(4);
                    d.bitlen[i..i + same].fill(0);
                    i += same;
                }
                18 => {
                    if !br.read_ahead(input, in_pos, c_bl + 5) {
                        return Ok(false);
                    }
                    br.consume(c_bl);
                    let same = (br.bits(5) as usize) + 20;
                    if same > end - i {
                        return Err(());
                    }
                    br.consume(5);
                    d.bitlen[i..i + same].fill(0);
                    i += same;
                }
                19 => {
                    if !br.read_ahead(input, in_pos, c_bl + 1 + pt_lookup) {
                        return Ok(false);
                    }
                    br.consume(c_bl);
                    let same = (br.bits(1) as usize) + 4;
                    if same > end - i {
                        return Err(());
                    }
                    br.consume(1);
                    let rbits2 = br.bits(pt_lookup) as u16;
                    let c2 = pt.decode(rbits2);
                    br.consume(usize::from(pt.bitlen[usize::from(c2)]));
                    let base = u16::from(d.bitlen[i]) + 17;
                    if c2 > base {
                        return Err(());
                    }
                    let new_len = ((base - c2) % 17) as u8;
                    d.bitlen[i..i + same].fill(new_len);
                    d.freq[usize::from(new_len)] += same as u16;
                    i += same;
                }
                _ => {
                    br.consume(c_bl);
                    let base = u16::from(d.bitlen[i]) + 17;
                    if c > base {
                        return Err(());
                    }
                    let new_len = ((base - c) % 17) as u8;
                    d.freq[usize::from(new_len)] += 1;
                    d.bitlen[i] = new_len;
                    i += 1;
                }
            }
        }
        *loop_idx = i;
        Ok(true)
    }

    fn read_blocks(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        last: bool,
    ) -> LzxStep {
        loop {
            match self.state {
                LzxState::RdTranslation => {
                    if !self.br.read_ahead(input, in_pos, 1) {
                        return if last {
                            LzxStep::Failed
                        } else {
                            LzxStep::NeedMore
                        };
                    }
                    self.translation = self.br.bits(1) != 0;
                    self.br.consume(1);
                    self.state = LzxState::RdTranslationSize;
                }
                LzxState::RdTranslationSize => {
                    if self.translation {
                        if !self.br.read_ahead(input, in_pos, 32) {
                            return if last {
                                LzxStep::Failed
                            } else {
                                LzxStep::NeedMore
                            };
                        }
                        let hi = self.br.bits(16);
                        self.br.consume(16);
                        let lo = self.br.bits(16);
                        self.br.consume(16);
                        let v = (hi << 16) | lo;
                        if u64::from(v) > MAX_FILE_SIZE {
                            return LzxStep::Failed;
                        }
                        self.translation_size = v as i32;
                    }
                    self.state = LzxState::RdBlockType;
                }
                LzxState::RdBlockType => {
                    if !self.br.read_ahead(input, in_pos, 3) {
                        return if last {
                            LzxStep::Failed
                        } else {
                            LzxStep::NeedMore
                        };
                    }
                    self.block_type = self.br.bits(3) as u8;
                    self.br.consume(3);
                    if !matches!(
                        self.block_type,
                        LZX_VERBATIM_BLOCK | LZX_ALIGNED_OFFSET_BLOCK | LZX_UNCOMPRESSED_BLOCK
                    ) {
                        return LzxStep::Failed;
                    }
                    self.state = LzxState::RdBlockSize;
                }
                LzxState::RdBlockSize => {
                    if !self.br.read_ahead(input, in_pos, 24) {
                        return if last {
                            LzxStep::Failed
                        } else {
                            LzxStep::NeedMore
                        };
                    }
                    let hi = self.br.bits(8) as usize;
                    self.br.consume(8);
                    let lo = self.br.bits(16) as usize;
                    self.br.consume(16);
                    self.block_size = (hi << 16) | lo;
                    if self.block_size == 0 {
                        return LzxStep::Failed;
                    }
                    self.block_bytes_avail = self.block_size;
                    self.state = match self.block_type {
                        LZX_VERBATIM_BLOCK => LzxState::RdVerbatim,
                        LZX_ALIGNED_OFFSET_BLOCK => LzxState::RdAlignedOffset,
                        LZX_UNCOMPRESSED_BLOCK => LzxState::RdAlignment,
                        _ => return LzxStep::Failed,
                    };
                }
                LzxState::RdAlignment => {
                    if self.br.is_unaligned() {
                        self.br.consume_unaligned_bits();
                    } else if self.br.read_ahead(input, in_pos, 16) {
                        self.br.consume(16);
                    } else {
                        return if last {
                            LzxStep::Failed
                        } else {
                            LzxStep::NeedMore
                        };
                    }
                    self.rbytes_avail = 0;
                    self.state = LzxState::RdR0;
                }
                LzxState::RdR0 | LzxState::RdR1 | LzxState::RdR2 => {
                    while matches!(self.state, LzxState::RdR0 | LzxState::RdR1 | LzxState::RdR2) {
                        if self.br.has(32) {
                            let u0 = self.br.bits(16) as u16;
                            self.br.consume(16);
                            le16enc(&mut self.rbytes[0..2], u0);
                            let u1 = self.br.bits(16) as u16;
                            self.br.consume(16);
                            le16enc(&mut self.rbytes[2..4], u1);
                            self.rbytes_avail = 4;
                        } else if self.br.has(16) {
                            let u0 = self.br.bits(16) as u16;
                            self.br.consume(16);
                            le16enc(&mut self.rbytes[0..2], u0);
                            self.rbytes_avail = 2;
                        }
                        if self.rbytes_avail < 4 && self.br.have_odd {
                            self.rbytes[self.rbytes_avail] = self.br.odd;
                            self.rbytes_avail += 1;
                            self.br.have_odd = false;
                        }
                        while self.rbytes_avail < 4 {
                            if *in_pos >= input.len() {
                                return if last {
                                    LzxStep::Failed
                                } else {
                                    LzxStep::NeedMore
                                };
                            }
                            self.rbytes[self.rbytes_avail] = input[*in_pos];
                            *in_pos += 1;
                            self.rbytes_avail += 1;
                        }
                        self.rbytes_avail = 0;
                        let val = u32::from_le_bytes(self.rbytes) as usize;
                        if val > i32::MAX as usize {
                            return LzxStep::Failed;
                        }
                        match self.state {
                            LzxState::RdR0 => {
                                self.r0 = val;
                                self.state = LzxState::RdR1;
                            }
                            LzxState::RdR1 => {
                                self.r1 = val;
                                self.state = LzxState::RdR2;
                            }
                            LzxState::RdR2 => {
                                self.r2 = val;
                                self.state = LzxState::CopyUncomp1;
                            }
                            _ => unreachable!(),
                        }
                    }
                }
                LzxState::CopyUncomp1 => {
                    while self.block_bytes_avail > 0 {
                        let avail_out = out.len() - *out_pos;
                        if avail_out == 0 {
                            return LzxStep::NeedMore;
                        }
                        let avail_in = input.len() - *in_pos;
                        if avail_in == 0 {
                            return if last {
                                LzxStep::Failed
                            } else {
                                LzxStep::NeedMore
                            };
                        }
                        let l = self
                            .block_bytes_avail
                            .min(self.w_size - self.w_pos)
                            .min(avail_out)
                            .min(avail_in);
                        let src = &input[*in_pos..*in_pos + l];
                        out[*out_pos..*out_pos + l].copy_from_slice(src);
                        self.w_buff[self.w_pos..self.w_pos + l].copy_from_slice(src);
                        *in_pos += l;
                        *out_pos += l;
                        self.w_pos = (self.w_pos + l) & self.w_mask;
                        self.w_filled = (self.w_filled + l).min(self.w_size);
                        self.block_bytes_avail -= l;
                    }
                    self.state = LzxState::CopyUncomp2;
                }
                LzxState::CopyUncomp2 => {
                    if (self.block_size & 1) != 0 {
                        if *in_pos >= input.len() {
                            return if last {
                                LzxStep::Failed
                            } else {
                                LzxStep::NeedMore
                            };
                        }
                        *in_pos += 1;
                    }
                    self.state = LzxState::RdBlockType;
                    return LzxStep::BlockDone;
                }
                LzxState::RdAlignedOffset => {
                    if !self.br.read_ahead(input, in_pos, 3 * self.at.symbol_count) {
                        return if last {
                            LzxStep::Failed
                        } else {
                            LzxStep::NeedMore
                        };
                    }
                    self.at.freq.fill(0);
                    for i in 0..self.at.symbol_count {
                        let bl = self.br.bits(3) as u8;
                        self.at.bitlen[i] = bl;
                        self.at.freq[usize::from(bl)] += 1;
                        self.br.consume(3);
                    }
                    if self.at.make_table().is_err() {
                        return LzxStep::Failed;
                    }
                    self.state = LzxState::RdVerbatim;
                }
                LzxState::RdVerbatim => {
                    self.loop_idx = 0;
                    self.state = LzxState::RdPreMainTree256;
                }
                LzxState::RdPreMainTree256 => {
                    if !self.read_pre_tree(input, in_pos) {
                        return if last {
                            LzxStep::Failed
                        } else {
                            LzxStep::NeedMore
                        };
                    }
                    if self.pt.make_table().is_err() {
                        return LzxStep::Failed;
                    }
                    self.loop_idx = 0;
                    self.state = LzxState::MainTree256;
                }
                LzxState::MainTree256 => {
                    match Self::read_bitlen_into(
                        &mut self.br,
                        &self.pt,
                        &mut self.mt,
                        &mut self.loop_idx,
                        input,
                        in_pos,
                        256,
                    ) {
                        Ok(false) => {
                            return if last {
                                LzxStep::Failed
                            } else {
                                LzxStep::NeedMore
                            };
                        }
                        Err(()) => return LzxStep::Failed,
                        Ok(true) => {}
                    }
                    self.loop_idx = 0;
                    self.state = LzxState::RdPreMainTreeRem;
                }
                LzxState::RdPreMainTreeRem => {
                    if !self.read_pre_tree(input, in_pos) {
                        return if last {
                            LzxStep::Failed
                        } else {
                            LzxStep::NeedMore
                        };
                    }
                    if self.pt.make_table().is_err() {
                        return LzxStep::Failed;
                    }
                    self.loop_idx = 256;
                    self.state = LzxState::MainTreeRem;
                }
                LzxState::MainTreeRem => {
                    match Self::read_bitlen_into(
                        &mut self.br,
                        &self.pt,
                        &mut self.mt,
                        &mut self.loop_idx,
                        input,
                        in_pos,
                        0,
                    ) {
                        Ok(false) => {
                            return if last {
                                LzxStep::Failed
                            } else {
                                LzxStep::NeedMore
                            };
                        }
                        Err(()) => return LzxStep::Failed,
                        Ok(true) => {}
                    }
                    if self.mt.make_table().is_err() || self.mt.lookup_bits == 0 {
                        return LzxStep::Failed;
                    }
                    self.loop_idx = 0;
                    self.state = LzxState::RdPreLengthTree;
                }
                LzxState::RdPreLengthTree => {
                    if !self.read_pre_tree(input, in_pos) {
                        return if last {
                            LzxStep::Failed
                        } else {
                            LzxStep::NeedMore
                        };
                    }
                    if self.pt.make_table().is_err() {
                        return LzxStep::Failed;
                    }
                    self.loop_idx = 0;
                    self.state = LzxState::LengthTree;
                }
                LzxState::LengthTree => {
                    match Self::read_bitlen_into(
                        &mut self.br,
                        &self.pt,
                        &mut self.lt,
                        &mut self.loop_idx,
                        input,
                        in_pos,
                        0,
                    ) {
                        Ok(false) => {
                            return if last {
                                LzxStep::Failed
                            } else {
                                LzxStep::NeedMore
                            };
                        }
                        Err(()) => return LzxStep::Failed,
                        Ok(true) => {}
                    }
                    if self.lt.make_table().is_err() {
                        return LzxStep::Failed;
                    }
                    self.state = LzxState::Main;
                    return LzxStep::ContinueToData;
                }
                _ => return LzxStep::ContinueToData,
            }
        }
    }

    fn decode_blocks(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        out: &mut [u8],
        out_pos: &mut usize,
        last: bool,
    ) -> LzxStep {
        let mt_lookup = usize::from(self.mt.lookup_bits);
        let lt_lookup = usize::from(self.lt.lookup_bits);
        let at_lookup = usize::from(self.at.lookup_bits);

        loop {
            match self.state {
                LzxState::Main => {
                    let sym: u16;
                    loop {
                        if self.block_bytes_avail == 0 {
                            self.state = LzxState::RdBlockType;
                            return LzxStep::BlockDone;
                        }
                        if *out_pos >= out.len() {
                            return LzxStep::NeedMore;
                        }
                        let c = if !self.br.read_ahead(input, in_pos, mt_lookup) {
                            if !last {
                                return LzxStep::NeedMore;
                            }
                            let c = self.mt.decode(self.br.bits_forced(mt_lookup) as u16);
                            let bl = usize::from(self.mt.bitlen[usize::from(c)]);
                            if bl == 0 || !self.br.has(bl) {
                                return LzxStep::Failed;
                            }
                            self.br.consume(bl);
                            c
                        } else {
                            let c = self.mt.decode(self.br.bits(mt_lookup) as u16);
                            let bl = usize::from(self.mt.bitlen[usize::from(c)]);
                            self.br.consume(bl);
                            c
                        };

                        if c > 255 {
                            sym = c - 256;
                            break;
                        }
                        let byte = c as u8;
                        self.w_buff[self.w_pos] = byte;
                        self.w_pos = (self.w_pos + 1) & self.w_mask;
                        if self.w_filled < self.w_size {
                            self.w_filled += 1;
                        }
                        out[*out_pos] = byte;
                        *out_pos += 1;
                        self.block_bytes_avail -= 1;
                    }
                    self.length_header = (sym & 7) as u8;
                    self.position_slot = sym >> 3;
                    self.state = LzxState::Length;
                }
                LzxState::Length => {
                    if self.length_header == 7 {
                        if lt_lookup == 0 {
                            return LzxStep::Failed;
                        }
                        let c = if !self.br.read_ahead(input, in_pos, lt_lookup) {
                            if !last {
                                return LzxStep::NeedMore;
                            }
                            let c = self.lt.decode(self.br.bits_forced(lt_lookup) as u16);
                            let bl = usize::from(self.lt.bitlen[usize::from(c)]);
                            if bl == 0 || !self.br.has(bl) {
                                return LzxStep::Failed;
                            }
                            self.br.consume(bl);
                            c
                        } else {
                            let c = self.lt.decode(self.br.bits(lt_lookup) as u16);
                            let bl = usize::from(self.lt.bitlen[usize::from(c)]);
                            self.br.consume(bl);
                            c
                        };
                        self.copy_len = usize::from(c) + 9;
                    } else {
                        self.copy_len = usize::from(self.length_header) + 2;
                    }

                    if self.copy_len > self.block_bytes_avail {
                        return LzxStep::Failed;
                    }

                    match self.position_slot {
                        0 => {
                            self.copy_pos = self.r0;
                            self.state = LzxState::RealPos;
                        }
                        1 => {
                            self.copy_pos = self.r1;
                            self.r1 = self.r0;
                            self.r0 = self.copy_pos;
                            self.state = LzxState::RealPos;
                        }
                        2 => {
                            self.copy_pos = self.r2;
                            self.r2 = self.r0;
                            self.r0 = self.copy_pos;
                            self.state = LzxState::RealPos;
                        }
                        slot => {
                            let slot_idx = usize::from(slot);
                            if slot_idx >= self.pos_tbl.len() {
                                return LzxStep::Failed;
                            }
                            self.offset_bits = self.pos_tbl[slot_idx].footer_bits;
                            self.state = LzxState::Offset;
                        }
                    }
                }
                LzxState::Offset => {
                    let off_bits = usize::from(self.offset_bits);
                    if self.block_type == LZX_ALIGNED_OFFSET_BLOCK && off_bits >= 3 {
                        let raw_bits = off_bits - 3;
                        if at_lookup == 0 {
                            return LzxStep::Failed;
                        }
                        if !self.br.read_ahead(input, in_pos, raw_bits) {
                            return if last {
                                LzxStep::Failed
                            } else {
                                LzxStep::NeedMore
                            };
                        }
                        let mut cp = (self.br.bits(raw_bits) as usize) << 3;
                        let c = if !self.br.read_ahead(input, in_pos, raw_bits + at_lookup) {
                            if !last {
                                return LzxStep::NeedMore;
                            }
                            self.br.consume(raw_bits);
                            let c = self.at.decode(self.br.bits_forced(at_lookup) as u16);
                            let bl = usize::from(self.at.bitlen[usize::from(c)]);
                            if bl == 0 || !self.br.has(bl) {
                                return LzxStep::Failed;
                            }
                            self.br.consume(bl);
                            c
                        } else {
                            self.br.consume(raw_bits);
                            let c = self.at.decode(self.br.bits(at_lookup) as u16);
                            let bl = usize::from(self.at.bitlen[usize::from(c)]);
                            self.br.consume(bl);
                            c
                        };
                        cp += usize::from(c);
                        self.copy_pos = cp;
                    } else {
                        if !self.br.read_ahead(input, in_pos, off_bits) {
                            return if last {
                                LzxStep::Failed
                            } else {
                                LzxStep::NeedMore
                            };
                        }
                        self.copy_pos = self.br.bits(off_bits) as usize;
                        self.br.consume(off_bits);
                    }

                    let base = self.pos_tbl[usize::from(self.position_slot)].base as usize;
                    let Some(adj) = self
                        .copy_pos
                        .checked_add(base)
                        .and_then(|v| v.checked_sub(2))
                    else {
                        return LzxStep::Failed;
                    };
                    self.copy_pos = adj;
                    self.r2 = self.r1;
                    self.r1 = self.r0;
                    self.r0 = self.copy_pos;
                    self.state = LzxState::RealPos;
                }
                LzxState::RealPos => {
                    if self.copy_pos == 0 || self.copy_pos > self.w_filled {
                        return LzxStep::Failed;
                    }
                    self.copy_pos = self.w_pos.wrapping_sub(self.copy_pos) & self.w_mask;
                    self.state = LzxState::Copy;
                }
                LzxState::Copy => {
                    while self.copy_len > 0 {
                        let avail_out = out.len() - *out_pos;
                        if avail_out == 0 {
                            return LzxStep::NeedMore;
                        }
                        let max_src = self.w_size - self.copy_pos;
                        let max_dst = self.w_size - self.w_pos;
                        let l = self.copy_len.min(max_src).min(max_dst).min(avail_out);
                        for k in 0..l {
                            let b = self.w_buff[self.copy_pos + k];
                            self.w_buff[self.w_pos + k] = b;
                            out[*out_pos + k] = b;
                        }
                        *out_pos += l;
                        self.copy_pos = (self.copy_pos + l) & self.w_mask;
                        self.w_pos = (self.w_pos + l) & self.w_mask;
                        self.w_filled = (self.w_filled + l).min(self.w_size);
                        self.block_bytes_avail -= l;
                        self.copy_len -= l;
                    }
                    self.state = LzxState::Main;
                }
                _ => return LzxStep::Failed,
            }
        }
    }
}

// ===========================================================================
// Codec 3: Quantum Decompressor (Microsoft CAB Quantum / libmspack spec)
// ===========================================================================

const QUANTUM_MIN_WINDOW_BITS: u16 = 10;
const QUANTUM_MAX_WINDOW_BITS: u16 = 21;

const QUANTUM_LEN_BASE: [u16; 27] = [
    0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 18, 22, 26, 30, 38, 46, 54, 62, 78, 94, 110, 126, 158, 190,
    222, 254,
];
const QUANTUM_LEN_EXTRA: [u8; 27] = [
    0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

#[derive(Debug, Clone, Copy)]
struct QModelSym {
    sym: u16,
    cumfreq: u16,
}

#[derive(Debug, Clone)]
struct QModel {
    entries: usize,
    shiftsleft: i32,
    syms: Vec<QModelSym>,
}

impl QModel {
    fn new(start: u16, len: usize) -> Self {
        let mut syms = Vec::with_capacity(len + 1);
        for i in 0..len {
            syms.push(QModelSym {
                sym: start + (i as u16),
                cumfreq: (len - i) as u16,
            });
        }
        syms.push(QModelSym { sym: 0, cumfreq: 0 });
        Self {
            entries: len,
            shiftsleft: 4,
            syms,
        }
    }

    fn update(&mut self, sym_idx: usize) {
        for j in (0..=sym_idx).rev() {
            self.syms[j].cumfreq = self.syms[j].cumfreq.saturating_add(8);
        }

        if self.syms[0].cumfreq > 3800 {
            self.shiftsleft -= 1;
            if self.shiftsleft > 0 {
                for i in (0..self.entries).rev() {
                    let mut f = self.syms[i].cumfreq >> 1;
                    if f <= self.syms[i + 1].cumfreq {
                        f = self.syms[i + 1].cumfreq + 1;
                    }
                    self.syms[i].cumfreq = f;
                }
            } else {
                self.shiftsleft = 50;
                for i in 0..self.entries {
                    let freq = self.syms[i].cumfreq - self.syms[i + 1].cumfreq;
                    self.syms[i].cumfreq = (freq + 1) >> 1;
                }
                // Preserve exact libmspack/Microsoft tie-breaking sort order.
                for i in 0..self.entries.saturating_sub(1) {
                    for j in (i + 1)..self.entries {
                        if self.syms[i].cumfreq < self.syms[j].cumfreq {
                            self.syms.swap(i, j);
                        }
                    }
                }
                for i in (0..self.entries).rev() {
                    self.syms[i].cumfreq = self.syms[i]
                        .cumfreq
                        .saturating_add(self.syms[i + 1].cumfreq);
                }
            }
        }
    }
}

/// MSB-first bitstream reader for Quantum CFDATA frames.
struct QuantumBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_count: u8,
    zero_pad_bits: usize,
}

impl<'a> QuantumBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_count: 0,
            zero_pad_bits: 0,
        }
    }

    #[inline]
    fn fill(&mut self) {
        while self.bit_count <= 24 && self.pos < self.data.len() {
            self.bit_buf |= u32::from(self.data[self.pos]) << (24 - self.bit_count);
            self.pos += 1;
            self.bit_count += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u8) -> ArchiveResult<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_count < n {
            self.fill();
            if self.bit_count < n {
                // Allow bounded trailing zero-padding bits during final arithmetic
                // renormalization at the end of a CFDATA frame (matching libmspack).
                let deficit = usize::from(n - self.bit_count);
                self.zero_pad_bits = self.zero_pad_bits.saturating_add(deficit);
                if self.zero_pad_bits > 64 {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Quantum decompression truncated",
                    ));
                }
                let val = self.bit_buf >> (32 - u32::from(n));
                self.bit_buf = 0;
                self.bit_count = 0;
                return Ok(val);
            }
        }
        let val = self.bit_buf >> (32 - u32::from(n));
        self.bit_buf <<= n;
        self.bit_count -= n;
        Ok(val)
    }

    #[inline]
    fn read_bit(&mut self) -> ArchiveResult<u16> {
        Ok(self.read_bits(1)? as u16)
    }
}

struct QuantumDecoder {
    window: Vec<u8>,
    window_size: usize,
    window_mask: usize,
    window_pos: usize,
    pos_base: [u32; 42],
    pos_extra: [u8; 42],
    model7: QModel,
    model0: QModel,
    model1: QModel,
    model2: QModel,
    model3: QModel,
    model4: QModel,
    model5: QModel,
    model6len: QModel,
    model6pos: QModel,
}

impl QuantumDecoder {
    fn new(window_bits: u16) -> ArchiveResult<Self> {
        if !(QUANTUM_MIN_WINDOW_BITS..=QUANTUM_MAX_WINDOW_BITS).contains(&window_bits) {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                format!("Invalid Quantum window size bits: {window_bits}"),
            ));
        }

        let window_size = 1usize << window_bits;
        let num_slots = usize::from(window_bits) * 2;

        let mut pos_base = [0u32; 42];
        let mut pos_extra = [0u8; 42];
        let mut base = 0u32;
        for i in 0..42 {
            let eb: u8 = if i < 4 { 0 } else { ((i / 2) - 1) as u8 };
            pos_base[i] = base;
            pos_extra[i] = eb;
            base += 1u32 << eb;
        }

        Ok(Self {
            window: vec![0u8; window_size],
            window_size,
            window_mask: window_size - 1,
            window_pos: 0,
            pos_base,
            pos_extra,
            model7: QModel::new(0, 7),
            model0: QModel::new(0, 64),
            model1: QModel::new(64, 64),
            model2: QModel::new(128, 64),
            model3: QModel::new(192, 64),
            model4: QModel::new(0, num_slots.min(24)),
            model5: QModel::new(0, num_slots.min(36)),
            model6len: QModel::new(0, 27),
            model6pos: QModel::new(0, num_slots),
        })
    }

    fn get_symbol(
        br: &mut QuantumBitReader<'_>,
        model: &mut QModel,
        h: &mut u16,
        l: &mut u16,
        c: &mut u16,
    ) -> ArchiveResult<u16> {
        let range = (u32::from(*h) - u32::from(*l)) + 1;
        let total = u32::from(model.syms[0].cumfreq);
        if total == 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Corrupt Quantum probability model",
            ));
        }
        let c_off = u32::from(*c).saturating_sub(u32::from(*l)) + 1;
        let symf = ((c_off * total).saturating_sub(1) / range) as u16;

        let mut i = 1usize;
        while i < model.entries && model.syms[i].cumfreq > symf {
            i += 1;
        }
        let sym_idx = i - 1;
        let sym = model.syms[sym_idx].sym;

        let new_h = u32::from(*l) + (range * u32::from(model.syms[sym_idx].cumfreq)) / total - 1;
        let new_l = u32::from(*l) + (range * u32::from(model.syms[i].cumfreq)) / total;
        *h = new_h as u16;
        *l = new_l as u16;

        model.update(sym_idx);

        loop {
            if (*l & 0x8000) != (*h & 0x8000) {
                if (*l & 0x4000) != 0 && (*h & 0x4000) == 0 {
                    *c ^= 0x4000;
                    *l &= 0x3FFF;
                    *h |= 0x4000;
                } else {
                    break;
                }
            }
            *l <<= 1;
            *h = (*h << 1) | 1;
            *c = (*c << 1) | br.read_bit()?;
        }

        Ok(sym)
    }

    fn decompress_cfdata(
        &mut self,
        input: &[u8],
        expected_uncomp: usize,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<()> {
        if expected_uncomp == 0 {
            out.clear();
            return Ok(());
        }
        if input.len() < 2 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Quantum CFDATA block truncated",
            ));
        }

        let mut br = QuantumBitReader::new(input);
        let mut h: u16 = 0xFFFF;
        let mut l: u16 = 0x0000;
        let mut c: u16 = br.read_bits(16)? as u16;

        out.clear();
        out.reserve(expected_uncomp);

        while out.len() < expected_uncomp {
            let selector = Self::get_symbol(&mut br, &mut self.model7, &mut h, &mut l, &mut c)?;
            if selector < 4 {
                let model = match selector {
                    0 => &mut self.model0,
                    1 => &mut self.model1,
                    2 => &mut self.model2,
                    _ => &mut self.model3,
                };
                let lit = Self::get_symbol(&mut br, model, &mut h, &mut l, &mut c)? as u8;
                self.window[self.window_pos] = lit;
                self.window_pos = (self.window_pos + 1) & self.window_mask;
                out.push(lit);
            } else {
                let (match_len, pos_slot) = match selector {
                    4 => {
                        let slot =
                            Self::get_symbol(&mut br, &mut self.model4, &mut h, &mut l, &mut c)?;
                        (3usize, usize::from(slot))
                    }
                    5 => {
                        let slot =
                            Self::get_symbol(&mut br, &mut self.model5, &mut h, &mut l, &mut c)?;
                        (4usize, usize::from(slot))
                    }
                    6 => {
                        let len_sym = usize::from(Self::get_symbol(
                            &mut br,
                            &mut self.model6len,
                            &mut h,
                            &mut l,
                            &mut c,
                        )?);
                        if len_sym >= QUANTUM_LEN_BASE.len() {
                            return Err(ArchiveError::fatal(
                                ARCHIVE_ERRNO_MISC,
                                "Invalid Quantum match length symbol",
                            ));
                        }
                        let extra_len = br.read_bits(QUANTUM_LEN_EXTRA[len_sym])? as usize;
                        let length = 5 + usize::from(QUANTUM_LEN_BASE[len_sym]) + extra_len;
                        let slot =
                            Self::get_symbol(&mut br, &mut self.model6pos, &mut h, &mut l, &mut c)?;
                        (length, usize::from(slot))
                    }
                    _ => {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Invalid Quantum selector",
                        ));
                    }
                };

                if pos_slot >= self.pos_base.len() {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Invalid Quantum position slot",
                    ));
                }
                let extra_pos = br.read_bits(self.pos_extra[pos_slot])? as usize;
                let match_offset = (self.pos_base[pos_slot] as usize) + extra_pos + 1;
                if match_offset == 0 || match_offset > self.window_size {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Invalid Quantum match offset",
                    ));
                }
                if out.len().saturating_add(match_len) > expected_uncomp {
                    return Err(ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "Quantum match exceeds CFDATA uncompressed size",
                    ));
                }

                let mut src = self.window_pos.wrapping_sub(match_offset) & self.window_mask;
                for _ in 0..match_len {
                    let b = self.window[src];
                    src = (src + 1) & self.window_mask;
                    self.window[self.window_pos] = b;
                    self.window_pos = (self.window_pos + 1) & self.window_mask;
                    out.push(b);
                }
            }
        }

        Ok(())
    }
}

// ===========================================================================
// Comprehensive Unit Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_core::time::{pack_dos_datetime, CivilDateTime};
    use libarchive_engine::ArchiveReader;
    use libarchive_filters::gzip::deflate_raw;

    struct TestFileSpec<'a> {
        name: &'a [u8],
        data: &'a [u8],
        attr: u8,
        dos_date: u16,
        dos_time: u16,
    }

    struct TestFolderSpec {
        type_compress: u16,
        cfdata_blocks: Vec<(Vec<u8>, u16, Option<u32>)>, // (compressed, uncomp_len, override_csum)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_cab(
        flags: u16,
        cabinet_idx: u16,
        reserve_hdr: &[u8],
        reserve_folder_len: u8,
        reserve_data_len: u8,
        prev_strings: Option<(&[u8], &[u8])>,
        next_strings: Option<(&[u8], &[u8])>,
        folders: &[TestFolderSpec],
        files: &[(usize, TestFileSpec<'_>, Option<u16>)], // (folder_idx, file_spec, override_ifolder)
    ) -> Vec<u8> {
        let mut out = Vec::new();
        // Fixed 36-byte CFHEADER placeholder.
        out.extend_from_slice(b"MSCF\0\0\0\0"); // 0..8
        out.extend_from_slice(&0u32.to_le_bytes()); // 8..12 cbCabinet (patched later)
        out.extend_from_slice(&0u32.to_le_bytes()); // 12..16 reserved2
        out.extend_from_slice(&0u32.to_le_bytes()); // 16..20 coffFiles (patched later)
        out.extend_from_slice(&0u32.to_le_bytes()); // 20..24 reserved3
        out.push(3); // minor
        out.push(1); // major
        out.extend_from_slice(&(folders.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0x1234u16.to_le_bytes()); // setID
        out.extend_from_slice(&cabinet_idx.to_le_bytes());

        if (flags & RESERVE_PRESENT) != 0 {
            out.extend_from_slice(&(reserve_hdr.len() as u16).to_le_bytes());
            out.push(reserve_folder_len);
            out.push(reserve_data_len);
            out.extend_from_slice(reserve_hdr);
        }
        if let Some((cab_prev, disk_prev)) = prev_strings {
            out.extend_from_slice(cab_prev);
            out.push(0);
            out.extend_from_slice(disk_prev);
            out.push(0);
        }
        if let Some((cab_next, disk_next)) = next_strings {
            out.extend_from_slice(cab_next);
            out.push(0);
            out.extend_from_slice(disk_next);
            out.push(0);
        }

        let folders_start = out.len();
        let folder_entry_size = 8 + if (flags & RESERVE_PRESENT) != 0 {
            usize::from(reserve_folder_len)
        } else {
            0
        };
        for f in folders {
            out.extend_from_slice(&0u32.to_le_bytes()); // coffCabStart (patched later)
            out.extend_from_slice(&(f.cfdata_blocks.len() as u16).to_le_bytes());
            out.extend_from_slice(&f.type_compress.to_le_bytes());
            if (flags & RESERVE_PRESENT) != 0 {
                out.extend(std::iter::repeat_n(0xAAu8, usize::from(reserve_folder_len)));
            }
        }

        // CFFILE table
        let files_offset = out.len() as u32;
        out[16..20].copy_from_slice(&files_offset.to_le_bytes());
        let mut folder_offsets = vec![0u32; folders.len()];
        for (folder_idx, spec, override_ifolder) in files {
            let uoff = folder_offsets[*folder_idx];
            folder_offsets[*folder_idx] += spec.data.len() as u32;
            out.extend_from_slice(&(spec.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&uoff.to_le_bytes());
            let ifold = override_ifolder.unwrap_or(*folder_idx as u16);
            out.extend_from_slice(&ifold.to_le_bytes());
            out.extend_from_slice(&spec.dos_date.to_le_bytes());
            out.extend_from_slice(&spec.dos_time.to_le_bytes());
            out.extend_from_slice(&u16::from(spec.attr).to_le_bytes());
            out.extend_from_slice(spec.name);
            out.push(0);
        }

        // CFDATA blocks per folder
        for (idx, f) in folders.iter().enumerate() {
            let cfdata_start = out.len() as u32;
            let patch_pos = folders_start + idx * folder_entry_size;
            out[patch_pos..patch_pos + 4].copy_from_slice(&cfdata_start.to_le_bytes());

            for (comp, uncomp_len, override_csum) in &f.cfdata_blocks {
                let mut hdr_tail = Vec::new();
                hdr_tail.extend_from_slice(&(comp.len() as u16).to_le_bytes());
                hdr_tail.extend_from_slice(&uncomp_len.to_le_bytes());
                if (flags & RESERVE_PRESENT) != 0 {
                    hdr_tail.extend(std::iter::repeat_n(0x55u8, usize::from(reserve_data_len)));
                }
                let csum = override_csum.unwrap_or_else(|| {
                    let s1 = cab_checksum_cfdata(comp, 0);
                    cab_checksum_cfdata(&hdr_tail, s1)
                });
                out.extend_from_slice(&csum.to_le_bytes());
                out.extend_from_slice(&hdr_tail);
                out.extend_from_slice(comp);
            }
        }

        let total_size = out.len() as u32;
        out[8..12].copy_from_slice(&total_size.to_le_bytes());
        out
    }

    fn make_store_folder(data: &[u8]) -> TestFolderSpec {
        let mut blocks = Vec::new();
        for chunk in data.chunks(MAX_UNCOMPRESS_SIZE) {
            blocks.push((chunk.to_vec(), chunk.len() as u16, None));
        }
        TestFolderSpec {
            type_compress: COMPTYPE_NONE,
            cfdata_blocks: blocks,
        }
    }

    fn open_cab_reader<'a>(bytes: &'a [u8]) -> ArchiveReader<'a> {
        let mut reader = ArchiveReader::new();
        reader
            .register_format_factory(&CabReadFormatFactory)
            .unwrap();
        reader.open_memory(bytes).unwrap();
        reader
    }

    fn read_all_entry_data(reader: &mut ArchiveReader<'_>) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = reader.read_data(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        buf
    }

    fn next_entry(reader: &mut ArchiveReader<'_>) -> Option<ArchiveEntry> {
        reader.next_header().unwrap().map(|(e, _)| e)
    }

    #[test]
    fn cab_store_multi_file_multi_folder_and_skip() {
        let dt = pack_dos_datetime(CivilDateTime {
            year: 2024,
            month: 6,
            day: 15,
            hour: 10,
            minute: 30,
            second: 12,
        });
        let dos_date = (dt >> 16) as u16;
        let dos_time = (dt & 0xFFFF) as u16;

        let f0_data = [
            b"hello world from file1!".as_slice(),
            b"second file in folder 0",
        ]
        .concat();
        let f1_data = vec![0x5Au8; 40_000]; // spans 2 CFDATA blocks!

        let cab = build_cab(
            RESERVE_PRESENT,
            0,
            b"HDR-RSV",
            3,
            2,
            None,
            None,
            &[make_store_folder(&f0_data), make_store_folder(&f1_data)],
            &[
                (
                    0,
                    TestFileSpec {
                        name: b"dir\\file1.txt",
                        data: b"hello world from file1!",
                        attr: ATTR_RDONLY,
                        dos_date,
                        dos_time,
                    },
                    None,
                ),
                (
                    0,
                    TestFileSpec {
                        name: b"dir\\empty.txt",
                        data: b"",
                        attr: 0,
                        dos_date,
                        dos_time,
                    },
                    None,
                ),
                (
                    0,
                    TestFileSpec {
                        name: "dir\\caf\u{00E9}.txt".as_bytes(),
                        data: b"second file in folder 0",
                        attr: ATTR_NAME_IS_UTF,
                        dos_date,
                        dos_time,
                    },
                    None,
                ),
                (
                    1,
                    TestFileSpec {
                        name: b"big.bin",
                        data: &f1_data,
                        attr: 0,
                        dos_date,
                        dos_time,
                    },
                    None,
                ),
            ],
        );

        // Full read of all 4 entries.
        let mut reader = open_cab_reader(&cab);
        let e1 = next_entry(&mut reader).unwrap();
        assert_eq!(e1.pathname(), Some("dir/file1.txt"));
        assert_eq!(e1.mode(), AE_IFREG | 0o555);
        assert_eq!(e1.size(), 23);
        assert_eq!(e1.mtime(), dos_to_unix(dt));
        assert_eq!(reader.format(), FormatCode::CAB);
        assert_eq!(reader.format_name(), Some("CAB 1.3 (NONE)"));
        assert_eq!(read_all_entry_data(&mut reader), b"hello world from file1!");

        let e2 = next_entry(&mut reader).unwrap();
        assert_eq!(e2.pathname(), Some("dir/empty.txt"));
        assert_eq!(e2.size(), 0);
        assert!(read_all_entry_data(&mut reader).is_empty());

        let e3 = next_entry(&mut reader).unwrap();
        let expected_e3 = if cfg!(target_os = "macos") {
            "dir/cafe\u{0301}.txt"
        } else {
            "dir/caf\u{00E9}.txt"
        };
        assert_eq!(e3.pathname(), Some(expected_e3));
        assert_eq!(e3.mode(), AE_IFREG | 0o666);
        assert_eq!(read_all_entry_data(&mut reader), b"second file in folder 0");

        let e4 = next_entry(&mut reader).unwrap();
        assert_eq!(e4.pathname(), Some("big.bin"));
        assert_eq!(e4.size(), 40_000);
        assert_eq!(read_all_entry_data(&mut reader), f1_data);

        assert!(next_entry(&mut reader).is_none());

        // Test skipping entry 1 (same folder) and reading entry 3 + entry 4.
        let mut reader2 = open_cab_reader(&cab);
        let _ = next_entry(&mut reader2).unwrap();
        // Do NOT read entry 1; jump directly to entry 2 -> entry 3!
        let _ = next_entry(&mut reader2).unwrap();
        let e3_skip = next_entry(&mut reader2).unwrap();
        assert_eq!(e3_skip.pathname(), Some(expected_e3));
        assert_eq!(
            read_all_entry_data(&mut reader2),
            b"second file in folder 0"
        );
        let e4_skip = next_entry(&mut reader2).unwrap();
        assert_eq!(e4_skip.pathname(), Some("big.bin"));
        assert_eq!(read_all_entry_data(&mut reader2), f1_data);
    }

    #[test]
    fn cab_checksum_mismatch_reports_error_and_zero_bypasses() {
        let payload = b"checksum verification payload!";
        let bad_folder = TestFolderSpec {
            type_compress: COMPTYPE_NONE,
            cfdata_blocks: vec![(payload.to_vec(), payload.len() as u16, Some(0xDEAD_BEEF))],
        };
        let cab_bad = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[bad_folder],
            &[(
                0,
                TestFileSpec {
                    name: b"bad.txt",
                    data: payload,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );
        let mut reader = open_cab_reader(&cab_bad);
        let _ = reader.next_header().unwrap().unwrap();
        let mut buf = [0u8; 64];
        let err = reader.read_data(&mut buf).unwrap_err();
        assert!(err.message().contains("Checksum error"));

        // Zero checksum bypasses verification.
        let zero_folder = TestFolderSpec {
            type_compress: COMPTYPE_NONE,
            cfdata_blocks: vec![(payload.to_vec(), payload.len() as u16, Some(0))],
        };
        let cab_zero = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[zero_folder],
            &[(
                0,
                TestFileSpec {
                    name: b"zero.txt",
                    data: payload,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );
        let mut reader2 = open_cab_reader(&cab_zero);
        let _ = reader2.next_header().unwrap().unwrap();
        assert_eq!(read_all_entry_data(&mut reader2), payload);
    }

    #[test]
    fn cab_mszip_single_and_cross_block_dictionary() {
        // Block 1: 32768 bytes of distinctive pattern compressed with raw DEFLATE + "CK".
        let mut block1 = vec![0u8; MAX_UNCOMPRESS_SIZE];
        for (i, b) in block1.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(31) ^ (i >> 5)) & 0xFF) as u8;
        }
        let mut comp1 = vec![0x43, 0x4B];
        comp1.extend_from_slice(&deflate_raw(&block1, 6).unwrap());
        // Append trailing makecab.exe garbage bytes to verify checksum + skip handling.
        comp1.extend_from_slice(&[0x00, 0xFF, 0x42]);

        // Block 2: handcrafted fixed-Huffman raw DEFLATE stream that back-references
        // 10 bytes from distance 200 (deep inside Block 1's 32 KiB preset dictionary!).
        // Fixed Huffman codes:
        //   BFINAL = 1 (1 bit), BTYPE = 01 (2 bits: 1, 0)
        //   Length 10 -> sym 264: 7-bit code 0b0001000 (MSB-first -> LSB reversed: 0b0001000)
        //   Distance 200 -> dist_sym 15 (base 193, extra 6 bits, val = 7 = 0b000111):
        //     5-bit code 15 = 0b01111 (reversed: 0b11110), then 6 extra bits LSB-first = 0b000111
        //   End-of-block -> sym 256: 7-bit code 0b0000000
        let mut bits_lsb = Vec::<u8>::new();
        fn push_lsb(bits: &mut Vec<u8>, val: u32, count: u32) {
            for i in 0..count {
                bits.push(((val >> i) & 1) as u8);
            }
        }
        fn push_msb(bits: &mut Vec<u8>, val: u32, count: u32) {
            for i in (0..count).rev() {
                bits.push(((val >> i) & 1) as u8);
            }
        }
        push_lsb(&mut bits_lsb, 1, 1); // BFINAL = 1
        push_lsb(&mut bits_lsb, 1, 2); // BTYPE = 01 (fixed)
        push_msb(&mut bits_lsb, 264 - 256, 7); // sym 264 (length 10)
        push_msb(&mut bits_lsb, 15, 5); // dist_sym 15 (base 193)
        push_lsb(&mut bits_lsb, 200 - 193, 6); // extra 6 bits -> distance 200
        push_msb(&mut bits_lsb, 0, 7); // sym 256 (EOB)

        let mut comp2 = vec![0x43, 0x4B];
        for chunk in bits_lsb.chunks(8) {
            let mut byte = 0u8;
            for (i, &bit) in chunk.iter().enumerate() {
                byte |= bit << i;
            }
            comp2.push(byte);
        }

        let expected_block2 = &block1[MAX_UNCOMPRESS_SIZE - 200..MAX_UNCOMPRESS_SIZE - 190];
        let mut expected_total = block1.clone();
        expected_total.extend_from_slice(expected_block2);

        let folder = TestFolderSpec {
            type_compress: COMPTYPE_MSZIP,
            cfdata_blocks: vec![(comp1, MAX_UNCOMPRESS_SIZE as u16, None), (comp2, 10, None)],
        };
        let cab = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[folder],
            &[(
                0,
                TestFileSpec {
                    name: b"mszip_cross.bin",
                    data: &expected_total,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );

        let mut reader = open_cab_reader(&cab);
        let entry = next_entry(&mut reader).unwrap();
        assert_eq!(entry.pathname(), Some("mszip_cross.bin"));
        assert_eq!(reader.format_name(), Some("CAB 1.3 (MSZIP)"));
        let actual = read_all_entry_data(&mut reader);
        assert_eq!(actual, expected_total);
    }

    /// Minimal MSB-first 16-bit LE word bitwriter for crafting LZX test streams.
    struct LzxBitWriter {
        bytes: Vec<u8>,
        word: u16,
        bits_used: u8,
    }

    impl LzxBitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                word: 0,
                bits_used: 0,
            }
        }

        fn write_bits(&mut self, val: u32, count: u8) {
            for i in (0..count).rev() {
                let bit = ((val >> i) & 1) as u16;
                self.word = (self.word << 1) | bit;
                self.bits_used += 1;
                if self.bits_used == 16 {
                    self.bytes.extend_from_slice(&self.word.to_le_bytes());
                    self.word = 0;
                    self.bits_used = 0;
                }
            }
        }

        fn align16_for_uncompressed(&mut self) {
            if self.bits_used == 0 {
                // LZX always inserts 16 zero bits if already aligned on a 16-bit boundary!
                self.bytes.extend_from_slice(&0u16.to_le_bytes());
            } else {
                let pad = 16 - self.bits_used;
                self.word <<= pad;
                self.bytes.extend_from_slice(&self.word.to_le_bytes());
                self.word = 0;
                self.bits_used = 0;
            }
        }

        fn write_raw_bytes(&mut self, raw: &[u8]) {
            debug_assert_eq!(self.bits_used, 0);
            self.bytes.extend_from_slice(raw);
        }

        fn finish(mut self) -> Vec<u8> {
            if self.bits_used > 0 {
                let pad = 16 - self.bits_used;
                self.word <<= pad;
                self.bytes.extend_from_slice(&self.word.to_le_bytes());
            }
            self.bytes
        }
    }

    #[test]
    fn cab_lzx_uncompressed_and_e8_translation() {
        // Build an LZX stream with E8 translation enabled (translation_size = 0x10000)
        // and an UNCOMPRESSED block of odd length (21 bytes) containing an E8 call.
        let mut raw_payload = vec![0x90u8; 21];
        // Put 0xE8 at offset 2, with translated target address = 0x0000_0100.
        // Reversal should replace it with (0x100 - 2) = 0xFE.
        raw_payload[2] = 0xE8;
        raw_payload[3..7].copy_from_slice(&0x0000_0100u32.to_le_bytes());

        let mut bw = LzxBitWriter::new();
        bw.write_bits(1, 1); // E8 translation present
        bw.write_bits(0x0001, 16); // translation_size hi
        bw.write_bits(0x0000, 16); // translation_size lo (= 0x10000)
        bw.write_bits(u32::from(LZX_UNCOMPRESSED_BLOCK), 3);
        bw.write_bits(21, 24); // block_size = 21 (odd!)
        bw.align16_for_uncompressed();
        bw.write_raw_bytes(&1u32.to_le_bytes()); // R0
        bw.write_raw_bytes(&1u32.to_le_bytes()); // R1
        bw.write_raw_bytes(&1u32.to_le_bytes()); // R2
        bw.write_raw_bytes(&raw_payload);
        bw.write_raw_bytes(&[0u8]); // odd-length padding byte
        let comp = bw.finish();

        let mut expected = raw_payload.clone();
        expected[3..7].copy_from_slice(&(0x0000_0100u32 - 2).to_le_bytes());

        let folder = TestFolderSpec {
            type_compress: COMPTYPE_LZX | (15 << 8),
            cfdata_blocks: vec![(comp, 21, None)],
        };
        let cab = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[folder],
            &[(
                0,
                TestFileSpec {
                    name: b"code.exe",
                    data: &expected,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );

        let mut reader = open_cab_reader(&cab);
        let entry = next_entry(&mut reader).unwrap();
        assert_eq!(entry.pathname(), Some("code.exe"));
        assert_eq!(reader.format_name(), Some("CAB 1.3 (LZX)"));
        assert_eq!(read_all_entry_data(&mut reader), expected);
    }

    #[test]
    fn cab_lzx_verbatim_literals_and_match() {
        // Craft a valid LZX VERBATIM block (w_bits = 15 -> w_slot = 30 -> main tree size = 256 + 240 = 496)
        // encoding: literal 'A', literal 'B', then match(len=4, slot=3 -> distance = base[3]+0-2 = 1? Wait:
        // pos_tbl[3] has base=3, footer_bits=0 -> offset = 3 - 2 = 1? Wait: slot 3 -> base 3, offset = 3 - 2 = 1,
        // wait: slot 4 has base 4, footer=1 -> offset 2..3! Let's use slot=4, extra=0 -> offset = 4 - 2 = 2 -> "ABABAB"!).
        // Main tree symbols used (4 symbols, each code length 2 bits -> Kraft sum = 4 * 1/4 = 1!):
        //   sym 65 ('A') -> len 2 -> code 00
        //   sym 66 ('B') -> len 2 -> code 01
        //   sym 256 + (4 << 3) + (4 - 2) = 256 + 32 + 2 = 290 (match len 4, pos_slot 4) -> len 2 -> code 10
        //   sym 256 + (0 << 3) + (4 - 2) = 258 (match len 4, pos_slot 0 = R0!) -> len 2 -> code 11
        // Sequence: 'A', 'B', match(len=4, dist=2) => "ABABAB", match(len=4, R0=2) => "ABABABABAB" (10 bytes)!
        let mut bw = LzxBitWriter::new();
        bw.write_bits(0, 1); // no E8 translation
        bw.write_bits(u32::from(LZX_VERBATIM_BLOCK), 3);
        bw.write_bits(10, 24); // block_size = 10

        // Pre-tree for first 256 main-tree elements:
        // Need symbols: 15 (new_len = (0+17-15)%17 = 2), 17 (zeros 4..19), 18 (zeros 20..51), 0 (zeros 1).
        // Give 4 symbols code length 2 (Kraft = 1):
        //   sym 0  -> len 2 -> code 00
        //   sym 15 -> len 2 -> code 01
        //   sym 17 -> len 2 -> code 10
        //   sym 18 -> len 2 -> code 11
        let write_pre_tree = |bw: &mut LzxBitWriter| {
            for s in 0..20 {
                let bl = match s {
                    0 | 15 | 17 | 18 => 2,
                    _ => 0,
                };
                bw.write_bits(bl, 4);
            }
        };
        let write_zeros = |bw: &mut LzxBitWriter, mut count: usize| {
            while count >= 20 {
                let take = count.min(51);
                bw.write_bits(0b11, 2); // sym 18
                bw.write_bits((take - 20) as u32, 5);
                count -= take;
            }
            while count >= 4 {
                let take = count.min(19);
                bw.write_bits(0b10, 2); // sym 17
                bw.write_bits((take - 4) as u32, 4);
                count -= take;
            }
            for _ in 0..count {
                bw.write_bits(0b00, 2); // sym 0 -> len 0
            }
        };

        // Main tree [0..256]: 65 zeros, sym 65=2, sym 66=2, 189 zeros.
        write_pre_tree(&mut bw);
        write_zeros(&mut bw, 65);
        bw.write_bits(0b01, 2); // sym 15 -> bitlen 2 for 'A' (65)
        bw.write_bits(0b01, 2); // sym 15 -> bitlen 2 for 'B' (66)
        write_zeros(&mut bw, 256 - 67);

        // Main tree [256..496] (240 elements):
        //   sym 258 (idx +2) = len 2
        //   sym 290 (idx +34) = len 2
        write_pre_tree(&mut bw);
        write_zeros(&mut bw, 2); // 256, 257
        bw.write_bits(0b01, 2); // 258 -> len 2
        write_zeros(&mut bw, 31); // 259..289
        bw.write_bits(0b01, 2); // 290 -> len 2
        write_zeros(&mut bw, 496 - 291);

        // Length tree (249 elements): all zero lengths (unused because length_header != 7).
        write_pre_tree(&mut bw);
        write_zeros(&mut bw, 249);

        // Encoded data:
        bw.write_bits(0b00, 2); // 'A'
        bw.write_bits(0b01, 2); // 'B'
        bw.write_bits(0b11, 2); // sym 290 (len 4, slot 4) -> wait: canonical order: 65=00, 66=01, 258=10, 290=11!
        bw.write_bits(0, 1); // footer bit for slot 4 (1 bit = 0 -> dist = 4 + 0 - 2 = 2)
        bw.write_bits(0b10, 2); // sym 258 (len 4, slot 0 = R0 = 2)
        let comp = bw.finish();

        let expected = b"ABABABABAB";
        let folder = TestFolderSpec {
            type_compress: COMPTYPE_LZX | (15 << 8),
            cfdata_blocks: vec![(comp, expected.len() as u16, None)],
        };
        let cab = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[folder],
            &[(
                0,
                TestFileSpec {
                    name: b"verbatim.txt",
                    data: expected,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );

        let mut reader = open_cab_reader(&cab);
        let entry = next_entry(&mut reader).unwrap();
        assert_eq!(entry.pathname(), Some("verbatim.txt"));
        assert_eq!(read_all_entry_data(&mut reader), expected);
    }

    #[test]
    fn cab_lzx_aligned_offset_and_length_tree() {
        // Build an LZX ALIGNED_OFFSET_BLOCK (type 2, w_bits = 15) using:
        //   - Aligned offset tree: all 8 symbols with code length 3 (codes 000..111)
        //   - Main tree: 4 symbols with length 2:
        //       'X' (88) -> 00
        //       'Y' (89) -> 01
        //       'Z' (90) -> 10
        //       sym 256 + (8 << 3) + 7 = 327 (length_header = 7 -> use length tree!,
        //         pos_slot = 8 -> base = 16, footer_bits = 3 -> offset = 16 + (0<<3) + aligned - 2) -> 11
        //   - Length tree: 2 symbols with length 1:
        //       sym 0 (extra len 0 -> total len 9)  -> 0
        //       sym 1 (extra len 1 -> total len 10) -> 1
        // Emit 16 literals ("XYZXYZXYZXYZXYZX"), then match with pos_slot=8, aligned=2
        // => distance = 16 + 2 - 2 = 16, length_sym=1 => length = 10!
        let mut bw = LzxBitWriter::new();
        bw.write_bits(0, 1); // no E8 translation
        bw.write_bits(u32::from(LZX_ALIGNED_OFFSET_BLOCK), 3);
        bw.write_bits(26, 24); // block_size = 26

        // Aligned offset tree: 8 symbols, 3 bits each -> all length 3 (Kraft = 8 * 1/8 = 1).
        for _ in 0..8 {
            bw.write_bits(3, 3);
        }

        let write_pre_tree = |bw: &mut LzxBitWriter, len_sym: usize| {
            // Give 4 symbols length 2: 0, len_sym, 17, 18.
            // Canonical order: 0 -> 00, len_sym -> 01, 17 -> 10, 18 -> 11.
            for s in 0..20 {
                let bl = if s == 0 || s == len_sym || s == 17 || s == 18 {
                    2
                } else {
                    0
                };
                bw.write_bits(bl, 4);
            }
        };
        let write_zeros = |bw: &mut LzxBitWriter, mut count: usize| {
            while count >= 20 {
                let take = count.min(51);
                bw.write_bits(0b11, 2);
                bw.write_bits((take - 20) as u32, 5);
                count -= take;
            }
            while count >= 4 {
                let take = count.min(19);
                bw.write_bits(0b10, 2);
                bw.write_bits((take - 4) as u32, 4);
                count -= take;
            }
            for _ in 0..count {
                bw.write_bits(0b00, 2);
            }
        };

        // Main tree [0..256]: sym 88, 89, 90 = len 2 (pre-tree sym 15 -> (0+17-15)%17 = 2).
        write_pre_tree(&mut bw, 15);
        write_zeros(&mut bw, 88);
        bw.write_bits(0b01, 2); // 88 ('X')
        bw.write_bits(0b01, 2); // 89 ('Y')
        bw.write_bits(0b01, 2); // 90 ('Z')
        write_zeros(&mut bw, 256 - 91);

        // Main tree [256..496]: sym 327 (offset 71) = len 2.
        write_pre_tree(&mut bw, 15);
        write_zeros(&mut bw, 327 - 256);
        bw.write_bits(0b01, 2); // 327
        write_zeros(&mut bw, 496 - 328);

        // Length tree [0..249]: sym 0 = len 1, sym 1 = len 1 (pre-tree sym 16 -> (0+17-16)%17 = 1).
        write_pre_tree(&mut bw, 16);
        bw.write_bits(0b01, 2); // sym 0 -> len 1
        bw.write_bits(0b01, 2); // sym 1 -> len 1
        write_zeros(&mut bw, 249 - 2);

        // Emit 16 literals: "XYZXYZXYZXYZXYZX"
        let prefix = b"XYZXYZXYZXYZXYZX";
        for &b in prefix {
            let code = match b {
                b'X' => 0b00,
                b'Y' => 0b01,
                b'Z' => 0b10,
                _ => unreachable!(),
            };
            bw.write_bits(code, 2);
        }
        // Emit match: sym 327 (code 11), length sym 1 (code 1 -> len 10),
        // aligned offset (footer_bits=3 -> 0 raw bits + 3-bit aligned symbol 2 -> dist = 16).
        bw.write_bits(0b11, 2);
        bw.write_bits(0b1, 1);
        bw.write_bits(0b010, 3);
        let comp = bw.finish();

        let mut expected = prefix.to_vec();
        expected.extend_from_slice(&prefix[..10]);

        let folder = TestFolderSpec {
            type_compress: COMPTYPE_LZX | (15 << 8),
            cfdata_blocks: vec![(comp, expected.len() as u16, None)],
        };
        let cab = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[folder],
            &[(
                0,
                TestFileSpec {
                    name: b"aligned.txt",
                    data: &expected,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );

        let mut reader = open_cab_reader(&cab);
        let entry = next_entry(&mut reader).unwrap();
        assert_eq!(entry.pathname(), Some("aligned.txt"));
        assert_eq!(read_all_entry_data(&mut reader), expected);
    }

    #[test]
    fn cab_lzx_multi_cfdata_uncompressed_spanning_block() {
        // A single LZX uncompressed block of 32780 bytes split across 2 CFDATA blocks
        // (32768 + 12 bytes).
        let payload: Vec<u8> = (0..32_780usize).map(|i| ((i * 13) & 0xFF) as u8).collect();

        // CFDATA 1 carries header + first 32768 bytes.
        let mut bw1 = LzxBitWriter::new();
        bw1.write_bits(0, 1); // no E8 translation
        bw1.write_bits(u32::from(LZX_UNCOMPRESSED_BLOCK), 3);
        bw1.write_bits(payload.len() as u32, 24);
        bw1.align16_for_uncompressed();
        bw1.write_raw_bytes(&1u32.to_le_bytes());
        bw1.write_raw_bytes(&1u32.to_le_bytes());
        bw1.write_raw_bytes(&1u32.to_le_bytes());
        bw1.write_raw_bytes(&payload[..MAX_UNCOMPRESS_SIZE]);
        let comp1 = bw1.finish();

        // CFDATA 2 carries remaining 12 bytes of the same LZX uncompressed block.
        let comp2 = payload[MAX_UNCOMPRESS_SIZE..].to_vec();

        let folder = TestFolderSpec {
            type_compress: COMPTYPE_LZX | (16 << 8),
            cfdata_blocks: vec![(comp1, MAX_UNCOMPRESS_SIZE as u16, None), (comp2, 12, None)],
        };
        let cab = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[folder],
            &[(
                0,
                TestFileSpec {
                    name: b"span.bin",
                    data: &payload,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );

        let mut reader = open_cab_reader(&cab);
        let entry = next_entry(&mut reader).unwrap();
        assert_eq!(entry.pathname(), Some("span.bin"));
        assert_eq!(read_all_entry_data(&mut reader), payload);
    }

    #[test]
    fn cab_mszip_stored_block_and_bid_variants() {
        // MSZIP stored (uncompressed) DEFLATE block: "CK" + BFINAL=1,BTYPE=00 + LEN + !LEN + raw.
        let payload = b"stored block inside MSZIP!";
        let mut comp = vec![0x43, 0x4B, 0x01]; // CK, BFINAL=1, BTYPE=00
        let len = payload.len() as u16;
        comp.extend_from_slice(&len.to_le_bytes());
        comp.extend_from_slice(&(!len).to_le_bytes());
        comp.extend_from_slice(payload);

        let folder = TestFolderSpec {
            type_compress: COMPTYPE_MSZIP,
            cfdata_blocks: vec![(comp, len, None)],
        };
        let mut cab = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[folder],
            &[(
                0,
                TestFileSpec {
                    name: b"stored.txt",
                    data: payload,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );
        // Set non-zero reserved1 (bytes 4..8) while keeping reserved2 (12..16) == 0 -> bid 32!
        cab[4..8].copy_from_slice(&[1, 2, 3, 4]);

        let mut reader = open_cab_reader(&cab);
        let entry = next_entry(&mut reader).unwrap();
        assert_eq!(entry.pathname(), Some("stored.txt"));
        assert_eq!(read_all_entry_data(&mut reader), payload);
    }

    /// Reference Quantum encoder matching our decoder & Microsoft's Quantum spec,
    /// used to verify full round-trip Quantum CAB decoding (literals, matches of
    /// length 3/4/5+, multi-block persistent models & window, and model rescaling).
    struct QuantumTestEncoder {
        model7: QModel,
        model0: QModel,
        model1: QModel,
        model2: QModel,
        model3: QModel,
        model4: QModel,
        model5: QModel,
        model6len: QModel,
        model6pos: QModel,
        pos_base: [u32; 42],
        pos_extra: [u8; 42],
    }

    struct QuantumBitWriter {
        out: Vec<u8>,
        cur: u8,
        bits: u8,
    }

    impl QuantumBitWriter {
        fn new() -> Self {
            Self {
                out: Vec::new(),
                cur: 0,
                bits: 0,
            }
        }

        fn put_bit(&mut self, b: u8) {
            self.cur = (self.cur << 1) | (b & 1);
            self.bits += 1;
            if self.bits == 8 {
                self.out.push(self.cur);
                self.cur = 0;
                self.bits = 0;
            }
        }

        fn put_bits(&mut self, val: u32, n: u8) {
            for i in (0..n).rev() {
                self.put_bit(((val >> i) & 1) as u8);
            }
        }

        fn finish(mut self) -> Vec<u8> {
            if self.bits > 0 {
                self.cur <<= 8 - self.bits;
                self.out.push(self.cur);
            }
            self.out
        }
    }

    enum QuantumToken {
        Lit(u8),
        Match { len: usize, offset: usize },
    }

    impl QuantumTestEncoder {
        fn new(window_bits: u16) -> Self {
            let num_slots = usize::from(window_bits) * 2;
            let mut pos_base = [0u32; 42];
            let mut pos_extra = [0u8; 42];
            let mut base = 0u32;
            for i in 0..42 {
                let eb: u8 = if i < 4 { 0 } else { ((i / 2) - 1) as u8 };
                pos_base[i] = base;
                pos_extra[i] = eb;
                base += 1u32 << eb;
            }
            Self {
                model7: QModel::new(0, 7),
                model0: QModel::new(0, 64),
                model1: QModel::new(64, 64),
                model2: QModel::new(128, 64),
                model3: QModel::new(192, 64),
                model4: QModel::new(0, num_slots.min(24)),
                model5: QModel::new(0, num_slots.min(36)),
                model6len: QModel::new(0, 27),
                model6pos: QModel::new(0, num_slots),
                pos_base,
                pos_extra,
            }
        }

        fn encode_symbol(
            bw: &mut QuantumBitWriter,
            model: &mut QModel,
            target_sym: u16,
            h: &mut u16,
            l: &mut u16,
            pending_underflow: &mut usize,
        ) {
            let sym_idx = model.syms[..model.entries]
                .iter()
                .position(|s| s.sym == target_sym)
                .expect("symbol present in model");
            let range = (u32::from(*h) - u32::from(*l)) + 1;
            let total = u32::from(model.syms[0].cumfreq);
            let new_h =
                u32::from(*l) + (range * u32::from(model.syms[sym_idx].cumfreq)) / total - 1;
            let new_l =
                u32::from(*l) + (range * u32::from(model.syms[sym_idx + 1].cumfreq)) / total;
            *h = new_h as u16;
            *l = new_l as u16;
            model.update(sym_idx);

            loop {
                if (*l & 0x8000) == (*h & 0x8000) {
                    let bit = ((*l >> 15) & 1) as u8;
                    bw.put_bit(bit);
                    while *pending_underflow > 0 {
                        bw.put_bit(bit ^ 1);
                        *pending_underflow -= 1;
                    }
                } else if (*l & 0x4000) != 0 && (*h & 0x4000) == 0 {
                    *pending_underflow += 1;
                    *l &= 0x3FFF;
                    *h |= 0x4000;
                } else {
                    break;
                }
                *l <<= 1;
                *h = (*h << 1) | 1;
            }
        }

        fn find_pos_slot(&self, offset: usize) -> (u16, u32, u8) {
            let off0 = (offset - 1) as u32;
            for slot in (0..42).rev() {
                if off0 >= self.pos_base[slot] {
                    return (
                        slot as u16,
                        off0 - self.pos_base[slot],
                        self.pos_extra[slot],
                    );
                }
            }
            unreachable!()
        }

        fn find_len_slot(len: usize) -> (u16, u32, u8) {
            let l0 = (len - 5) as u16;
            for slot in (0..QUANTUM_LEN_BASE.len()).rev() {
                if l0 >= QUANTUM_LEN_BASE[slot] {
                    return (
                        slot as u16,
                        u32::from(l0 - QUANTUM_LEN_BASE[slot]),
                        QUANTUM_LEN_EXTRA[slot],
                    );
                }
            }
            unreachable!()
        }

        fn encode_frame(&mut self, tokens: &[QuantumToken]) -> Vec<u8> {
            // Note: because Quantum interleaves raw extra bits into the same bitstream
            // as arithmetic-coded bits, emitting extra bits after flushing only works
            // cleanly when we keep a two-buffer / exact bitstream, OR wait:
            // In Microsoft Quantum, raw extra bits are read at the exact point in the
            // decoder bitstream AFTER the decoder has already read `16` lookahead bits
            // into `C`! Let's verify: when the decoder reads `extra_bits` from `br`,
            // those bits come AFTER the bits currently in `C` (16 bits ahead of the
            // arithmetic decoder's current symbol!).
            // That's easy to reproduce accurately by recording `(bit_offset_after_16, val, n)`
            // or simpler: test-encoding frames where we flush the exact bit stream!
            // Actually, let's do it cleanly by scheduling extra bits at `arith_bits_emitted + 16`!
            let mut arith_bits: Vec<u8> = Vec::new();
            let mut extra_insertions: Vec<(usize, u32, u8)> = Vec::new();
            let mut h: u16 = 0xFFFF;
            let mut l: u16 = 0x0000;
            let mut underflow: usize = 0;

            let emit_sym = |arith_bits: &mut Vec<u8>,
                            model: &mut QModel,
                            sym: u16,
                            h: &mut u16,
                            l: &mut u16,
                            underflow: &mut usize| {
                let mut tmp = QuantumBitWriter::new();
                Self::encode_symbol(&mut tmp, model, sym, h, l, underflow);
                for &b in &tmp.out {
                    for k in (0..8).rev() {
                        arith_bits.push((b >> k) & 1);
                    }
                }
                for k in (0..tmp.bits).rev() {
                    arith_bits.push((tmp.cur >> k) & 1);
                }
            };

            for tok in tokens {
                match *tok {
                    QuantumToken::Lit(b) => {
                        let sel = u16::from(b >> 6);
                        emit_sym(
                            &mut arith_bits,
                            &mut self.model7,
                            sel,
                            &mut h,
                            &mut l,
                            &mut underflow,
                        );
                        let m = match sel {
                            0 => &mut self.model0,
                            1 => &mut self.model1,
                            2 => &mut self.model2,
                            _ => &mut self.model3,
                        };
                        emit_sym(
                            &mut arith_bits,
                            m,
                            u16::from(b),
                            &mut h,
                            &mut l,
                            &mut underflow,
                        );
                    }
                    QuantumToken::Match { len, offset } => {
                        let (pos_slot, pos_extra_val, pos_extra_bits) = self.find_pos_slot(offset);
                        match len {
                            3 => {
                                emit_sym(
                                    &mut arith_bits,
                                    &mut self.model7,
                                    4,
                                    &mut h,
                                    &mut l,
                                    &mut underflow,
                                );
                                emit_sym(
                                    &mut arith_bits,
                                    &mut self.model4,
                                    pos_slot,
                                    &mut h,
                                    &mut l,
                                    &mut underflow,
                                );
                            }
                            4 => {
                                emit_sym(
                                    &mut arith_bits,
                                    &mut self.model7,
                                    5,
                                    &mut h,
                                    &mut l,
                                    &mut underflow,
                                );
                                emit_sym(
                                    &mut arith_bits,
                                    &mut self.model5,
                                    pos_slot,
                                    &mut h,
                                    &mut l,
                                    &mut underflow,
                                );
                            }
                            n if n >= 5 => {
                                let (len_slot, len_extra_val, len_extra_bits) =
                                    Self::find_len_slot(n);
                                emit_sym(
                                    &mut arith_bits,
                                    &mut self.model7,
                                    6,
                                    &mut h,
                                    &mut l,
                                    &mut underflow,
                                );
                                emit_sym(
                                    &mut arith_bits,
                                    &mut self.model6len,
                                    len_slot,
                                    &mut h,
                                    &mut l,
                                    &mut underflow,
                                );
                                if len_extra_bits > 0 {
                                    extra_insertions.push((
                                        arith_bits.len() + underflow + 16,
                                        len_extra_val,
                                        len_extra_bits,
                                    ));
                                }
                                emit_sym(
                                    &mut arith_bits,
                                    &mut self.model6pos,
                                    pos_slot,
                                    &mut h,
                                    &mut l,
                                    &mut underflow,
                                );
                            }
                            _ => panic!("invalid Quantum match length"),
                        }
                        if pos_extra_bits > 0 {
                            extra_insertions.push((
                                arith_bits.len() + underflow + 16,
                                pos_extra_val,
                                pos_extra_bits,
                            ));
                        }
                    }
                }
            }

            // Flush final arithmetic bits so C lies inside [L, H].
            let final_bit = ((l >> 14) & 1) as u8;
            // Pick midpoint of [L, H] by emitting bit from (L + H) / 2!
            let mid = ((u32::from(l) + u32::from(h)) / 2) as u16;
            let top = ((mid >> 15) & 1) as u8;
            arith_bits.push(top);
            while underflow > 0 {
                arith_bits.push(top ^ 1);
                underflow -= 1;
            }
            for k in (0..15).rev() {
                arith_bits.push(((mid >> k) & 1) as u8);
            }
            let _ = final_bit;

            // Merge arithmetic bits and interleaved raw extra bits at their exact positions.
            let mut bw = QuantumBitWriter::new();
            let mut ins_idx = 0usize;
            for (pos, &bit) in arith_bits.iter().enumerate() {
                while ins_idx < extra_insertions.len() && extra_insertions[ins_idx].0 == pos {
                    let (_, val, nbits) = extra_insertions[ins_idx];
                    bw.put_bits(val, nbits);
                    ins_idx += 1;
                }
                bw.put_bit(bit);
            }
            while ins_idx < extra_insertions.len() {
                let (_, val, nbits) = extra_insertions[ins_idx];
                bw.put_bits(val, nbits);
                ins_idx += 1;
            }
            bw.finish()
        }
    }

    #[test]
    fn cab_quantum_all_models_matches_and_multi_cfdata() {
        let window_bits: u16 = 16; // 64 KiB window (larger than 1 CFDATA block)
        let mut enc = QuantumTestEncoder::new(window_bits);

        // Frame 1: 32768 bytes exercising all 4 literal models (0x00..0xFF),
        // matches of len 3 (selector 4), len 4 (selector 5), len 5+ (selector 6),
        // and triggering model halving + re-sorting (cumfreq > 3800)!
        let mut tokens1 = Vec::new();
        let mut expected1 = Vec::new();
        for b in 0u8..=255 {
            tokens1.push(QuantumToken::Lit(b));
            expected1.push(b);
        }
        // Len 3 match (selector 4, offset 10 -> extra bits!)
        tokens1.push(QuantumToken::Match { len: 3, offset: 10 });
        for _ in 0..3 {
            let b = expected1[expected1.len() - 10];
            expected1.push(b);
        }
        // Len 4 match (selector 5, offset 25 -> extra bits!)
        tokens1.push(QuantumToken::Match { len: 4, offset: 25 });
        for _ in 0..4 {
            let b = expected1[expected1.len() - 25];
            expected1.push(b);
        }
        // Len 20 match (selector 6, offset 100 -> both length & position extra bits!)
        tokens1.push(QuantumToken::Match {
            len: 20,
            offset: 100,
        });
        for _ in 0..20 {
            let b = expected1[expected1.len() - 100];
            expected1.push(b);
        }
        // Fill remaining bytes up to 32768 with a mix of literals and long matches
        // to trigger multiple `cumfreq > 3800` model halvings and re-sorts.
        while expected1.len() < MAX_UNCOMPRESS_SIZE {
            let rem = MAX_UNCOMPRESS_SIZE - expected1.len();
            if rem >= 64 && expected1.len() >= 128 {
                let len = 64;
                let offset = 128;
                tokens1.push(QuantumToken::Match { len, offset });
                for _ in 0..len {
                    let b = expected1[expected1.len() - offset];
                    expected1.push(b);
                }
            } else {
                let b = (expected1.len() & 0xFF) as u8;
                tokens1.push(QuantumToken::Lit(b));
                expected1.push(b);
            }
        }
        let comp1 = enc.encode_frame(&tokens1);

        // Frame 2: 64 bytes referencing back into Frame 1 (offset 40000 > 32768)
        // AND continuing with the persisted adaptive models from Frame 1!
        let tokens2 = vec![
            QuantumToken::Lit(b'!'),
            QuantumToken::Match {
                len: 63,
                offset: 1000,
            },
        ];
        let comp2 = enc.encode_frame(&tokens2);

        let mut expected_total = expected1.clone();
        expected_total.push(b'!');
        for _ in 0..63 {
            let b = expected_total[expected_total.len() - 1000];
            expected_total.push(b);
        }

        let type_compress = COMPTYPE_QUANTUM | (7 << 4) | (window_bits << 8);
        let folder = TestFolderSpec {
            type_compress,
            cfdata_blocks: vec![(comp1, MAX_UNCOMPRESS_SIZE as u16, None), (comp2, 64, None)],
        };
        let cab = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[folder],
            &[(
                0,
                TestFileSpec {
                    name: b"quantum_data.bin",
                    data: &expected_total,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );

        let mut reader = open_cab_reader(&cab);
        let entry = next_entry(&mut reader).unwrap();
        assert_eq!(entry.pathname(), Some("quantum_data.bin"));
        assert_eq!(reader.format_name(), Some("CAB 1.3 (Quantum)"));
        let actual = read_all_entry_data(&mut reader);
        assert_eq!(actual.len(), expected_total.len());
        assert_eq!(actual, expected_total);
    }

    #[test]
    fn cab_sfx_pe_wrapper_detected_and_extracted() {
        let payload = b"payload inside self-extracting CAB!";
        let cab = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[make_store_folder(payload)],
            &[(
                0,
                TestFileSpec {
                    name: b"sfx.txt",
                    data: payload,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );

        // Prepend a fake PE ("MZ") stub containing a decoy "MSCF\x01\x02\x03\x04".
        let mut sfx = Vec::new();
        sfx.extend_from_slice(b"MZ");
        sfx.extend(std::iter::repeat_n(0xCCu8, 4090));
        sfx.extend_from_slice(b"MSCF\x01\x02\x03\x04"); // decoy string inside SFX code
        sfx.extend(std::iter::repeat_n(0x90u8, 500));
        sfx.extend_from_slice(&cab);

        let mut reader = open_cab_reader(&sfx);
        let entry = next_entry(&mut reader).unwrap();
        assert_eq!(entry.pathname(), Some("sfx.txt"));
        assert_eq!(read_all_entry_data(&mut reader), payload);
    }

    #[test]
    fn cab_hdrcharset_option_and_multivolume_handling() {
        let payload = b"latin1 filename";
        // ISO-8859-1 byte 0xE9 = 'é'
        let cab = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[make_store_folder(payload)],
            &[(
                0,
                TestFileSpec {
                    name: b"caf\xE9.txt",
                    data: payload,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );

        let mut reader = ArchiveReader::new();
        reader
            .register_format_factory(&CabReadFormatFactory)
            .unwrap();
        // Empty hdrcharset must fail.
        assert!(reader
            .set_format_option(Some("cab"), Some("hdrcharset"), Some(""))
            .is_err());
        reader
            .set_format_option(Some("cab"), Some("hdrcharset"), Some("ISO-8859-1"))
            .unwrap();
        reader.open_memory(&cab).unwrap();

        let entry = next_entry(&mut reader).unwrap();
        let expected_latin1 = if cfg!(target_os = "macos") {
            "cafe\u{0301}.txt"
        } else {
            "caf\u{00E9}.txt"
        };
        assert_eq!(entry.pathname(), Some(expected_latin1));
        assert_eq!(read_all_entry_data(&mut reader), payload);

        // Multivolume cabinet produces a warning on header and fails on read_data for split file.
        let mv_cab = build_cab(
            NEXT_CABINET,
            0,
            &[],
            0,
            0,
            None,
            Some((b"disk2.cab", b"Disk 2")),
            &[make_store_folder(payload)],
            &[(
                0,
                TestFileSpec {
                    name: b"split.bin",
                    data: payload,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                Some(IFOLD_CONTINUED_TO_NEXT),
            )],
        );
        let mut mv_reader = open_cab_reader(&mv_cab);
        let mut entry = ArchiveEntry::new();
        let status = mv_reader.next_header_into(&mut entry).unwrap();
        assert_eq!(status, ArchiveStatus::Warn);
        assert_eq!(entry.pathname(), Some("split.bin"));
        let mut buf = [0u8; 32];
        let err = mv_reader.read_data(&mut buf).unwrap_err();
        assert!(err.message().contains("multivolume"));
    }

    #[test]
    fn cab_malformed_inputs_do_not_panic() {
        let cases: Vec<Vec<u8>> = vec![
            // Truncated after magic
            b"MSCF\0\0\0\0short".to_vec(),
            // Zero folders / zero files
            {
                let mut b = vec![0u8; 64];
                b[0..4].copy_from_slice(b"MSCF");
                b
            },
            // Oversized cbCFHeader (> 60000)
            {
                let mut b = vec![0u8; 64];
                b[0..4].copy_from_slice(b"MSCF");
                b[26..28].copy_from_slice(&1u16.to_le_bytes()); // 1 folder
                b[28..30].copy_from_slice(&1u16.to_le_bytes()); // 1 file
                b[30..32].copy_from_slice(&RESERVE_PRESENT.to_le_bytes());
                b[36..38].copy_from_slice(&60_001u16.to_le_bytes());
                b
            },
            // Invalid MSZIP signature
            build_cab(
                0,
                0,
                &[],
                0,
                0,
                None,
                None,
                &[TestFolderSpec {
                    type_compress: COMPTYPE_MSZIP,
                    cfdata_blocks: vec![(b"NOPE".to_vec(), 4, None)],
                }],
                &[(
                    0,
                    TestFileSpec {
                        name: b"bad_mszip.bin",
                        data: b"1234",
                        attr: 0,
                        dos_date: 0x5821,
                        dos_time: 0,
                    },
                    None,
                )],
            ),
            // Invalid LZX window bits (14 < 15)
            build_cab(
                0,
                0,
                &[],
                0,
                0,
                None,
                None,
                &[TestFolderSpec {
                    type_compress: COMPTYPE_LZX | (14 << 8),
                    cfdata_blocks: vec![(vec![0u8; 8], 4, None)],
                }],
                &[(
                    0,
                    TestFileSpec {
                        name: b"bad_lzx.bin",
                        data: b"1234",
                        attr: 0,
                        dos_date: 0x5821,
                        dos_time: 0,
                    },
                    None,
                )],
            ),
            // Invalid Quantum window bits (9 < 10)
            build_cab(
                0,
                0,
                &[],
                0,
                0,
                None,
                None,
                &[TestFolderSpec {
                    type_compress: COMPTYPE_QUANTUM | (9 << 8),
                    cfdata_blocks: vec![(vec![0u8; 8], 4, None)],
                }],
                &[(
                    0,
                    TestFileSpec {
                        name: b"bad_qtm.bin",
                        data: b"1234",
                        attr: 0,
                        dos_date: 0x5821,
                        dos_time: 0,
                    },
                    None,
                )],
            ),
            // Unknown compression type
            build_cab(
                0,
                0,
                &[],
                0,
                0,
                None,
                None,
                &[TestFolderSpec {
                    type_compress: 0x0009,
                    cfdata_blocks: vec![(vec![0u8; 8], 4, None)],
                }],
                &[(
                    0,
                    TestFileSpec {
                        name: b"unknown.bin",
                        data: b"1234",
                        attr: 0,
                        dos_date: 0x5821,
                        dos_time: 0,
                    },
                    None,
                )],
            ),
        ];

        for data in cases {
            let mut reader = ArchiveReader::new();
            reader
                .register_format_factory(&CabReadFormatFactory)
                .unwrap();
            if reader.open_memory(&data).is_ok() {
                let mut entry = ArchiveEntry::new();
                if reader.next_header_into(&mut entry).is_ok() {
                    let mut buf = [0u8; 32];
                    let res = reader.read_data(&mut buf);
                    assert!(res.is_err(), "malformed CAB data should fail cleanly");
                }
            }
        }
    }

    #[test]
    fn cab_mszip_dynamic_block_single_eob_symbol() {
        // Construct an MSZIP stream starting with a valid RFC 1951 dynamic DEFLATE
        // block whose literal/length Huffman tree encodes ONLY the end-of-block symbol
        // (256) with code length 1 (Kraft residual left == 1), followed by a final
        // stored block carrying the payload.
        fn push_lsb(bits: &mut Vec<u8>, val: u32, count: u32) {
            for i in 0..count {
                bits.push(((val >> i) & 1) as u8);
            }
        }
        fn build_dynamic_single_eob_mszip(eob_len: u8, payload: &[u8]) -> Vec<u8> {
            let mut bits = Vec::<u8>::new();
            // Block 1: BFINAL=0, BTYPE=10 (dynamic)
            push_lsb(&mut bits, 0, 1);
            push_lsb(&mut bits, 2, 2);
            // HLIT = 257 (0), HDIST = 1 (0), HCLEN = 19 (15)
            push_lsb(&mut bits, 0, 5);
            push_lsb(&mut bits, 0, 5);
            push_lsb(&mut bits, 15, 4);

            // Code-length alphabet (19 entries in CL_ORDER):
            // Assign 2-bit codes to symbols 0, 1, 2, and 18 (4 symbols of len 2 => complete tree):
            //   sym 0  -> code 00
            //   sym 1  -> code 01 (reversed LSB-first: 10)
            //   sym 2  -> code 10 (reversed LSB-first: 01)
            //   sym 18 -> code 11
            for &sym in &CL_ORDER {
                let len = match sym {
                    0 | 1 | 2 | 18 => 2u32,
                    _ => 0u32,
                };
                push_lsb(&mut bits, len, 3);
            }

            // Encode 256 zeroes via two symbol-18 repeats (128 + 128 = 256; extra = 128 - 11 = 117):
            for _ in 0..2 {
                push_lsb(&mut bits, 0b11, 2); // sym 18
                push_lsb(&mut bits, 117, 7); // 117 + 11 = 128 zeroes
            }
            // Encode symbol 256 (EOB) with length `eob_len` (0, 1, or 2):
            let eob_code_lsb = match eob_len {
                0 => 0b00,
                1 => 0b10, // canonical 01 reversed
                2 => 0b01, // canonical 10 reversed
                _ => unreachable!(),
            };
            push_lsb(&mut bits, eob_code_lsb, 2);
            // Encode 1 distance code length = 0 (sym 0 -> 00):
            push_lsb(&mut bits, 0b00, 2);

            // Emit the single EOB symbol (canonical code 0 of length 1):
            push_lsb(&mut bits, 0, 1);

            // Block 2: BFINAL=1, BTYPE=00 (stored) carrying `payload`:
            push_lsb(&mut bits, 1, 1);
            push_lsb(&mut bits, 0, 2);
            while !bits.len().is_multiple_of(8) {
                bits.push(0);
            }

            let mut out = vec![0x43, 0x4B]; // "CK"
            for chunk in bits.chunks(8) {
                let mut byte = 0u8;
                for (i, &b) in chunk.iter().enumerate() {
                    byte |= b << i;
                }
                out.push(byte);
            }
            let len = payload.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(payload);
            out
        }

        let payload = b"AFTER_SINGLE_EOB";
        let valid_comp = build_dynamic_single_eob_mszip(1, payload);
        let folder = TestFolderSpec {
            type_compress: COMPTYPE_MSZIP,
            cfdata_blocks: vec![(valid_comp, payload.len() as u16, None)],
        };
        let cab = build_cab(
            0,
            0,
            &[],
            0,
            0,
            None,
            None,
            &[folder],
            &[(
                0,
                TestFileSpec {
                    name: b"single_eob.txt",
                    data: payload,
                    attr: 0,
                    dos_date: 0x5821,
                    dos_time: 0,
                },
                None,
            )],
        );
        let mut reader = open_cab_reader(&cab);
        let entry = next_entry(&mut reader).unwrap();
        assert_eq!(entry.pathname(), Some("single_eob.txt"));
        assert_eq!(read_all_entry_data(&mut reader), payload);

        // Single-symbol litlen tree with code length 2 (> 1) must still be rejected as incomplete.
        let mut dec = MszipDecoder::new();
        let mut out = Vec::new();
        let bad_len2 = build_dynamic_single_eob_mszip(2, payload);
        let err2 = dec
            .decompress_block(&bad_len2, payload.len(), &mut out)
            .unwrap_err();
        assert!(
            err2.message().contains("Incomplete Deflate Huffman table"),
            "unexpected error: {}",
            err2.message()
        );

        // Missing EOB symbol (code_lengths[256] == 0) must still be rejected.
        let bad_no_eob = build_dynamic_single_eob_mszip(0, payload);
        let err0 = dec
            .decompress_block(&bad_no_eob, payload.len(), &mut out)
            .unwrap_err();
        assert!(
            err0.message().contains("missing end-of-block symbol"),
            "unexpected error: {}",
            err0.message()
        );
    }
}
