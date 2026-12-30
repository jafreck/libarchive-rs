//! Streaming LHA/LZH (`.lzh`, `.lha`) read-only archive format reader.
//!
//! Mirrors `libarchive/archive_read_support_format_lha.c` in 100% safe Rust
//! (`#![forbid(unsafe_code)]`), extended with full pure-Rust decompression for
//! all LHA/LArc methods:
//! - Format bidding (`-lh0-`..`-lh7-`, `-lhd-`, `-lzs-`, `-lz4-`, `-lz5-`,
//!   plus PE `MZ` self-extracting archive scanning)
//! - Header levels 0, 1, 2, and 3 (`hd0`/`hd1`/`hd2`/`hd3`) with header
//!   checksum and CRC-16 verification
//! - Full extended header support (`0x00` CRC, `0x01`/`0x44` filename/UTF-16LE,
//!   `0x02`/`0x45` directory/UTF-16LE, `0x40` DOS attr, `0x41` Windows NTFS
//!   timestamps, `0x42` 64-bit file sizes, `0x46` codepage, `0x50`..`0x54`
//!   UNIX mode/uid/gid/gname/uname/mtime, `0x7f` OS/2 attrs, `0xff` new attrs)
//! - `hdrcharset` option, UNIX symlink `path|target` parsing, level-0 DOS
//!   backslash normalization, and streaming data CRC-16/ARC verification
//! - Pure-Rust O(1)-memory streaming decompressors:
//!   - `-lh0-`, `-lz4-` (store), `-lhd-` (directory)
//!   - `-lh4-`, `-lh5-`, `-lh6-`, `-lh7-` (static-block LZHUFF, 4/8/32/64 KiB)
//!   - `-lh1-` (4 KiB dynamic Huffman LZHUFF with fixed offset coding)
//!   - `-lh2-` (8 KiB dual dynamic Huffman LZHUFF with growing offset tree)
//!   - `-lh3-` (8 KiB block static Huffman LZHUFF with custom/fixed offset tree)
//!   - `-lzs-` (2 KiB bit-level LArc LZSS)
//!   - `-lz5-` (4 KiB byte-grouped LArc LZSS with LArc preset dictionary)

use std::borrow::Cow;

use libarchive_core::codes::FormatCode;
use libarchive_core::endian::{le16dec, le32dec, le64dec};
use libarchive_core::error::{
    ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT, ARCHIVE_ERRNO_MISC,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::{mbs_nbytes, ArchiveMString, StringConv};
use libarchive_core::time::{dos_to_unix, ntfs_to_unix};
use libarchive_engine::{ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory, ReadStream};
use libarchive_entry::{ArchiveEntry, AE_IFDIR, AE_IFLNK, AE_IFMT, AE_IFREG};

// ---------------------------------------------------------------------------
// LHA header constants
// ---------------------------------------------------------------------------

const H_METHOD_OFFSET: usize = 2; // Compress type "-lh?-"
const H_LEVEL_OFFSET: usize = 20; // Header level (0..=3)
const H_SIZE: usize = 22; // Minimum header size

const SFX_MAX_READAHEAD: usize = 512 * 1024;
const MAX_H3_HEADER_SIZE: usize = 65_536;
const MAX_EXTENDED_HEADERS: usize = 4_096;
const STREAM_OUT_CHUNK: usize = 64 * 1024;

// Header 0 offsets
const H0_HEADER_SIZE_OFFSET: usize = 0;
const H0_HEADER_SUM_OFFSET: usize = 1;
const H0_COMP_SIZE_OFFSET: usize = 7;
const H0_ORIG_SIZE_OFFSET: usize = 11;
const H0_DOS_TIME_OFFSET: usize = 15;
const H0_NAME_LEN_OFFSET: usize = 21;
const H0_FILE_NAME_OFFSET: usize = 22;
const H0_FIXED_SIZE: usize = 24;

// Header 1 offsets
const H1_HEADER_SIZE_OFFSET: usize = 0;
const H1_HEADER_SUM_OFFSET: usize = 1;
const H1_COMP_SIZE_OFFSET: usize = 7;
const H1_ORIG_SIZE_OFFSET: usize = 11;
const H1_DOS_TIME_OFFSET: usize = 15;
const H1_NAME_LEN_OFFSET: usize = 21;
const H1_FILE_NAME_OFFSET: usize = 22;
const H1_FIXED_SIZE: usize = 27;

// Header 2 offsets
const H2_HEADER_SIZE_OFFSET: usize = 0;
const H2_COMP_SIZE_OFFSET: usize = 7;
const H2_ORIG_SIZE_OFFSET: usize = 11;
const H2_TIME_OFFSET: usize = 15;
const H2_CRC_OFFSET: usize = 21;
const H2_FIXED_SIZE: usize = 24;

// Header 3 offsets
const H3_FIELD_LEN_OFFSET: usize = 0;
const H3_COMP_SIZE_OFFSET: usize = 7;
const H3_ORIG_SIZE_OFFSET: usize = 11;
const H3_TIME_OFFSET: usize = 15;
const H3_CRC_OFFSET: usize = 21;
const H3_HEADER_SIZE_OFFSET: usize = 24;
const H3_FIXED_SIZE: usize = 28;

// Extended header types
const EXT_HEADER_CRC: u8 = 0x00;
const EXT_FILENAME: u8 = 0x01;
const EXT_DIRECTORY: u8 = 0x02;
const EXT_DOS_ATTR: u8 = 0x40;
const EXT_TIMESTAMP: u8 = 0x41;
const EXT_FILESIZE: u8 = 0x42;
const EXT_TIMEZONE: u8 = 0x43;
const EXT_UTF16_FILENAME: u8 = 0x44;
const EXT_UTF16_DIRECTORY: u8 = 0x45;
const EXT_CODEPAGE: u8 = 0x46;
const EXT_UNIX_MODE: u8 = 0x50;
const EXT_UNIX_GID_UID: u8 = 0x51;
const EXT_UNIX_GNAME: u8 = 0x52;
const EXT_UNIX_UNAME: u8 = 0x53;
const EXT_UNIX_MTIME: u8 = 0x54;
const EXT_OS2_NEW_ATTR: u8 = 0x7f;
const EXT_NEW_ATTR: u8 = 0xff;

// Metadata presence flags
const BIRTHTIME_IS_SET: u32 = 1;
const ATIME_IS_SET: u32 = 2;
const UNIX_MODE_IS_SET: u32 = 4;
const CRC_IS_SET: u32 = 8;

// LZHUFF static-block constants
const MAXMATCH: usize = 256;
const MINMATCH: usize = 3;
const LT_BITLEN_SIZE: usize = 256 + MAXMATCH - MINMATCH + 1; // 510
const PT_BITLEN_SIZE: usize = 3 + 16; // 19
const HTBL_BITS: usize = 10;

// ---------------------------------------------------------------------------
// CRC-16/ARC (poly 0xA001, init 0, no final XOR) and header checksum
// ---------------------------------------------------------------------------

const CRC16_TBL: [[u16; 256]; 2] = {
    let mut t0 = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u16;
        let mut b = 0;
        while b < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
            b += 1;
        }
        t0[i] = crc;
        i += 1;
    }
    let mut t1 = [0u16; 256];
    let mut j = 0usize;
    while j < 256 {
        let v = t0[j];
        t1[j] = (v >> 8) ^ t0[(v & 0xFF) as usize];
        j += 1;
    }
    [t0, t1]
};

/// Compute CRC-16/ARC incrementally matching `lha_crc16` in libarchive.
#[inline]
pub(crate) fn lha_crc16(mut crc: u16, data: &[u8]) -> u16 {
    let (chunks, rem) = data.as_chunks::<2>();
    for chunk in chunks {
        crc ^= u16::from_le_bytes(*chunk);
        crc = CRC16_TBL[1][(crc & 0xFF) as usize] ^ CRC16_TBL[0][(crc >> 8) as usize];
    }
    for &b in rem {
        crc = (crc >> 8) ^ CRC16_TBL[0][((crc ^ u16::from(b)) & 0xFF) as usize];
    }
    crc
}

#[inline]
fn lha_calcsum(mut sum: u8, data: &[u8]) -> u8 {
    for &b in data {
        sum = sum.wrapping_add(b);
    }
    sum
}

#[inline]
fn truncated_error() -> ArchiveError {
    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Truncated LHa header")
}

#[inline]
fn invalid_header_error() -> ArchiveError {
    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid LHa header")
}

#[inline]
fn invalid_ext_header_error() -> ArchiveError {
    ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, "Invalid extended LHa header")
}

#[inline]
fn bad_lzh_data_error() -> ArchiveError {
    ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Bad lzh data")
}

// ---------------------------------------------------------------------------
// Header format validation & SFX scanning
// ---------------------------------------------------------------------------

/// Validate whether `h` (at least `H_SIZE` bytes) starts with an LHA/LArc
/// header signature. Returns `0` on match, or the number of bytes to skip
/// ahead when scanning SFX payloads.
fn lha_check_header_format(h: &[u8]) -> usize {
    if h.len() < H_SIZE {
        return 4;
    }
    match h[H_METHOD_OFFSET + 3] {
        b'0'..=b'7' | b'd' | b's' => {
            if h[0] == 0 {
                return 4;
            }
            if h[H_METHOD_OFFSET] != b'-'
                || h[H_METHOD_OFFSET + 1] != b'l'
                || h[H_METHOD_OFFSET + 4] != b'-'
            {
                return 4;
            }
            if h[H_METHOD_OFFSET + 2] == b'h' {
                if h[H_METHOD_OFFSET + 3] == b's' {
                    return 4;
                }
                if h[H_LEVEL_OFFSET] <= 3 {
                    return 0;
                }
            }
            if h[H_METHOD_OFFSET + 2] == b'z' {
                if h[H_LEVEL_OFFSET] != 0 {
                    return 4;
                }
                if matches!(h[H_METHOD_OFFSET + 3], b's' | b'4' | b'5') {
                    return 0;
                }
            }
            4
        }
        b'h' | b'z' => 1,
        b'l' => 2,
        b'-' => 3,
        _ => 4,
    }
}

fn lha_skip_sfx(ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
    let mut window = 4096usize;
    loop {
        let buf = ctx.peek(window)?;
        if buf.len() < H_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Couldn't find out LHa header",
            ));
        }
        let avail = buf.len();
        let mut pos = 0usize;
        while pos + H_SIZE <= avail {
            let next = lha_check_header_format(&buf[pos..]);
            if next == 0 {
                ctx.consume(pos as u64)?;
                return Ok(());
            }
            pos += next;
        }
        if avail < window {
            // Reached EOF without finding an LHA header.
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Couldn't find out LHa header",
            ));
        }
        // Keep trailing H_SIZE - 1 bytes so a header crossing chunk boundary is not missed.
        let safe_skip = pos.min(avail - (H_SIZE - 1)).max(1);
        ctx.consume(safe_skip as u64)?;
        if window < 4096 {
            window = 4096;
        }
    }
}

fn convert_bytes_to_chars(bytes: &[u8], sconv: Option<&StringConv>) -> ArchiveResult<Vec<char>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut mstr = ArchiveMString::new();
    let ok = mstr.copy_mbs_len_l(bytes, sconv)?;
    if !ok {
        let name = sconv.map_or("current locale", StringConv::charset_name);
        return Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_FILE_FORMAT,
            format!("Pathname cannot be converted from {name} to Unicode"),
        ));
    }
    match mstr.get_wcs() {
        Ok(Some(chars)) => Ok(chars.to_vec()),
        Ok(None) => Ok(Vec::new()),
        Err(_) => {
            let name = sconv.map_or("current locale", StringConv::charset_name);
            Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Pathname cannot be converted from {name} to Unicode"),
            ))
        }
    }
}

/// Split UNIX LHa symlink syntax `pathname|target` into `(pathname, target)`.
fn lha_parse_linkname(pathname: &mut Vec<char>) -> Option<Vec<char>> {
    let idx = pathname.iter().position(|&c| c == '|')?;
    let linkname = pathname[idx + 1..].to_vec();
    pathname.truncate(idx);
    Some(linkname)
}

fn replace_dos_separators(chars: &mut [char]) {
    for c in chars.iter_mut() {
        if *c == '\\' {
            *c = '/';
        }
    }
}

// ---------------------------------------------------------------------------
// Public LHA ReadFormat & Factory
// ---------------------------------------------------------------------------

/// Streaming LHA/LZH read-only archive format handler.
pub struct LhaReadFormat {
    entry_offset: i64,
    entry_bytes_remaining: i64,
    entry_crc_calculated: u16,

    header_size: usize,
    level: u8,
    method: [u8; 3],
    compsize: i64,
    origsize: i64,
    setflag: u32,
    birthtime: i64,
    birthtime_nsec: u32,
    mtime: i64,
    mtime_nsec: u32,
    atime: i64,
    atime_nsec: u32,
    mode: u32,
    uid: i64,
    gid: i64,
    uname: Vec<u8>,
    gname: Vec<u8>,
    header_crc: u16,
    crc: u16,

    opt_sconv: Option<StringConv>,
    sconv_dir: Option<StringConv>,
    sconv_fname: Option<StringConv>,

    dirname: Vec<u8>,
    filename: Vec<u8>,
    dos_attr: u8,

    found_first_header: bool,
    directory: bool,
    decompress_init: bool,
    end_of_entry: bool,
    end_of_entry_cleanup: bool,
    entry_is_compressed: bool,

    decoder: Option<LhaDecoder>,
}

impl Default for LhaReadFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl LhaReadFormat {
    /// Create a fresh LHA/LZH format reader instance.
    pub fn new() -> Self {
        Self {
            entry_offset: 0,
            entry_bytes_remaining: 0,
            entry_crc_calculated: 0,
            header_size: 0,
            level: 0,
            method: [0; 3],
            compsize: 0,
            origsize: 0,
            setflag: 0,
            birthtime: 0,
            birthtime_nsec: 0,
            mtime: 0,
            mtime_nsec: 0,
            atime: 0,
            atime_nsec: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            uname: Vec::new(),
            gname: Vec::new(),
            header_crc: 0,
            crc: 0,
            opt_sconv: None,
            sconv_dir: None,
            sconv_fname: None,
            dirname: Vec::new(),
            filename: Vec::new(),
            dos_attr: 0,
            found_first_header: false,
            directory: false,
            decompress_init: false,
            end_of_entry: false,
            end_of_entry_cleanup: false,
            entry_is_compressed: false,
            decoder: None,
        }
    }

    fn read_file_header_0(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let p = ctx.peek(H0_FIXED_SIZE)?;
        if p.len() < H0_FIXED_SIZE {
            return Err(truncated_error());
        }
        self.header_size = usize::from(p[H0_HEADER_SIZE_OFFSET]) + 2;
        let headersum = p[H0_HEADER_SUM_OFFSET];
        self.compsize = i64::from(
            le32dec(&p[H0_COMP_SIZE_OFFSET..H0_COMP_SIZE_OFFSET + 4])
                .ok_or_else(invalid_header_error)?,
        );
        self.origsize = i64::from(
            le32dec(&p[H0_ORIG_SIZE_OFFSET..H0_ORIG_SIZE_OFFSET + 4])
                .ok_or_else(invalid_header_error)?,
        );
        let dos_time = le32dec(&p[H0_DOS_TIME_OFFSET..H0_DOS_TIME_OFFSET + 4])
            .ok_or_else(invalid_header_error)?;
        self.mtime = dos_to_unix(dos_time);
        let namelen = usize::from(p[H0_NAME_LEN_OFFSET]);
        let extdsize: isize =
            (self.header_size as isize) - (H0_FIXED_SIZE as isize) - (namelen as isize);
        if (namelen > 221 || extdsize < 0) && extdsize != -2 {
            return Err(invalid_header_error());
        }

        let p = ctx.peek(self.header_size)?;
        if p.len() < self.header_size {
            return Err(truncated_error());
        }
        let name_slice = &p[H0_FILE_NAME_OFFSET..H0_FILE_NAME_OFFSET + namelen];
        let nlen = mbs_nbytes(name_slice);
        self.filename.clear();
        self.filename.extend_from_slice(&name_slice[..nlen]);

        if extdsize >= 0 {
            let crc_off = H0_FILE_NAME_OFFSET + namelen;
            self.crc = le16dec(&p[crc_off..crc_off + 2]).ok_or_else(invalid_header_error)?;
            self.setflag |= CRC_IS_SET;
        }
        let sum_calculated = lha_calcsum(0, &p[2..self.header_size]);

        if extdsize > 0 {
            let ext_off = H0_FILE_NAME_OFFSET + namelen + 2;
            let ext = &p[ext_off..self.header_size];
            if ext.len() == 12 && ext[0] == b'U' {
                self.mtime = i64::from(le32dec(&ext[2..6]).ok_or_else(invalid_header_error)?);
                self.mode = u32::from(le16dec(&ext[6..8]).ok_or_else(invalid_header_error)?);
                self.uid = i64::from(le16dec(&ext[8..10]).ok_or_else(invalid_header_error)?);
                self.gid = i64::from(le16dec(&ext[10..12]).ok_or_else(invalid_header_error)?);
                self.setflag |= UNIX_MODE_IS_SET;
            }
        }

        ctx.consume(self.header_size as u64)?;

        if sum_calculated != headersum {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "LHa header sum error",
            ));
        }
        Ok(ArchiveStatus::Ok)
    }

    fn read_file_header_1(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let p = ctx.peek(H1_FIXED_SIZE)?;
        if p.len() < H1_FIXED_SIZE {
            return Err(truncated_error());
        }
        self.header_size = usize::from(p[H1_HEADER_SIZE_OFFSET]) + 2;
        let headersum = p[H1_HEADER_SUM_OFFSET];
        self.compsize = i64::from(
            le32dec(&p[H1_COMP_SIZE_OFFSET..H1_COMP_SIZE_OFFSET + 4])
                .ok_or_else(invalid_header_error)?,
        );
        self.origsize = i64::from(
            le32dec(&p[H1_ORIG_SIZE_OFFSET..H1_ORIG_SIZE_OFFSET + 4])
                .ok_or_else(invalid_header_error)?,
        );
        let dos_time = le32dec(&p[H1_DOS_TIME_OFFSET..H1_DOS_TIME_OFFSET + 4])
            .ok_or_else(invalid_header_error)?;
        self.mtime = dos_to_unix(dos_time);
        let namelen = usize::from(p[H1_NAME_LEN_OFFSET]);
        let padding: isize =
            (self.header_size as isize) - (H1_FIXED_SIZE as isize) - (namelen as isize);
        if namelen > 230 || padding < 0 {
            return Err(invalid_header_error());
        }

        let p = ctx.peek(self.header_size)?;
        if p.len() < self.header_size {
            return Err(truncated_error());
        }
        let name_slice = &p[H1_FILE_NAME_OFFSET..H1_FILE_NAME_OFFSET + namelen];
        if name_slice.contains(&0xFF) {
            return Err(invalid_header_error());
        }
        let nlen = mbs_nbytes(name_slice);
        self.filename.clear();
        self.filename.extend_from_slice(&name_slice[..nlen]);

        let crc_off = H1_FILE_NAME_OFFSET + namelen;
        self.crc = le16dec(&p[crc_off..crc_off + 2]).ok_or_else(invalid_header_error)?;
        self.setflag |= CRC_IS_SET;

        let sum_calculated = lha_calcsum(0, &p[2..self.header_size]);
        // Leave the 2-byte `next header size` field unconsumed for extended header reader.
        ctx.consume((self.header_size - 2) as u64)?;

        let limit = (self.compsize as u64)
            .checked_add(2)
            .ok_or_else(invalid_header_error)?;
        let (ext_status, extdsize) = self.read_file_extended_header(ctx, None, 2, limit)?;

        let ext_payload = i64::try_from(extdsize)
            .ok()
            .and_then(|v| v.checked_sub(2))
            .ok_or_else(invalid_header_error)?;
        self.compsize = self
            .compsize
            .checked_sub(ext_payload)
            .ok_or_else(invalid_header_error)?;
        if self.compsize < 0 {
            return Err(invalid_header_error());
        }

        if sum_calculated != headersum {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "LHa header sum error",
            ));
        }
        Ok(ext_status)
    }

    fn read_file_header_2(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let p = ctx.peek(H2_FIXED_SIZE)?;
        if p.len() < H2_FIXED_SIZE {
            return Err(truncated_error());
        }
        self.header_size = usize::from(
            le16dec(&p[H2_HEADER_SIZE_OFFSET..H2_HEADER_SIZE_OFFSET + 2])
                .ok_or_else(invalid_header_error)?,
        );
        self.compsize = i64::from(
            le32dec(&p[H2_COMP_SIZE_OFFSET..H2_COMP_SIZE_OFFSET + 4])
                .ok_or_else(invalid_header_error)?,
        );
        self.origsize = i64::from(
            le32dec(&p[H2_ORIG_SIZE_OFFSET..H2_ORIG_SIZE_OFFSET + 4])
                .ok_or_else(invalid_header_error)?,
        );
        self.mtime = i64::from(
            le32dec(&p[H2_TIME_OFFSET..H2_TIME_OFFSET + 4]).ok_or_else(invalid_header_error)?,
        );
        self.crc =
            le16dec(&p[H2_CRC_OFFSET..H2_CRC_OFFSET + 2]).ok_or_else(invalid_header_error)?;
        self.setflag |= CRC_IS_SET;

        if self.header_size < H2_FIXED_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid LHa header size",
            ));
        }

        let mut header_crc = lha_crc16(0, &p[..H2_FIXED_SIZE]);
        ctx.consume(H2_FIXED_SIZE as u64)?;

        let (ext_status, extdsize) = self.read_file_extended_header(
            ctx,
            Some(&mut header_crc),
            2,
            (self.header_size - H2_FIXED_SIZE) as u64,
        )?;

        let padding = self
            .header_size
            .saturating_sub(H2_FIXED_SIZE.saturating_add(extdsize));
        if padding > 0 {
            let p = ctx.peek(padding)?;
            if p.len() < padding {
                return Err(truncated_error());
            }
            header_crc = lha_crc16(header_crc, &p[..padding]);
            ctx.consume(padding as u64)?;
        }

        if header_crc != self.header_crc {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "LHa header CRC error",
            ));
        }
        Ok(ext_status)
    }

    fn read_file_header_3(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let p = ctx.peek(H3_FIXED_SIZE)?;
        if p.len() < H3_FIXED_SIZE {
            return Err(truncated_error());
        }
        if le16dec(&p[H3_FIELD_LEN_OFFSET..H3_FIELD_LEN_OFFSET + 2]) != Some(4) {
            return Err(invalid_header_error());
        }
        let header_size_u32 = le32dec(&p[H3_HEADER_SIZE_OFFSET..H3_HEADER_SIZE_OFFSET + 4])
            .ok_or_else(invalid_header_error)?;
        self.header_size = usize::try_from(header_size_u32).map_err(|_| invalid_header_error())?;
        self.compsize = i64::from(
            le32dec(&p[H3_COMP_SIZE_OFFSET..H3_COMP_SIZE_OFFSET + 4])
                .ok_or_else(invalid_header_error)?,
        );
        self.origsize = i64::from(
            le32dec(&p[H3_ORIG_SIZE_OFFSET..H3_ORIG_SIZE_OFFSET + 4])
                .ok_or_else(invalid_header_error)?,
        );
        self.mtime = i64::from(
            le32dec(&p[H3_TIME_OFFSET..H3_TIME_OFFSET + 4]).ok_or_else(invalid_header_error)?,
        );
        self.crc =
            le16dec(&p[H3_CRC_OFFSET..H3_CRC_OFFSET + 2]).ok_or_else(invalid_header_error)?;
        self.setflag |= CRC_IS_SET;

        if self.header_size < H3_FIXED_SIZE + 4 {
            return Err(invalid_header_error());
        }
        if self.header_size > MAX_H3_HEADER_SIZE {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "LHa header size too large",
            ));
        }

        let mut header_crc = lha_crc16(0, &p[..H3_FIXED_SIZE]);
        ctx.consume(H3_FIXED_SIZE as u64)?;

        let (ext_status, _extdsize) = self.read_file_extended_header(
            ctx,
            Some(&mut header_crc),
            4,
            (self.header_size - H3_FIXED_SIZE) as u64,
        )?;

        if header_crc != self.header_crc {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "LHa header CRC error",
            ));
        }
        Ok(ext_status)
    }

    fn read_file_extended_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        mut crc: Option<&mut u16>,
        sizefield_length: usize,
        limitsize: u64,
    ) -> ArchiveResult<(ArchiveStatus, usize)> {
        let mut total_size: usize = sizefield_length;
        let mut header_count = 0usize;

        loop {
            header_count += 1;
            if header_count > MAX_EXTENDED_HEADERS {
                return Err(invalid_ext_header_error());
            }

            let h = ctx.peek(sizefield_length)?;
            if h.len() < sizefield_length {
                return Err(truncated_error());
            }
            let extdsize: usize = if sizefield_length == 2 {
                usize::from(le16dec(&h[..2]).ok_or_else(invalid_ext_header_error)?)
            } else {
                let v = le32dec(&h[..4]).ok_or_else(invalid_ext_header_error)?;
                usize::try_from(v).map_err(|_| invalid_ext_header_error())?
            };

            if extdsize == 0 {
                if let Some(crc_val) = crc.as_deref_mut() {
                    *crc_val = lha_crc16(*crc_val, &h[..sizefield_length]);
                }
                ctx.consume(sizefield_length as u64)?;
                return Ok((ArchiveStatus::Ok, total_size));
            }

            let next_total = (total_size as u64)
                .checked_add(extdsize as u64)
                .ok_or_else(invalid_ext_header_error)?;
            if next_total > limitsize || extdsize <= sizefield_length {
                return Err(invalid_ext_header_error());
            }

            let h = ctx.peek(extdsize)?;
            if h.len() < extdsize {
                return Err(truncated_error());
            }
            total_size = total_size
                .checked_add(extdsize)
                .ok_or_else(invalid_ext_header_error)?;

            let extdtype = h[sizefield_length];
            let data = &h[sizefield_length + 1..extdsize];
            let datasize = data.len();

            if let Some(crc_val) = crc.as_deref_mut() {
                if extdtype != EXT_HEADER_CRC {
                    *crc_val = lha_crc16(*crc_val, &h[..extdsize]);
                }
            }

            match extdtype {
                EXT_HEADER_CRC => {
                    if datasize >= 2 {
                        self.header_crc =
                            le16dec(&data[..2]).ok_or_else(invalid_ext_header_error)?;
                        if let Some(crc_val) = crc.as_deref_mut() {
                            const ZEROS: [u8; 2] = [0, 0];
                            *crc_val = lha_crc16(*crc_val, &h[..extdsize - datasize]);
                            *crc_val = lha_crc16(*crc_val, &ZEROS);
                            *crc_val = lha_crc16(*crc_val, &data[2..]);
                        }
                    }
                }
                EXT_FILENAME => {
                    if datasize == 0 {
                        self.filename.clear();
                    } else {
                        if data[0] == 0 {
                            return Err(invalid_ext_header_error());
                        }
                        let nlen = mbs_nbytes(data);
                        self.filename.clear();
                        self.filename.extend_from_slice(&data[..nlen]);
                    }
                }
                EXT_UTF16_FILENAME => {
                    if datasize == 0 {
                        self.filename.clear();
                    } else {
                        if (datasize & 1) != 0 || (data[0] == 0 && data[1] == 0) {
                            return Err(invalid_ext_header_error());
                        }
                        self.filename.clear();
                        self.filename.extend_from_slice(data);
                        let sc = StringConv::from_charset("UTF-16LE", true)
                            .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;
                        self.sconv_fname = Some(sc);
                    }
                }
                EXT_DIRECTORY => {
                    if datasize == 0 || data[0] == 0 {
                        return Err(invalid_ext_header_error());
                    }
                    let nlen = mbs_nbytes(data);
                    if nlen == 0 {
                        return Err(invalid_ext_header_error());
                    }
                    self.dirname.clear();
                    self.dirname.extend_from_slice(&data[..nlen]);
                    for b in &mut self.dirname {
                        if *b == 0xFF {
                            *b = b'/';
                        }
                    }
                    if self.dirname.last() != Some(&b'/') {
                        return Err(invalid_ext_header_error());
                    }
                }
                EXT_UTF16_DIRECTORY => {
                    if datasize == 0 || (datasize & 1) != 0 || (data[0] == 0 && data[1] == 0) {
                        return Err(invalid_ext_header_error());
                    }
                    self.dirname.clear();
                    self.dirname.extend_from_slice(data);
                    let sc = StringConv::from_charset("UTF-16LE", true)
                        .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;
                    self.sconv_dir = Some(sc);

                    // Convert UTF-16LE directory delimiter 0xFFFF -> '/' (0x002F LE).
                    let pairs = self.dirname.len() / 2;
                    for i in 0..pairs {
                        if self.dirname[i * 2] == 0xFF && self.dirname[i * 2 + 1] == 0xFF {
                            self.dirname[i * 2] = b'/';
                            self.dirname[i * 2 + 1] = 0x00;
                        }
                    }
                    let last = (pairs - 1) * 2;
                    if self.dirname[last] != b'/' || self.dirname[last + 1] != 0x00 {
                        return Err(invalid_ext_header_error());
                    }
                }
                EXT_DOS_ATTR => {
                    if datasize == 2 {
                        self.dos_attr = (le16dec(data).unwrap_or(0) & 0xFF) as u8;
                    }
                }
                EXT_TIMESTAMP => {
                    if datasize == 24 {
                        let (bs, bns) = ntfs_to_unix(
                            le64dec(&data[0..8]).ok_or_else(invalid_ext_header_error)?,
                        );
                        let (ms, mns) = ntfs_to_unix(
                            le64dec(&data[8..16]).ok_or_else(invalid_ext_header_error)?,
                        );
                        let (as_, ans) = ntfs_to_unix(
                            le64dec(&data[16..24]).ok_or_else(invalid_ext_header_error)?,
                        );
                        self.birthtime = bs;
                        self.birthtime_nsec = bns;
                        self.mtime = ms;
                        self.mtime_nsec = mns;
                        self.atime = as_;
                        self.atime_nsec = ans;
                        self.setflag |= BIRTHTIME_IS_SET | ATIME_IS_SET;
                    }
                }
                EXT_FILESIZE => {
                    if datasize == 16 {
                        let cs = le64dec(&data[0..8]).ok_or_else(invalid_ext_header_error)?;
                        let os = le64dec(&data[8..16]).ok_or_else(invalid_ext_header_error)?;
                        if cs > i64::MAX as u64 || os > i64::MAX as u64 {
                            return Err(invalid_ext_header_error());
                        }
                        self.compsize = cs as i64;
                        self.origsize = os as i64;
                    }
                }
                EXT_CODEPAGE => {
                    if datasize == 4 {
                        let cp = le32dec(data).ok_or_else(invalid_ext_header_error)?;
                        let charset: Cow<'static, str> = if cp == 65001 {
                            Cow::Borrowed("UTF-8")
                        } else {
                            Cow::Owned(format!("CP{}", cp as i32))
                        };
                        let sc_dir = StringConv::from_charset(&charset, true)
                            .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;
                        let sc_fname = StringConv::from_charset(&charset, true)
                            .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;
                        self.sconv_dir = Some(sc_dir);
                        self.sconv_fname = Some(sc_fname);
                    }
                }
                EXT_UNIX_MODE => {
                    if datasize == 2 {
                        self.mode = u32::from(le16dec(data).ok_or_else(invalid_ext_header_error)?);
                        self.setflag |= UNIX_MODE_IS_SET;
                    }
                }
                EXT_UNIX_GID_UID => {
                    if datasize == 4 {
                        self.gid =
                            i64::from(le16dec(&data[0..2]).ok_or_else(invalid_ext_header_error)?);
                        self.uid =
                            i64::from(le16dec(&data[2..4]).ok_or_else(invalid_ext_header_error)?);
                    }
                }
                EXT_UNIX_GNAME => {
                    if datasize > 0 {
                        let nlen = mbs_nbytes(data);
                        self.gname.clear();
                        self.gname.extend_from_slice(&data[..nlen]);
                    }
                }
                EXT_UNIX_UNAME => {
                    if datasize > 0 {
                        let nlen = mbs_nbytes(data);
                        self.uname.clear();
                        self.uname.extend_from_slice(&data[..nlen]);
                    }
                }
                EXT_UNIX_MTIME => {
                    if datasize == 4 {
                        self.mtime = i64::from(le32dec(data).ok_or_else(invalid_ext_header_error)?);
                    }
                }
                EXT_OS2_NEW_ATTR => {
                    if datasize == 16 {
                        self.dos_attr = (le16dec(&data[0..2]).unwrap_or(0) & 0xFF) as u8;
                        self.mode =
                            u32::from(le16dec(&data[2..4]).ok_or_else(invalid_ext_header_error)?);
                        self.gid =
                            i64::from(le16dec(&data[4..6]).ok_or_else(invalid_ext_header_error)?);
                        self.uid =
                            i64::from(le16dec(&data[6..8]).ok_or_else(invalid_ext_header_error)?);
                        self.birthtime =
                            i64::from(le32dec(&data[8..12]).ok_or_else(invalid_ext_header_error)?);
                        self.atime =
                            i64::from(le32dec(&data[12..16]).ok_or_else(invalid_ext_header_error)?);
                        self.setflag |= UNIX_MODE_IS_SET | BIRTHTIME_IS_SET | ATIME_IS_SET;
                    }
                }
                EXT_NEW_ATTR => {
                    if datasize == 20 {
                        self.mode = le32dec(&data[0..4]).ok_or_else(invalid_ext_header_error)?;
                        self.gid =
                            i64::from(le32dec(&data[4..8]).ok_or_else(invalid_ext_header_error)?);
                        self.uid =
                            i64::from(le32dec(&data[8..12]).ok_or_else(invalid_ext_header_error)?);
                        self.birthtime =
                            i64::from(le32dec(&data[12..16]).ok_or_else(invalid_ext_header_error)?);
                        self.atime =
                            i64::from(le32dec(&data[16..20]).ok_or_else(invalid_ext_header_error)?);
                        self.setflag |= UNIX_MODE_IS_SET | BIRTHTIME_IS_SET | ATIME_IS_SET;
                    }
                }
                EXT_TIMEZONE => {}
                _ => {}
            }

            ctx.consume(extdsize as u64)?;
        }
    }

    fn finish_entry(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ReadDataStatus> {
        if self.entry_bytes_remaining > 0 {
            let rem = self.entry_bytes_remaining as u64;
            self.entry_bytes_remaining = 0;
            ctx.consume(rem)?;
        }
        if !self.end_of_entry_cleanup {
            self.end_of_entry_cleanup = true;
            if (self.setflag & CRC_IS_SET) != 0 && self.crc != self.entry_crc_calculated {
                return Err(ArchiveError::warn(ARCHIVE_ERRNO_MISC, "LHa data CRC error"));
            }
        }
        Ok(ReadDataStatus::Eof {
            offset: self.entry_offset,
        })
    }

    fn read_data_none(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.entry_bytes_remaining <= 0 {
            self.end_of_entry = true;
            return self.finish_entry(ctx);
        }
        let avail = ctx.peek(1)?;
        if avail.is_empty() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated LHa file data",
            ));
        }
        let max_take = usize::try_from(self.entry_bytes_remaining)
            .unwrap_or(STREAM_OUT_CHUNK)
            .min(STREAM_OUT_CHUNK);
        let take = avail.len().min(max_take);

        buf.clear();
        buf.extend_from_slice(&avail[..take]);
        ctx.consume(take as u64)?;

        self.entry_crc_calculated = lha_crc16(self.entry_crc_calculated, &buf[..take]);
        let offset = self.entry_offset;
        self.entry_offset = self.entry_offset.saturating_add(take as i64);
        self.entry_bytes_remaining -= take as i64;
        if self.entry_bytes_remaining == 0 {
            self.end_of_entry = true;
        }
        Ok(ReadDataStatus::Data { offset, len: take })
    }

    fn read_data_compressed(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        if !self.decompress_init {
            let origsize = u64::try_from(self.origsize).map_err(|_| bad_lzh_data_error())?;
            match LhaDecoder::new(&self.method, origsize) {
                Some(dec) => {
                    self.decoder = Some(dec);
                    self.decompress_init = true;
                }
                None => {
                    let msg = format!(
                        "Unsupported lzh compression method -{}{}{}-",
                        self.method[0] as char, self.method[1] as char, self.method[2] as char
                    );
                    self.read_data_skip(ctx)?;
                    return Err(ArchiveError::warn(ARCHIVE_ERRNO_FILE_FORMAT, msg));
                }
            }
        }

        let Some(dec) = self.decoder.as_mut() else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "LHA decoder not initialized",
            ));
        };

        buf.clear();
        match dec {
            LhaDecoder::LzhStatic(lzh) => {
                loop {
                    if self.entry_bytes_remaining <= 0 {
                        // Drive final flush with `last = true` and empty input.
                        let (consumed, eof) = lzh.decode(&[], true, buf)?;
                        debug_assert_eq!(consumed, 0);
                        if !buf.is_empty() {
                            if eof {
                                self.end_of_entry = true;
                            }
                            break;
                        }
                        if eof {
                            self.end_of_entry = true;
                            return self.finish_entry(ctx);
                        }
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Truncated LHa file body",
                        ));
                    }

                    let avail = ctx.peek(1)?;
                    if avail.is_empty() {
                        return Err(ArchiveError::fatal(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            "Truncated LHa file body",
                        ));
                    }
                    let take = avail
                        .len()
                        .min(usize::try_from(self.entry_bytes_remaining).unwrap_or(usize::MAX));
                    let is_last = (take as i64) == self.entry_bytes_remaining;
                    let (consumed, eof) = lzh.decode(&avail[..take], is_last, buf)?;
                    if consumed > 0 {
                        ctx.consume(consumed as u64)?;
                        self.entry_bytes_remaining -= consumed as i64;
                    }
                    if eof {
                        self.end_of_entry = true;
                    }
                    if !buf.is_empty() {
                        break;
                    }
                    if self.end_of_entry {
                        return self.finish_entry(ctx);
                    }
                    if consumed == 0 {
                        // Avoid infinite loop if decoder made no progress.
                        return Err(bad_lzh_data_error());
                    }
                }
            }
            _ => {
                let mut input = LhaInput {
                    ctx,
                    remaining: &mut self.entry_bytes_remaining,
                };
                let eof = match dec {
                    LhaDecoder::Lh1(d) => d.decode_chunk(&mut input, buf, STREAM_OUT_CHUNK)?,
                    LhaDecoder::Lh2(d) => d.decode_chunk(&mut input, buf, STREAM_OUT_CHUNK)?,
                    LhaDecoder::Lh3(d) => d.decode_chunk(&mut input, buf, STREAM_OUT_CHUNK)?,
                    LhaDecoder::Lzs(d) => d.decode_chunk(&mut input, buf, STREAM_OUT_CHUNK)?,
                    LhaDecoder::Lz5(d) => d.decode_chunk(&mut input, buf, STREAM_OUT_CHUNK)?,
                    LhaDecoder::LzhStatic(_) => unreachable!(),
                };
                if eof {
                    self.end_of_entry = true;
                }
                if buf.is_empty() && self.end_of_entry {
                    return self.finish_entry(ctx);
                }
            }
        }

        let len = buf.len();
        self.entry_crc_calculated = lha_crc16(self.entry_crc_calculated, &buf[..len]);
        let offset = self.entry_offset;
        self.entry_offset = self.entry_offset.saturating_add(len as i64);
        Ok(ReadDataStatus::Data { offset, len })
    }
}

impl ReadFormat for LhaReadFormat {
    fn name(&self) -> &str {
        "lha"
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, best_bid: i32) -> ArchiveResult<i32> {
        if best_bid > 30 {
            return Ok(-1);
        }

        let head = ctx.peek(H_SIZE)?;
        if head.len() < H_SIZE {
            return Ok(-1);
        }

        if lha_check_header_format(head) == 0 {
            return Ok(30);
        }

        if head[0] == b'M' && head[1] == b'Z' {
            let mut offset = 0usize;
            let mut window = 4096usize;
            while offset < SFX_MAX_READAHEAD {
                let req = (offset + window).min(SFX_MAX_READAHEAD);
                let buf = ctx.peek(req)?;
                let avail = buf.len().min(SFX_MAX_READAHEAD);
                if avail < offset + H_SIZE {
                    return Ok(0);
                }
                while offset + H_SIZE <= avail {
                    let next = lha_check_header_format(&buf[offset..]);
                    if next == 0 {
                        return Ok(30);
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
                        "lha: hdrcharset option needs a character-set name",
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
        ctx.set_format_code(FormatCode::LHA);
        if ctx.format_name().is_none() {
            ctx.set_format_name(Some(Cow::Borrowed("lha")));
        }

        self.decompress_init = false;
        self.end_of_entry = false;
        self.end_of_entry_cleanup = false;
        self.decoder = None;

        let head = ctx.peek(H_SIZE)?;
        if head.len() < H_SIZE {
            if head.is_empty() || head[0] == 0 {
                return Ok(ArchiveStatus::Eof);
            }
            return Err(truncated_error());
        }

        let is_sfx = !self.found_first_header && head[0] == b'M' && head[1] == b'Z';
        if is_sfx {
            lha_skip_sfx(ctx)?;
        }

        let head = ctx.peek(H_SIZE)?;
        if head.is_empty() {
            return Err(truncated_error());
        }
        if head[0] == 0 {
            return Ok(ArchiveStatus::Eof);
        }
        if head.len() < H_SIZE {
            return Err(truncated_error());
        }

        if lha_check_header_format(head) != 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Bad LHa file",
            ));
        }

        self.found_first_header = true;
        self.header_size = 0;
        self.level = head[H_LEVEL_OFFSET];
        self.method = [
            head[H_METHOD_OFFSET + 1],
            head[H_METHOD_OFFSET + 2],
            head[H_METHOD_OFFSET + 3],
        ];
        self.directory = &self.method == b"lhd";
        self.entry_is_compressed = !(&self.method == b"lh0" || &self.method == b"lz4");

        self.compsize = 0;
        self.origsize = 0;
        self.setflag = 0;
        self.birthtime = 0;
        self.birthtime_nsec = 0;
        self.mtime = 0;
        self.mtime_nsec = 0;
        self.atime = 0;
        self.atime_nsec = 0;
        self.mode = if self.directory { 0o777 } else { 0o666 };
        self.uid = 0;
        self.gid = 0;
        self.uname.clear();
        self.gname.clear();
        self.header_crc = 0;
        self.crc = 0;
        self.dirname.clear();
        self.filename.clear();
        self.dos_attr = 0;
        self.sconv_dir = self.opt_sconv.clone();
        self.sconv_fname = self.opt_sconv.clone();

        let status = match self.level {
            0 => self.read_file_header_0(ctx)?,
            1 => self.read_file_header_1(ctx)?,
            2 => self.read_file_header_2(ctx)?,
            3 => self.read_file_header_3(ctx)?,
            lvl => {
                return Err(ArchiveError::fatal(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Unsupported LHa header level {lvl}"),
                ));
            }
        };

        if !self.directory
            && self.filename.is_empty()
            && &self.method == b"lh0"
            && !self.dirname.is_empty()
        {
            self.directory = true;
        }
        if !self.directory && self.filename.is_empty() {
            return Err(truncated_error());
        }

        // Convert dirname and filename separately to Unicode, then join.
        let mut pathname = convert_bytes_to_chars(&self.dirname, self.sconv_dir.as_ref())?;
        let fname_chars = convert_bytes_to_chars(&self.filename, self.sconv_fname.as_ref())?;
        pathname.extend_from_slice(&fname_chars);

        let mut linkname: Vec<char> = Vec::new();
        if (self.mode & AE_IFMT) == AE_IFLNK {
            match lha_parse_linkname(&mut pathname) {
                Some(target) => linkname = target,
                None => {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Unknown symlink-name",
                    ));
                }
            }
        } else {
            self.mode = (self.mode & !AE_IFMT) | if self.directory { AE_IFDIR } else { AE_IFREG };
        }

        if (self.setflag & UNIX_MODE_IS_SET) == 0 && (self.dos_attr & 1) != 0 {
            self.mode &= !0o222;
        }

        if self.level == 0 {
            replace_dos_separators(&mut pathname);
            replace_dos_separators(&mut linkname);
        }

        let path_str: String = pathname.iter().collect();
        entry.set_pathname(&path_str);
        if !linkname.is_empty() {
            let link_str: String = linkname.iter().collect();
            entry.set_symlink(&link_str);
        } else {
            entry.unset_symlink();
        }

        entry.set_mode(self.mode);
        entry.set_uid(self.uid);
        entry.set_gid(self.gid);
        if !self.uname.is_empty() {
            entry.set_uname_bytes(&self.uname);
        }
        if !self.gname.is_empty() {
            entry.set_gname_bytes(&self.gname);
        }
        if (self.setflag & BIRTHTIME_IS_SET) != 0 {
            entry.set_birthtime(self.birthtime, i64::from(self.birthtime_nsec));
            entry.set_ctime(self.birthtime, i64::from(self.birthtime_nsec));
        } else {
            entry.unset_birthtime();
            entry.unset_ctime();
        }
        entry.set_mtime(self.mtime, i64::from(self.mtime_nsec));
        if (self.setflag & ATIME_IS_SET) != 0 {
            entry.set_atime(self.atime, i64::from(self.atime_nsec));
        } else {
            entry.unset_atime();
        }
        if self.directory || entry.symlink_is_set() {
            entry.unset_size();
        } else {
            entry.set_size(self.origsize);
        }

        self.entry_bytes_remaining = self.compsize;
        if self.entry_bytes_remaining < 0 {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Invalid LHa entry size",
            ));
        }
        self.entry_offset = 0;
        self.entry_crc_calculated = 0;

        if self.directory || self.compsize == 0 {
            self.end_of_entry = true;
        }

        let fmt_name = format!(
            "lha -{}{}{}-",
            self.method[0] as char, self.method[1] as char, self.method[2] as char
        );
        ctx.set_format(FormatCode::LHA, Cow::Owned(fmt_name));

        Ok(status)
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        if self.end_of_entry {
            buf.clear();
            return self.finish_entry(ctx);
        }
        if self.entry_is_compressed {
            self.read_data_compressed(ctx, buf)
        } else {
            self.read_data_none(ctx, buf)
        }
    }

    fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        if self.entry_bytes_remaining > 0 {
            let rem = self.entry_bytes_remaining as u64;
            self.entry_bytes_remaining = 0;
            ctx.consume(rem)?;
        }
        self.end_of_entry = true;
        self.end_of_entry_cleanup = true;
        self.decoder = None;
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.decoder = None;
        self.dirname.clear();
        self.filename.clear();
        self.uname.clear();
        self.gname.clear();
        Ok(())
    }
}

/// Stateless factory for [`LhaReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct LhaReadFormatFactory;

impl ReadFormatFactory for LhaReadFormatFactory {
    fn name(&self) -> &'static str {
        "lha"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::LHA
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(LhaReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<LhaReadFormat>(), "lha"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        if best_bid > 30 {
            return Ok(Some(-1));
        }
        let head = ctx.peek(H_SIZE)?;
        if head.len() < H_SIZE {
            return Ok(Some(-1));
        }
        if lha_check_header_format(head) == 0 {
            return Ok(Some(30));
        }
        if head[0] == b'M' && head[1] == b'Z' {
            return Ok(None);
        }
        Ok(Some(0))
    }
}

/// Construct a boxed [`ReadFormatFactory`] for LHA/LZH archives.
pub fn lha_read_factory() -> Box<dyn ReadFormatFactory> {
    Box::new(LhaReadFormatFactory)
}

// ===========================================================================
// Streaming input wrapper for legacy codecs (lh1/lh2/lh3/lzs/lz5)
// ===========================================================================

struct LhaInput<'a, 'b> {
    ctx: &'a mut ReadContext<'b>,
    remaining: &'a mut i64,
}

impl LhaInput<'_, '_> {
    #[inline]
    fn remaining(&self) -> i64 {
        *self.remaining
    }

    fn read_byte(&mut self) -> ArchiveResult<Option<u8>> {
        if *self.remaining <= 0 {
            return Ok(None);
        }
        let avail = self.ctx.peek(1)?;
        if avail.is_empty() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated LHa file body",
            ));
        }
        let b = avail[0];
        self.ctx.consume(1)?;
        *self.remaining -= 1;
        Ok(Some(b))
    }

    fn read_chunk(&mut self, dst: &mut [u8]) -> ArchiveResult<usize> {
        if *self.remaining <= 0 || dst.is_empty() {
            return Ok(0);
        }
        let avail = self.ctx.peek(1)?;
        if avail.is_empty() {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Truncated LHa file body",
            ));
        }
        let want = dst
            .len()
            .min(usize::try_from(*self.remaining).unwrap_or(usize::MAX));
        let take = avail.len().min(want);
        dst[..take].copy_from_slice(&avail[..take]);
        self.ctx.consume(take as u64)?;
        *self.remaining -= take as i64;
        Ok(take)
    }
}

/// MSB-first streaming bit reader backed by `LhaInput`.
struct StreamBitReader {
    buf: u64,
    avail: usize,
    eof: bool,
}

impl StreamBitReader {
    fn new() -> Self {
        Self {
            buf: 0,
            avail: 0,
            eof: false,
        }
    }

    fn fill(&mut self, input: &mut LhaInput<'_, '_>, min_bits: usize) -> ArchiveResult<()> {
        while self.avail < min_bits && !self.eof {
            let need_bytes = (64 - self.avail) / 8;
            if need_bytes == 0 {
                break;
            }
            let mut tmp = [0u8; 8];
            let n = input.read_chunk(&mut tmp[..need_bytes])?;
            if n == 0 {
                self.eof = true;
                break;
            }
            for &b in &tmp[..n] {
                self.buf = (self.buf << 8) | u64::from(b);
                self.avail += 8;
            }
        }
        Ok(())
    }

    fn read_bits(&mut self, input: &mut LhaInput<'_, '_>, n: usize) -> ArchiveResult<u16> {
        if n == 0 {
            return Ok(0);
        }
        debug_assert!(n <= 16);
        if self.avail < n {
            self.fill(input, n)?;
        }
        if self.avail < n {
            return Err(bad_lzh_data_error());
        }
        let val = ((self.buf >> (self.avail - n)) as u16) & CACHE_MASKS[n];
        self.avail -= n;
        Ok(val)
    }

    fn read_bit(&mut self, input: &mut LhaInput<'_, '_>) -> ArchiveResult<u16> {
        self.read_bits(input, 1)
    }

    /// Peek `n` bits (`<= 16`), right-padding with zeros if at end of stream.
    fn peek_bits_padded(&mut self, input: &mut LhaInput<'_, '_>, n: usize) -> ArchiveResult<u16> {
        if n == 0 {
            return Ok(0);
        }
        debug_assert!(n <= 16);
        if self.avail < n {
            self.fill(input, n)?;
        }
        if self.avail >= n {
            Ok(((self.buf >> (self.avail - n)) as u16) & CACHE_MASKS[n])
        } else if self.avail == 0 {
            Ok(0)
        } else {
            let shift = n - self.avail;
            Ok((self.buf.wrapping_shl(shift as u32) as u16) & CACHE_MASKS[n])
        }
    }

    fn consume(&mut self, n: usize) -> ArchiveResult<()> {
        if n > self.avail {
            return Err(bad_lzh_data_error());
        }
        self.avail -= n;
        Ok(())
    }
}

// ===========================================================================
// Unified LHA Decoder Dispatch
// ===========================================================================

enum LhaDecoder {
    LzhStatic(Box<LzhStaticDecoder>),
    Lh1(Box<Lh1Decoder>),
    Lh2(Box<Lh2Decoder>),
    Lh3(Box<Lh3Decoder>),
    Lzs(Box<LzsDecoder>),
    Lz5(Box<Lz5Decoder>),
}

impl LhaDecoder {
    fn new(method: &[u8; 3], origsize: u64) -> Option<Self> {
        match method {
            b"lh4" => Some(Self::LzhStatic(Box::new(LzhStaticDecoder::new(12, 14, 4)))),
            b"lh5" => Some(Self::LzhStatic(Box::new(LzhStaticDecoder::new(13, 14, 4)))),
            b"lh6" => Some(Self::LzhStatic(Box::new(LzhStaticDecoder::new(15, 16, 5)))),
            b"lh7" => Some(Self::LzhStatic(Box::new(LzhStaticDecoder::new(16, 17, 5)))),
            b"lh1" => Some(Self::Lh1(Box::new(Lh1Decoder::new(origsize)))),
            b"lh2" => Some(Self::Lh2(Box::new(Lh2Decoder::new(origsize)))),
            b"lh3" => Some(Self::Lh3(Box::new(Lh3Decoder::new(origsize)))),
            b"lzs" => Some(Self::Lzs(Box::new(LzsDecoder::new(origsize)))),
            b"lz5" => Some(Self::Lz5(Box::new(Lz5Decoder::new(origsize)))),
            _ => None,
        }
    }
}

// ===========================================================================
// Codec 1: Static-block LZHUFF (-lh4-, -lh5-, -lh6-, -lh7-)
// Mirrors lzh_dec in libarchive/archive_read_support_format_lha.c
// ===========================================================================

const CACHE_MASKS: [u16; 17] = [
    0x0000, 0x0001, 0x0003, 0x0007, 0x000F, 0x001F, 0x003F, 0x007F, 0x00FF, 0x01FF, 0x03FF, 0x07FF,
    0x0FFF, 0x1FFF, 0x3FFF, 0x7FFF, 0xFFFF,
];

const BITLEN_TBL: [u8; 0x400] = {
    let mut tbl = [0u8; 0x400];
    let mut i = 0usize;
    while i < 0x400 {
        tbl[i] = if i < 0x200 {
            7
        } else if i < 0x300 {
            8
        } else if i < 0x380 {
            9
        } else if i < 0x3C0 {
            10
        } else if i < 0x3E0 {
            11
        } else if i < 0x3F0 {
            12
        } else if i < 0x3F8 {
            13
        } else if i < 0x3FC {
            14
        } else if i < 0x3FE {
            15
        } else if i == 0x3FE {
            16
        } else {
            0
        };
        i += 1;
    }
    tbl
};

#[derive(Clone, Copy)]
struct LzhBr {
    cache_buffer: u64,
    cache_avail: usize,
}

impl LzhBr {
    const fn new() -> Self {
        Self {
            cache_buffer: 0,
            cache_avail: 0,
        }
    }

    #[inline]
    fn has(&self, n: usize) -> bool {
        self.cache_avail >= n
    }

    #[inline]
    fn bits(&self, n: usize) -> u16 {
        if n == 0 {
            return 0;
        }
        ((self.cache_buffer >> (self.cache_avail - n)) as u16) & CACHE_MASKS[n]
    }

    #[inline]
    fn bits_forced(&self, n: usize) -> u16 {
        if n == 0 {
            return 0;
        }
        if self.cache_avail >= n {
            self.bits(n)
        } else if self.cache_avail == 0 {
            0
        } else {
            let shift = n - self.cache_avail;
            (self.cache_buffer.wrapping_shl(shift as u32) as u16) & CACHE_MASKS[n]
        }
    }

    #[inline]
    fn consume(&mut self, n: usize) -> bool {
        if n > self.cache_avail {
            return false;
        }
        self.cache_avail -= n;
        true
    }

    fn fillup(&mut self, input: &[u8], in_pos: &mut usize) -> bool {
        let mut n = 64 - self.cache_avail;
        loop {
            let avail_in = input.len() - *in_pos;
            let x = n >> 3;
            if x == 0 {
                return true;
            }
            if avail_in >= x && (6..=8).contains(&x) {
                let s = &input[*in_pos..*in_pos + x];
                match x {
                    8 => {
                        self.cache_buffer =
                            u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
                        *in_pos += 8;
                        self.cache_avail += 64;
                        return true;
                    }
                    7 => {
                        self.cache_buffer = (self.cache_buffer << 56)
                            | (u64::from(s[0]) << 48)
                            | (u64::from(s[1]) << 40)
                            | (u64::from(s[2]) << 32)
                            | (u64::from(s[3]) << 24)
                            | (u64::from(s[4]) << 16)
                            | (u64::from(s[5]) << 8)
                            | u64::from(s[6]);
                        *in_pos += 7;
                        self.cache_avail += 56;
                        return true;
                    }
                    6 => {
                        self.cache_buffer = (self.cache_buffer << 48)
                            | (u64::from(s[0]) << 40)
                            | (u64::from(s[1]) << 32)
                            | (u64::from(s[2]) << 24)
                            | (u64::from(s[3]) << 16)
                            | (u64::from(s[4]) << 8)
                            | u64::from(s[5]);
                        *in_pos += 6;
                        self.cache_avail += 48;
                        return true;
                    }
                    _ => unreachable!(),
                }
            }
            if avail_in == 0 {
                return false;
            }
            self.cache_buffer = (self.cache_buffer << 8) | u64::from(input[*in_pos]);
            *in_pos += 1;
            self.cache_avail += 8;
            n -= 8;
        }
    }

    #[inline]
    fn read_ahead_0(&mut self, input: &[u8], in_pos: &mut usize, n: usize) -> bool {
        self.has(n) || self.fillup(input, in_pos)
    }

    #[inline]
    fn read_ahead(&mut self, input: &[u8], in_pos: &mut usize, n: usize) -> bool {
        self.read_ahead_0(input, in_pos, n) || self.has(n)
    }
}

#[derive(Clone, Copy, Default)]
struct HTreeNode {
    left: u16,
    right: u16,
}

struct HuffmanTable {
    len_size: usize,
    len_avail: usize,
    len_bits: usize,
    freq: [usize; 17],
    bitlen: Vec<u8>,
    max_bits: usize,
    shift_bits: usize,
    tbl_bits: usize,
    tree_used: usize,
    tbl: Vec<u16>,
    tree: Vec<HTreeNode>,
}

impl HuffmanTable {
    fn new(len_size: usize, tbl_bits: usize) -> Self {
        let direct_bits = tbl_bits.min(HTBL_BITS);
        let tree_avail = if tbl_bits > HTBL_BITS {
            1usize << (tbl_bits - HTBL_BITS + 4)
        } else {
            0
        };
        Self {
            len_size,
            len_avail: 0,
            len_bits: 0,
            freq: [0; 17],
            bitlen: vec![0; len_size],
            max_bits: 0,
            shift_bits: 0,
            tbl_bits,
            tree_used: 0,
            tbl: vec![0; 1usize << direct_bits],
            tree: vec![HTreeNode::default(); tree_avail],
        }
    }

    fn make_fake_table(&mut self, c: u16) -> bool {
        let idx = usize::from(c);
        if idx >= self.len_size {
            return false;
        }
        self.len_avail = 0;
        self.tbl[0] = c;
        self.max_bits = 0;
        self.shift_bits = 0;
        self.bitlen[idx] = 0;
        true
    }

    fn make_table(&mut self) -> bool {
        let mut bitptn = [0usize; 17];
        let mut weight = [0usize; 17];
        let mut ptn = 0usize;
        let mut maxbits = 0usize;
        let mut w = 1usize << 15;
        for i in 1..=16 {
            bitptn[i] = ptn;
            weight[i] = w;
            if self.freq[i] != 0 {
                let Some(delta) = self.freq[i].checked_mul(w) else {
                    return false;
                };
                let Some(next) = ptn.checked_add(delta) else {
                    return false;
                };
                ptn = next;
                maxbits = i;
            }
            w >>= 1;
        }
        if ptn != 0x10000 || maxbits > self.tbl_bits {
            return false;
        }
        self.max_bits = maxbits;

        if maxbits < 16 {
            let ebits = 16 - maxbits;
            for i in 1..=maxbits {
                bitptn[i] >>= ebits;
                weight[i] >>= ebits;
            }
        }
        let diffbits = if maxbits > HTBL_BITS {
            let db = maxbits - HTBL_BITS;
            for i in 1..=HTBL_BITS {
                bitptn[i] >>= db;
                weight[i] >>= db;
            }
            let htbl_max = bitptn[HTBL_BITS] + weight[HTBL_BITS] * self.freq[HTBL_BITS];
            if htbl_max > self.tbl.len() {
                return false;
            }
            self.tbl[htbl_max..].fill(0);
            db
        } else {
            0
        };
        self.shift_bits = diffbits;

        let tbl_size = self.tbl.len();
        let len_avail = self.len_avail;
        self.tree_used = 0;

        for i in 0..len_avail {
            let len = usize::from(self.bitlen[i]);
            if len == 0 {
                continue;
            }
            let ptn_i = bitptn[len];
            let cnt = weight[len];
            if len <= HTBL_BITS {
                let end = ptn_i.saturating_add(cnt);
                if end > tbl_size {
                    return false;
                }
                bitptn[len] = end;
                self.tbl[ptn_i..end].fill(i as u16);
                continue;
            }

            bitptn[len] = ptn_i.saturating_add(cnt);
            let mut bit = 1usize << (diffbits - 1);
            let mut extlen = len - HTBL_BITS;
            let tbl_idx = ptn_i >> diffbits;
            if tbl_idx >= tbl_size {
                return false;
            }
            let mut node_idx = if self.tbl[tbl_idx] == 0 {
                if self.tree_used >= self.tree.len() {
                    return false;
                }
                let nu = self.tree_used;
                self.tree_used += 1;
                self.tbl[tbl_idx] = (len_avail + nu) as u16;
                self.tree[nu] = HTreeNode::default();
                nu
            } else {
                let val = usize::from(self.tbl[tbl_idx]);
                if val < len_avail || val >= len_avail + self.tree_used {
                    return false;
                }
                val - len_avail
            };

            while extlen > 1 {
                extlen -= 1;
                if (ptn_i & bit) != 0 {
                    let cur = usize::from(self.tree[node_idx].left);
                    if cur < len_avail {
                        if self.tree_used >= self.tree.len() {
                            return false;
                        }
                        let nu = self.tree_used;
                        self.tree_used += 1;
                        self.tree[node_idx].left = (len_avail + nu) as u16;
                        self.tree[nu] = HTreeNode::default();
                        node_idx = nu;
                    } else {
                        node_idx = cur - len_avail;
                    }
                } else {
                    let cur = usize::from(self.tree[node_idx].right);
                    if cur < len_avail {
                        if self.tree_used >= self.tree.len() {
                            return false;
                        }
                        let nu = self.tree_used;
                        self.tree_used += 1;
                        self.tree[node_idx].right = (len_avail + nu) as u16;
                        self.tree[nu] = HTreeNode::default();
                        node_idx = nu;
                    } else {
                        node_idx = cur - len_avail;
                    }
                }
                bit >>= 1;
            }
            if (ptn_i & bit) != 0 {
                if self.tree[node_idx].left != 0 {
                    return false;
                }
                self.tree[node_idx].left = i as u16;
            } else {
                if self.tree[node_idx].right != 0 {
                    return false;
                }
                self.tree[node_idx].right = i as u16;
            }
        }
        true
    }

    #[inline]
    fn decode(&self, rbits: u16) -> usize {
        let mut c = usize::from(self.tbl[usize::from(rbits) >> self.shift_bits]);
        if c < self.len_avail || self.len_avail == 0 {
            return c;
        }
        let mut extlen = self.shift_bits;
        while c >= self.len_avail {
            c -= self.len_avail;
            if extlen == 0 || c >= self.tree_used {
                return 0;
            }
            extlen -= 1;
            if (usize::from(rbits) & (1usize << extlen)) != 0 {
                c = usize::from(self.tree[c].left);
            } else {
                c = usize::from(self.tree[c].right);
            }
        }
        c
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LzhState {
    RdBlock,
    RdPt1,
    RdPt2,
    RdPt3,
    RdPt4,
    RdLiteral1,
    RdLiteral2,
    RdLiteral3,
    RdPosData1,
    GetLiteral,
    GetPos1,
    GetPos2,
    CopyData,
}

struct LzhStaticDecoder {
    state: LzhState,
    w_size: usize,
    w_mask: usize,
    w_buff: Vec<u8>,
    w_pos: usize,
    copy_pos: usize,
    copy_len: usize,
    br: LzhBr,
    lt: HuffmanTable,
    pt: HuffmanTable,
    blocks_avail: usize,
    pos_pt_len_size: usize,
    pos_pt_len_bits: usize,
    literal_pt_len_size: usize,
    literal_pt_len_bits: usize,
    reading_position: bool,
    loop_idx: usize,
    failed: bool,
}

impl LzhStaticDecoder {
    fn new(w_bits: usize, pos_pt_len_size: usize, pos_pt_len_bits: usize) -> Self {
        let w_size = 1usize << 17; // 128 KiB loop window (matches libarchive)
        let mut w_buff = vec![0u8; w_size];
        let init_len = 1usize << w_bits;
        w_buff[w_size - init_len..].fill(0x20);
        let mut lt = HuffmanTable::new(LT_BITLEN_SIZE, 16);
        lt.len_bits = 9;
        let pt = HuffmanTable::new(PT_BITLEN_SIZE, 16);
        Self {
            state: LzhState::RdBlock,
            w_size,
            w_mask: w_size - 1,
            w_buff,
            w_pos: 0,
            copy_pos: 0,
            copy_len: 0,
            br: LzhBr::new(),
            lt,
            pt,
            blocks_avail: 0,
            pos_pt_len_size,
            pos_pt_len_bits,
            literal_pt_len_size: PT_BITLEN_SIZE,
            literal_pt_len_bits: 5,
            reading_position: false,
            loop_idx: 0,
            failed: false,
        }
    }

    fn read_pt_bitlen(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        start: usize,
        end: usize,
    ) -> Result<usize, ()> {
        let mut i = start;
        while i < end {
            if !self.br.read_ahead(input, in_pos, 3) {
                return Ok(i);
            }
            let mut c = usize::from(self.br.bits(3));
            if c == 7 {
                if !self.br.read_ahead(input, in_pos, 13) {
                    return Ok(i);
                }
                c = usize::from(BITLEN_TBL[usize::from(self.br.bits(13) & 0x3FF)]);
                if c == 0 {
                    return Err(());
                }
                self.br.consume(c - 3);
            } else {
                self.br.consume(3);
            }
            self.pt.bitlen[i] = c as u8;
            self.pt.freq[c] += 1;
            i += 1;
        }
        Ok(i)
    }

    /// Decode from `input` into `out`. Returns `(bytes_consumed_from_input, reached_eof)`.
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        out: &mut Vec<u8>,
    ) -> ArchiveResult<(usize, bool)> {
        if self.failed {
            return Err(bad_lzh_data_error());
        }
        let mut in_pos = 0usize;
        loop {
            let cont = match self.state {
                LzhState::RdBlock
                | LzhState::RdPt1
                | LzhState::RdPt2
                | LzhState::RdPt3
                | LzhState::RdPt4
                | LzhState::RdLiteral1
                | LzhState::RdLiteral2
                | LzhState::RdLiteral3
                | LzhState::RdPosData1 => self.read_blocks(input, &mut in_pos, last, out),
                LzhState::GetLiteral
                | LzhState::GetPos1
                | LzhState::GetPos2
                | LzhState::CopyData => self.decode_blocks(input, &mut in_pos, last, out),
            };
            match cont {
                Ok(StepResult::Continue) => continue,
                Ok(StepResult::Yield) => return Ok((in_pos, false)),
                Ok(StepResult::Eof) => return Ok((in_pos, true)),
                Err(()) => {
                    self.failed = true;
                    return Err(bad_lzh_data_error());
                }
            }
        }
    }

    fn read_blocks(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        last: bool,
        out: &mut Vec<u8>,
    ) -> Result<StepResult, ()> {
        loop {
            match self.state {
                LzhState::RdBlock => {
                    if !self.br.read_ahead_0(input, in_pos, 16) {
                        if !last {
                            return Ok(StepResult::Yield);
                        }
                        if self.br.has(8) {
                            return Err(());
                        }
                        if self.w_pos > 0 {
                            out.extend_from_slice(&self.w_buff[..self.w_pos]);
                            self.w_pos = 0;
                            return Ok(StepResult::Yield);
                        }
                        return Ok(StepResult::Eof);
                    }
                    self.blocks_avail = usize::from(self.br.bits(16));
                    if self.blocks_avail == 0 {
                        return Err(());
                    }
                    self.br.consume(16);
                    self.pt.len_size = self.literal_pt_len_size;
                    self.pt.len_bits = self.literal_pt_len_bits;
                    self.reading_position = false;
                    self.state = LzhState::RdPt1;
                }
                LzhState::RdPt1 => {
                    if !self.br.read_ahead(input, in_pos, self.pt.len_bits) {
                        if last {
                            return Err(());
                        }
                        return Ok(StepResult::Yield);
                    }
                    self.pt.len_avail = usize::from(self.br.bits(self.pt.len_bits));
                    self.br.consume(self.pt.len_bits);
                    self.state = LzhState::RdPt2;
                }
                LzhState::RdPt2 => {
                    if self.pt.len_avail == 0 {
                        if !self.br.read_ahead(input, in_pos, self.pt.len_bits) {
                            if last {
                                return Err(());
                            }
                            return Ok(StepResult::Yield);
                        }
                        let sym = self.br.bits(self.pt.len_bits);
                        if !self.pt.make_fake_table(sym) {
                            return Err(());
                        }
                        self.br.consume(self.pt.len_bits);
                        self.state = if self.reading_position {
                            LzhState::GetLiteral
                        } else {
                            LzhState::RdLiteral1
                        };
                    } else if self.pt.len_avail > self.pt.len_size {
                        return Err(());
                    } else {
                        self.loop_idx = 0;
                        self.pt.freq.fill(0);
                        if self.pt.len_avail < 3 || self.reading_position {
                            self.state = LzhState::RdPt4;
                        } else {
                            self.state = LzhState::RdPt3;
                        }
                    }
                }
                LzhState::RdPt3 => {
                    self.loop_idx = self.read_pt_bitlen(input, in_pos, self.loop_idx, 3)?;
                    if self.loop_idx < 3 {
                        if last {
                            return Err(());
                        }
                        return Ok(StepResult::Yield);
                    }
                    if !self.br.read_ahead(input, in_pos, 2) {
                        if last {
                            return Err(());
                        }
                        return Ok(StepResult::Yield);
                    }
                    let c = usize::from(self.br.bits(2));
                    self.br.consume(2);
                    if c > self.pt.len_avail - 3 {
                        return Err(());
                    }
                    for j in 0..c {
                        self.pt.bitlen[3 + j] = 0;
                    }
                    self.loop_idx = 3 + c;
                    self.state = LzhState::RdPt4;
                }
                LzhState::RdPt4 => {
                    self.loop_idx =
                        self.read_pt_bitlen(input, in_pos, self.loop_idx, self.pt.len_avail)?;
                    if self.loop_idx < self.pt.len_avail {
                        if last {
                            return Err(());
                        }
                        return Ok(StepResult::Yield);
                    }
                    if !self.pt.make_table() {
                        return Err(());
                    }
                    self.state = if self.reading_position {
                        LzhState::GetLiteral
                    } else {
                        LzhState::RdLiteral1
                    };
                }
                LzhState::RdLiteral1 => {
                    if !self.br.read_ahead(input, in_pos, self.lt.len_bits) {
                        if last {
                            return Err(());
                        }
                        return Ok(StepResult::Yield);
                    }
                    self.lt.len_avail = usize::from(self.br.bits(self.lt.len_bits));
                    self.br.consume(self.lt.len_bits);
                    self.state = LzhState::RdLiteral2;
                }
                LzhState::RdLiteral2 => {
                    if self.lt.len_avail == 0 {
                        if !self.br.read_ahead(input, in_pos, self.lt.len_bits) {
                            if last {
                                return Err(());
                            }
                            return Ok(StepResult::Yield);
                        }
                        let sym = self.br.bits(self.lt.len_bits);
                        if !self.lt.make_fake_table(sym) {
                            return Err(());
                        }
                        self.br.consume(self.lt.len_bits);
                        self.state = LzhState::RdPosData1;
                    } else if self.lt.len_avail > self.lt.len_size {
                        return Err(());
                    } else {
                        self.loop_idx = 0;
                        self.lt.freq.fill(0);
                        self.state = LzhState::RdLiteral3;
                    }
                }
                LzhState::RdLiteral3 => {
                    let mut i = self.loop_idx;
                    while i < self.lt.len_avail {
                        if !self.br.read_ahead(input, in_pos, self.pt.max_bits) {
                            if last {
                                return Err(());
                            }
                            self.loop_idx = i;
                            return Ok(StepResult::Yield);
                        }
                        let rbits = self.br.bits(self.pt.max_bits);
                        let c = self.pt.decode(rbits);
                        if c > 2 {
                            let bl = usize::from(self.pt.bitlen[c]);
                            if !self.br.consume(bl) {
                                return Err(());
                            }
                            let len_val = c - 2;
                            if len_val > 16 {
                                return Err(());
                            }
                            self.lt.freq[len_val] += 1;
                            self.lt.bitlen[i] = len_val as u8;
                            i += 1;
                        } else if c == 0 {
                            let bl = usize::from(self.pt.bitlen[c]);
                            if !self.br.consume(bl) {
                                return Err(());
                            }
                            self.lt.bitlen[i] = 0;
                            i += 1;
                        } else {
                            let n = if c == 1 { 4 } else { 9 };
                            let bl = usize::from(self.pt.bitlen[c]);
                            if !self.br.read_ahead(input, in_pos, bl + n) {
                                if last {
                                    return Err(());
                                }
                                self.loop_idx = i;
                                return Ok(StepResult::Yield);
                            }
                            self.br.consume(bl);
                            let run = usize::from(self.br.bits(n)) + if n == 4 { 3 } else { 20 };
                            self.br.consume(n);
                            if i + run > self.lt.len_avail {
                                return Err(());
                            }
                            self.lt.bitlen[i..i + run].fill(0);
                            i += run;
                        }
                    }
                    if i > self.lt.len_avail || !self.lt.make_table() {
                        return Err(());
                    }
                    self.state = LzhState::RdPosData1;
                }
                LzhState::RdPosData1 => {
                    self.pt.len_size = self.pos_pt_len_size;
                    self.pt.len_bits = self.pos_pt_len_bits;
                    self.reading_position = true;
                    self.state = LzhState::RdPt1;
                }
                LzhState::GetLiteral
                | LzhState::GetPos1
                | LzhState::GetPos2
                | LzhState::CopyData => {
                    return Ok(StepResult::Continue);
                }
            }
        }
    }

    fn decode_blocks(
        &mut self,
        input: &[u8],
        in_pos: &mut usize,
        last: bool,
        out: &mut Vec<u8>,
    ) -> Result<StepResult, ()> {
        loop {
            match self.state {
                LzhState::GetLiteral => loop {
                    if self.blocks_avail == 0 {
                        self.state = LzhState::RdBlock;
                        self.copy_pos = 0;
                        return Ok(StepResult::Continue);
                    }
                    let c = if !self.br.read_ahead(input, in_pos, self.lt.max_bits) {
                        if !last {
                            return Ok(StepResult::Yield);
                        }
                        let sym = self.lt.decode(self.br.bits_forced(self.lt.max_bits));
                        if !self.br.consume(usize::from(self.lt.bitlen[sym])) {
                            return Err(());
                        }
                        sym
                    } else {
                        let sym = self.lt.decode(self.br.bits(self.lt.max_bits));
                        if !self.br.consume(usize::from(self.lt.bitlen[sym])) {
                            return Err(());
                        }
                        sym
                    };
                    self.blocks_avail -= 1;
                    if c > 255 {
                        self.copy_len = c - 256 + MINMATCH;
                        self.state = LzhState::GetPos1;
                        break;
                    }
                    self.w_buff[self.w_pos] = c as u8;
                    self.w_pos += 1;
                    if self.w_pos >= self.w_size {
                        out.extend_from_slice(&self.w_buff[..self.w_size]);
                        self.w_pos = 0;
                        return Ok(StepResult::Yield);
                    }
                },
                LzhState::GetPos1 => {
                    let pos_code = if !self.br.read_ahead(input, in_pos, self.pt.max_bits) {
                        if !last {
                            return Ok(StepResult::Yield);
                        }
                        let sym = self.pt.decode(self.br.bits_forced(self.pt.max_bits));
                        if !self.br.consume(usize::from(self.pt.bitlen[sym])) {
                            return Err(());
                        }
                        sym
                    } else {
                        let sym = self.pt.decode(self.br.bits(self.pt.max_bits));
                        if !self.br.consume(usize::from(self.pt.bitlen[sym])) {
                            return Err(());
                        }
                        sym
                    };
                    self.copy_pos = pos_code;
                    self.state = LzhState::GetPos2;
                }
                LzhState::GetPos2 => {
                    let dist = if self.copy_pos > 1 {
                        let p = self.copy_pos - 1;
                        if p > 16 {
                            return Err(());
                        }
                        if !self.br.read_ahead(input, in_pos, p) {
                            if last {
                                return Err(());
                            }
                            return Ok(StepResult::Yield);
                        }
                        let d = (1usize << p) + usize::from(self.br.bits(p));
                        self.br.consume(p);
                        d
                    } else {
                        self.copy_pos
                    };
                    self.copy_pos = self.w_pos.wrapping_sub(dist + 1) & self.w_mask;
                    self.state = LzhState::CopyData;
                }
                LzhState::CopyData => loop {
                    let mut l = self.copy_len;
                    if self.copy_pos > self.w_pos {
                        l = l.min(self.w_size - self.copy_pos);
                    } else {
                        l = l.min(self.w_size - self.w_pos);
                    }
                    if self.copy_pos + l <= self.w_pos || self.w_pos + l <= self.copy_pos {
                        self.w_buff
                            .copy_within(self.copy_pos..self.copy_pos + l, self.w_pos);
                    } else {
                        for k in 0..l {
                            self.w_buff[self.w_pos + k] = self.w_buff[self.copy_pos + k];
                        }
                    }
                    self.w_pos += l;
                    if self.w_pos == self.w_size {
                        out.extend_from_slice(&self.w_buff[..self.w_size]);
                        self.w_pos = 0;
                        if self.copy_len <= l {
                            self.state = LzhState::GetLiteral;
                        } else {
                            self.copy_len -= l;
                            self.copy_pos = (self.copy_pos + l) & self.w_mask;
                            self.state = LzhState::CopyData;
                        }
                        return Ok(StepResult::Yield);
                    }
                    if self.copy_len <= l {
                        self.state = LzhState::GetLiteral;
                        break;
                    }
                    self.copy_len -= l;
                    self.copy_pos = (self.copy_pos + l) & self.w_mask;
                },
                _ => return Ok(StepResult::Continue),
            }
        }
    }
}

enum StepResult {
    Continue,
    Yield,
    Eof,
}

// ===========================================================================
// Codec 2: Legacy -lh1- (4 KiB Dynamic Huffman + Fixed 6-bit Offset Prefix)
// ===========================================================================

const LH1_WINDOW_SIZE: usize = 4096;
const LH1_WINDOW_MASK: usize = LH1_WINDOW_SIZE - 1;
const LH1_N_CHAR: usize = 256 - MINMATCH + 60 + 1; // 314
const LH1_T: usize = LH1_N_CHAR * 2 - 1; // 627
const LH1_R: usize = LH1_T - 1; // 626
const LH1_MAX_FREQ: u16 = 0x8000;

/// Fixed 6-bit upper-offset Huffman decode tables (Okumura LZHUF.C).
const LH1_D_CODE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = if i < 0x20 {
            0
        } else if i < 0x50 {
            (1 + ((i - 0x20) >> 4)) as u8
        } else if i < 0x90 {
            (4 + ((i - 0x50) >> 3)) as u8
        } else if i < 0xC0 {
            (12 + ((i - 0x90) >> 2)) as u8
        } else if i < 0xF0 {
            (24 + ((i - 0xC0) >> 1)) as u8
        } else {
            (48 + (i - 0xF0)) as u8
        };
        i += 1;
    }
    t
};

const LH1_D_LEN: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = if i < 0x20 {
            3
        } else if i < 0x50 {
            4
        } else if i < 0x90 {
            5
        } else if i < 0xC0 {
            6
        } else if i < 0xF0 {
            7
        } else {
            8
        };
        i += 1;
    }
    t
};

struct Lh1Decoder {
    origsize: u64,
    total_out: u64,
    ring: Vec<u8>,
    w_pos: usize,
    br: StreamBitReader,
    freq: [u16; LH1_T + 1],
    prnt: [usize; LH1_T + LH1_N_CHAR],
    son: [usize; LH1_T],
    copy_pos: usize,
    copy_rem: usize,
}

impl Lh1Decoder {
    fn new(origsize: u64) -> Self {
        let mut freq = [0u16; LH1_T + 1];
        let mut prnt = [0usize; LH1_T + LH1_N_CHAR];
        let mut son = [0usize; LH1_T];

        for i in 0..LH1_N_CHAR {
            freq[i] = 1;
            son[i] = i + LH1_T;
            prnt[i + LH1_T] = i;
        }
        let mut i = 0usize;
        let mut j = LH1_N_CHAR;
        while j <= LH1_R {
            freq[j] = freq[i] + freq[i + 1];
            son[j] = i;
            prnt[i] = j;
            prnt[i + 1] = j;
            i += 2;
            j += 1;
        }
        freq[LH1_T] = 0xFFFF;
        prnt[LH1_R] = 0;

        Self {
            origsize,
            total_out: 0,
            ring: vec![0x20; LH1_WINDOW_SIZE],
            w_pos: 0,
            br: StreamBitReader::new(),
            freq,
            prnt,
            son,
            copy_pos: 0,
            copy_rem: 0,
        }
    }

    fn reconst(&mut self) {
        let mut j = 0usize;
        for i in 0..LH1_T {
            if self.son[i] >= LH1_T {
                self.freq[j] = self.freq[i].div_ceil(2);
                self.son[j] = self.son[i];
                j += 1;
            }
        }
        let mut i = 0usize;
        for j in LH1_N_CHAR..LH1_T {
            let f = self.freq[i] + self.freq[i + 1];
            self.freq[j] = f;
            let mut k = j - 1;
            while f < self.freq[k] {
                if k == 0 {
                    break;
                }
                k -= 1;
            }
            if f >= self.freq[k] {
                k += 1;
            }
            self.freq.copy_within(k..j, k + 1);
            self.freq[k] = f;
            self.son.copy_within(k..j, k + 1);
            self.son[k] = i;
            i += 2;
        }
        for i in 0..LH1_T {
            let k = self.son[i];
            if k >= LH1_T {
                self.prnt[k] = i;
            } else {
                self.prnt[k] = i;
                self.prnt[k + 1] = i;
            }
        }
    }

    fn update(&mut self, sym: usize) {
        if self.freq[LH1_R] == LH1_MAX_FREQ {
            self.reconst();
        }
        let mut c = self.prnt[sym + LH1_T];
        loop {
            self.freq[c] += 1;
            let k = self.freq[c];
            let mut l = c + 1;
            if k > self.freq[l] {
                while k > self.freq[l + 1] {
                    l += 1;
                }
                self.freq[c] = self.freq[l];
                self.freq[l] = k;

                let i = self.son[c];
                self.prnt[i] = l;
                if i < LH1_T {
                    self.prnt[i + 1] = l;
                }
                let j = self.son[l];
                self.son[l] = i;
                self.prnt[j] = c;
                if j < LH1_T {
                    self.prnt[j + 1] = c;
                }
                self.son[c] = j;
                c = l;
            }
            c = self.prnt[c];
            if c == 0 {
                break;
            }
        }
    }

    fn decode_char(&mut self, input: &mut LhaInput<'_, '_>) -> ArchiveResult<usize> {
        let mut c = self.son[LH1_R];
        while c < LH1_T {
            c += usize::from(self.br.read_bit(input)?);
            c = self.son[c];
        }
        c -= LH1_T;
        self.update(c);
        Ok(c)
    }

    fn decode_position(&mut self, input: &mut LhaInput<'_, '_>) -> ArchiveResult<usize> {
        let idx = usize::from(self.br.peek_bits_padded(input, 8)?);
        let upper = usize::from(LH1_D_CODE[idx]);
        let bits = usize::from(LH1_D_LEN[idx]);
        self.br.consume(bits)?;
        let lower = usize::from(self.br.read_bits(input, 6)?);
        Ok((upper << 6) | lower)
    }

    fn decode_chunk(
        &mut self,
        input: &mut LhaInput<'_, '_>,
        out: &mut Vec<u8>,
        max_out: usize,
    ) -> ArchiveResult<bool> {
        while out.len() < max_out && self.total_out < self.origsize {
            if self.copy_rem > 0 {
                let b = self.ring[self.copy_pos];
                self.copy_pos = (self.copy_pos + 1) & LH1_WINDOW_MASK;
                self.copy_rem -= 1;
                self.ring[self.w_pos] = b;
                self.w_pos = (self.w_pos + 1) & LH1_WINDOW_MASK;
                out.push(b);
                self.total_out += 1;
                continue;
            }
            let c = self.decode_char(input)?;
            if c < 256 {
                let b = c as u8;
                self.ring[self.w_pos] = b;
                self.w_pos = (self.w_pos + 1) & LH1_WINDOW_MASK;
                out.push(b);
                self.total_out += 1;
            } else {
                let dist = self.decode_position(input)?;
                self.copy_pos = self.w_pos.wrapping_sub(dist + 1) & LH1_WINDOW_MASK;
                self.copy_rem = c - 256 + MINMATCH;
            }
        }
        Ok(self.total_out >= self.origsize)
    }
}

// ===========================================================================
// Codec 3: Legacy -lh2- (8 KiB Dual Dynamic Huffman with Growing Offset Tree)
// Mirrors unix lha src/dhuf.c (Vitter/FGK block-indexed adaptive Huffman)
// ===========================================================================

const LH2_WINDOW_SIZE: usize = 8192;
const LH2_WINDOW_MASK: usize = LH2_WINDOW_SIZE - 1;
const LH2_N_CHAR: usize = 286;
const LH2_N1: usize = LH2_N_CHAR - 1; // 285 -> extended length + 8 bits
const LH2_NP: usize = 128; // 8192 / 64
const LH2_MAX_FREQ: u16 = 0x8000;

/// Dynamic Huffman tree in descending-weight order (root = 0) matching `dhuf.c`.
struct Lh2DynTree {
    max_leaves: usize,
    most_node: usize,
    freq: Vec<u16>,
    child: Vec<i32>, // >= 0: left child (bit 0); right child (bit 1) is child - 1; < 0: leaf !sym
    parent: Vec<usize>,
    block: Vec<usize>,
    edge: Vec<usize>,
    stock: Vec<usize>,
    s_node: Vec<usize>,
    avail: usize,
}

impl Lh2DynTree {
    /// Initialize a full tree with `n_leaves` initial symbols (`0..n_leaves`), each weight 1.
    fn new_full(n_leaves: usize) -> Self {
        let total = 2 * n_leaves - 1;
        let mut tree = Self {
            max_leaves: n_leaves,
            most_node: total - 1,
            freq: vec![0; total + 1],
            child: vec![0; total],
            parent: vec![0; total],
            block: vec![0; total + 1],
            edge: vec![0; total + 2],
            stock: (0..total + 2).collect(),
            s_node: vec![0; n_leaves],
            avail: 2, // block 0 unused sentinel, block 1 holds initial weight-1 leaves
        };

        let mut j = total - 1;
        for i in 0..n_leaves {
            tree.freq[j] = 1;
            tree.child[j] = !(i as i32);
            tree.s_node[i] = j;
            tree.block[j] = 1;
            j = j.saturating_sub(1);
        }
        tree.edge[1] = n_leaves - 1;

        let mut i = total - 1;
        for k in (0..n_leaves - 1).rev() {
            let f = tree.freq[i] + tree.freq[i - 1];
            tree.freq[k] = f;
            tree.child[k] = i as i32;
            tree.parent[i] = k;
            tree.parent[i - 1] = k;
            if f == tree.freq[k + 1] {
                tree.block[k] = tree.block[k + 1];
            } else {
                let b = tree.stock[tree.avail];
                tree.avail += 1;
                tree.block[k] = b;
            }
            tree.edge[tree.block[k]] = k;
            i -= 2;
        }
        tree
    }

    /// Initialize a growing position tree with 1 leaf (symbol 0) that grows up to `max_leaves`.
    fn new_single(max_leaves: usize) -> Self {
        let total = 2 * max_leaves - 1;
        let mut tree = Self {
            max_leaves,
            most_node: 0,
            freq: vec![0; total + 1],
            child: vec![0; total],
            parent: vec![0; total],
            block: vec![0; total + 1],
            edge: vec![0; total + 2],
            stock: (0..total + 2).collect(),
            s_node: vec![0; max_leaves],
            avail: 2,
        };
        tree.freq[0] = 1;
        tree.child[0] = !0i32;
        tree.s_node[0] = 0;
        tree.block[0] = 1;
        tree.edge[1] = 0;
        tree
    }

    fn reconst(&mut self) {
        let end = self.most_node + 1;
        let mut j = end;
        for i in (0..end).rev() {
            if self.child[i] < 0 {
                j -= 1;
                self.freq[j] = self.freq[i].div_ceil(2);
                self.child[j] = self.child[i];
            }
        }
        let k = j;

        // Standard O(N) rebuild from compacted leaves `self.freq[k..end]`, `self.child[k..end]`:
        let n_leaves = end - k;
        let mut leaf_freq = Vec::with_capacity(n_leaves);
        let mut leaf_child = Vec::with_capacity(n_leaves);
        for idx in k..end {
            leaf_freq.push(self.freq[idx]);
            leaf_child.push(self.child[idx]);
        }

        // Merge leaves (already sorted descending) with internal nodes (created smallest-first)
        // placing nodes from `end - 1` down to `0` so `freq[0] >= freq[1] >= ... >= freq[end-1]`.
        let mut out_idx = end;
        let mut next_leaf = n_leaves; // consumes from back (smallest freq)
        let mut pair_ptr = end; // pairs two smallest already-placed nodes

        // Place first two leaves (smallest weights) if n_leaves >= 2.
        // At each step, compare next smallest leaf vs sum of two smallest already-placed nodes.
        // Because we want exact dhuf.c tie-breaking (internal node placed ABOVE equal-weight leaves):
        let mut int_queue: Vec<(u16, i32)> = Vec::with_capacity(n_leaves);
        let mut int_head = 0usize;

        while out_idx > 0 {
            // Check if two smallest placed nodes are ready to form a new internal node
            let have_leaf = next_leaf > 0;
            let have_int = int_head < int_queue.len();
            if have_leaf && (!have_int || leaf_freq[next_leaf - 1] <= int_queue[int_head].0) {
                next_leaf -= 1;
                out_idx -= 1;
                self.freq[out_idx] = leaf_freq[next_leaf];
                self.child[out_idx] = leaf_child[next_leaf];
            } else if have_int {
                let (f, ch) = int_queue[int_head];
                int_head += 1;
                out_idx -= 1;
                self.freq[out_idx] = f;
                self.child[out_idx] = ch;
            } else {
                break;
            }
            if pair_ptr >= out_idx + 2 {
                let right_idx = pair_ptr - 1;
                let left_idx = pair_ptr - 2;
                let sum = self.freq[right_idx] + self.freq[left_idx];
                int_queue.push((sum, right_idx as i32));
                pair_ptr -= 2;
            }
        }

        // Reset blocks, edges, parents, s_node.
        for s in 0..self.stock.len() {
            self.stock[s] = s;
        }
        self.avail = 1;
        for idx in 0..end {
            let ch = self.child[idx];
            if ch < 0 {
                self.s_node[(!ch) as usize] = idx;
            } else {
                let r = ch as usize;
                self.parent[r] = idx;
                self.parent[r - 1] = idx;
            }
        }
        for idx in (0..end).rev() {
            if idx + 1 < end && self.freq[idx] == self.freq[idx + 1] {
                self.block[idx] = self.block[idx + 1];
            } else {
                let b = self.stock[self.avail];
                self.avail += 1;
                self.block[idx] = b;
            }
            self.edge[self.block[idx]] = idx;
        }
        self.block[end] = 0;
    }

    fn swap_inc(&mut self, mut p: usize) -> usize {
        let b = self.block[p];
        let q = self.edge[b];
        if q != p {
            let r = self.child[p];
            let s = self.child[q];
            self.child[p] = s;
            self.child[q] = r;
            if r >= 0 {
                let ru = r as usize;
                self.parent[ru] = q;
                self.parent[ru - 1] = q;
            } else {
                self.s_node[(!r) as usize] = q;
            }
            if s >= 0 {
                let su = s as usize;
                self.parent[su] = p;
                self.parent[su - 1] = p;
            } else {
                self.s_node[(!s) as usize] = p;
            }
            p = q;
        }

        if p < self.most_node && self.block[p + 1] == b {
            self.edge[b] = p + 1;
            if p > 1 && self.freq[p - 1] == self.freq[p] + 1 {
                self.block[p] = self.block[p - 1];
            } else {
                let nb = self.stock[self.avail];
                self.avail += 1;
                self.block[p] = nb;
                self.edge[nb] = p;
            }
        } else if p > 1 && self.freq[p - 1] == self.freq[p] + 1 {
            self.avail -= 1;
            self.stock[self.avail] = b;
            self.block[p] = self.block[p - 1];
        }
        self.freq[p] += 1;
        p
    }

    fn update(&mut self, sym: usize) {
        if self.freq[0] == LH2_MAX_FREQ {
            self.reconst();
        }
        let mut q = self.s_node[sym];
        loop {
            q = self.swap_inc(q);
            if q == 0 {
                break;
            }
            q = self.parent[q];
        }
    }

    fn make_new_node(&mut self, sym: usize) {
        if sym >= self.max_leaves {
            return;
        }
        if self.freq[0] == LH2_MAX_FREQ {
            self.reconst();
        }
        let old = self.most_node;
        let r = old + 1;
        let q = old + 2;
        self.freq[r] = self.freq[old];
        self.child[r] = self.child[old];
        if self.child[r] < 0 {
            self.s_node[(!self.child[r]) as usize] = r;
        } else {
            let cu = self.child[r] as usize;
            self.parent[cu] = r;
            self.parent[cu - 1] = r;
        }
        self.freq[q] = 0;
        self.child[q] = !(sym as i32);
        self.s_node[sym] = q;
        self.parent[r] = old;
        self.parent[q] = old;
        self.child[old] = q as i32;

        // When splitting root 0 (`old == 0`), allocate a fresh block for `r` so
        // root 0 never shares a block with its children; otherwise `r` shares
        // `old`'s block (same freq) and `swap_inc(old)` splits `old` out during `update`.
        if old == 0 {
            let rb = self.stock[self.avail];
            self.avail += 1;
            self.block[r] = rb;
            self.edge[rb] = r;
            self.edge[self.block[0]] = 0;
        } else {
            self.block[r] = self.block[old];
        }
        let nb = self.stock[self.avail];
        self.avail += 1;
        self.block[q] = nb;
        self.edge[nb] = q;
        self.most_node = q;

        self.update(sym);
    }

    fn decode(
        &mut self,
        br: &mut StreamBitReader,
        input: &mut LhaInput<'_, '_>,
    ) -> ArchiveResult<usize> {
        let mut c = self.child[0];
        while c >= 0 {
            let bit = i32::from(br.read_bit(input)?);
            let idx = (c - bit) as usize;
            if idx > self.most_node {
                return Err(bad_lzh_data_error());
            }
            c = self.child[idx];
        }
        let sym = (!c) as usize;
        if sym >= self.max_leaves {
            return Err(bad_lzh_data_error());
        }
        self.update(sym);
        Ok(sym)
    }
}

struct Lh2Decoder {
    origsize: u64,
    total_out: u64,
    ring: Vec<u8>,
    w_pos: usize,
    br: StreamBitReader,
    c_tree: Lh2DynTree,
    p_tree: Lh2DynTree,
    next_count: u64,
    copy_pos: usize,
    copy_rem: usize,
}

impl Lh2Decoder {
    fn new(origsize: u64) -> Self {
        Self {
            origsize,
            total_out: 0,
            ring: vec![0x20; LH2_WINDOW_SIZE],
            w_pos: 0,
            br: StreamBitReader::new(),
            c_tree: Lh2DynTree::new_full(LH2_N_CHAR),
            p_tree: Lh2DynTree::new_single(LH2_NP),
            next_count: 64,
            copy_pos: 0,
            copy_rem: 0,
        }
    }

    fn decode_chunk(
        &mut self,
        input: &mut LhaInput<'_, '_>,
        out: &mut Vec<u8>,
        max_out: usize,
    ) -> ArchiveResult<bool> {
        while out.len() < max_out && self.total_out < self.origsize {
            if self.copy_rem > 0 {
                let b = self.ring[self.copy_pos];
                self.copy_pos = (self.copy_pos + 1) & LH2_WINDOW_MASK;
                self.copy_rem -= 1;
                self.ring[self.w_pos] = b;
                self.w_pos = (self.w_pos + 1) & LH2_WINDOW_MASK;
                out.push(b);
                self.total_out += 1;
                continue;
            }
            while self.total_out > self.next_count && self.next_count < LH2_WINDOW_SIZE as u64 {
                let new_sym = (self.next_count / 64) as usize;
                self.p_tree.make_new_node(new_sym);
                self.next_count += 64;
            }
            let mut c = self.c_tree.decode(&mut self.br, input)?;
            if c == LH2_N1 {
                c += usize::from(self.br.read_bits(input, 8)?);
            }
            if c < 256 {
                let b = c as u8;
                self.ring[self.w_pos] = b;
                self.w_pos = (self.w_pos + 1) & LH2_WINDOW_MASK;
                out.push(b);
                self.total_out += 1;
            } else {
                let upper = self.p_tree.decode(&mut self.br, input)?;
                let lower = usize::from(self.br.read_bits(input, 6)?);
                let dist = (upper << 6) | lower;
                self.copy_pos = self.w_pos.wrapping_sub(dist + 1) & LH2_WINDOW_MASK;
                self.copy_rem = c - 256 + MINMATCH;
            }
        }
        Ok(self.total_out >= self.origsize)
    }
}

// ===========================================================================
// Codec 4: Legacy -lh3- (8 KiB Static Block Huffman, unix lha shuf.c)
// ===========================================================================

const LH3_WINDOW_SIZE: usize = 8192;
const LH3_WINDOW_MASK: usize = LH3_WINDOW_SIZE - 1;
const LH3_N1: usize = 286;
const LH3_NP: usize = 128;

/// Fixed 128-symbol upper-offset bit-lengths for `-lh3-` (`fixed[1]` in `shuf.c`):
/// 1@2, 0@3, 2@4, 3@5, 7@6, 18@7, 47@8, 50@9 (Kraft sum = 512/512 = 1).
const LH3_FIXED_P_LEN: [u8; LH3_NP] = {
    let mut lens = [0u8; LH3_NP];
    let mut i = 0usize;
    while i < LH3_NP {
        lens[i] = if i < 1 {
            2
        } else if i < 3 {
            4
        } else if i < 6 {
            5
        } else if i < 13 {
            6
        } else if i < 31 {
            7
        } else if i < 78 {
            8
        } else {
            9
        };
        i += 1;
    }
    lens
};

struct Lh3Decoder {
    origsize: u64,
    total_out: u64,
    ring: Vec<u8>,
    w_pos: usize,
    br: StreamBitReader,
    blocks_avail: usize,
    c_tbl: HuffmanTable,
    p_tbl: HuffmanTable,
    copy_pos: usize,
    copy_rem: usize,
}

impl Lh3Decoder {
    fn new(origsize: u64) -> Self {
        Self {
            origsize,
            total_out: 0,
            ring: vec![0x20; LH3_WINDOW_SIZE],
            w_pos: 0,
            br: StreamBitReader::new(),
            blocks_avail: 0,
            c_tbl: HuffmanTable::new(LH3_N1, 16),
            p_tbl: HuffmanTable::new(LH3_NP, 16),
            copy_pos: 0,
            copy_rem: 0,
        }
    }

    fn read_block_header(&mut self, input: &mut LhaInput<'_, '_>) -> ArchiveResult<()> {
        let bsize = usize::from(self.br.read_bits(input, 16)?);
        self.blocks_avail = if bsize == 0 { 65_536 } else { bsize };

        // Read literal/length code lengths (LH3_N1 = 286) using fixed 4-bit LENFIELD.
        self.c_tbl.freq.fill(0);
        self.c_tbl.bitlen.fill(0);
        self.c_tbl.len_avail = LH3_N1;
        let mut fake_c = false;
        for i in 0..LH3_N1 {
            let bl = if self.br.read_bit(input)? != 0 {
                (self.br.read_bits(input, 4)? + 1) as u8
            } else {
                0
            };
            self.c_tbl.bitlen[i] = bl;
            if bl > 0 {
                self.c_tbl.freq[usize::from(bl)] += 1;
            }
            if i == 2
                && self.c_tbl.bitlen[0] == 1
                && self.c_tbl.bitlen[1] == 1
                && self.c_tbl.bitlen[2] == 1
            {
                let sym = self.br.read_bits(input, 9)?;
                if !self.c_tbl.make_fake_table(sym) {
                    return Err(bad_lzh_data_error());
                }
                fake_c = true;
                break;
            }
        }
        if !fake_c && !self.c_tbl.make_table() {
            return Err(bad_lzh_data_error());
        }

        // Read position upper-7-bit code lengths (LH3_NP = 128): custom (4-bit LENFIELD) or fixed.
        self.p_tbl.freq.fill(0);
        self.p_tbl.bitlen.fill(0);
        self.p_tbl.len_avail = LH3_NP;
        let mut fake_p = false;
        if self.br.read_bit(input)? != 0 {
            for i in 0..LH3_NP {
                let bl = self.br.read_bits(input, 4)? as u8;
                self.p_tbl.bitlen[i] = bl;
                if bl > 0 {
                    self.p_tbl.freq[usize::from(bl)] += 1;
                }
                if i == 2
                    && self.p_tbl.bitlen[0] == 1
                    && self.p_tbl.bitlen[1] == 1
                    && self.p_tbl.bitlen[2] == 1
                {
                    let sym = self.br.read_bits(input, 7)?;
                    if !self.p_tbl.make_fake_table(sym) {
                        return Err(bad_lzh_data_error());
                    }
                    fake_p = true;
                    break;
                }
            }
        } else {
            for (i, &bl) in LH3_FIXED_P_LEN.iter().enumerate() {
                self.p_tbl.bitlen[i] = bl;
                self.p_tbl.freq[usize::from(bl)] += 1;
            }
        }
        if !fake_p && !self.p_tbl.make_table() {
            return Err(bad_lzh_data_error());
        }
        Ok(())
    }

    fn decode_huff(
        tbl: &HuffmanTable,
        br: &mut StreamBitReader,
        input: &mut LhaInput<'_, '_>,
    ) -> ArchiveResult<usize> {
        let rbits = br.peek_bits_padded(input, tbl.max_bits)?;
        let sym = tbl.decode(rbits);
        br.consume(usize::from(tbl.bitlen[sym]))?;
        Ok(sym)
    }

    fn decode_chunk(
        &mut self,
        input: &mut LhaInput<'_, '_>,
        out: &mut Vec<u8>,
        max_out: usize,
    ) -> ArchiveResult<bool> {
        while out.len() < max_out && self.total_out < self.origsize {
            if self.copy_rem > 0 {
                let b = self.ring[self.copy_pos];
                self.copy_pos = (self.copy_pos + 1) & LH3_WINDOW_MASK;
                self.copy_rem -= 1;
                self.ring[self.w_pos] = b;
                self.w_pos = (self.w_pos + 1) & LH3_WINDOW_MASK;
                out.push(b);
                self.total_out += 1;
                continue;
            }
            if self.blocks_avail == 0 {
                self.read_block_header(input)?;
            }
            self.blocks_avail -= 1;

            let mut c = Self::decode_huff(&self.c_tbl, &mut self.br, input)?;
            if c == LH3_N1 - 1 {
                c += usize::from(self.br.read_bits(input, 8)?);
            }
            if c < 256 {
                let b = c as u8;
                self.ring[self.w_pos] = b;
                self.w_pos = (self.w_pos + 1) & LH3_WINDOW_MASK;
                out.push(b);
                self.total_out += 1;
            } else {
                let upper = Self::decode_huff(&self.p_tbl, &mut self.br, input)?;
                let lower = usize::from(self.br.read_bits(input, 6)?);
                let dist = (upper << 6) | lower;
                self.copy_pos = self.w_pos.wrapping_sub(dist + 1) & LH3_WINDOW_MASK;
                self.copy_rem = c - 256 + MINMATCH;
            }
        }
        Ok(self.total_out >= self.origsize)
    }
}

// ===========================================================================
// Codec 5: Legacy LArc -lzs- (2 KiB bit-level LZSS)
// ===========================================================================

const LZS_WINDOW_SIZE: usize = 2048;
const LZS_WINDOW_MASK: usize = LZS_WINDOW_SIZE - 1;
const LZS_INIT_POS: usize = LZS_WINDOW_SIZE - 17; // 2031

struct LzsDecoder {
    origsize: u64,
    total_out: u64,
    ring: Vec<u8>,
    w_pos: usize,
    br: StreamBitReader,
    copy_pos: usize,
    copy_rem: usize,
}

impl LzsDecoder {
    fn new(origsize: u64) -> Self {
        Self {
            origsize,
            total_out: 0,
            ring: vec![0x20; LZS_WINDOW_SIZE],
            w_pos: LZS_INIT_POS,
            br: StreamBitReader::new(),
            copy_pos: 0,
            copy_rem: 0,
        }
    }

    fn decode_chunk(
        &mut self,
        input: &mut LhaInput<'_, '_>,
        out: &mut Vec<u8>,
        max_out: usize,
    ) -> ArchiveResult<bool> {
        while out.len() < max_out && self.total_out < self.origsize {
            if self.copy_rem > 0 {
                let b = self.ring[self.copy_pos];
                self.copy_pos = (self.copy_pos + 1) & LZS_WINDOW_MASK;
                self.copy_rem -= 1;
                self.ring[self.w_pos] = b;
                self.w_pos = (self.w_pos + 1) & LZS_WINDOW_MASK;
                out.push(b);
                self.total_out += 1;
                continue;
            }
            if self.br.read_bit(input)? != 0 {
                let b = self.br.read_bits(input, 8)? as u8;
                self.ring[self.w_pos] = b;
                self.w_pos = (self.w_pos + 1) & LZS_WINDOW_MASK;
                out.push(b);
                self.total_out += 1;
            } else {
                let pos = usize::from(self.br.read_bits(input, 11)?);
                let len = usize::from(self.br.read_bits(input, 4)?) + 2;
                self.copy_pos = pos & LZS_WINDOW_MASK;
                self.copy_rem = len;
            }
        }
        Ok(self.total_out >= self.origsize)
    }
}

// ===========================================================================
// Codec 6: Legacy LArc -lz5- (4 KiB byte-grouped LZSS with preset dictionary)
// ===========================================================================

const LZ5_WINDOW_SIZE: usize = 4096;
const LZ5_WINDOW_MASK: usize = LZ5_WINDOW_SIZE - 1;
const LZ5_INIT_POS: usize = LZ5_WINDOW_SIZE - 18; // 4078

struct Lz5Decoder {
    origsize: u64,
    total_out: u64,
    ring: Vec<u8>,
    w_pos: usize,
    flags: u8,
    flag_bits_left: u8,
    copy_pos: usize,
    copy_rem: usize,
}

impl Lz5Decoder {
    fn new(origsize: u64) -> Self {
        let mut ring = vec![0u8; LZ5_WINDOW_SIZE];
        // LArc -lz5- standard preset dictionary (0..4078):
        //   0..3328: 13 copies each of 0x00..=0xFF
        //   3328..3584: 0x00..=0xFF ascending
        //   3584..3840: 0xFF..=0x00 descending
        //   3840..3968: 128 bytes of 0x00
        //   3968..4078: 110 bytes of 0x20 (' ')
        //   4078..4096: 18 bytes of 0x00
        let mut pos = 0usize;
        for byte in 0u8..=255 {
            ring[pos..pos + 13].fill(byte);
            pos += 13;
        }
        for byte in 0u8..=255 {
            ring[pos] = byte;
            pos += 1;
        }
        for byte in (0u8..=255).rev() {
            ring[pos] = byte;
            pos += 1;
        }
        ring[pos..pos + 128].fill(0x00);
        pos += 128;
        ring[pos..pos + 110].fill(0x20);
        debug_assert_eq!(pos + 110, LZ5_INIT_POS);

        Self {
            origsize,
            total_out: 0,
            ring,
            w_pos: LZ5_INIT_POS,
            flags: 0,
            flag_bits_left: 0,
            copy_pos: 0,
            copy_rem: 0,
        }
    }

    fn decode_chunk(
        &mut self,
        input: &mut LhaInput<'_, '_>,
        out: &mut Vec<u8>,
        max_out: usize,
    ) -> ArchiveResult<bool> {
        while out.len() < max_out && self.total_out < self.origsize {
            if self.copy_rem > 0 {
                let b = self.ring[self.copy_pos];
                self.copy_pos = (self.copy_pos + 1) & LZ5_WINDOW_MASK;
                self.copy_rem -= 1;
                self.ring[self.w_pos] = b;
                self.w_pos = (self.w_pos + 1) & LZ5_WINDOW_MASK;
                out.push(b);
                self.total_out += 1;
                continue;
            }
            if self.flag_bits_left == 0 {
                let Some(f) = input.read_byte()? else {
                    return Err(bad_lzh_data_error());
                };
                self.flags = f;
                self.flag_bits_left = 8;
            }
            let is_literal = (self.flags & 1) != 0;
            self.flags >>= 1;
            self.flag_bits_left -= 1;

            if is_literal {
                let Some(b) = input.read_byte()? else {
                    return Err(bad_lzh_data_error());
                };
                self.ring[self.w_pos] = b;
                self.w_pos = (self.w_pos + 1) & LZ5_WINDOW_MASK;
                out.push(b);
                self.total_out += 1;
            } else {
                let Some(lo) = input.read_byte()? else {
                    return Err(bad_lzh_data_error());
                };
                let Some(hi) = input.read_byte()? else {
                    return Err(bad_lzh_data_error());
                };
                let pos = usize::from(lo) | (usize::from(hi & 0xF0) << 4);
                let len = usize::from(hi & 0x0F) + 3;
                self.copy_pos = pos & LZ5_WINDOW_MASK;
                self.copy_rem = len;
            }
        }
        let _ = input.remaining();
        Ok(self.total_out >= self.origsize)
    }
}

// ===========================================================================
// Unit Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_core::endian::{le16enc, le32enc, le64enc};
    use libarchive_core::time::{unix_to_dos, unix_to_ntfs};
    use libarchive_engine::{ArchiveReader, CallbackReadSource};
    use libarchive_entry::{AE_IFDIR, AE_IFLNK, AE_IFREG};

    // -----------------------------------------------------------------------
    // Test helpers: archive builders & pure-Rust encoders for every codec
    // -----------------------------------------------------------------------

    fn open_reader_bytes(data: &[u8]) -> ArchiveReader<'_> {
        let mut reader = ArchiveReader::new();
        reader
            .register_format_factory(&LhaReadFormatFactory)
            .unwrap();
        reader.open_memory(data).unwrap();
        reader
    }

    fn open_reader_chunked(data: Vec<u8>, chunk_size: usize) -> ArchiveReader<'static> {
        let mut reader = ArchiveReader::new();
        reader
            .register_format_factory(&LhaReadFormatFactory)
            .unwrap();
        let mut pos = 0usize;
        let src = CallbackReadSource::new(move |dst| {
            if pos >= data.len() {
                return Ok(0);
            }
            let take = (data.len() - pos).min(chunk_size).min(dst.len());
            dst[..take].copy_from_slice(&data[pos..pos + take]);
            pos += take;
            Ok(take)
        });
        reader.open_source(Box::new(src)).unwrap();
        reader
    }

    fn read_all_data(reader: &mut ArchiveReader<'_>) -> ArchiveResult<Vec<u8>> {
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

    fn build_header_0(
        method: &[u8; 5],
        filename: &[u8],
        origsize: u32,
        comp: &[u8],
        crc: Option<u16>,
        dos_time: u32,
        unix_ext: Option<(u32, u16, u16, u16)>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(method);
        let mut tmp4 = [0u8; 4];
        le32enc(&mut tmp4, comp.len() as u32);
        body.extend_from_slice(&tmp4);
        le32enc(&mut tmp4, origsize);
        body.extend_from_slice(&tmp4);
        le32enc(&mut tmp4, dos_time);
        body.extend_from_slice(&tmp4);
        body.push(0x20); // DOS attr
        body.push(0); // level 0
        body.push(filename.len() as u8);
        body.extend_from_slice(filename);
        if let Some(c) = crc {
            let mut tmp2 = [0u8; 2];
            le16enc(&mut tmp2, c);
            body.extend_from_slice(&tmp2);
            if let Some((mtime, mode, uid, gid)) = unix_ext {
                body.push(b'U');
                body.push(0);
                le32enc(&mut tmp4, mtime);
                body.extend_from_slice(&tmp4);
                le16enc(&mut tmp2, mode);
                body.extend_from_slice(&tmp2);
                le16enc(&mut tmp2, uid);
                body.extend_from_slice(&tmp2);
                le16enc(&mut tmp2, gid);
                body.extend_from_slice(&tmp2);
            }
        }
        let sum = lha_calcsum(0, &body);
        let mut out = Vec::new();
        out.push(body.len() as u8);
        out.push(sum);
        out.extend_from_slice(&body);
        out.extend_from_slice(comp);
        out
    }

    fn build_header_1(
        method: &[u8; 5],
        filename: &[u8],
        origsize: u32,
        comp: &[u8],
        crc: u16,
        dos_time: u32,
        ext_headers: &[(u8, &[u8])],
    ) -> Vec<u8> {
        // Build extended header chain (sizefield = 2)
        let mut ext_chain = Vec::new();
        for &(etype, edata) in ext_headers {
            let sz = (edata.len() + 3) as u16;
            ext_chain.extend_from_slice(&sz.to_le_bytes());
            ext_chain.push(etype);
            ext_chain.extend_from_slice(edata);
        }
        ext_chain.extend_from_slice(&0u16.to_le_bytes());

        // In level 1, skip_size (compsize field) includes extended header bytes AFTER the initial 2-byte next_size!
        let skip_size = (ext_chain.len() - 2 + comp.len()) as u32;

        let mut body = Vec::new();
        body.extend_from_slice(method);
        body.extend_from_slice(&skip_size.to_le_bytes());
        body.extend_from_slice(&origsize.to_le_bytes());
        body.extend_from_slice(&dos_time.to_le_bytes());
        body.push(0x20);
        body.push(1); // level 1
        body.push(filename.len() as u8);
        body.extend_from_slice(filename);
        body.extend_from_slice(&crc.to_le_bytes());
        body.push(b'U'); // creator OS
                         // The first 2 bytes of ext_chain are the `next header size` inside the fixed header
        body.extend_from_slice(&ext_chain[..2]);

        let sum = lha_calcsum(0, &body);
        let mut out = Vec::new();
        out.push(body.len() as u8);
        out.push(sum);
        out.extend_from_slice(&body);
        out.extend_from_slice(&ext_chain[2..]);
        out.extend_from_slice(comp);
        out
    }

    fn build_header_2(
        method: &[u8; 5],
        origsize: u32,
        comp: &[u8],
        crc: u16,
        unix_time: u32,
        ext_headers: &[(u8, &[u8])],
        add_pad: bool,
    ) -> Vec<u8> {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&0u16.to_le_bytes()); // placeholder header_size
        hdr.extend_from_slice(method);
        hdr.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&origsize.to_le_bytes());
        hdr.extend_from_slice(&unix_time.to_le_bytes());
        hdr.push(0x20);
        hdr.push(2); // level 2
        hdr.extend_from_slice(&crc.to_le_bytes());
        hdr.push(b'U');

        // First extended header: EXT_HEADER_CRC (0x00) with 2 zero bytes placeholder
        let crc_ext_size = 5u16; // 2 (size) + 1 (type) + 2 (crc)
        hdr.extend_from_slice(&crc_ext_size.to_le_bytes());
        hdr.push(EXT_HEADER_CRC);
        let crc_field_pos = hdr.len();
        hdr.extend_from_slice(&0u16.to_le_bytes());

        for &(etype, edata) in ext_headers {
            let sz = (edata.len() + 3) as u16;
            hdr.extend_from_slice(&sz.to_le_bytes());
            hdr.push(etype);
            hdr.extend_from_slice(edata);
        }
        hdr.extend_from_slice(&0u16.to_le_bytes()); // end of extended headers
        if add_pad {
            hdr.push(0x00);
        }

        let total_hdr_len = hdr.len() as u16;
        hdr[0..2].copy_from_slice(&total_hdr_len.to_le_bytes());
        let hcrc = lha_crc16(0, &hdr);
        hdr[crc_field_pos..crc_field_pos + 2].copy_from_slice(&hcrc.to_le_bytes());

        hdr.extend_from_slice(comp);
        hdr
    }

    fn build_header_3(
        method: &[u8; 5],
        origsize: u32,
        comp: &[u8],
        crc: u16,
        unix_time: u32,
        ext_headers: &[(u8, &[u8])],
    ) -> Vec<u8> {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&4u16.to_le_bytes()); // word size = 4
        hdr.extend_from_slice(method);
        hdr.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&origsize.to_le_bytes());
        hdr.extend_from_slice(&unix_time.to_le_bytes());
        hdr.push(0x20);
        hdr.push(3); // level 3
        hdr.extend_from_slice(&crc.to_le_bytes());
        hdr.push(b'U');
        hdr.extend_from_slice(&0u32.to_le_bytes()); // placeholder header_size

        // EXT_HEADER_CRC with 4-byte size field
        let crc_ext_size = 7u32; // 4 (size) + 1 (type) + 2 (crc)
        hdr.extend_from_slice(&crc_ext_size.to_le_bytes());
        hdr.push(EXT_HEADER_CRC);
        let crc_field_pos = hdr.len();
        hdr.extend_from_slice(&0u16.to_le_bytes());

        for &(etype, edata) in ext_headers {
            let sz = (edata.len() + 5) as u32;
            hdr.extend_from_slice(&sz.to_le_bytes());
            hdr.push(etype);
            hdr.extend_from_slice(edata);
        }
        hdr.extend_from_slice(&0u32.to_le_bytes());

        let total_hdr_len = hdr.len() as u32;
        hdr[H3_HEADER_SIZE_OFFSET..H3_HEADER_SIZE_OFFSET + 4]
            .copy_from_slice(&total_hdr_len.to_le_bytes());
        let hcrc = lha_crc16(0, &hdr);
        hdr[crc_field_pos..crc_field_pos + 2].copy_from_slice(&hcrc.to_le_bytes());

        hdr.extend_from_slice(comp);
        hdr
    }

    /// MSB-first bit writer for building test streams.
    struct BitWriter {
        out: Vec<u8>,
        cur: u8,
        used: u8,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                out: Vec::new(),
                cur: 0,
                used: 0,
            }
        }

        fn write_bits(&mut self, val: u32, n: usize) {
            for i in (0..n).rev() {
                let bit = ((val >> i) & 1) as u8;
                self.cur = (self.cur << 1) | bit;
                self.used += 1;
                if self.used == 8 {
                    self.out.push(self.cur);
                    self.cur = 0;
                    self.used = 0;
                }
            }
        }

        fn finish(mut self) -> Vec<u8> {
            if self.used > 0 {
                self.cur <<= 8 - self.used;
                self.out.push(self.cur);
            }
            self.out
        }
    }

    /// Build canonical MSB-first Huffman codes from bit-lengths (`0` = unused).
    fn canonical_codes(bitlens: &[u8]) -> Vec<(u32, usize)> {
        let mut counts = [0usize; 17];
        for &l in bitlens {
            if l > 0 {
                counts[usize::from(l)] += 1;
            }
        }
        let mut next_code = [0u32; 17];
        let mut code = 0u32;
        for bits in 1..=16 {
            code = (code + counts[bits - 1] as u32) << 1;
            next_code[bits] = code;
        }
        let mut codes = vec![(0u32, 0usize); bitlens.len()];
        for (i, &l) in bitlens.iter().enumerate() {
            if l > 0 {
                let lu = usize::from(l);
                codes[i] = (next_code[lu], lu);
                next_code[lu] += 1;
            }
        }
        codes
    }

    /// Build length-limited (<= 16 bits) Huffman bit lengths using package-merge / Kraft-valid tree.
    fn build_bitlens(freqs: &[usize]) -> Vec<u8> {
        let active: Vec<(usize, usize)> = freqs
            .iter()
            .enumerate()
            .filter(|&(_, &f)| f > 0)
            .map(|(i, &f)| (f, i))
            .collect();
        let mut lens = vec![0u8; freqs.len()];
        if active.len() <= 1 {
            return lens;
        }
        // Binary min-heap Huffman tree (depths <= 16 for our test sizes).
        #[derive(Eq, PartialEq)]
        enum Node {
            Leaf(usize),
            Branch(Box<Node>, Box<Node>),
        }
        let mut nodes: Vec<(usize, Node)> = active
            .into_iter()
            .map(|(f, i)| (f, Node::Leaf(i)))
            .collect();
        while nodes.len() > 1 {
            nodes.sort_by_key(|(f, _)| *f);
            let (f1, n1) = nodes.remove(0);
            let (f2, n2) = nodes.remove(0);
            nodes.push((f1 + f2, Node::Branch(Box::new(n1), Box::new(n2))));
        }
        fn assign(node: &Node, depth: u8, lens: &mut [u8]) {
            match node {
                Node::Leaf(i) => lens[*i] = depth,
                Node::Branch(l, r) => {
                    assign(l, depth + 1, lens);
                    assign(r, depth + 1, lens);
                }
            }
        }
        assign(&nodes[0].1, 0, &mut lens);
        lens
    }

    fn write_pt_bitlen(bw: &mut BitWriter, len: u8) {
        if len < 7 {
            bw.write_bits(u32::from(len), 3);
        } else {
            bw.write_bits(7, 3);
            for _ in 0..(len - 7) {
                bw.write_bits(1, 1);
            }
            bw.write_bits(0, 1);
        }
    }

    /// Encode a sequence of LZ77 tokens `(Lit(u8) | Match { dist, len })` as `-lh4-`/`-lh5-`/`-lh6-`/`-lh7-`.
    #[derive(Clone, Copy)]
    enum Token {
        Lit(u8),
        Match { dist: usize, len: usize },
    }

    fn encode_lzh_static(blocks: &[&[Token]], pos_pt_len_bits: usize) -> Vec<u8> {
        let mut bw = BitWriter::new();
        for &tokens in blocks {
            assert!(!tokens.is_empty());
            bw.write_bits(tokens.len() as u32, 16);

            let mut lt_freq = [0usize; LT_BITLEN_SIZE];
            let mut pt_freq = [0usize; 17];
            for &tok in tokens {
                match tok {
                    Token::Lit(b) => lt_freq[usize::from(b)] += 1,
                    Token::Match { dist, len } => {
                        lt_freq[256 + len - MINMATCH] += 1;
                        let pcode = if dist == 0 {
                            0
                        } else {
                            (usize::BITS - dist.leading_zeros()) as usize
                        };
                        pt_freq[pcode] += 1;
                    }
                }
            }

            let lt_lens = build_bitlens(&lt_freq);
            let lt_active: Vec<usize> = lt_freq
                .iter()
                .enumerate()
                .filter(|&(_, &f)| f > 0)
                .map(|(i, _)| i)
                .collect();

            // Write pre-literal table (pt for literal bitlengths) + literal table
            if lt_active.len() == 1 {
                // Fake pre-literal table (dummy) + fake literal table
                bw.write_bits(0, 5);
                bw.write_bits(0, 5);
                bw.write_bits(0, 9);
                bw.write_bits(lt_active[0] as u32, 9);
            } else {
                // Trim trailing zero bitlengths
                let lt_len_avail = lt_lens.iter().rposition(|&l| l > 0).map_or(0, |p| p + 1);
                // Encode lt_lens[..lt_len_avail] using symbols 0 (1 zero), 1 (3..18 zeros), 2 (20..531 zeros), len+2
                let mut pre_syms: Vec<(usize, u32, usize)> = Vec::new();
                let mut pre_freq = [0usize; PT_BITLEN_SIZE];
                let mut i = 0;
                while i < lt_len_avail {
                    if lt_lens[i] == 0 {
                        let mut run = 0;
                        while i + run < lt_len_avail && lt_lens[i + run] == 0 {
                            run += 1;
                        }
                        if run >= 20 {
                            let take = run.min(531);
                            pre_syms.push((2, (take - 20) as u32, 9));
                            pre_freq[2] += 1;
                            i += take;
                        } else if run >= 3 {
                            let take = run.min(18);
                            pre_syms.push((1, (take - 3) as u32, 4));
                            pre_freq[1] += 1;
                            i += take;
                        } else {
                            pre_syms.push((0, 0, 0));
                            pre_freq[0] += 1;
                            i += 1;
                        }
                    } else {
                        let sym = usize::from(lt_lens[i]) + 2;
                        pre_syms.push((sym, 0, 0));
                        pre_freq[sym] += 1;
                        i += 1;
                    }
                }
                let pre_active: Vec<usize> = pre_freq
                    .iter()
                    .enumerate()
                    .filter(|&(_, &f)| f > 0)
                    .map(|(i, _)| i)
                    .collect();
                if pre_active.len() == 1 {
                    bw.write_bits(0, 5);
                    bw.write_bits(pre_active[0] as u32, 5);
                    bw.write_bits(lt_len_avail as u32, 9);
                    // Each symbol takes 0 bits in fake table, only extra bits for 1/2
                    for &(_, extra, ebits) in &pre_syms {
                        if ebits > 0 {
                            bw.write_bits(extra, ebits);
                        }
                    }
                } else {
                    let pre_lens = build_bitlens(&pre_freq);
                    let pre_codes = canonical_codes(&pre_lens);
                    let pre_len_avail = pre_lens
                        .iter()
                        .rposition(|&l| l > 0)
                        .map_or(0, |p| p + 1)
                        .max(3);
                    bw.write_bits(pre_len_avail as u32, 5);
                    for &bl in pre_lens.iter().take(3) {
                        write_pt_bitlen(&mut bw, bl);
                    }
                    bw.write_bits(0, 2); // 0 skipped zeros after index 2
                    for &bl in pre_lens.iter().take(pre_len_avail).skip(3) {
                        write_pt_bitlen(&mut bw, bl);
                    }
                    bw.write_bits(lt_len_avail as u32, 9);
                    for &(sym, extra, ebits) in &pre_syms {
                        let (c, bits) = pre_codes[sym];
                        bw.write_bits(c, bits);
                        if ebits > 0 {
                            bw.write_bits(extra, ebits);
                        }
                    }
                }
            }

            // Write position table
            let pt_active: Vec<usize> = pt_freq
                .iter()
                .enumerate()
                .filter(|&(_, &f)| f > 0)
                .map(|(i, _)| i)
                .collect();
            let pt_codes = if pt_active.len() <= 1 {
                bw.write_bits(0, pos_pt_len_bits);
                bw.write_bits(
                    pt_active.first().copied().unwrap_or(0) as u32,
                    pos_pt_len_bits,
                );
                vec![(0u32, 0usize); 17]
            } else {
                let pt_lens = build_bitlens(&pt_freq);
                let pt_len_avail = pt_lens.iter().rposition(|&l| l > 0).map_or(0, |p| p + 1);
                bw.write_bits(pt_len_avail as u32, pos_pt_len_bits);
                for &bl in pt_lens.iter().take(pt_len_avail) {
                    write_pt_bitlen(&mut bw, bl);
                }
                canonical_codes(&pt_lens)
            };

            let lt_codes = if lt_active.len() == 1 {
                vec![(0u32, 0usize); LT_BITLEN_SIZE]
            } else {
                canonical_codes(&lt_lens)
            };

            // Emit encoded tokens
            for &tok in tokens {
                match tok {
                    Token::Lit(b) => {
                        let (c, bits) = lt_codes[usize::from(b)];
                        bw.write_bits(c, bits);
                    }
                    Token::Match { dist, len } => {
                        let (c, bits) = lt_codes[256 + len - MINMATCH];
                        bw.write_bits(c, bits);
                        let pcode = if dist == 0 {
                            0
                        } else {
                            (usize::BITS - dist.leading_zeros()) as usize
                        };
                        let (pc, pbits) = pt_codes[pcode];
                        bw.write_bits(pc, pbits);
                        if pcode > 1 {
                            let extra_bits = pcode - 1;
                            let mask = (1usize << extra_bits) - 1;
                            bw.write_bits((dist & mask) as u32, extra_bits);
                        }
                    }
                }
            }
        }
        bw.finish()
    }

    /// Encode tokens using `-lh1-` (exact lockstep adaptive tree + fixed offset prefix).
    fn encode_lh1(tokens: &[Token]) -> Vec<u8> {
        // Build reverse prefix codes for LH1_D_CODE / LH1_D_LEN
        let mut p_code = [0u32; 64];
        let mut p_len = [0usize; 64];
        for i in 0..256usize {
            let sym = usize::from(LH1_D_CODE[i]);
            let len = usize::from(LH1_D_LEN[i]);
            p_code[sym] = (i >> (8 - len)) as u32;
            p_len[sym] = len;
        }

        let mut dec = Lh1Decoder::new(0);
        let mut bw = BitWriter::new();
        for &tok in tokens {
            let sym = match tok {
                Token::Lit(b) => usize::from(b),
                Token::Match { len, .. } => 256 + len - MINMATCH,
            };
            // Walk from leaf to root to collect path bits
            let mut bits = Vec::new();
            let mut node = dec.prnt[sym + LH1_T];
            while node != LH1_R {
                let parent = dec.prnt[node];
                let left = dec.son[parent];
                bits.push(if node == left { 0u32 } else { 1u32 });
                node = parent;
            }
            for &b in bits.iter().rev() {
                bw.write_bits(b, 1);
            }
            dec.update(sym);

            if let Token::Match { dist, .. } = tok {
                let upper = dist >> 6;
                let lower = dist & 0x3F;
                bw.write_bits(p_code[upper], p_len[upper]);
                bw.write_bits(lower as u32, 6);
            }
        }
        bw.finish()
    }

    /// Encode tokens using `-lh2-` (lockstep dual dynamic Huffman trees).
    fn encode_lh2(tokens: &[Token]) -> Vec<u8> {
        fn write_dyn_sym(tree: &mut Lh2DynTree, sym: usize, bw: &mut BitWriter) {
            let mut bits = Vec::new();
            let mut node = tree.s_node[sym];
            while node != 0 {
                let parent = tree.parent[node];
                let left = tree.child[parent] as usize;
                // bit 0 -> left, bit 1 -> left - 1
                bits.push(if node == left { 0u32 } else { 1u32 });
                node = parent;
            }
            for &b in bits.iter().rev() {
                bw.write_bits(b, 1);
            }
            tree.update(sym);
        }

        let mut c_tree = Lh2DynTree::new_full(LH2_N_CHAR);
        let mut p_tree = Lh2DynTree::new_single(LH2_NP);
        let mut bw = BitWriter::new();
        let mut total_out = 0u64;
        let mut next_count = 64u64;

        for &tok in tokens {
            while total_out > next_count && next_count < LH2_WINDOW_SIZE as u64 {
                p_tree.make_new_node((next_count / 64) as usize);
                next_count += 64;
            }
            match tok {
                Token::Lit(b) => {
                    write_dyn_sym(&mut c_tree, usize::from(b), &mut bw);
                    total_out += 1;
                }
                Token::Match { dist, len } => {
                    let sym = 256 + len - MINMATCH;
                    if sym >= LH2_N1 {
                        write_dyn_sym(&mut c_tree, LH2_N1, &mut bw);
                        bw.write_bits((sym - LH2_N1) as u32, 8);
                    } else {
                        write_dyn_sym(&mut c_tree, sym, &mut bw);
                    }
                    let upper = dist >> 6;
                    let lower = dist & 0x3F;
                    write_dyn_sym(&mut p_tree, upper, &mut bw);
                    bw.write_bits(lower as u32, 6);
                    total_out += len as u64;
                }
            }
        }
        bw.finish()
    }

    /// Encode tokens using `-lh3-` (static block Huffman with custom or fixed position table).
    fn encode_lh3(tokens: &[Token], use_custom_p: bool) -> Vec<u8> {
        let mut bw = BitWriter::new();
        bw.write_bits(tokens.len() as u32, 16);

        let mut c_freq = [0usize; LH3_N1];
        let mut p_freq = [0usize; LH3_NP];
        for &tok in tokens {
            match tok {
                Token::Lit(b) => c_freq[usize::from(b)] += 1,
                Token::Match { dist, len } => {
                    let sym = (256 + len - MINMATCH).min(LH3_N1 - 1);
                    c_freq[sym] += 1;
                    p_freq[dist >> 6] += 1;
                }
            }
        }

        let c_active: Vec<usize> = c_freq
            .iter()
            .enumerate()
            .filter(|&(_, &f)| f > 0)
            .map(|(i, _)| i)
            .collect();
        let c_codes = if c_active.len() == 1 {
            // [1, 1, 1] escape for single-symbol table (1 flag bit + 4-bit LENFIELD = 0 => 0+1 = 1)
            for _ in 0..3 {
                bw.write_bits(1, 1);
                bw.write_bits(0, 4);
            }
            bw.write_bits(c_active[0] as u32, 9);
            vec![(0u32, 0usize); LH3_N1]
        } else {
            let c_lens = build_bitlens(&c_freq);
            for &bl in &c_lens {
                if bl == 0 {
                    bw.write_bits(0, 1);
                } else {
                    bw.write_bits(1, 1);
                    bw.write_bits(u32::from(bl - 1), 4);
                }
            }
            canonical_codes(&c_lens)
        };

        let p_active: Vec<usize> = p_freq
            .iter()
            .enumerate()
            .filter(|&(_, &f)| f > 0)
            .map(|(i, _)| i)
            .collect();
        let p_codes = if use_custom_p {
            bw.write_bits(1, 1);
            if p_active.len() <= 1 {
                // [1, 1, 1] escape for single-symbol position table (4-bit LENFIELD = 1) + 7-bit symbol
                for _ in 0..3 {
                    bw.write_bits(1, 4);
                }
                let sym = p_active.first().copied().unwrap_or(0);
                bw.write_bits(sym as u32, 7);
                vec![(0u32, 0usize); LH3_NP]
            } else {
                let p_lens = build_bitlens(&p_freq);
                for &bl in &p_lens {
                    bw.write_bits(u32::from(bl), 4);
                }
                canonical_codes(&p_lens)
            }
        } else {
            bw.write_bits(0, 1);
            canonical_codes(&LH3_FIXED_P_LEN)
        };

        for &tok in tokens {
            match tok {
                Token::Lit(b) => {
                    let (c, bits) = c_codes[usize::from(b)];
                    bw.write_bits(c, bits);
                }
                Token::Match { dist, len } => {
                    let raw = 256 + len - MINMATCH;
                    if raw >= LH3_N1 - 1 {
                        let (c, bits) = c_codes[LH3_N1 - 1];
                        bw.write_bits(c, bits);
                        bw.write_bits((raw - (LH3_N1 - 1)) as u32, 8);
                    } else {
                        let (c, bits) = c_codes[raw];
                        bw.write_bits(c, bits);
                    }
                    let upper = dist >> 6;
                    let lower = dist & 0x3F;
                    let (pc, pbits) = p_codes[upper];
                    bw.write_bits(pc, pbits);
                    bw.write_bits(lower as u32, 6);
                }
            }
        }
        bw.finish()
    }

    /// Encode tokens as LArc `-lzs-` (pos is absolute ring index starting at LZS_INIT_POS).
    fn encode_lzs(items: &[LzsItem]) -> Vec<u8> {
        let mut bw = BitWriter::new();
        for &item in items {
            match item {
                LzsItem::Lit(b) => {
                    bw.write_bits(1, 1);
                    bw.write_bits(u32::from(b), 8);
                }
                LzsItem::Match { ring_pos, len } => {
                    assert!((2..=17).contains(&len));
                    bw.write_bits(0, 1);
                    bw.write_bits((ring_pos & LZS_WINDOW_MASK) as u32, 11);
                    bw.write_bits((len - 2) as u32, 4);
                }
            }
        }
        bw.finish()
    }

    #[derive(Clone, Copy)]
    enum LzsItem {
        Lit(u8),
        Match { ring_pos: usize, len: usize },
    }

    /// Encode items as LArc `-lz5-` (pos is absolute ring index in 4 KiB preset ring).
    fn encode_lz5(items: &[LzsItem]) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in items.chunks(8) {
            let mut flags = 0u8;
            let mut body = Vec::new();
            for (bit, &item) in chunk.iter().enumerate() {
                match item {
                    LzsItem::Lit(b) => {
                        flags |= 1 << bit;
                        body.push(b);
                    }
                    LzsItem::Match { ring_pos, len } => {
                        assert!((3..=18).contains(&len));
                        let pos = ring_pos & LZ5_WINDOW_MASK;
                        body.push((pos & 0xFF) as u8);
                        body.push((((pos >> 4) & 0xF0) | ((len - 3) & 0x0F)) as u8);
                    }
                }
            }
            out.push(flags);
            out.extend_from_slice(&body);
        }
        out
    }

    // -----------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------

    #[test]
    fn crc16_matches_arc_standard_and_streaming() {
        assert_eq!(lha_crc16(0, b""), 0);
        assert_eq!(lha_crc16(0, b"123456789"), 0xBB3D);
        // Incremental matches one-shot for odd and even splits
        let full = lha_crc16(0, b"The quick brown fox jumps over the lazy dog");
        let part1 = lha_crc16(0, b"The quick brown");
        let part2 = lha_crc16(part1, b" fox jumps over the lazy dog");
        assert_eq!(full, part2);
        // Spot-check C lookup table entries
        assert_eq!(CRC16_TBL[0][1], 0xC0C1);
        assert_eq!(CRC16_TBL[1][1], 0x9001);
        assert_eq!(CRC16_TBL[0][255], 0x4040);
        assert_eq!(CRC16_TBL[1][255], 0xF041);
    }

    #[test]
    fn header_format_check_and_bidding() {
        // Valid methods across allowed levels
        for method in [
            b"-lh0-", b"-lh1-", b"-lh2-", b"-lh3-", b"-lh4-", b"-lh5-", b"-lh6-", b"-lh7-",
            b"-lhd-",
        ] {
            for level in 0u8..=3 {
                let mut h = [0u8; H_SIZE];
                h[0] = 24;
                h[2..7].copy_from_slice(method);
                h[H_LEVEL_OFFSET] = level;
                assert_eq!(lha_check_header_format(&h), 0);
            }
            // Level 4 is invalid
            let mut h = [0u8; H_SIZE];
            h[0] = 24;
            h[2..7].copy_from_slice(method);
            h[H_LEVEL_OFFSET] = 4;
            assert_ne!(lha_check_header_format(&h), 0);
        }
        // LArc methods valid only at level 0
        for method in [b"-lzs-", b"-lz4-", b"-lz5-"] {
            let mut h = [0u8; H_SIZE];
            h[0] = 24;
            h[2..7].copy_from_slice(method);
            h[H_LEVEL_OFFSET] = 0;
            assert_eq!(lha_check_header_format(&h), 0);
            h[H_LEVEL_OFFSET] = 1;
            assert_ne!(lha_check_header_format(&h), 0);
        }
        // Invalid "-lhs-" rejected
        let mut bad = [0u8; H_SIZE];
        bad[0] = 24;
        bad[2..7].copy_from_slice(b"-lhs-");
        assert_ne!(lha_check_header_format(&bad), 0);

        // Leading 0 byte (EOF marker) rejected
        let mut z = [0u8; H_SIZE];
        z[2..7].copy_from_slice(b"-lh0-");
        assert_ne!(lha_check_header_format(&z), 0);
    }

    #[test]
    fn header_0_store_unix_ext_and_no_crc() {
        let payload1 = b"Hello from level 0!";
        let crc1 = lha_crc16(0, payload1);
        let dos = unix_to_dos(1_700_000_000);
        let mut archive = build_header_0(
            b"-lh0-",
            b"dir\\file1.txt",
            payload1.len() as u32,
            payload1,
            Some(crc1),
            dos,
            Some((1_710_000_000, (AE_IFREG | 0o750) as u16, 1000, 1001)),
        );
        // Entry 2: level 0 without CRC (extdsize == -2) using -lz4- store
        let payload2 = b"No CRC LArc lz4 entry";
        archive.extend_from_slice(&build_header_0(
            b"-lz4-",
            b"sub\\no_crc.bin",
            payload2.len() as u32,
            payload2,
            None,
            dos,
            None,
        ));
        archive.push(0); // end-of-archive marker

        let mut reader = open_reader_bytes(&archive);
        let (e1, st1) = reader.next_header().unwrap().unwrap();
        assert_eq!(st1, ArchiveStatus::Ok);
        assert_eq!(e1.pathname(), Some("dir/file1.txt")); // backslash converted!
        assert_eq!(e1.size(), payload1.len() as i64);
        assert_eq!(e1.mode(), AE_IFREG | 0o750);
        assert_eq!(e1.uid(), 1000);
        assert_eq!(e1.gid(), 1001);
        assert_eq!(e1.mtime(), 1_710_000_000);
        assert_eq!(reader.format_name(), Some("lha -lh0-"));
        assert_eq!(read_all_data(&mut reader).unwrap(), payload1);

        let (e2, st2) = reader.next_header().unwrap().unwrap();
        assert_eq!(st2, ArchiveStatus::Ok);
        assert_eq!(e2.pathname(), Some("sub/no_crc.bin"));
        assert_eq!(e2.mode(), AE_IFREG | 0o666);
        assert_eq!(reader.format_name(), Some("lha -lz4-"));
        assert_eq!(read_all_data(&mut reader).unwrap(), payload2);

        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn header_1_extended_headers_unix_metadata_and_symlink() {
        let payload = b"Level 1 payload data";
        let crc = lha_crc16(0, payload);
        let dos = unix_to_dos(1_700_000_000);

        let dir_ext = b"alpha\xffbeta\xff";
        let mode_ext = ((AE_IFREG | 0o644) as u16).to_le_bytes();
        let mut gid_uid = [0u8; 4];
        le16enc(&mut gid_uid[0..2], 200);
        le16enc(&mut gid_uid[2..4], 100);
        let mtime_ext = 1_720_000_123u32.to_le_bytes();

        let mut archive = build_header_1(
            b"-lh0-",
            b"note.txt",
            payload.len() as u32,
            payload,
            crc,
            dos,
            &[
                (EXT_DIRECTORY, dir_ext),
                (EXT_UNIX_MODE, &mode_ext),
                (EXT_UNIX_GID_UID, &gid_uid),
                (EXT_UNIX_UNAME, b"alice"),
                (EXT_UNIX_GNAME, b"staff"),
                (EXT_UNIX_MTIME, &mtime_ext),
            ],
        );

        // Symlink entry in level 1
        let sym_mode = ((AE_IFLNK | 0o777) as u16).to_le_bytes();
        archive.extend_from_slice(&build_header_1(
            b"-lh0-",
            b"link_name|../target/file.txt",
            0,
            b"",
            0,
            dos,
            &[(EXT_UNIX_MODE, &sym_mode)],
        ));
        archive.push(0);

        let mut reader = open_reader_bytes(&archive);
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("alpha/beta/note.txt"));
        assert_eq!(e1.mode(), AE_IFREG | 0o644);
        assert_eq!(e1.uid(), 100);
        assert_eq!(e1.gid(), 200);
        assert_eq!(e1.uname(), Some("alice"));
        assert_eq!(e1.gname(), Some("staff"));
        assert_eq!(e1.mtime(), 1_720_000_123);
        assert_eq!(read_all_data(&mut reader).unwrap(), payload);

        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("link_name"));
        assert_eq!(e2.symlink(), Some("../target/file.txt"));
        assert_eq!(e2.filetype(), AE_IFLNK);
        assert!(!e2.size_is_set());
        // Verify uname/gname were cleared from previous entry
        assert_eq!(e2.uname(), None);
        assert_eq!(e2.gname(), None);

        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn header_2_crc_padding_timestamps_filesize_and_dos_ro() {
        let payload = b"Level 2 with NTFS timestamps & padding";
        let crc = lha_crc16(0, payload);

        let mut ts_ext = [0u8; 24];
        le64enc(&mut ts_ext[0..8], unix_to_ntfs(1_700_000_001, 123_456_700));
        le64enc(&mut ts_ext[8..16], unix_to_ntfs(1_700_000_002, 234_567_800));
        le64enc(
            &mut ts_ext[16..24],
            unix_to_ntfs(1_700_000_003, 345_678_900),
        );

        let mut fsize_ext = [0u8; 16];
        le64enc(&mut fsize_ext[0..8], payload.len() as u64);
        le64enc(&mut fsize_ext[8..16], payload.len() as u64);

        let dos_ro = 1u16.to_le_bytes(); // read-only DOS attr

        let mut archive = build_header_2(
            b"-lh0-",
            0, // overridden by EXT_FILESIZE
            payload,
            crc,
            1_600_000_000,
            &[
                (EXT_FILENAME, b"readonly.dat"),
                (EXT_TIMESTAMP, &ts_ext),
                (EXT_FILESIZE, &fsize_ext),
                (EXT_DOS_ATTR, &dos_ro),
            ],
            true, // 1-byte header padding included in CRC
        );

        // Add directory entry (-lhd-)
        archive.extend_from_slice(&build_header_2(
            b"-lhd-",
            0,
            b"",
            0,
            1_700_000_010,
            &[(EXT_DIRECTORY, b"mydir\xff")],
            false,
        ));
        archive.push(0);

        let mut reader = open_reader_bytes(&archive);
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("readonly.dat"));
        assert_eq!(e1.mode(), AE_IFREG | 0o444); // write bits cleared by DOS read-only
        assert_eq!(e1.size(), payload.len() as i64);
        assert_eq!(e1.birthtime(), 1_700_000_001);
        assert_eq!(e1.birthtime_nsec(), 123_456_700);
        assert_eq!(e1.ctime(), 1_700_000_001);
        assert_eq!(e1.mtime(), 1_700_000_002);
        assert_eq!(e1.mtime_nsec(), 234_567_800);
        assert_eq!(e1.atime(), 1_700_000_003);
        assert_eq!(e1.atime_nsec(), 345_678_900);
        assert_eq!(read_all_data(&mut reader).unwrap(), payload);

        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("mydir/"));
        assert_eq!(e2.filetype(), AE_IFDIR);
        assert!(!e2.size_is_set());
        assert_eq!(reader.format_name(), Some("lha -lhd-"));
        assert!(read_all_data(&mut reader).unwrap().is_empty());

        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn header_3_utf16_and_codepage_and_new_attr() {
        let payload = b"Level 3 UTF-16 & NEW_ATTR";
        let crc = lha_crc16(0, payload);

        // UTF-16LE directory "日本語/" with 0xFFFF delimiter
        let mut dir_u16 = Vec::new();
        for u in "日本語".encode_utf16() {
            dir_u16.extend_from_slice(&u.to_le_bytes());
        }
        dir_u16.extend_from_slice(&0xFFFFu16.to_le_bytes());

        // UTF-16LE filename "テスト.txt"
        let mut fname_u16 = Vec::new();
        for u in "テスト.txt".encode_utf16() {
            fname_u16.extend_from_slice(&u.to_le_bytes());
        }

        let mut new_attr = [0u8; 20];
        le32enc(&mut new_attr[0..4], AE_IFREG | 0o600);
        le32enc(&mut new_attr[4..8], 500); // gid
        le32enc(&mut new_attr[8..12], 501); // uid
        le32enc(&mut new_attr[12..16], 1_700_001_000); // birthtime
        le32enc(&mut new_attr[16..20], 1_700_002_000); // atime

        let mut archive = build_header_3(
            b"-lh0-",
            payload.len() as u32,
            payload,
            crc,
            1_700_003_000,
            &[
                (EXT_UTF16_DIRECTORY, &dir_u16),
                (EXT_UTF16_FILENAME, &fname_u16),
                (EXT_NEW_ATTR, &new_attr),
            ],
        );

        // Second entry with CP65001 (UTF-8) codepage header
        let cp65001 = 65001u32.to_le_bytes();
        archive.extend_from_slice(&build_header_3(
            b"-lh0-",
            3,
            b"abc",
            lha_crc16(0, b"abc"),
            1_700_004_000,
            &[
                (EXT_CODEPAGE, &cp65001),
                (EXT_FILENAME, "café.txt".as_bytes()),
            ],
        ));
        archive.push(0);

        let mut reader = open_reader_bytes(&archive);
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("日本語/テスト.txt"));
        assert_eq!(e1.mode(), AE_IFREG | 0o600);
        assert_eq!(e1.uid(), 501);
        assert_eq!(e1.gid(), 500);
        assert_eq!(e1.birthtime(), 1_700_001_000);
        assert_eq!(e1.atime(), 1_700_002_000);
        assert_eq!(read_all_data(&mut reader).unwrap(), payload);

        let (e2, _) = reader.next_header().unwrap().unwrap();
        let expected_cafe = if cfg!(target_os = "macos") {
            "cafe\u{0301}.txt"
        } else {
            "caf\u{00E9}.txt"
        };
        assert_eq!(e2.pathname(), Some(expected_cafe));
        assert_eq!(read_all_data(&mut reader).unwrap(), b"abc");
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn sfx_pe_archive_and_read_data_skip() {
        let mut sfx = Vec::new();
        sfx.extend_from_slice(b"MZ");
        sfx.extend_from_slice(&vec![0x90u8; 5000]); // PE stub > 4096 bytes
        let d1 = b"first skipped entry data";
        let d2 = b"second read entry data";
        sfx.extend_from_slice(&build_header_2(
            b"-lh0-",
            d1.len() as u32,
            d1,
            lha_crc16(0, d1),
            1_700_000_000,
            &[(EXT_FILENAME, b"skip.me")],
            false,
        ));
        sfx.extend_from_slice(&build_header_2(
            b"-lh0-",
            d2.len() as u32,
            d2,
            lha_crc16(0, d2),
            1_700_000_001,
            &[(EXT_FILENAME, b"read.me")],
            false,
        ));
        sfx.push(0);

        let mut reader = open_reader_bytes(&sfx);
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("skip.me"));
        // Skip first entry without reading its payload
        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("read.me"));
        assert_eq!(read_all_data(&mut reader).unwrap(), d2);
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn hdrcharset_option_cp437_and_empty_error() {
        let mut reader = ArchiveReader::new();
        reader
            .register_format_factory(&LhaReadFormatFactory)
            .unwrap();
        assert!(reader
            .set_format_option(Some("lha"), Some("hdrcharset"), Some(""))
            .is_err());

        // CP437 0x82 = 'é'
        let payload = b"ok";
        let mut archive = build_header_0(
            b"-lh0-",
            b"caf\x82.txt",
            payload.len() as u32,
            payload,
            Some(lha_crc16(0, payload)),
            unix_to_dos(1_700_000_000),
            None,
        );
        archive.push(0);

        let mut reader = ArchiveReader::new();
        reader
            .register_format_factory(&LhaReadFormatFactory)
            .unwrap();
        reader
            .set_format_option(Some("lha"), Some("hdrcharset"), Some("CP437"))
            .unwrap();
        reader.open_memory(&archive).unwrap();
        let (e, _) = reader.next_header().unwrap().unwrap();
        let expected_cafe = if cfg!(target_os = "macos") {
            "cafe\u{0301}.txt"
        } else {
            "caf\u{00E9}.txt"
        };
        assert_eq!(e.pathname(), Some(expected_cafe));
        assert_eq!(read_all_data(&mut reader).unwrap(), payload);
    }

    #[test]
    fn data_crc_mismatch_emits_warn_and_continues() {
        let d1 = b"corrupted payload";
        let bad_crc = lha_crc16(0, d1) ^ 0xFFFF;
        let d2 = b"healthy second file";
        let mut archive = build_header_2(
            b"-lh0-",
            d1.len() as u32,
            d1,
            bad_crc,
            1_700_000_000,
            &[(EXT_FILENAME, b"bad.bin")],
            false,
        );
        archive.extend_from_slice(&build_header_2(
            b"-lh0-",
            d2.len() as u32,
            d2,
            lha_crc16(0, d2),
            1_700_000_001,
            &[(EXT_FILENAME, b"good.bin")],
            false,
        ));
        archive.push(0);

        let mut reader = open_reader_bytes(&archive);
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("bad.bin"));
        let err = read_all_data(&mut reader).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Warn);

        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("good.bin"));
        assert_eq!(read_all_data(&mut reader).unwrap(), d2);
    }

    #[test]
    fn decompress_lh4_lh5_lh6_lh7_streaming_and_rle() {
        // Test lh4 (4 KiB), lh5 (8 KiB), lh6 (32 KiB), lh7 (64 KiB)
        // Including:
        // - literals
        // - overlapping RLE matches (dist=0 -> repeat last byte, dist=2 -> ABCABC...)
        // - large distances for lh6 (> 16 KiB) and lh7 (> 32 KiB)
        // - fake single-symbol table block
        // - multi-block stream
        // - 1-byte chunked streaming input!

        // Build a synthetic token stream + expected output for lh4/lh5
        let mut tokens_b1 = Vec::new();
        let mut expected = Vec::new();
        for &b in b"Hello, LHA! " {
            tokens_b1.push(Token::Lit(b));
            expected.push(b);
        }
        // Copy "Hello, LHA! " (dist = 11, len = 12)
        tokens_b1.push(Token::Match { dist: 11, len: 12 });
        expected.extend_from_slice(b"Hello, LHA! ");
        // RLE repeat '!' via dist = 0 after literal '!'
        tokens_b1.push(Token::Lit(b'!'));
        expected.push(b'!');
        tokens_b1.push(Token::Match { dist: 0, len: 30 });
        expected.extend_from_slice(&[b'!'; 30]);
        // Overlapping 3-byte cycle "XYZ" repeated 15 bytes (dist = 2, len = 15)
        for &b in b"XYZ" {
            tokens_b1.push(Token::Lit(b));
            expected.push(b);
        }
        tokens_b1.push(Token::Match { dist: 2, len: 15 });
        for _ in 0..5 {
            expected.extend_from_slice(b"XYZ");
        }
        // Block 2: single-symbol fake table (16 copies of 'Q')
        let tokens_b2 = vec![Token::Lit(b'Q'); 16];
        expected.extend_from_slice(&[b'Q'; 16]);

        for &(method, pbits) in &[(b"-lh4-", 4usize), (b"-lh5-", 4usize)] {
            let comp = encode_lzh_static(&[&tokens_b1, &tokens_b2], pbits);
            let mut archive = build_header_2(
                method,
                expected.len() as u32,
                &comp,
                lha_crc16(0, &expected),
                1_700_000_000,
                &[(EXT_FILENAME, b"test.bin")],
                false,
            );
            archive.push(0);

            // Stream 1 byte at a time to stress state-machine suspension/resume!
            let mut reader = open_reader_chunked(archive, 1);
            let (e, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e.size(), expected.len() as i64);
            let got = read_all_data(&mut reader).unwrap();
            assert_eq!(got, expected);
            assert!(reader.next_header().unwrap().is_none());
        }

        // Large-distance test for lh6 (dist = 20_000) and lh7 (dist = 40_000)
        for &(method, far_dist) in &[(b"-lh6-", 20_000usize), (b"-lh7-", 40_000usize)] {
            let mut toks = Vec::new();
            let mut exp = Vec::new();
            let pattern = b"FAR_BACK_REFERENCE_PATTERN_123456";
            for &b in pattern {
                toks.push(Token::Lit(b));
                exp.push(b);
            }
            // Emit `far_dist + 1 - pattern.len()` filler bytes using RLE of 'a'
            let pad_needed = (far_dist + 1) - pattern.len();
            toks.push(Token::Lit(b'a'));
            exp.push(b'a');
            let mut rem = pad_needed - 1;
            while rem >= MINMATCH {
                let run = rem.min(MAXMATCH);
                toks.push(Token::Match { dist: 0, len: run });
                exp.extend(std::iter::repeat_n(b'a', run));
                rem -= run;
            }
            for _ in 0..rem {
                toks.push(Token::Lit(b'a'));
                exp.push(b'a');
            }
            // Now reference `pattern` at distance `far_dist`!
            toks.push(Token::Match {
                dist: far_dist,
                len: pattern.len(),
            });
            exp.extend_from_slice(pattern);

            let comp = encode_lzh_static(&[&toks], 5);
            let mut archive = build_header_2(
                method,
                exp.len() as u32,
                &comp,
                lha_crc16(0, &exp),
                1_700_000_000,
                &[(EXT_FILENAME, b"far.bin")],
                false,
            );
            archive.push(0);

            let mut reader = open_reader_chunked(archive, 7);
            let (e, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e.size(), exp.len() as i64);
            let got = read_all_data(&mut reader).unwrap();
            assert_eq!(got, exp);
        }
    }

    #[test]
    fn decompress_lh1_dynamic_huffman_and_rle() {
        let mut toks = Vec::new();
        let mut expected = Vec::new();
        // Start with reference to pre-filled spaces in window (dist = 5, len = 4)
        toks.push(Token::Match { dist: 5, len: 4 });
        expected.extend_from_slice(b"    ");
        for &b in b"LH1 dynamic Huffman test! " {
            toks.push(Token::Lit(b));
            expected.push(b);
        }
        // Repeat the phrase from distance 25
        toks.push(Token::Match { dist: 25, len: 26 });
        expected.extend_from_slice(b"LH1 dynamic Huffman test! ");
        // Overlapping RLE match of max lh1 match length 60
        toks.push(Token::Lit(b'#'));
        expected.push(b'#');
        toks.push(Token::Match { dist: 0, len: 60 });
        expected.extend_from_slice(&[b'#'; 60]);
        // Larger distance > 512
        for i in 0..700usize {
            let b = b'A' + (i % 26) as u8;
            toks.push(Token::Lit(b));
            expected.push(b);
        }
        let target_off = expected.len() - 600;
        toks.push(Token::Match { dist: 599, len: 40 });
        let slice = expected[target_off..target_off + 40].to_vec();
        expected.extend_from_slice(&slice);

        let comp = encode_lh1(&toks);
        let mut archive = build_header_1(
            b"-lh1-",
            b"lh1.txt",
            expected.len() as u32,
            &comp,
            lha_crc16(0, &expected),
            unix_to_dos(1_700_000_000),
            &[],
        );
        archive.push(0);

        let mut reader = open_reader_chunked(archive, 3);
        let (e, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("lh1.txt"));
        assert_eq!(reader.format_name(), Some("lha -lh1-"));
        let got = read_all_data(&mut reader).unwrap();
        assert_eq!(got, expected);
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn decompress_lh2_dual_dynamic_huffman_and_extended_length() {
        let mut toks = Vec::new();
        let mut expected = Vec::new();
        // Produce > 512 bytes so p_tree grows across multiple 64-byte thresholds!
        for i in 0..300usize {
            let b = b'a' + (i % 26) as u8;
            toks.push(Token::Lit(b));
            expected.push(b);
        }
        // Standard match (< 32) from distance 200
        let pos1 = expected.len() - 201;
        toks.push(Token::Match { dist: 200, len: 20 });
        let s1 = expected[pos1..pos1 + 20].to_vec();
        expected.extend_from_slice(&s1);

        // Extended match (>= 32, exercises sym == 285 + 8-bit extra!) with RLE overlap
        toks.push(Token::Lit(b'*'));
        expected.push(b'*');
        toks.push(Token::Match { dist: 0, len: 100 });
        expected.extend_from_slice(&[b'*'; 100]);

        // Match referencing across grown p_tree (dist = 350 -> upper = 5)
        let pos2 = expected.len() - 351;
        toks.push(Token::Match { dist: 350, len: 45 });
        let s2 = expected[pos2..pos2 + 45].to_vec();
        expected.extend_from_slice(&s2);

        let comp = encode_lh2(&toks);
        let mut archive = build_header_2(
            b"-lh2-",
            expected.len() as u32,
            &comp,
            lha_crc16(0, &expected),
            1_700_000_000,
            &[(EXT_FILENAME, b"lh2.bin")],
            false,
        );
        archive.push(0);

        let mut reader = open_reader_chunked(archive, 5);
        let (e, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("lh2.bin"));
        assert_eq!(reader.format_name(), Some("lha -lh2-"));
        let got = read_all_data(&mut reader).unwrap();
        assert_eq!(got, expected);
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn decompress_lh3_fixed_and_custom_position_tables() {
        let mut toks = Vec::new();
        let mut expected = Vec::new();
        for &b in b"LH3 static Huffman block test! " {
            toks.push(Token::Lit(b));
            expected.push(b);
        }
        // Short match (dist = 30, len = 15)
        toks.push(Token::Match { dist: 30, len: 15 });
        let s = expected[expected.len() - 31..expected.len() - 31 + 15].to_vec();
        expected.extend_from_slice(&s);
        // Extended match (>= 32 -> sym 285 + 8 bits) at dist = 200 (upper = 3)
        for i in 0..200usize {
            let b = b'0' + (i % 10) as u8;
            toks.push(Token::Lit(b));
            expected.push(b);
        }
        let pos = expected.len() - 201;
        toks.push(Token::Match { dist: 200, len: 50 });
        let s2 = expected[pos..pos + 50].to_vec();
        expected.extend_from_slice(&s2);

        for use_custom_p in [false, true] {
            let comp = encode_lh3(&toks, use_custom_p);
            let mut archive = build_header_2(
                b"-lh3-",
                expected.len() as u32,
                &comp,
                lha_crc16(0, &expected),
                1_700_000_000,
                &[(EXT_FILENAME, b"lh3.bin")],
                false,
            );
            archive.push(0);

            let mut reader = open_reader_chunked(archive, 2);
            let (e, _) = reader.next_header().unwrap().unwrap();
            assert_eq!(e.pathname(), Some("lh3.bin"));
            assert_eq!(reader.format_name(), Some("lha -lh3-"));
            let got = read_all_data(&mut reader).unwrap();
            assert_eq!(got, expected);
            assert!(reader.next_header().unwrap().is_none());
        }

        // Single-symbol fake-table escape ([1,1,1] + 9-bit symbol) in lh3
        let single_toks = vec![Token::Lit(b'Z'); 25];
        let single_exp = vec![b'Z'; 25];
        let comp = encode_lh3(&single_toks, false);
        let mut archive = build_header_2(
            b"-lh3-",
            single_exp.len() as u32,
            &comp,
            lha_crc16(0, &single_exp),
            1_700_000_000,
            &[(EXT_FILENAME, b"lh3_single.bin")],
            false,
        );
        archive.push(0);

        let mut reader = open_reader_bytes(&archive);
        let _ = reader.next_header().unwrap().unwrap();
        assert_eq!(read_all_data(&mut reader).unwrap(), single_exp);

        // Single-symbol custom p_tbl escape ([1,1,1] + 7-bit symbol) with all matches in one bucket (dist = 200 => upper = 3).
        let mut single_p_toks = Vec::new();
        let mut single_p_exp = Vec::new();
        for i in 0..201usize {
            let b = b'a' + (i % 26) as u8;
            single_p_toks.push(Token::Lit(b));
            single_p_exp.push(b);
        }
        let pos = single_p_exp.len() - 201;
        single_p_toks.push(Token::Match { dist: 200, len: 12 });
        let seg = single_p_exp[pos..pos + 12].to_vec();
        single_p_exp.extend_from_slice(&seg);

        let comp_sp = encode_lh3(&single_p_toks, true);
        let mut archive_sp = build_header_2(
            b"-lh3-",
            single_p_exp.len() as u32,
            &comp_sp,
            lha_crc16(0, &single_p_exp),
            1_700_000_000,
            &[(EXT_FILENAME, b"lh3_single_p.bin")],
            false,
        );
        archive_sp.push(0);

        let mut reader_sp = open_reader_chunked(archive_sp, 3);
        let (e_sp, _) = reader_sp.next_header().unwrap().unwrap();
        assert_eq!(e_sp.pathname(), Some("lh3_single_p.bin"));
        assert_eq!(read_all_data(&mut reader_sp).unwrap(), single_p_exp);
        assert!(reader_sp.next_header().unwrap().is_none());

        // Hand-encoded -lh3- block with explicit 4-bit LENFIELD lengths including a length-8 code
        // (1 bit + 4-bit value 7 => bitlen 8 for c_tbl, and 4-bit value 8 for custom p_tbl),
        // which strictly diverges from 3-bit-plus-unary encoding.
        {
            // Canonical 9-symbol complete tree with bitlens: 1, 2, 3, 4, 5, 6, 7, 8, 8
            let mut c_lens = vec![0u8; LH3_N1];
            let syms: [(usize, u8); 9] = [
                (usize::from(b'A'), 1),
                (usize::from(b'B'), 2),
                (usize::from(b'C'), 3),
                (usize::from(b'D'), 4),
                (usize::from(b'E'), 5),
                (usize::from(b'F'), 6),
                (usize::from(b'G'), 7),
                (usize::from(b'H'), 8),
                (256, 8), // match len = 3
            ];
            for (s, l) in syms {
                c_lens[s] = l;
            }
            let c_codes = canonical_codes(&c_lens);

            // Custom p_tbl with bitlens 1,2,3,4,5,6,7,8,8 (sum = 1)
            let mut p_lens = vec![0u8; LH3_NP];
            for (i, slot) in p_lens.iter_mut().enumerate().take(7) {
                *slot = (i + 1) as u8;
            }
            p_lens[7] = 8;
            p_lens[8] = 8;
            let p_codes = canonical_codes(&p_lens);

            let mut bw = BitWriter::new();
            bw.write_bits(10, 16); // 10 tokens
            for &bl in &c_lens {
                if bl == 0 {
                    bw.write_bits(0, 1);
                } else {
                    bw.write_bits(1, 1);
                    bw.write_bits(u32::from(bl - 1), 4);
                }
            }
            bw.write_bits(1, 1); // custom p_tbl
            for &bl in &p_lens {
                bw.write_bits(u32::from(bl), 4);
            }
            let lits = b"ABCDEFGH";
            for &b in lits {
                let (code, bits) = c_codes[usize::from(b)];
                bw.write_bits(code, bits);
            }
            // Match len=3 (sym 256), dist=7 (upper=0, lower=7) -> copies "ABC"
            let (mc, mb) = c_codes[256];
            bw.write_bits(mc, mb);
            let (pc, pb) = p_codes[0];
            bw.write_bits(pc, pb);
            bw.write_bits(7, 6);
            // Match len=3 (sym 256), dist=512 (upper=8, lower=0 -> copies 3 pre-filled spaces)
            bw.write_bits(mc, mb);
            let (pc8, pb8) = p_codes[8];
            bw.write_bits(pc8, pb8);
            bw.write_bits(0, 6);

            let comp_hand = bw.finish();
            let exp_hand = b"ABCDEFGHABC   ";
            let mut arc_hand = build_header_2(
                b"-lh3-",
                exp_hand.len() as u32,
                &comp_hand,
                lha_crc16(0, exp_hand),
                1_700_000_000,
                &[(EXT_FILENAME, b"lh3_4bit.bin")],
                false,
            );
            arc_hand.push(0);

            let mut reader_hand = open_reader_bytes(&arc_hand);
            let (e_hand, _) = reader_hand.next_header().unwrap().unwrap();
            assert_eq!(e_hand.pathname(), Some("lh3_4bit.bin"));
            assert_eq!(read_all_data(&mut reader_hand).unwrap(), exp_hand);
        }
    }

    #[test]
    fn decompress_lzs_and_lz5_larc_methods() {
        // -lzs-: 2 KiB ring starting at LZS_INIT_POS (2031), pre-filled with spaces
        let mut lzs_items = Vec::new();
        let mut lzs_expected = Vec::new();
        // Copy 4 spaces from pre-filled ring position 0
        lzs_items.push(LzsItem::Match {
            ring_pos: 0,
            len: 4,
        });
        lzs_expected.extend_from_slice(b"    ");
        let start_abc = (LZS_INIT_POS + 4) & LZS_WINDOW_MASK;
        for &b in b"LArc-LZS!" {
            lzs_items.push(LzsItem::Lit(b));
            lzs_expected.push(b);
        }
        // Copy "LArc-LZS!" back from start_abc
        lzs_items.push(LzsItem::Match {
            ring_pos: start_abc,
            len: 9,
        });
        lzs_expected.extend_from_slice(b"LArc-LZS!");
        // Overlapping RLE copy of last byte '!' (len = 17)
        let last_pos = (LZS_INIT_POS + lzs_expected.len() - 1) & LZS_WINDOW_MASK;
        lzs_items.push(LzsItem::Match {
            ring_pos: last_pos,
            len: 17,
        });
        lzs_expected.extend_from_slice(&[b'!'; 17]);

        let lzs_comp = encode_lzs(&lzs_items);
        let mut lzs_arc = build_header_0(
            b"-lzs-",
            b"larc.lzs",
            lzs_expected.len() as u32,
            &lzs_comp,
            Some(lha_crc16(0, &lzs_expected)),
            unix_to_dos(1_700_000_000),
            None,
        );
        lzs_arc.push(0);

        let mut reader = open_reader_chunked(lzs_arc, 1);
        let (e, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("larc.lzs"));
        assert_eq!(reader.format_name(), Some("lha -lzs-"));
        assert_eq!(read_all_data(&mut reader).unwrap(), lzs_expected);

        // -lz5-: 4 KiB preset dictionary + literals + matches + RLE overlap
        let mut lz5_items = Vec::new();
        let mut lz5_expected = Vec::new();
        // Copy 10 copies of 'A' (0x41) from preset dictionary (0x41 * 13 = 845)!
        lz5_items.push(LzsItem::Match {
            ring_pos: usize::from(b'A') * 13,
            len: 10,
        });
        lz5_expected.extend_from_slice(&[b'A'; 10]);
        // Copy ascending bytes 0x30..0x35 ("01234") from preset dictionary (3328 + 0x30 = 3376)!
        lz5_items.push(LzsItem::Match {
            ring_pos: 3328 + usize::from(b'0'),
            len: 5,
        });
        lz5_expected.extend_from_slice(b"01234");
        // Copy 6 spaces from preset dictionary (3968)!
        lz5_items.push(LzsItem::Match {
            ring_pos: 3968,
            len: 6,
        });
        lz5_expected.extend_from_slice(b"      ");
        // Literal + overlapping RLE copy
        let lit_pos = (LZ5_INIT_POS + lz5_expected.len()) & LZ5_WINDOW_MASK;
        lz5_items.push(LzsItem::Lit(b'X'));
        lz5_expected.push(b'X');
        lz5_items.push(LzsItem::Match {
            ring_pos: lit_pos,
            len: 18,
        });
        lz5_expected.extend_from_slice(&[b'X'; 18]);

        let lz5_comp = encode_lz5(&lz5_items);
        let mut lz5_arc = build_header_0(
            b"-lz5-",
            b"larc.lz5",
            lz5_expected.len() as u32,
            &lz5_comp,
            Some(lha_crc16(0, &lz5_expected)),
            unix_to_dos(1_700_000_000),
            None,
        );
        lz5_arc.push(0);

        let mut reader = open_reader_chunked(lz5_arc, 2);
        let (e, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("larc.lz5"));
        assert_eq!(reader.format_name(), Some("lha -lz5-"));
        assert_eq!(read_all_data(&mut reader).unwrap(), lz5_expected);
    }

    #[test]
    fn malformed_headers_and_corrupt_streams_fail_cleanly_without_panicking() {
        // 1. Bad header 0 checksum
        let mut bad_sum = build_header_0(
            b"-lh0-",
            b"a.txt",
            2,
            b"hi",
            Some(lha_crc16(0, b"hi")),
            unix_to_dos(1_700_000_000),
            None,
        );
        bad_sum[1] ^= 0xFF;
        let mut r = open_reader_bytes(&bad_sum);
        assert!(r.next_header().is_err());

        // 2. Bad header 2 CRC
        let mut bad_hcrc = build_header_2(
            b"-lh0-",
            2,
            b"hi",
            lha_crc16(0, b"hi"),
            1_700_000_000,
            &[(EXT_FILENAME, b"a.txt")],
            false,
        );
        bad_hcrc[27] ^= 0x01; // flip bit inside EXT_HEADER_CRC value
        let mut r = open_reader_bytes(&bad_hcrc);
        assert!(r.next_header().is_err());

        // 3. Header 3 oversized header (> 65536) rejected
        let mut huge_h3 = vec![0u8; 32];
        huge_h3[0..2].copy_from_slice(&4u16.to_le_bytes());
        huge_h3[2..7].copy_from_slice(b"-lh0-");
        huge_h3[H_LEVEL_OFFSET] = 3;
        huge_h3[H3_HEADER_SIZE_OFFSET..H3_HEADER_SIZE_OFFSET + 4]
            .copy_from_slice(&70_000u32.to_le_bytes());
        let mut r = open_reader_bytes(&huge_h3);
        assert!(r.next_header().is_err());

        // 4. Missing '|' in symlink rejected
        let sym_mode = ((AE_IFLNK | 0o777) as u16).to_le_bytes();
        let bad_sym = build_header_1(
            b"-lh0-",
            b"no_pipe_here",
            0,
            b"",
            0,
            unix_to_dos(1_700_000_000),
            &[(EXT_UNIX_MODE, &sym_mode)],
        );
        let mut r = open_reader_bytes(&bad_sym);
        assert!(r.next_header().is_err());

        // 5. Corrupt compressed bodies across all codecs fail cleanly without panicking
        for method in [
            b"-lh1-", b"-lh2-", b"-lh3-", b"-lh4-", b"-lh5-", b"-lh6-", b"-lh7-",
        ] {
            let garbage = [0x00, 0x00, 0xFF, 0xFF, 0xAA, 0x55];
            let mut arc = build_header_2(
                method,
                64,
                &garbage,
                0,
                1_700_000_000,
                &[(EXT_FILENAME, b"bad.bin")],
                false,
            );
            arc.push(0);
            let mut r = open_reader_bytes(&arc);
            let _ = r.next_header().unwrap().unwrap();
            assert!(read_all_data(&mut r).is_err());
        }
        // Truncated -lzs- and -lz5-
        for method in [b"-lzs-", b"-lz5-"] {
            let mut arc = build_header_0(
                method,
                b"short.bin",
                100,
                &[0x00],
                Some(0),
                unix_to_dos(1_700_000_000),
                None,
            );
            arc.push(0);
            let mut r = open_reader_bytes(&arc);
            let _ = r.next_header().unwrap().unwrap();
            assert!(read_all_data(&mut r).is_err());
        }
    }

    #[test]
    fn huffman_deep_tree_over_10_bits_and_dynamic_reconst_roundtrip() {
        // 1. Exercise HuffmanTable binary tree fallback (max_bits = 14 > HTBL_BITS = 10)
        // Kraft sum: 1*2^-1 + 1*2^-2 + ... + 1*2^-13 + 2*2^-14 = 1.0
        let mut hf = HuffmanTable::new(16, 16);
        hf.len_avail = 15;
        for i in 0..13usize {
            let bl = (i + 1) as u8;
            hf.bitlen[i] = bl;
            hf.freq[usize::from(bl)] += 1;
        }
        hf.bitlen[13] = 14;
        hf.bitlen[14] = 14;
        hf.freq[14] += 2;
        assert!(hf.make_table());
        assert_eq!(hf.max_bits, 14);
        assert_eq!(hf.shift_bits, 4);
        let codes = canonical_codes(&hf.bitlen[..15]);
        for (sym, &(code, bits)) in codes.iter().enumerate() {
            let rbits = (code << (14 - bits)) as u16;
            assert_eq!(hf.decode(rbits), sym);
        }

        // 2. Exercise Lh1Decoder::reconst() by encoding > 32,768 symbols
        let lh1_toks: Vec<Token> = (0..33_000usize)
            .map(|i| Token::Lit((i % 17) as u8 + b'a'))
            .collect();
        let lh1_exp: Vec<u8> = (0..33_000usize).map(|i| (i % 17) as u8 + b'a').collect();
        let lh1_comp = encode_lh1(&lh1_toks);
        let mut lh1_arc = build_header_2(
            b"-lh1-",
            lh1_exp.len() as u32,
            &lh1_comp,
            lha_crc16(0, &lh1_exp),
            1_700_000_000,
            &[(EXT_FILENAME, b"reconst_lh1.bin")],
            false,
        );
        lh1_arc.push(0);
        let mut r = open_reader_bytes(&lh1_arc);
        let _ = r.next_header().unwrap().unwrap();
        assert_eq!(read_all_data(&mut r).unwrap(), lh1_exp);

        // 3. Exercise Lh2DynTree::reconst() by encoding > 32,768 symbols
        let lh2_toks: Vec<Token> = (0..33_000usize)
            .map(|i| Token::Lit((i % 19) as u8 + b'A'))
            .collect();
        let lh2_exp: Vec<u8> = (0..33_000usize).map(|i| (i % 19) as u8 + b'A').collect();
        let lh2_comp = encode_lh2(&lh2_toks);
        let mut lh2_arc = build_header_2(
            b"-lh2-",
            lh2_exp.len() as u32,
            &lh2_comp,
            lha_crc16(0, &lh2_exp),
            1_700_000_000,
            &[(EXT_FILENAME, b"reconst_lh2.bin")],
            false,
        );
        lh2_arc.push(0);
        let mut r = open_reader_bytes(&lh2_arc);
        let _ = r.next_header().unwrap().unwrap();
        assert_eq!(read_all_data(&mut r).unwrap(), lh2_exp);
    }

    #[test]
    fn os2_new_attr_empty_lh0_dir_and_mixed_multi_entry_archive() {
        let mut os2_attr = [0u8; 16];
        le16enc(&mut os2_attr[0..2], 0); // dos_attr
        le16enc(&mut os2_attr[2..4], (AE_IFREG | 0o640) as u16);
        le16enc(&mut os2_attr[4..6], 42); // gid
        le16enc(&mut os2_attr[6..8], 41); // uid
        le32enc(&mut os2_attr[8..12], 1_690_000_000); // birthtime
        le32enc(&mut os2_attr[12..16], 1_695_000_000); // atime

        let p1 = b"os2 entry";
        let mut archive = build_header_2(
            b"-lh0-",
            p1.len() as u32,
            p1,
            lha_crc16(0, p1),
            1_700_000_000,
            &[(EXT_FILENAME, b"os2.txt"), (EXT_OS2_NEW_ATTR, &os2_attr)],
            false,
        );

        // Empty directory encoded as -lh0- with EXT_DIRECTORY and empty filename
        archive.extend_from_slice(&build_header_2(
            b"-lh0-",
            0,
            b"",
            0,
            1_700_000_001,
            &[(EXT_DIRECTORY, b"empty_dir\xff")],
            false,
        ));

        // Follow with compressed -lh5- entry to verify stream alignment after dir + store
        let toks = vec![
            Token::Lit(b'O'),
            Token::Lit(b'K'),
            Token::Lit(b'!'),
            Token::Match { dist: 2, len: 6 },
        ];
        let p3 = b"OK!OK!OK!";
        let comp3 = encode_lzh_static(&[&toks], 4);
        archive.extend_from_slice(&build_header_2(
            b"-lh5-",
            p3.len() as u32,
            &comp3,
            lha_crc16(0, p3),
            1_700_000_002,
            &[(EXT_FILENAME, b"aligned.txt")],
            false,
        ));
        archive.push(0);

        let mut r = open_reader_bytes(&archive);
        let (e1, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("os2.txt"));
        assert_eq!(e1.mode(), AE_IFREG | 0o640);
        assert_eq!(e1.uid(), 41);
        assert_eq!(e1.gid(), 42);
        assert_eq!(e1.birthtime(), 1_690_000_000);
        assert_eq!(e1.atime(), 1_695_000_000);
        assert_eq!(read_all_data(&mut r).unwrap(), p1);

        let (e2, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("empty_dir/"));
        assert_eq!(e2.filetype(), AE_IFDIR);
        assert!(!e2.size_is_set());

        let (e3, _) = r.next_header().unwrap().unwrap();
        assert_eq!(e3.pathname(), Some("aligned.txt"));
        assert_eq!(read_all_data(&mut r).unwrap(), p3);

        assert!(r.next_header().unwrap().is_none());
    }

    #[test]
    fn lh2_dyn_tree_root_block_invariants_and_growing_p_tree() {
        fn assert_invariants(tree: &Lh2DynTree, num_leaves: usize) {
            let end = 2 * num_leaves - 1;
            assert_eq!(tree.most_node, end - 1);
            assert!(tree.freq[0] >= 1);
            assert_ne!(tree.block[0], 0);
            assert_eq!(tree.edge[tree.block[0]], 0);
            if end > 1 {
                assert_ne!(
                    tree.block[0], tree.block[1],
                    "root 0 must never share a block with its children"
                );
            }

            let mut active_blocks = std::collections::HashSet::new();
            for i in 0..end {
                assert!(tree.freq[i] >= 1, "node {i} has zero freq");
                if i + 1 < end {
                    assert!(
                        tree.freq[i] >= tree.freq[i + 1],
                        "freq order violated at {i}: {} < {}",
                        tree.freq[i],
                        tree.freq[i + 1]
                    );
                    if tree.freq[i] == tree.freq[i + 1] {
                        assert_eq!(
                            tree.block[i],
                            tree.block[i + 1],
                            "same freq diff block at {i}"
                        );
                    } else {
                        assert_ne!(
                            tree.block[i],
                            tree.block[i + 1],
                            "diff freq same block at {i}"
                        );
                    }
                }
                let b = tree.block[i];
                assert_ne!(b, 0);
                if active_blocks.insert(b) {
                    assert_eq!(
                        tree.edge[b], i,
                        "edge[{b}] expected {i}, got {}",
                        tree.edge[b]
                    );
                }

                let ch = tree.child[i];
                if ch >= 0 {
                    let c = ch as usize;
                    assert!(c < end && c > i + 1 - 1 && c - 1 > i);
                    assert_eq!(tree.parent[c], i);
                    assert_eq!(tree.parent[c - 1], i);
                    assert_eq!(tree.freq[i], tree.freq[c] + tree.freq[c - 1]);
                } else {
                    let sym = (!ch) as usize;
                    assert!(sym < num_leaves);
                    assert_eq!(tree.s_node[sym], i);
                }
            }
            assert_eq!(tree.avail - 1, active_blocks.len());

            // Every symbol must have a cycle-free path to root 0 and decode back to itself.
            for sym in 0..num_leaves {
                let mut bits = Vec::new();
                let mut node = tree.s_node[sym];
                let mut steps = 0usize;
                while node != 0 {
                    steps += 1;
                    assert!(steps <= end, "cycle detected walking parent of sym {sym}");
                    let parent = tree.parent[node];
                    let left = tree.child[parent] as usize;
                    assert!(node == left || node == left - 1);
                    bits.push(if node == left { 0i32 } else { 1i32 });
                    node = parent;
                }
                let mut c = tree.child[0];
                for &bit in bits.iter().rev() {
                    assert!(c >= 0);
                    c = tree.child[(c - bit) as usize];
                }
                assert_eq!((!c) as usize, sym);
            }
        }

        // Case 1: Immediate make_new_node(1), update(0), make_new_node(2), update(0)
        // (reproduces root/child shared-block corruption and self-parent cycle).
        let mut t = Lh2DynTree::new_single(LH2_NP);
        assert_invariants(&t, 1);
        t.make_new_node(1);
        assert_invariants(&t, 2);
        t.update(0);
        assert_invariants(&t, 2);
        t.update(0);
        assert_invariants(&t, 2);
        t.make_new_node(2);
        assert_invariants(&t, 3);
        t.update(0);
        assert_invariants(&t, 3);
        t.update(1);
        assert_invariants(&t, 3);
        t.update(2);
        assert_invariants(&t, 3);

        // Case 2: Multiple updates on symbol 0 BEFORE first make_new_node(1) (freq[0] > 1),
        // then grow all the way to LH2_NP = 128 leaves with interleaved updates.
        let mut t2 = Lh2DynTree::new_single(LH2_NP);
        for _ in 0..5 {
            t2.update(0);
            assert_invariants(&t2, 1);
        }
        for sym in 1..LH2_NP {
            t2.make_new_node(sym);
            assert_invariants(&t2, sym + 1);
            t2.update(0);
            assert_invariants(&t2, sym + 1);
            t2.update(sym / 2);
            assert_invariants(&t2, sym + 1);
        }
        // Trigger reconst() on the grown tree and verify invariants hold afterwards.
        while t2.freq[0] < LH2_MAX_FREQ {
            t2.update((t2.freq[0] as usize) % LH2_NP);
        }
        t2.update(0);
        assert_invariants(&t2, LH2_NP);

        // Case 3: End-to-end -lh2- stream exercising upper == 0 right after
        // total_out > 64 (make_new_node(1)) and right after total_out > 128 (make_new_node(2)).
        let mut toks = Vec::new();
        let mut expected = Vec::new();
        for i in 0..65usize {
            let b = b'a' + (i % 26) as u8;
            toks.push(Token::Lit(b));
            expected.push(b);
        }
        // Now total_out == 65 -> make_new_node(1) fires; immediately emit match with upper == 0 (dist = 10)!
        let s1 = expected[expected.len() - 11..expected.len() - 11 + 8].to_vec();
        toks.push(Token::Match { dist: 10, len: 8 });
        expected.extend_from_slice(&s1);
        // Advance past 128 bytes so make_new_node(2) fires.
        for i in 0..60usize {
            let b = b'A' + (i % 26) as u8;
            toks.push(Token::Lit(b));
            expected.push(b);
        }
        // Now total_out == 133 -> make_new_node(2) fires; immediately emit match with upper == 0 (dist = 5)
        // and upper == 1 (dist = 70), then upper == 0 again!
        let s2 = expected[expected.len() - 6..expected.len() - 6 + 6].to_vec();
        toks.push(Token::Match { dist: 5, len: 6 });
        expected.extend_from_slice(&s2);
        let s3 = expected[expected.len() - 71..expected.len() - 71 + 10].to_vec();
        toks.push(Token::Match { dist: 70, len: 10 });
        expected.extend_from_slice(&s3);
        let s4 = expected[expected.len() - 1..expected.len()].repeat(12);
        toks.push(Token::Match { dist: 0, len: 12 });
        expected.extend_from_slice(&s4);

        let comp = encode_lh2(&toks);
        let mut archive = build_header_2(
            b"-lh2-",
            expected.len() as u32,
            &comp,
            lha_crc16(0, &expected),
            1_700_000_000,
            &[(EXT_FILENAME, b"lh2_grow.bin")],
            false,
        );
        archive.push(0);

        let mut reader = open_reader_chunked(archive, 3);
        let (e, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e.pathname(), Some("lh2_grow.bin"));
        assert_eq!(read_all_data(&mut reader).unwrap(), expected);
        assert!(reader.next_header().unwrap().is_none());
    }
}
