//! Rock Ridge (RRIP/SUSP) writer helpers and ISO9660 numeric/date encoding for
//! [`crate::write::Iso9660WriteFormat`].
//!
//! Mirrors the SUSP / RRIP-1991A generation routines in
//! `libarchive/archive_write_set_format_iso9660.c` in 100% safe Rust
//! (`#![forbid(unsafe_code)]`):
//! - SUSP: `SP` (sharing protocol), `CE` (continuation area), `ER` (extensions
//!   reference).
//! - RRIP: `RR` (extension flags), `NM` (alternate name with multi-record
//!   splitting), `PX` (POSIX attributes & serial number), `SL` (symbolic link
//!   with component encoding and multi-record splitting), `TF` (timestamps),
//!   `RE` (relocated directory), `PL` (parent link), `CL` (child link), `PN`
//!   (device major/minor), `ZF` (zisofs paged-zlib metadata).
//! - Extra continuation block management (`ExtraRecord` / `ExtraRecordList`)
//!   when a Directory Record exceeds the 254-byte ISO9660 limit.

use libarchive_core::endian::{be16enc, be32enc, le16enc, le32enc};
use libarchive_core::parse_date::LocalTimeZone;
use libarchive_core::time::unix_to_local_with_tz;
use libarchive_entry::{ArchiveEntry, AE_IFBLK, AE_IFCHR, AE_IFLNK};

/// ISO9660 logical block size in bytes (2048).
pub(crate) const LOGICAL_BLOCK_SIZE: usize = 2048;

/// SUSP `"CE"` (Continuation Area) System Use Entry size in bytes.
pub(crate) const RR_CE_SIZE: usize = 28;

/// Reserved safety margin at the end of a Directory Record or Extra Record for
/// a `"CE"` System Use Entry.
pub(crate) const DR_SAFETY: usize = RR_CE_SIZE;

/// Maximum payload length inside a Directory Record before spilling to an extra
/// continuation block (`254 - RR_CE_SIZE`).
pub(crate) const DR_LIMIT: usize = 254 - DR_SAFETY;

/// Minimum remaining bytes required to begin or continue an `"SL"` entry.
const SL_MIN_SPACE: usize = 12;

/// RRIP-1991A Extensions Reference (`ER`) identifier.
const RRIP_IDENTIFIER: &[u8] = b"RRIP_1991A";

/// RRIP-1991A Extensions Reference (`ER`) descriptor.
const RRIP_DESCRIPTOR: &[u8] =
    b"THE ROCK RIDGE INTERCHANGE PROTOCOL PROVIDES SUPPORT FOR POSIX FILE SYSTEM SEMANTICS";

/// RRIP-1991A Extensions Reference (`ER`) source text.
const RRIP_SOURCE: &[u8] = b"PLEASE CONTACT DISC PUBLISHER FOR SPECIFICATION SOURCE.  \
SEE PUBLISHER IDENTIFIER IN PRIMARY VOLUME DESCRIPTOR FOR CONTACT INFORMATION.";

/// Total byte size of the RRIP `"ER"` System Use Entry.
pub(crate) const RRIP_ER_SIZE: usize =
    8 + RRIP_IDENTIFIER.len() + RRIP_DESCRIPTOR.len() + RRIP_SOURCE.len();

// Flags (byte 4) of the Rock Ridge "RR" System Use Entry.
const RR_USE_PX: u8 = 0x01;
const RR_USE_PN: u8 = 0x02;
const RR_USE_SL: u8 = 0x04;
const RR_USE_NM: u8 = 0x08;
const RR_USE_CL: u8 = 0x10;
const RR_USE_PL: u8 = 0x20;
const RR_USE_RE: u8 = 0x40;
const RR_USE_TF: u8 = 0x80;

// Flags (byte 4) of the Rock Ridge "TF" System Use Entry.
const TF_CREATION: u8 = 0x01;
const TF_MODIFY: u8 = 0x02;
const TF_ACCESS: u8 = 0x04;
const TF_ATTRIBUTES: u8 = 0x08;

/// Rock Ridge extension generation mode matching libarchive's `rockridge` write
/// option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RockRidgeMode {
    /// Do not emit Rock Ridge extensions (`!rockridge`).
    Disabled,
    /// Emit standard Rock Ridge extensions preserving exact entry mode bits
    /// (`rockridge=strict`, equivalent to `mkisofs -R`).
    Strict,
    /// Emit Rock Ridge extensions with sanitized read-only/world-readable
    /// permissions (`rockridge` / `rockridge=useful`, equivalent to `mkisofs -r`
    /// without zeroing uid/gid). This is libarchive's default.
    #[default]
    Useful,
}

impl RockRidgeMode {
    /// Returns `true` when Rock Ridge extensions are enabled.
    #[inline]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

/// Directory record emission context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirRecType {
    /// Root Directory Record embedded inside a Volume Descriptor.
    Vd,
    /// Current directory (`"."`, identifier `\0`).
    SelfEntry,
    /// Parent directory (`".."`, identifier `\x01`).
    Parent,
    /// Normal child entry inside a directory.
    Normal,
}

// ---------------------------------------------------------------------------
// ISO 9660 (ECMA-119) numeric and timestamp encoding helpers
// ---------------------------------------------------------------------------

/// ECMA-119 7.1.1: 8-bit unsigned integer.
#[inline]
pub(crate) fn set_num_711(dst: &mut [u8], value: u8) {
    dst[0] = value;
}

/// ECMA-119 7.1.2: 8-bit signed integer.
#[inline]
pub(crate) fn set_num_712(dst: &mut [u8], value: i8) {
    dst[0] = value as u8;
}

/// ECMA-119 7.2.1: 16-bit little-endian unsigned integer.
#[inline]
pub(crate) fn set_num_721(dst: &mut [u8], value: u16) {
    let _ = le16enc(dst, value);
}

/// ECMA-119 7.2.2: 16-bit big-endian unsigned integer.
#[inline]
pub(crate) fn set_num_722(dst: &mut [u8], value: u16) {
    let _ = be16enc(dst, value);
}

/// ECMA-119 7.2.3: 16-bit both-byte-orders unsigned integer.
#[inline]
pub(crate) fn set_num_723(dst: &mut [u8], value: u16) {
    let _ = le16enc(dst, value);
    let _ = be16enc(&mut dst[2..], value);
}

/// ECMA-119 7.3.1: 32-bit little-endian unsigned integer.
#[inline]
pub(crate) fn set_num_731(dst: &mut [u8], value: u32) {
    let _ = le32enc(dst, value);
}

/// ECMA-119 7.3.2: 32-bit big-endian unsigned integer.
#[inline]
pub(crate) fn set_num_732(dst: &mut [u8], value: u32) {
    let _ = be32enc(dst, value);
}

/// ECMA-119 7.3.3: 32-bit both-byte-orders unsigned integer.
#[inline]
pub(crate) fn set_num_733(dst: &mut [u8], value: u32) {
    let _ = le32enc(dst, value);
    let _ = be32enc(&mut dst[4..], value);
}

/// Encode `value` as zero-padded ASCII decimal digits into `dst`.
fn set_digit(dst: &mut [u8], mut value: i64) {
    if value < 0 {
        value = 0;
    }
    for byte in dst.iter_mut().rev() {
        *byte = b'0' + (value % 10) as u8;
        value /= 10;
    }
}

/// ECMA-119 8.4.26.1 null timestamp (16 `'0'` bytes followed by `0x00`).
pub(crate) fn set_date_time_null(dst: &mut [u8]) {
    dst[..16].fill(b'0');
    dst[16] = 0;
}

/// ECMA-119 8.4.26.1 17-byte ASCII Date and Time Format.
pub(crate) fn set_date_time(dst: &mut [u8], unix_secs: i64, tz: &LocalTimeZone) {
    let Some(dt) = unix_to_local_with_tz(unix_secs, tz) else {
        set_date_time_null(dst);
        return;
    };
    let (gmtoff, _) = tz.offset_at(unix_secs);
    set_digit(&mut dst[0..4], dt.year);
    set_digit(&mut dst[4..6], i64::from(dt.month));
    set_digit(&mut dst[6..8], i64::from(dt.day));
    set_digit(&mut dst[8..10], i64::from(dt.hour));
    set_digit(&mut dst[10..12], i64::from(dt.minute));
    set_digit(&mut dst[12..14], i64::from(dt.second));
    set_digit(&mut dst[14..16], 0);
    set_num_712(&mut dst[16..17], (gmtoff / (60 * 15)).clamp(-48, 52) as i8);
}

/// ECMA-119 9.1.5 7-byte binary Recording Date and Time Format.
pub(crate) fn set_time_915(dst: &mut [u8], unix_secs: i64, tz: &LocalTimeZone) {
    let Some(dt) = unix_to_local_with_tz(unix_secs, tz) else {
        dst[..7].fill(0);
        return;
    };
    let (gmtoff, _) = tz.offset_at(unix_secs);
    let year_since_1900 = dt.year.saturating_sub(1900).clamp(0, 255) as u8;
    set_num_711(&mut dst[0..1], year_since_1900);
    set_num_711(&mut dst[1..2], dt.month);
    set_num_711(&mut dst[2..3], dt.day);
    set_num_711(&mut dst[3..4], dt.hour);
    set_num_711(&mut dst[4..5], dt.minute);
    set_num_711(&mut dst[5..6], dt.second);
    set_num_712(&mut dst[6..7], (gmtoff / (60 * 15)).clamp(-48, 52) as i8);
}

// ---------------------------------------------------------------------------
// SUSP "ER" (Extensions Reference) and "CE" (Continuation Area)
// ---------------------------------------------------------------------------

/// Write a full 2048-byte RRIP-1991A `"ER"` logical block into `block`.
pub(crate) fn write_rrip_er_block(block: &mut [u8]) {
    block[..LOGICAL_BLOCK_SIZE].fill(0);
    block[0] = b'E';
    block[1] = b'R';
    block[2] = RRIP_ER_SIZE as u8;
    block[3] = 0x01;
    block[4] = RRIP_IDENTIFIER.len() as u8;
    block[5] = RRIP_DESCRIPTOR.len() as u8;
    block[6] = RRIP_SOURCE.len() as u8;
    block[7] = 0x01;
    let id_end = 8 + RRIP_IDENTIFIER.len();
    let dsc_end = id_end + RRIP_DESCRIPTOR.len();
    let src_end = dsc_end + RRIP_SOURCE.len();
    block[8..id_end].copy_from_slice(RRIP_IDENTIFIER);
    block[id_end..dsc_end].copy_from_slice(RRIP_DESCRIPTOR);
    block[dsc_end..src_end].copy_from_slice(RRIP_SOURCE);
}

/// Write a 28-byte SUSP `"CE"` System Use Entry into `dst[..28]`.
fn set_susp_ce(dst: &mut [u8], location: u32, offset: u32, size: u32) {
    dst[0] = b'C';
    dst[1] = b'E';
    dst[2] = RR_CE_SIZE as u8;
    dst[3] = 1;
    set_num_733(&mut dst[4..12], location);
    set_num_733(&mut dst[12..20], offset);
    set_num_733(&mut dst[20..28], size);
}

// ---------------------------------------------------------------------------
// Extra continuation block management (SUSP CE overflow)
// ---------------------------------------------------------------------------

/// A single 2048-byte continuation block holding overflowed SUSP/RRIP entries
/// for a directory's children.
#[derive(Debug, Clone)]
pub(crate) struct ExtraRecord {
    pub(crate) location: u32,
    pub(crate) offset: usize,
    pub(crate) buf: Vec<u8>,
}

impl ExtraRecord {
    fn new() -> Self {
        Self {
            location: 0,
            offset: 0,
            buf: vec![0u8; LOGICAL_BLOCK_SIZE],
        }
    }
}

/// Collection of continuation blocks belonging to a directory node.
#[derive(Debug, Default, Clone)]
pub(crate) struct ExtraRecordList {
    pub(crate) records: Vec<ExtraRecord>,
    pub(crate) current: usize,
}

impl ExtraRecordList {
    /// Assign sequential logical block locations starting at `location`, reset
    /// write offsets for the emission pass, and return the number of blocks.
    pub(crate) fn setup_locations(&mut self, mut location: u32) -> u32 {
        self.current = 0;
        for rec in &mut self.records {
            rec.location = location;
            rec.offset = 0;
            location = location.wrapping_add(1);
        }
        self.records.len() as u32
    }

    /// Obtain a continuation record slot during either sizing (`writing == false`)
    /// or emission (`writing == true`), returning `(rec_idx, space, offset, location)`.
    fn get_record(&mut self, writing: bool) -> (usize, usize, usize, u32) {
        if writing {
            if self.current < self.records.len()
                && DR_SAFETY > LOGICAL_BLOCK_SIZE.saturating_sub(self.records[self.current].offset)
            {
                self.current += 1;
            }
            let idx = self.current;
            let rec = &self.records[idx];
            let mut space = LOGICAL_BLOCK_SIZE
                .saturating_sub(rec.offset)
                .saturating_sub(DR_SAFETY);
            if (space & 0x01) != 0 {
                space -= 1;
            }
            (idx, space, rec.offset, rec.location)
        } else {
            let need_new = self
                .records
                .last()
                .map(|r| DR_SAFETY > LOGICAL_BLOCK_SIZE.saturating_sub(r.offset))
                .unwrap_or(true);
            if need_new {
                self.records.push(ExtraRecord::new());
            }
            let idx = self.records.len() - 1;
            self.current = idx;
            let rec = &self.records[idx];
            let mut space = LOGICAL_BLOCK_SIZE
                .saturating_sub(rec.offset)
                .saturating_sub(DR_SAFETY);
            if (space & 0x01) != 0 {
                space -= 1;
            }
            (idx, space, rec.offset, rec.location)
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum CeTarget {
    DirRecord(usize),
    ExtraRecord { rec_idx: usize, offset: usize },
}

#[derive(Debug, Clone, Copy)]
enum ActiveTarget {
    DirRecord,
    ExtraRecord { rec_idx: usize, start_off: usize },
}

struct ExtraCtl<'a> {
    dr_buf: Option<&'a mut [u8]>,
    parent_extra: &'a mut ExtraRecordList,
    target: ActiveTarget,
    ce_target: Option<CeTarget>,
    cur_len: usize,
    dr_len: usize,
    limit: usize,
    extr_off: usize,
    extr_loc: u32,
}

impl<'a> ExtraCtl<'a> {
    fn open(
        dr_buf: Option<&'a mut [u8]>,
        dr_len: usize,
        parent_extra: &'a mut ExtraRecordList,
    ) -> Self {
        Self {
            dr_buf,
            parent_extra,
            target: ActiveTarget::DirRecord,
            ce_target: None,
            cur_len: dr_len,
            dr_len,
            limit: DR_LIMIT,
            extr_off: 0,
            extr_loc: 0,
        }
    }

    #[inline]
    fn is_writing(&self) -> bool {
        self.dr_buf.is_some()
    }

    #[inline]
    fn space(&self) -> usize {
        self.limit.saturating_sub(self.cur_len)
    }

    fn tell_used_size(&mut self, size: usize) {
        if let ActiveTarget::ExtraRecord { rec_idx, .. } = self.target {
            if let Some(rec) = self.parent_extra.records.get_mut(rec_idx) {
                rec.offset += size;
            }
        }
        self.cur_len += size;
    }

    /// Return a mutable slice of `len` bytes at the current write position if
    /// writing, or `None` during the sizing pass.
    fn current_slice_mut(&mut self, len: usize) -> Option<&mut [u8]> {
        match self.target {
            ActiveTarget::DirRecord => {
                let buf = self.dr_buf.as_deref_mut()?;
                let start = self.cur_len;
                buf.get_mut(start..start + len)
            }
            ActiveTarget::ExtraRecord { rec_idx, start_off } => {
                self.dr_buf.as_ref()?;
                let start = start_off + self.cur_len;
                self.parent_extra
                    .records
                    .get_mut(rec_idx)?
                    .buf
                    .get_mut(start..start + len)
            }
        }
    }

    fn close_record(&mut self, ce_size: usize) {
        let mut padding = 0usize;
        if ce_size > 0 {
            self.tell_used_size(ce_size);
        }
        if (self.cur_len & 0x01) != 0 {
            if let Some(byte) = self.current_slice_mut(1) {
                byte[0] = 0;
            }
            self.cur_len += 1;
            padding = 1;
        }
        match self.target {
            ActiveTarget::ExtraRecord { .. } => {
                if self.is_writing() {
                    if let Some(ce) = self.ce_target {
                        let ce_len = self.cur_len.saturating_sub(padding) as u32;
                        let loc = self.extr_loc;
                        let off = self.extr_off as u32;
                        match ce {
                            CeTarget::DirRecord(dr_off) => {
                                if let Some(buf) = self.dr_buf.as_deref_mut() {
                                    set_susp_ce(
                                        &mut buf[dr_off..dr_off + RR_CE_SIZE],
                                        loc,
                                        off,
                                        ce_len,
                                    );
                                }
                            }
                            CeTarget::ExtraRecord { rec_idx, offset } => {
                                if let Some(rec) = self.parent_extra.records.get_mut(rec_idx) {
                                    set_susp_ce(
                                        &mut rec.buf[offset..offset + RR_CE_SIZE],
                                        loc,
                                        off,
                                        ce_len,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            ActiveTarget::DirRecord => {
                self.dr_len = self.cur_len;
            }
        }
    }

    fn next_record(&mut self, needed_length: usize) {
        loop {
            let saved_cur_len = self.cur_len;
            let prev_target = self.target;

            // Close the current DR or ExtraRecord, reserving space for a CE entry.
            self.close_record(RR_CE_SIZE);

            // Save where the CE pointing to the new ExtraRecord will be written.
            if self.is_writing() {
                self.ce_target = Some(match prev_target {
                    ActiveTarget::DirRecord => CeTarget::DirRecord(saved_cur_len),
                    ActiveTarget::ExtraRecord { rec_idx, start_off } => CeTarget::ExtraRecord {
                        rec_idx,
                        offset: start_off + saved_cur_len,
                    },
                });
            }

            let (rec_idx, space, off, loc) = self.parent_extra.get_record(self.is_writing());
            self.limit = space;
            self.extr_off = off;
            self.extr_loc = loc;
            self.target = ActiveTarget::ExtraRecord {
                rec_idx,
                start_off: off,
            };
            self.cur_len = 0;

            if self.space() >= needed_length {
                break;
            }
        }
    }

    fn ensure_space(&mut self, needed_length: usize) {
        if self.space() < needed_length {
            self.next_record(needed_length);
        }
    }
}

// ---------------------------------------------------------------------------
// Rock Ridge entry input & serializer
// ---------------------------------------------------------------------------

/// Pre-extracted metadata needed to size or serialize a Rock Ridge System Use
/// Area for a single Directory Record.
pub(crate) struct RrEntryInfo<'a> {
    /// Target `ArchiveEntry` (for `DIR_REC_PARENT`, this is the parent's entry,
    /// or `rr_parent`'s entry when relocated).
    pub(crate) entry: &'a ArchiveEntry,
    /// Entry basename bytes (for `NM`).
    pub(crate) basename: &'a [u8],
    /// Symlink target bytes (for `SL`).
    pub(crate) symlink: &'a [u8],
    /// Whether this record is the root directory's `"."` (`DIR_REC_SELF`) entry.
    pub(crate) is_root_self: bool,
    /// File Serial Number written in `PX` (directory extent location or file
    /// content location).
    pub(crate) serial_number: u32,
    /// Relocated parent location (for `PL` on `DIR_REC_PARENT` of relocated dir).
    pub(crate) rr_parent_location: Option<u32>,
    /// Whether this entry has an `rr_parent` (sets `RE` on `DIR_REC_NORMAL`).
    pub(crate) has_rr_parent: bool,
    /// Relocated child location (sets `CL` on `DIR_REC_NORMAL`).
    pub(crate) rr_child_location: Option<u32>,
    /// zisofs `ZF` metadata: `(header_size_words, log2_bs, uncompressed_size)`.
    pub(crate) zisofs: Option<(u8, u8, u32)>,
    /// Active Rock Ridge mode (`Strict` or `Useful`).
    pub(crate) rr_mode: RockRidgeMode,
    /// Logical block location of the global RRIP `"ER"` block.
    pub(crate) location_rrip_er: u32,
    /// Local timezone for 7-byte ISO9660 timestamps in `TF`.
    pub(crate) tz: &'a LocalTimeZone,
}

/// Size or serialize the Rock Ridge System Use Area for a Directory Record.
///
/// When `dr_buf` is `None`, computes the exact Directory Record length and
/// reserves any required continuation (`CE`) blocks in `parent_extra`.
/// When `dr_buf` is `Some(buf)`, writes the SUSP/RRIP entries into `buf[dr_len..]`
/// and any overflow into `parent_extra`.
///
/// Returns the final (even) length of the Directory Record.
pub(crate) fn set_directory_record_rr(
    dr_buf: Option<&mut [u8]>,
    dr_len: usize,
    dir_rec_type: DirRecType,
    info: &RrEntryInfo<'_>,
    parent_extra: &mut ExtraRecordList,
) -> usize {
    let mut ctl = ExtraCtl::open(dr_buf, dr_len, parent_extra);

    let filetype = info.entry.filetype();
    let rr_flag: u8 = if dir_rec_type != DirRecType::Normal {
        let mut f = RR_USE_PX | RR_USE_TF;
        if info.rr_parent_location.is_some() {
            f |= RR_USE_PL;
        }
        f
    } else {
        let mut f = RR_USE_PX | RR_USE_NM | RR_USE_TF;
        if filetype == AE_IFLNK {
            f |= RR_USE_SL;
        }
        if info.has_rr_parent {
            f |= RR_USE_RE;
        }
        if info.rr_child_location.is_some() {
            f |= RR_USE_CL;
        }
        if filetype == AE_IFCHR || filetype == AE_IFBLK {
            f |= RR_USE_PN;
        }
        f
    };

    // 1. "SP" System Use Entry (root directory "." only).
    if info.is_root_self {
        let length = 7usize;
        if let Some(out) = ctl.current_slice_mut(length) {
            out[0] = b'S';
            out[1] = b'P';
            out[2] = length as u8;
            out[3] = 1;
            out[4] = 0xBE;
            out[5] = 0xEF;
            out[6] = 0;
        }
        ctl.tell_used_size(length);
    }

    // 2. "RR" System Use Entry.
    {
        let length = 5usize;
        ctl.ensure_space(length);
        if let Some(out) = ctl.current_slice_mut(length) {
            out[0] = b'R';
            out[1] = b'R';
            out[2] = length as u8;
            out[3] = 1;
            out[4] = rr_flag;
        }
        ctl.tell_used_size(length);
    }

    // 3. "NM" System Use Entry (alternate name, split across records as needed).
    if (rr_flag & RR_USE_NM) != 0 {
        let mut remaining = info.basename;
        while !remaining.is_empty() {
            ctl.ensure_space(6);
            let mut reclen = ctl.space().min(0xff);
            let mut nmmax = reclen - 5;
            if nmmax > remaining.len() {
                nmmax = remaining.len();
                reclen = nmmax + 5;
            }
            let continues = remaining.len() > nmmax;
            if let Some(out) = ctl.current_slice_mut(reclen) {
                out[0] = b'N';
                out[1] = b'M';
                out[2] = reclen as u8;
                out[3] = 1;
                out[4] = if continues { 0x01 } else { 0x00 };
                out[5..5 + nmmax].copy_from_slice(&remaining[..nmmax]);
            }
            remaining = &remaining[nmmax..];
            ctl.tell_used_size(reclen);
        }
    }

    // 4. "PX" System Use Entry (POSIX file attributes + File Serial Number).
    if (rr_flag & RR_USE_PX) != 0 {
        let length = 44usize;
        ctl.ensure_space(length);
        if let Some(out) = ctl.current_slice_mut(length) {
            let mut mode = info.entry.mode();
            let uid = info.entry.uid() as u32;
            let gid = info.entry.gid() as u32;
            if info.rr_mode == RockRidgeMode::Useful {
                // Match libarchive's rockridge=useful (similar to mkisofs -r
                // while preserving uid/gid): set all read bits, propagate any
                // exec bit to all exec bits, clear write and suid/sgid/sticky.
                mode |= 0o444;
                if (mode & 0o111) != 0 {
                    mode |= 0o111;
                }
                mode &= !0o222;
                mode &= !0o7000;
            }
            out[0] = b'P';
            out[1] = b'X';
            out[2] = length as u8;
            out[3] = 1;
            set_num_733(&mut out[4..12], mode);
            set_num_733(&mut out[12..20], info.entry.nlink());
            set_num_733(&mut out[20..28], uid);
            set_num_733(&mut out[28..36], gid);
            set_num_733(&mut out[36..44], info.serial_number);
        }
        ctl.tell_used_size(length);
    }

    // 5. "SL" System Use Entry (symbolic link).
    if (rr_flag & RR_USE_SL) != 0 {
        write_sl_entries(&mut ctl, info.symlink);
    }

    // 6. "TF" System Use Entry (timestamps).
    if (rr_flag & RR_USE_TF) != 0 {
        let mut tf_flags = 0u8;
        let mut length = 5usize;
        if info.entry.birthtime_is_set() && info.entry.birthtime() <= info.entry.mtime() {
            length += 7;
            tf_flags |= TF_CREATION;
        }
        if info.entry.mtime_is_set() {
            length += 7;
            tf_flags |= TF_MODIFY;
        }
        if info.entry.atime_is_set() {
            length += 7;
            tf_flags |= TF_ACCESS;
        }
        if info.entry.ctime_is_set() {
            length += 7;
            tf_flags |= TF_ATTRIBUTES;
        }
        ctl.ensure_space(length);
        if let Some(out) = ctl.current_slice_mut(length) {
            out[0] = b'T';
            out[1] = b'F';
            out[2] = length as u8;
            out[3] = 1;
            out[4] = tf_flags;
            let mut pos = 5usize;
            if (tf_flags & TF_CREATION) != 0 {
                set_time_915(&mut out[pos..pos + 7], info.entry.birthtime(), info.tz);
                pos += 7;
            }
            if (tf_flags & TF_MODIFY) != 0 {
                set_time_915(&mut out[pos..pos + 7], info.entry.mtime(), info.tz);
                pos += 7;
            }
            if (tf_flags & TF_ACCESS) != 0 {
                set_time_915(&mut out[pos..pos + 7], info.entry.atime(), info.tz);
                pos += 7;
            }
            if (tf_flags & TF_ATTRIBUTES) != 0 {
                set_time_915(&mut out[pos..pos + 7], info.entry.ctime(), info.tz);
            }
        }
        ctl.tell_used_size(length);
    }

    // 7. "RE" System Use Entry (relocated directory marker).
    if (rr_flag & RR_USE_RE) != 0 {
        let length = 4usize;
        ctl.ensure_space(length);
        if let Some(out) = ctl.current_slice_mut(length) {
            out[0] = b'R';
            out[1] = b'E';
            out[2] = length as u8;
            out[3] = 1;
        }
        ctl.tell_used_size(length);
    }

    // 8. "PL" System Use Entry (relocated parent link).
    if let Some(pl_loc) = info.rr_parent_location {
        if (rr_flag & RR_USE_PL) != 0 {
            let length = 12usize;
            ctl.ensure_space(length);
            if let Some(out) = ctl.current_slice_mut(length) {
                out[0] = b'P';
                out[1] = b'L';
                out[2] = length as u8;
                out[3] = 1;
                set_num_733(&mut out[4..12], pl_loc);
            }
            ctl.tell_used_size(length);
        }
    }

    // 9. "CL" System Use Entry (relocated child link).
    if let Some(cl_loc) = info.rr_child_location {
        if (rr_flag & RR_USE_CL) != 0 {
            let length = 12usize;
            ctl.ensure_space(length);
            if let Some(out) = ctl.current_slice_mut(length) {
                out[0] = b'C';
                out[1] = b'L';
                out[2] = length as u8;
                out[3] = 1;
                set_num_733(&mut out[4..12], cl_loc);
            }
            ctl.tell_used_size(length);
        }
    }

    // 10. "PN" System Use Entry (character / block device number).
    if (rr_flag & RR_USE_PN) != 0 {
        let length = 20usize;
        ctl.ensure_space(length);
        if let Some(out) = ctl.current_slice_mut(length) {
            let dev = info.entry.rdev();
            out[0] = b'P';
            out[1] = b'N';
            out[2] = length as u8;
            out[3] = 1;
            set_num_733(&mut out[4..12], (dev >> 32) as u32);
            set_num_733(&mut out[12..20], (dev & 0xFFFF_FFFF) as u32);
        }
        ctl.tell_used_size(length);
    }

    // 11. "ZF" System Use Entry (zisofs compressed file metadata).
    if let Some((header_size, log2_bs, uncompressed_size)) = info.zisofs {
        if header_size != 0 {
            let length = 16usize;
            ctl.ensure_space(length);
            if let Some(out) = ctl.current_slice_mut(length) {
                out[0] = b'Z';
                out[1] = b'F';
                out[2] = length as u8;
                out[3] = 1;
                out[4] = b'p';
                out[5] = b'z';
                out[6] = header_size;
                out[7] = log2_bs;
                set_num_733(&mut out[8..16], uncompressed_size);
            }
            ctl.tell_used_size(length);
        }
    }

    // 12. "CE" System Use Entry pointing to RRIP "ER" (root directory "." only).
    if info.is_root_self {
        let length = RR_CE_SIZE;
        if let Some(out) = ctl.current_slice_mut(length) {
            set_susp_ce(out, info.location_rrip_er, 0, RRIP_ER_SIZE as u32);
        }
        ctl.tell_used_size(length);
    }

    ctl.close_record(0);
    ctl.dr_len
}

/// Encode a POSIX symbolic link into one or more RRIP `"SL"` System Use Entries,
/// matching `archive_write_set_format_iso9660.c`.
fn write_sl_entries(ctl: &mut ExtraCtl<'_>, symlink: &[u8]) {
    ctl.ensure_space(SL_MIN_SPACE);
    let mut idx = 0usize;
    let mut sl_last: u8 = 0;

    loop {
        let slmax = ctl.space().min(0xff);
        // Build the component payload into a small stack buffer (<= 250 bytes)
        // so both sizing and writing paths share identical control flow without
        // raw pointers.
        let mut comp_buf = [0u8; 256];
        let mut sllen = 0usize;
        let mut cf_pos: Option<usize> = None;
        let mut cl_pos: Option<usize> = None;

        while idx < symlink.len() && sllen + SL_MIN_SPACE <= slmax {
            let rem = &symlink[idx..];
            if sl_last == 0 && rem[0] == b'/' {
                // ROOT component ("/")
                cf_pos = Some(sllen);
                comp_buf[sllen] = 0x08;
                comp_buf[sllen + 1] = 0;
                sllen += 2;
                idx += 1;
                sl_last = b'/';
                cl_pos = None;
                continue;
            }
            if sllen == 0 && sl_last != 0 && rem[0] == b'/' {
                // Continuation SL record starting at a '/' boundary: emit an
                // empty component so the reader inserts the '/' separator
                // before the next component.
                cf_pos = Some(sllen);
                comp_buf[sllen] = 0x00;
                comp_buf[sllen + 1] = 0;
                sllen += 2;
                idx += 1;
                sl_last = b'/';
                cl_pos = None;
                continue;
            }
            if ((sl_last == 0 || sl_last == b'/')
                && rem.len() >= 2
                && rem[0] == b'.'
                && rem[1] == b'.'
                && (rem.len() == 2 || rem[2] == b'/'))
                || (rem.len() >= 3
                    && rem[0] == b'/'
                    && rem[1] == b'.'
                    && rem[2] == b'.'
                    && (rem.len() == 3 || rem[3] == b'/'))
            {
                // PARENT component ("..")
                cf_pos = Some(sllen);
                comp_buf[sllen] = 0x04;
                comp_buf[sllen + 1] = 0;
                sllen += 2;
                idx += if rem[0] == b'/' { 3 } else { 2 };
                sl_last = b'.';
                cl_pos = None;
                continue;
            }
            if ((sl_last == 0 || sl_last == b'/')
                && rem[0] == b'.'
                && (rem.len() == 1 || rem[1] == b'/'))
                || (rem.len() >= 2
                    && rem[0] == b'/'
                    && rem[1] == b'.'
                    && (rem.len() == 2 || rem[2] == b'/'))
            {
                // CURRENT component (".")
                cf_pos = Some(sllen);
                comp_buf[sllen] = 0x02;
                comp_buf[sllen + 1] = 0;
                sllen += 2;
                idx += if rem[0] == b'/' { 2 } else { 1 };
                sl_last = b'.';
                cl_pos = None;
                continue;
            }
            if rem[0] == b'/' || cl_pos.is_none() {
                cf_pos = Some(sllen);
                comp_buf[sllen] = 0x00;
                cl_pos = Some(sllen + 1);
                comp_buf[sllen + 1] = 0;
                sllen += 2;
                if rem[0] == b'/' {
                    sl_last = b'/';
                    idx += 1;
                    continue;
                }
            }
            sl_last = rem[0];
            idx += 1;
            comp_buf[sllen] = sl_last;
            if let Some(lp) = cl_pos {
                comp_buf[lp] = comp_buf[lp].wrapping_add(1);
            }
            sllen += 1;
        }

        let length = 5 + sllen;
        let continues = idx < symlink.len();
        if continues && symlink[idx] != b'/' {
            if let Some(fp) = cf_pos {
                comp_buf[fp] |= 0x01; // CONTINUE component
            }
        }
        if let Some(out) = ctl.current_slice_mut(length) {
            out[0] = b'S';
            out[1] = b'L';
            out[2] = length as u8;
            out[3] = 1;
            out[4] = if continues { 0x01 } else { 0x00 };
            out[5..5 + sllen].copy_from_slice(&comp_buf[..sllen]);
        }
        ctl.tell_used_size(length);

        if continues {
            ctl.ensure_space(SL_MIN_SPACE);
        } else {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_core::endian::{be16dec, be32dec, le16dec, le32dec};
    use libarchive_core::time::civil_to_unix_raw;
    use libarchive_entry::{AE_IFDIR, AE_IFREG};

    #[test]
    fn ecma119_numeric_and_date_encoders() {
        let mut buf = [0u8; 8];
        set_num_711(&mut buf, 0xAB);
        assert_eq!(buf[0], 0xAB);

        set_num_712(&mut buf, -16);
        assert_eq!(buf[0] as i8, -16);

        set_num_721(&mut buf, 0x1234);
        assert_eq!(le16dec(&buf[..2]), Some(0x1234));

        set_num_722(&mut buf, 0x1234);
        assert_eq!(be16dec(&buf[..2]), Some(0x1234));

        set_num_723(&mut buf, 0xBEEF);
        assert_eq!(le16dec(&buf[..2]), Some(0xBEEF));
        assert_eq!(be16dec(&buf[2..4]), Some(0xBEEF));

        set_num_731(&mut buf, 0x1234_5678);
        assert_eq!(le32dec(&buf[..4]), Some(0x1234_5678));

        set_num_732(&mut buf, 0x1234_5678);
        assert_eq!(be32dec(&buf[..4]), Some(0x1234_5678));

        set_num_733(&mut buf, 0x89AB_CDEF);
        assert_eq!(le32dec(&buf[..4]), Some(0x89AB_CDEF));
        assert_eq!(be32dec(&buf[4..8]), Some(0x89AB_CDEF));

        let tz = LocalTimeZone::fixed(2 * 3600); // UTC+2 -> +8 quarter-hours
        let ts = civil_to_unix_raw(2025, 6, 15, 10, 20, 30).unwrap();
        let mut dt17 = [0u8; 17];
        set_date_time(&mut dt17, ts, &tz);
        assert_eq!(&dt17[..16], b"2025061512203000");
        assert_eq!(dt17[16] as i8, 8);

        let mut dt7 = [0u8; 7];
        set_time_915(&mut dt7, ts, &tz);
        assert_eq!(dt7, [125, 6, 15, 12, 20, 30, 8]);

        set_date_time_null(&mut dt17);
        assert_eq!(&dt17[..16], b"0000000000000000");
        assert_eq!(dt17[16], 0);
    }

    #[test]
    fn rrip_er_block_format() {
        let mut block = [0xFFu8; LOGICAL_BLOCK_SIZE];
        write_rrip_er_block(&mut block);
        assert_eq!(&block[0..2], b"ER");
        assert_eq!(usize::from(block[2]), RRIP_ER_SIZE);
        assert_eq!(block[3], 1);
        assert_eq!(usize::from(block[4]), RRIP_IDENTIFIER.len());
        assert_eq!(usize::from(block[5]), RRIP_DESCRIPTOR.len());
        assert_eq!(usize::from(block[6]), RRIP_SOURCE.len());
        assert_eq!(block[7], 1);
        assert_eq!(&block[8..8 + RRIP_IDENTIFIER.len()], RRIP_IDENTIFIER);
        assert!(block[RRIP_ER_SIZE..].iter().all(|&b| b == 0));
    }

    #[test]
    fn rockridge_ce_overflow_and_extra_record_blocks() {
        let tz = LocalTimeZone::utc();
        let mut entry = ArchiveEntry::new();
        let long_name = "a".repeat(220);
        entry.set_pathname(&long_name);
        entry.set_mode(AE_IFREG | 0o644);
        entry.set_nlink(1);
        entry.set_uid(1000);
        entry.set_gid(1000);
        entry.set_mtime(1_700_000_000, 0);

        let info = RrEntryInfo {
            entry: &entry,
            basename: long_name.as_bytes(),
            symlink: &[],
            is_root_self: false,
            serial_number: 42,
            rr_parent_location: None,
            has_rr_parent: false,
            rr_child_location: None,
            zisofs: None,
            rr_mode: RockRidgeMode::Strict,
            location_rrip_er: 25,
            tz: &tz,
        };

        let mut extra = ExtraRecordList::default();
        let base_dr_len = 34 + 12; // 46 bytes header
        let measured =
            set_directory_record_rr(None, base_dr_len, DirRecType::Normal, &info, &mut extra);
        assert!(measured <= 254);
        assert_eq!(measured & 1, 0);
        assert!(
            !extra.records.is_empty(),
            "expected CE overflow into extra record"
        );

        let count = extra.setup_locations(50);
        assert_eq!(count, extra.records.len() as u32);
        assert_eq!(extra.records[0].location, 50);

        let mut dr = [0u8; 256];
        let written = set_directory_record_rr(
            Some(&mut dr[..]),
            base_dr_len,
            DirRecType::Normal,
            &info,
            &mut extra,
        );
        assert_eq!(written, measured);

        // Verify CE entry was placed at the end of the DR pointing to location 50.
        let ce_pos = dr[base_dr_len..written]
            .windows(2)
            .position(|w| w == b"CE")
            .expect("CE tag missing in DR")
            + base_dr_len;
        assert_eq!(dr[ce_pos + 2], RR_CE_SIZE as u8);
        assert_eq!(le32dec(&dr[ce_pos + 4..ce_pos + 8]), Some(50));
        assert_eq!(le32dec(&dr[ce_pos + 12..ce_pos + 16]), Some(0));
        assert!(le32dec(&dr[ce_pos + 20..ce_pos + 24]).unwrap() > 0);
    }

    #[test]
    fn rockridge_useful_vs_strict_mode_bits() {
        let tz = LocalTimeZone::utc();
        let mut entry = ArchiveEntry::new();
        entry.set_pathname("script.sh");
        entry.set_mode(AE_IFREG | 0o4750);
        entry.set_nlink(1);
        entry.set_uid(501);
        entry.set_gid(20);

        for (mode, expected) in [
            (RockRidgeMode::Strict, AE_IFREG | 0o4750),
            (RockRidgeMode::Useful, AE_IFREG | 0o0555),
        ] {
            let info = RrEntryInfo {
                entry: &entry,
                basename: b"script.sh",
                symlink: &[],
                is_root_self: false,
                serial_number: 99,
                rr_parent_location: None,
                has_rr_parent: false,
                rr_child_location: None,
                zisofs: None,
                rr_mode: mode,
                location_rrip_er: 20,
                tz: &tz,
            };
            let mut extra = ExtraRecordList::default();
            let sz = set_directory_record_rr(None, 46, DirRecType::Normal, &info, &mut extra);
            let mut dr = vec![0u8; sz];
            set_directory_record_rr(Some(&mut dr), 46, DirRecType::Normal, &info, &mut extra);
            let px_pos = dr[46..]
                .windows(2)
                .position(|w| w == b"PX")
                .expect("PX tag missing")
                + 46;
            assert_eq!(le32dec(&dr[px_pos + 4..px_pos + 8]), Some(expected));
        }

        assert_eq!(RockRidgeMode::default(), RockRidgeMode::Useful);
        assert!(!RockRidgeMode::Disabled.is_enabled());
        assert!(RockRidgeMode::Strict.is_enabled());
        assert!(RockRidgeMode::Useful.is_enabled());
        let _ = AE_IFDIR;
    }
}
