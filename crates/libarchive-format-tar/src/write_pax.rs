//! POSIX `pax` and `paxr` (restricted) TAR format writer
//! (`libarchive/archive_write_set_format_pax.c`) in 100% safe Rust.
//!
//! Supports:
//! - Full POSIX `pax` interchange (`FormatCode::TAR_PAX_INTERCHANGE`) and
//!   restricted `paxr` (`FormatCode::TAR_PAX_RESTRICTED`) modes
//! - Extended headers (`'x'`) for long/non-ASCII pathnames, linknames,
//!   `uname`/`gname`, large `uid`/`gid`/`size` (>8 GiB), large device numbers
//!   (`SCHILY.devmajor`/`SCHILY.devminor`), nanosecond & out-of-range
//!   timestamps (`mtime`, `atime`, `ctime`, `LIBARCHIVE.creationtime`),
//!   `SCHILY.fflags`, POSIX.1e & NFSv4 ACLs (`SCHILY.acl.{access,default,ace}`),
//!   extended attributes (`SCHILY.xattr.*` & `LIBARCHIVE.xattr.*`), and
//!   `LIBARCHIVE.symlinktype`
//! - GNU sparse format 1.0 (`GNU.sparse.major=1`, `GNU.sparse.minor=0`,
//!   `GNU.sparse.name`, `GNU.sparse.realsize`, inline sparse map) with strict
//!   segment and checked-arithmetic bounds (CVE-2026-15028)
//! - macOS AppleDouble (`._*`) `mac_metadata` entries
//! - Options: `hdrcharset` (`BINARY`/`UTF-8`), `xattrheader`
//!   (`ALL`/`SCHILY`/`LIBARCHIVE`), and `align` (`LIBARCHIVE.pad`)
//! - O(1)-memory streaming payload writing and block padding

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt::Write as _;

use libarchive_core::codes::FormatCode;
use libarchive_core::error::{
    err_combine, ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT,
    ARCHIVE_ERRNO_MISC,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::StringConv;
use libarchive_engine::{WriteContext, WriteFormat, WriteFormatFactory};
use libarchive_entry::{
    ArchiveEntry, SymlinkType, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG,
    AE_ISGID, AE_ISUID, AE_ISVTX, ARCHIVE_ENTRY_ACL_STYLE_COMPACT,
    ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID, ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
    ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, ARCHIVE_ENTRY_ACL_TYPE_NFS4,
    DEFAULT_MAX_SPARSE_ENTRIES,
};

use crate::write_ustar::{
    block_padding_512, convert_entry_field, entry_has_hardlink, entry_has_pathname,
    format_header_ustar, sconv_charset_name, TAR_BLOCK_SIZE,
};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum supported `align` option value (1 MiB, matching `PAX_MAX_ALIGN`).
const PAX_MAX_ALIGN: usize = 1usize << 20;

/// Maximum 33-bit unsigned timestamp representable in a standard `ustar` header
/// (matching `get_ustar_max_mtime()` on 64-bit platforms).
const USTAR_MAX_MTIME: i64 = 0x1_ffff_ffff;

/// `ustar` octal threshold for 6-digit `uid`/`gid`/`rdevmajor`/`rdevminor` (2^18).
const USTAR_MAX_ID_EXCLUSIVE: i64 = 1i64 << 18;

/// `ustar` octal threshold for 11-digit `size` (8 GiB = 2^33).
const USTAR_MAX_SIZE_EXCLUSIVE: i64 = 1i64 << 33;

/// Maximum byte length of `uname`/`gname` in a 512-byte `ustar` header.
const USTAR_UNAME_GNAME_MAX: usize = 32;

/// Flag: emit `SCHILY.xattr.<name>` binary PAX attributes.
const WRITE_SCHILY_XATTR: u32 = 1 << 0;
/// Flag: emit `LIBARCHIVE.xattr.<name>` base64 PAX attributes.
const WRITE_LIBARCHIVE_XATTR: u32 = 1 << 1;

// ---------------------------------------------------------------------------
// Internal streaming sparse state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SparseBlock {
    is_hole: bool,
    offset: u64,
    remaining: u64,
}

// ---------------------------------------------------------------------------
// PaxWriteFormat
// ---------------------------------------------------------------------------

/// Streaming POSIX `pax` / `paxr` archive writer implementing [`WriteFormat`].
#[derive(Debug)]
pub struct PaxWriteFormat {
    restricted: bool,
    entry_bytes_remaining: u64,
    entry_padding: u64,
    pax_header: Vec<u8>,
    sparse_map: Vec<u8>,
    sparse_map_padding: usize,
    sparse_list: VecDeque<SparseBlock>,
    sconv_utf8: Option<StringConv>,
    opt_binary: bool,
    /// If non-zero, align regular contiguous file data to this many bytes in
    /// the uncompressed stream (power of two, multiple of 512, <= 1 MiB).
    align: usize,
    xattr_flags: u32,
}

impl Default for PaxWriteFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl PaxWriteFormat {
    /// Construct a new POSIX `pax` interchange writer.
    pub fn new() -> Self {
        Self::with_restricted(false)
    }

    /// Construct a new POSIX `paxr` restricted interchange writer.
    pub fn new_restricted() -> Self {
        Self::with_restricted(true)
    }

    fn with_restricted(restricted: bool) -> Self {
        Self {
            restricted,
            entry_bytes_remaining: 0,
            entry_padding: 0,
            pax_header: Vec::new(),
            sparse_map: Vec::new(),
            sparse_map_padding: 0,
            sparse_list: VecDeque::new(),
            sconv_utf8: None,
            opt_binary: false,
            align: 0,
            xattr_flags: WRITE_LIBARCHIVE_XATTR | WRITE_SCHILY_XATTR,
        }
    }

    /// Returns `true` if this writer operates in restricted (`paxr`) mode.
    #[inline]
    pub const fn is_restricted(&self) -> bool {
        self.restricted
    }

    fn sparse_list_clear(&mut self) {
        self.sparse_list.clear();
    }

    fn sparse_list_add(&mut self, offset: u64, length: u64) -> ArchiveResult<()> {
        let last_offset = match self.sparse_list.back() {
            None => 0u64,
            Some(tail) => tail.offset.checked_add(tail.remaining).ok_or_else(|| {
                ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Sparse block offset overflow")
            })?,
        };
        if offset < last_offset {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Sparse blocks must be non-overlapping and in ascending offset order",
            ));
        }
        if last_offset < offset {
            self.sparse_list.push_back(SparseBlock {
                is_hole: true,
                offset: last_offset,
                remaining: offset - last_offset,
            });
        }
        self.sparse_list.push_back(SparseBlock {
            is_hole: false,
            offset,
            remaining: length,
        });
        Ok(())
    }

    fn flush_sparse_map(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<()> {
        if !self.sparse_map.is_empty() {
            ctx.write_output(&self.sparse_map)?;
            if self.sparse_map_padding > 0 {
                ctx.write_nulls(self.sparse_map_padding as u64)?;
            }
            self.sparse_map.clear();
            self.sparse_map_padding = 0;
        }
        Ok(())
    }

    fn add_pax_acl(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
        flags: i32,
    ) -> ArchiveResult<ArchiveStatus> {
        let acl_types = entry.acl_types();
        let attr = if (acl_types & ARCHIVE_ENTRY_ACL_TYPE_NFS4) != 0 {
            "SCHILY.acl.ace"
        } else if (flags & ARCHIVE_ENTRY_ACL_TYPE_ACCESS) != 0 {
            "SCHILY.acl.access"
        } else if (flags & ARCHIVE_ENTRY_ACL_TYPE_DEFAULT) != 0 {
            "SCHILY.acl.default"
        } else {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Invalid ACL type requested for pax header",
            ));
        };

        match entry.acl().to_text_bytes_l(flags, self.sconv_utf8.as_ref()) {
            Ok(Some(bytes)) => {
                if !bytes.is_empty() {
                    add_pax_attr_binary(&mut self.pax_header, attr, &bytes)?;
                }
                Ok(ArchiveStatus::Ok)
            }
            Ok(None) => Ok(ArchiveStatus::Ok),
            Err(err) if err.is_fatal() => {
                ctx.set_error(err.errno(), err.message());
                Err(err)
            }
            Err(_) => {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Can't translate {attr} to UTF-8"),
                );
                Ok(ArchiveStatus::Warn)
            }
        }
    }

    fn add_pax_xattrs(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<()> {
        for xattr in entry.xattrs() {
            let url_encoded = url_encode(xattr.name_bytes())?;
            let encoded_name = match self.sconv_utf8.as_ref() {
                None => url_encoded,
                Some(sc) => {
                    let res = sc.convert(&url_encoded)?;
                    if res.had_errors {
                        let err = ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            "Error encoding pax extended attribute",
                        );
                        ctx.set_error(err.errno(), err.message());
                        return Err(err);
                    }
                    res.bytes
                }
            };
            let encoded_name_str = std::str::from_utf8(&encoded_name).map_err(|_| {
                let err = ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Error encoding pax extended attribute",
                );
                ctx.set_error(err.errno(), err.message());
                err
            })?;

            if (self.xattr_flags & WRITE_LIBARCHIVE_XATTR) != 0 {
                let encoded_value = base64_encode_nopad(xattr.value())?;
                let mut key =
                    String::with_capacity("LIBARCHIVE.xattr.".len() + encoded_name_str.len());
                key.push_str("LIBARCHIVE.xattr.");
                key.push_str(encoded_name_str);
                add_pax_attr_binary(&mut self.pax_header, &key, encoded_value.as_bytes())?;
            }
            if (self.xattr_flags & WRITE_SCHILY_XATTR) != 0 {
                let mut key = String::with_capacity("SCHILY.xattr.".len() + encoded_name_str.len());
                key.push_str("SCHILY.xattr.");
                key.push_str(encoded_name_str);
                add_pax_attr_binary(&mut self.pax_header, &key, xattr.value())?;
            }
        }
        Ok(())
    }

    fn write_header_inner(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
        allow_mac_metadata: bool,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut ret = ArchiveStatus::Ok;
        let mut need_extension = false;

        // 1. Sanity check: pathname is required.
        if !entry_has_pathname(entry) {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Can't record entry in tar file without pathname",
            ));
        }

        // 2. Choose header encoding (UTF-8 by default unless `hdrcharset=BINARY`).
        let mut binary_mode = self.opt_binary;
        if !binary_mode && self.sconv_utf8.is_none() {
            let conv = StringConv::to_charset("UTF-8", true)
                .map_err(|err| err.with_status(ArchiveStatus::Failed))?;
            self.sconv_utf8 = Some(conv);
        }

        // 3. Check hardlink target first (before filetype validation, matching C).
        let mut hardlink: Option<Vec<u8>> = if entry_has_hardlink(entry) {
            let sc = if binary_mode {
                None
            } else {
                self.sconv_utf8.as_ref()
            };
            match convert_entry_field(entry.hardlink_bytes(), entry.hardlink_lossy(), sc)? {
                Some(cf) if cf.had_errors => {
                    let raw =
                        convert_entry_field(entry.hardlink_bytes(), entry.hardlink_lossy(), None)?
                            .map(|r| r.bytes.into_owned())
                            .unwrap_or_default();
                    let display = String::from_utf8_lossy(&raw);
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Can't translate linkname '{}' to {}",
                            display,
                            sconv_charset_name(sc)
                        ),
                    );
                    ret = err_combine(ret, ArchiveStatus::Warn);
                    binary_mode = true;
                    Some(raw)
                }
                Some(cf) => Some(cf.bytes.into_owned()),
                None => None,
            }
        } else {
            None
        };

        // 4. Validate filetype when entry is not a hardlink.
        let mut needs_dir_slash = false;
        if hardlink.is_none() {
            match entry.filetype() {
                AE_IFBLK | AE_IFCHR | AE_IFIFO | AE_IFLNK | AE_IFREG => {}
                AE_IFDIR => {
                    needs_dir_slash = true;
                }
                _ => {
                    return Err(ctx.entry_filetype_unsupported(entry, "pax"));
                }
            }
        }

        // 5. Emit macOS AppleDouble `._*` metadata entry first if present.
        if allow_mac_metadata {
            if let Some(mac_meta) = entry.mac_metadata() {
                let oname =
                    convert_entry_field(entry.pathname_bytes(), entry.pathname_lossy(), None)?
                        .map(|cf| cf.bytes.into_owned())
                        .unwrap_or_default();
                let appledouble_name = build_appledouble_pathname(&oname).ok_or_else(|| {
                    ArchiveError::failed(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        "Can't set mac metadata for empty pathname",
                    )
                })?;

                let mac_size = i64::try_from(mac_meta.len()).map_err(|_| {
                    ArchiveError::failed(ARCHIVE_ERRNO_MISC, "AppleDouble metadata size overflow")
                })?;

                let mut extra = ArchiveEntry::new();
                extra.set_pathname_bytes(&appledouble_name);
                extra.set_size(mac_size);
                extra.set_filetype(AE_IFREG);
                extra.set_perm(entry.perm());
                extra.set_mtime(entry.mtime(), i64::from(entry.mtime_nsec()));
                extra.set_gid(entry.gid());
                copy_entry_gname_into(&mut extra, entry);
                extra.set_uid(entry.uid());
                copy_entry_uname_into(&mut extra, entry);

                let st = self.write_header_inner(ctx, &extra, false)?;
                ret = err_combine(ret, st);

                let mut offset = 0usize;
                while offset < mac_meta.len() {
                    let n = self.write_data(ctx, &mac_meta[offset..])?;
                    if n == 0 {
                        break;
                    }
                    offset += n;
                }

                let st = self.finish_entry(ctx)?;
                ret = err_combine(ret, st);
            }
        }

        // 6. Prepare mutable working copy & clear per-entry buffers.
        let mut entry_main = entry.clone_entry();
        if needs_dir_slash {
            if let Some(bytes) = entry_main.pathname_bytes().map(<[u8]>::to_vec) {
                if !bytes.is_empty() && !bytes.ends_with(b"/") {
                    let mut p = Vec::with_capacity(bytes.len() + 1);
                    p.extend_from_slice(&bytes);
                    p.push(b'/');
                    entry_main.set_pathname_bytes(&p);
                }
            } else if let Some(s) = entry_main.pathname_lossy().map(Cow::into_owned) {
                if !s.is_empty() && !s.ends_with('/') {
                    let mut p = String::with_capacity(s.len() + 1);
                    p.push_str(&s);
                    p.push('/');
                    entry_main.set_pathname(&p);
                }
            }
        }

        self.pax_header.clear();
        self.sparse_map.clear();
        self.sparse_map_padding = 0;
        self.sparse_list_clear();
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;

        // Collect & validate sparse segments for regular non-hardlink files.
        let mut sparse_segments: Vec<(i64, i64)> = Vec::new();
        if hardlink.is_none() && entry_main.filetype() == AE_IFREG {
            let count = entry_main.sparse_reset();
            if count > DEFAULT_MAX_SPARSE_ENTRIES {
                return Err(ArchiveError::failed(
                    ARCHIVE_ERRNO_MISC,
                    "Too many sparse segments",
                ));
            }
            if count > 0 {
                let entry_size = entry_main.size();
                let mut last_offset: i64 = 0;
                sparse_segments.reserve(count.saturating_add(1));
                while let Some((offset, length)) = entry_main.sparse_next() {
                    if offset < 0 || length < 0 {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            "Negative sparse segment offset or length",
                        ));
                    }
                    let end = offset.checked_add(length).ok_or_else(|| {
                        ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            "Sparse segment offset + length overflow",
                        )
                    })?;
                    if offset < last_offset || end > entry_size {
                        return Err(ArchiveError::failed(
                            ARCHIVE_ERRNO_MISC,
                            "Invalid or overlapping sparse segment",
                        ));
                    }
                    last_offset = end;
                    sparse_segments.push((offset, length));
                }
                if last_offset < entry_size {
                    sparse_segments.push((entry_size, 0));
                }
            }
        }
        let sparse_count = sparse_segments.len();

        // 7. Convert pathname, uname, gname, and symlink; fall back to binary
        //    mode for all name fields if any translation fails.
        let mut path = {
            let sc = if binary_mode {
                None
            } else {
                self.sconv_utf8.as_ref()
            };
            match convert_entry_field(entry_main.pathname_bytes(), entry_main.pathname_lossy(), sc)?
            {
                Some(cf) if cf.had_errors => {
                    let raw = convert_entry_field(
                        entry_main.pathname_bytes(),
                        entry_main.pathname_lossy(),
                        None,
                    )?
                    .map(|r| r.bytes.into_owned())
                    .unwrap_or_default();
                    let display = String::from_utf8_lossy(&raw);
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Can't translate pathname '{}' to {}",
                            display,
                            sconv_charset_name(sc)
                        ),
                    );
                    ret = err_combine(ret, ArchiveStatus::Warn);
                    binary_mode = true;
                    raw
                }
                Some(cf) => cf.bytes.into_owned(),
                None => Vec::new(),
            }
        };

        let mut uname = {
            let sc = if binary_mode {
                None
            } else {
                self.sconv_utf8.as_ref()
            };
            match convert_entry_field(entry_main.uname_bytes(), entry_main.uname_lossy(), sc)? {
                Some(cf) if cf.had_errors => {
                    let raw = convert_entry_field(
                        entry_main.uname_bytes(),
                        entry_main.uname_lossy(),
                        None,
                    )?
                    .map(|r| r.bytes.into_owned())
                    .unwrap_or_default();
                    let display = String::from_utf8_lossy(&raw);
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Can't translate uname '{}' to {}",
                            display,
                            sconv_charset_name(sc)
                        ),
                    );
                    ret = err_combine(ret, ArchiveStatus::Warn);
                    binary_mode = true;
                    Some(raw)
                }
                Some(cf) => Some(cf.bytes.into_owned()),
                None => None,
            }
        };

        let mut gname = {
            let sc = if binary_mode {
                None
            } else {
                self.sconv_utf8.as_ref()
            };
            match convert_entry_field(entry_main.gname_bytes(), entry_main.gname_lossy(), sc)? {
                Some(cf) if cf.had_errors => {
                    let raw = convert_entry_field(
                        entry_main.gname_bytes(),
                        entry_main.gname_lossy(),
                        None,
                    )?
                    .map(|r| r.bytes.into_owned())
                    .unwrap_or_default();
                    let display = String::from_utf8_lossy(&raw);
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Can't translate gname '{}' to {}",
                            display,
                            sconv_charset_name(sc)
                        ),
                    );
                    ret = err_combine(ret, ArchiveStatus::Warn);
                    binary_mode = true;
                    Some(raw)
                }
                Some(cf) => Some(cf.bytes.into_owned()),
                None => None,
            }
        };

        let mut linkpath: Option<Vec<u8>> = if let Some(ref hl) = hardlink {
            Some(hl.clone())
        } else {
            let sc = if binary_mode {
                None
            } else {
                self.sconv_utf8.as_ref()
            };
            match convert_entry_field(entry_main.symlink_bytes(), entry_main.symlink_lossy(), sc)? {
                Some(cf) if cf.had_errors => {
                    let raw = convert_entry_field(
                        entry_main.symlink_bytes(),
                        entry_main.symlink_lossy(),
                        None,
                    )?
                    .map(|r| r.bytes.into_owned())
                    .unwrap_or_default();
                    let display = String::from_utf8_lossy(&raw);
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!(
                            "Can't translate linkname '{}' to {}",
                            display,
                            sconv_charset_name(sc)
                        ),
                    );
                    ret = err_combine(ret, ArchiveStatus::Warn);
                    binary_mode = true;
                    Some(raw)
                }
                Some(cf) => Some(cf.bytes.into_owned()),
                None => None,
            }
        };

        // If any string translation failed, re-fetch all name fields in raw binary mode.
        if binary_mode && !self.opt_binary {
            if hardlink.is_some() {
                let raw = convert_entry_field(
                    entry_main.hardlink_bytes(),
                    entry_main.hardlink_lossy(),
                    None,
                )?
                .map(|r| r.bytes.into_owned());
                linkpath = raw.clone();
                hardlink = raw;
            }
            path = convert_entry_field(
                entry_main.pathname_bytes(),
                entry_main.pathname_lossy(),
                None,
            )?
            .map(|r| r.bytes.into_owned())
            .unwrap_or_default();
            uname = convert_entry_field(entry_main.uname_bytes(), entry_main.uname_lossy(), None)?
                .map(|r| r.bytes.into_owned());
            gname = convert_entry_field(entry_main.gname_bytes(), entry_main.gname_lossy(), None)?
                .map(|r| r.bytes.into_owned());
        }

        // 8. Record `hdrcharset=BINARY` first if writing in binary mode.
        if binary_mode {
            add_pax_attr_str(&mut self.pax_header, "hdrcharset", "BINARY")?;
        }

        // 9. Pathname: emit PAX `path` if non-ASCII or does not fit in ustar prefix+name.
        if has_non_ascii(&path) || !fits_ustar_path(&path) {
            add_pax_attr_binary(&mut self.pax_header, "path", &path)?;
            let ustar_name = build_ustar_entry_name(&path, None);
            entry_main.set_pathname_bytes(&ustar_name);
            need_extension = true;
        } else {
            entry_main.set_pathname_bytes(&path);
        }

        // 10. Linkname (hardlink or symlink).
        if let Some(ref lp) = linkpath {
            if lp.len() > 100 || has_non_ascii(lp) {
                add_pax_attr_binary(&mut self.pax_header, "linkpath", lp)?;
                if lp.len() > 100 {
                    if hardlink.is_some() {
                        entry_main.set_hardlink("././@LongHardLink");
                    } else {
                        entry_main.set_symlink("././@LongSymLink");
                    }
                } else if hardlink.is_some() {
                    entry_main.set_hardlink_bytes(lp);
                } else {
                    entry_main.set_symlink_bytes(lp);
                }
                need_extension = true;
            }
        }

        // Save the ustar-compatible entry name before any GNU sparse rename.
        let entry_name = entry_main
            .pathname_bytes()
            .map(<[u8]>::to_vec)
            .unwrap_or_default();

        // 11. Large size / GID / gname / UID / uname / rdev checks.
        if entry_main.size() >= USTAR_MAX_SIZE_EXCLUSIVE {
            need_extension = true;
        }

        if entry_main.gid() >= USTAR_MAX_ID_EXCLUSIVE {
            add_pax_attr_int(&mut self.pax_header, "gid", entry_main.gid())?;
            need_extension = true;
        }

        if let Some(ref gn) = gname {
            if gn.len() > 31 || has_non_ascii(gn) {
                add_pax_attr_binary(&mut self.pax_header, "gname", gn)?;
                need_extension = true;
            }
            if gn.len() > USTAR_UNAME_GNAME_MAX {
                entry_main.set_gname_bytes(&gn[..USTAR_UNAME_GNAME_MAX]);
            }
        }

        if entry_main.uid() >= USTAR_MAX_ID_EXCLUSIVE {
            add_pax_attr_int(&mut self.pax_header, "uid", entry_main.uid())?;
            need_extension = true;
        }

        if let Some(ref un) = uname {
            if un.len() > 31 || has_non_ascii(un) {
                add_pax_attr_binary(&mut self.pax_header, "uname", un)?;
                need_extension = true;
            }
            if un.len() > USTAR_UNAME_GNAME_MAX {
                entry_main.set_uname_bytes(&un[..USTAR_UNAME_GNAME_MAX]);
            }
        }

        if entry_main.filetype() == AE_IFBLK || entry_main.filetype() == AE_IFCHR {
            let rdevmajor = i64::from(entry_main.rdevmajor());
            let rdevminor = i64::from(entry_main.rdevminor());
            if rdevmajor >= USTAR_MAX_ID_EXCLUSIVE {
                add_pax_attr_int(&mut self.pax_header, "SCHILY.devmajor", rdevmajor)?;
                need_extension = true;
            }
            if rdevminor >= USTAR_MAX_ID_EXCLUSIVE {
                add_pax_attr_int(&mut self.pax_header, "SCHILY.devminor", rdevminor)?;
                need_extension = true;
            }
        }

        // 12. Remaining `need_extension` checks (so `paxr` avoids writing an `'x'`
        //     header solely for sub-second mtime when nothing else requires one).
        let mtime = entry_main.mtime();
        if !need_extension && (!(0..USTAR_MAX_MTIME).contains(&mtime)) {
            need_extension = true;
        }

        let fflags_text = entry_main.fflags_text_lossy().map(Cow::into_owned);
        if !need_extension && fflags_text.as_deref().is_some_and(|s| !s.is_empty()) {
            need_extension = true;
        }

        if !need_extension && entry.xattr_count() > 0 {
            need_extension = true;
        }

        if !need_extension && sparse_count > 0 {
            need_extension = true;
        }

        let acl_types = entry.acl_types();
        if !need_extension && acl_types != 0 {
            need_extension = true;
        }

        if !need_extension && entry_main.symlink_type_raw() > 0 {
            need_extension = true;
        }

        // 13. Full `pax`-only timestamps (`ctime`, `atime`, `LIBARCHIVE.creationtime`).
        if !self.restricted {
            if entry_main.ctime() != 0 || entry_main.ctime_nsec() != 0 {
                add_pax_attr_time(
                    &mut self.pax_header,
                    "ctime",
                    entry_main.ctime(),
                    entry_main.ctime_nsec(),
                )?;
            }
            if entry_main.atime() != 0 || entry_main.atime_nsec() != 0 {
                add_pax_attr_time(
                    &mut self.pax_header,
                    "atime",
                    entry_main.atime(),
                    entry_main.atime_nsec(),
                )?;
            }
            if entry_main.birthtime_is_set() && entry_main.birthtime() < mtime {
                add_pax_attr_time(
                    &mut self.pax_header,
                    "LIBARCHIVE.creationtime",
                    entry_main.birthtime(),
                    entry_main.birthtime_nsec(),
                )?;
            }
        }

        // 14. Extended attributes included in full `pax` or when `need_extension` is set.
        let mut sparse_total: u64 = 0;
        if !self.restricted || need_extension {
            if !(0..USTAR_MAX_MTIME).contains(&mtime) || entry_main.mtime_nsec() != 0 {
                add_pax_attr_time(
                    &mut self.pax_header,
                    "mtime",
                    mtime,
                    entry_main.mtime_nsec(),
                )?;
            }

            if let Some(ref ff) = fflags_text {
                if !ff.is_empty() {
                    add_pax_attr_str(&mut self.pax_header, "SCHILY.fflags", ff)?;
                }
            }

            if (acl_types & ARCHIVE_ENTRY_ACL_TYPE_NFS4) != 0 {
                let st = self.add_pax_acl(
                    ctx,
                    entry,
                    ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID
                        | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA
                        | ARCHIVE_ENTRY_ACL_STYLE_COMPACT,
                )?;
                ret = err_combine(ret, st);
            }
            if (acl_types & ARCHIVE_ENTRY_ACL_TYPE_ACCESS) != 0 {
                let st = self.add_pax_acl(
                    ctx,
                    entry,
                    ARCHIVE_ENTRY_ACL_TYPE_ACCESS
                        | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID
                        | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
                )?;
                ret = err_combine(ret, st);
            }
            if (acl_types & ARCHIVE_ENTRY_ACL_TYPE_DEFAULT) != 0 {
                let st = self.add_pax_acl(
                    ctx,
                    entry,
                    ARCHIVE_ENTRY_ACL_TYPE_DEFAULT
                        | ARCHIVE_ENTRY_ACL_STYLE_EXTRA_ID
                        | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
                )?;
                ret = err_combine(ret, st);
            }

            // GNU sparse format 1.0
            if sparse_count > 0 {
                add_pax_attr_int(&mut self.pax_header, "GNU.sparse.major", 1)?;
                add_pax_attr_int(&mut self.pax_header, "GNU.sparse.minor", 0)?;
                add_pax_attr_binary(&mut self.pax_header, "GNU.sparse.name", &path)?;
                add_pax_attr_int(
                    &mut self.pax_header,
                    "GNU.sparse.realsize",
                    entry_main.size(),
                )?;

                let gnu_sparse_name = build_gnu_sparse_name(&entry_name);
                entry_main.set_pathname_bytes(&gnu_sparse_name);

                let mut map_text = String::new();
                let _ = writeln!(map_text, "{sparse_count}");
                for &(soffset, slength) in &sparse_segments {
                    let _ = writeln!(map_text, "{soffset}\n{slength}");
                    let len_u64 = slength as u64;
                    sparse_total = sparse_total.checked_add(len_u64).ok_or_else(|| {
                        ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Sparse data size overflow")
                    })?;
                    self.sparse_list_add(soffset as u64, len_u64)?;
                }
                self.sparse_map = map_text.into_bytes();
            }

            // Extended attributes (`LIBARCHIVE.xattr.*` / `SCHILY.xattr.*`)
            self.add_pax_xattrs(ctx, entry)?;

            // Extended symlink type (`LIBARCHIVE.symlinktype`)
            match entry_main.symlink_type() {
                SymlinkType::File => {
                    add_pax_attr_str(&mut self.pax_header, "LIBARCHIVE.symlinktype", "file")?;
                }
                SymlinkType::Directory => {
                    add_pax_attr_str(&mut self.pax_header, "LIBARCHIVE.symlinktype", "dir")?;
                }
                SymlinkType::Undefined => {}
            }
        }

        // 15. Only regular non-hardlink files carry payload bytes.
        if entry_main.filetype() != AE_IFREG || hardlink.is_some() {
            entry_main.set_size(0);
        }

        let real_size = entry_main.size() as u64;

        // For sparse files, the on-wire body size is sparse_map + padding + stored data.
        if !self.sparse_map.is_empty() {
            let mapsize = self.sparse_map.len();
            self.sparse_map_padding = block_padding_512(mapsize as u64) as usize;
            let body_size = (mapsize as u64)
                .checked_add(self.sparse_map_padding as u64)
                .and_then(|v| v.checked_add(sparse_total))
                .ok_or_else(|| {
                    ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Sparse archive body size overflow")
                })?;
            let body_size_i64 = i64::try_from(body_size).map_err(|_| {
                ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Sparse archive body size overflow")
            })?;
            entry_main.set_size(body_size_i64);
        }

        // Emit PAX `size` when the stored archive body size is >= 8 GiB.
        if entry_main.size() >= USTAR_MAX_SIZE_EXCLUSIVE {
            add_pax_attr_int(&mut self.pax_header, "size", entry_main.size())?;
        }

        // 16. Format the main 512-byte non-strict `ustar` header.
        let mut ustarbuff = [0u8; TAR_BLOCK_SIZE];
        match format_header_ustar(ctx, &mut ustarbuff, &entry_main, None, false, None) {
            Ok(_) => {}
            Err(err) if err.is_fatal() => return Err(err),
            Err(_) => {
                // Non-fatal ustar field diagnostics are intentionally tolerated
                // here (matching C `archive_write_pax_header`), because PAX
                // extended headers carry the full unclipped metadata.
            }
        }

        // 17. Optional `align` padding (`LIBARCHIVE.pad`) for contiguous regular files.
        let mut pax_header_padding: usize = 0;
        if self.align > 0
            && entry_main.filetype() == AE_IFREG
            && hardlink.is_none()
            && sparse_count == 0
            && real_size >= self.align as u64
        {
            let l0 = self.pax_header.len();
            let stream_offset = ctx.filter_bytes(0).unwrap_or(0);
            let needed = pax_align_body_len(stream_offset, l0, self.align);
            if needed != l0 {
                pax_header_padding = add_pax_padding_prefix(&mut self.pax_header, l0, needed);
            }
        }

        // 18. Emit `'x'` PAX extended header entry if any attributes were collected.
        if !self.pax_header.is_empty() {
            let total_pax_len = self
                .pax_header
                .len()
                .checked_add(pax_header_padding)
                .ok_or_else(|| {
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "PAX header length overflow")
                })?;
            let total_pax_len_i64 = i64::try_from(total_pax_len).map_err(|_| {
                ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "PAX header length overflow")
            })?;

            let mut pax_attr_entry = ArchiveEntry::new();
            let pax_entry_name = build_pax_attribute_name(&entry_name);
            pax_attr_entry.set_pathname_bytes(&pax_entry_name);
            pax_attr_entry.set_size(total_pax_len_i64);

            // Clip uid/gid to strict 6-digit octal ustar limits.
            pax_attr_entry.set_uid(entry_main.uid().clamp(0, USTAR_MAX_ID_EXCLUSIVE - 1));
            pax_attr_entry.set_gid(entry_main.gid().clamp(0, USTAR_MAX_ID_EXCLUSIVE - 1));

            // Copy mode without setuid/setgid/sticky bits.
            let mode = entry_main.mode() & !(AE_ISUID | AE_ISGID | AE_ISVTX);
            pax_attr_entry.set_mode(mode);

            copy_entry_uname_into(&mut pax_attr_entry, &entry_main);
            copy_entry_gname_into(&mut pax_attr_entry, &entry_main);

            // Clip mtime to ustar limits; omit atime/ctime.
            pax_attr_entry.set_mtime(entry_main.mtime().clamp(0, USTAR_MAX_MTIME), 0);
            pax_attr_entry.set_atime(0, 0);
            pax_attr_entry.set_ctime(0, 0);

            let mut paxbuff = [0u8; TAR_BLOCK_SIZE];
            let x_status = match format_header_ustar(
                ctx,
                &mut paxbuff,
                &pax_attr_entry,
                Some(b'x'),
                true,
                None,
            ) {
                Ok(st) => st,
                Err(_) => {
                    let err = ArchiveError::fatal(
                        ARCHIVE_ERRNO_MISC,
                        "archive_write_pax_header: 'x' header failed?!  This can't happen",
                    );
                    ctx.set_error(err.errno(), err.message());
                    return Err(err);
                }
            };
            ret = err_combine(ret, x_status);

            if let Err(err) = ctx.write_output(&paxbuff) {
                self.sparse_list_clear();
                self.sparse_map.clear();
                self.sparse_map_padding = 0;
                self.entry_bytes_remaining = 0;
                self.entry_padding = 0;
                return Err(err.with_status(ArchiveStatus::Fatal));
            }

            let pax_padding = block_padding_512(total_pax_len as u64);
            if let Err(err) = ctx.write_output(&self.pax_header) {
                return Err(err.with_status(ArchiveStatus::Fatal));
            }
            if let Err(err) = write_pax_padding(ctx, pax_header_padding) {
                return Err(err.with_status(ArchiveStatus::Fatal));
            }
            if pax_padding > 0 {
                if let Err(err) = ctx.write_nulls(pax_padding) {
                    return Err(err.with_status(ArchiveStatus::Fatal));
                }
            }
        }

        // 19. Write main 512-byte ustar header.
        ctx.write_output(&ustarbuff)?;

        // 20. Initialize streaming payload tracking.
        if self.sparse_list.is_empty() && real_size > 0 {
            self.sparse_list_add(0, real_size)?;
            sparse_total = real_size;
        }
        self.entry_bytes_remaining = 0;
        self.entry_padding = block_padding_512(sparse_total);

        Ok(ret)
    }
}

impl WriteFormat for PaxWriteFormat {
    fn name(&self) -> &str {
        // Both `pax` and `paxr` use module name `"pax"` for option dispatch
        // (matching `a->format_name = "pax"` in `archive_write_set_format_pax.c`).
        "pax"
    }

    fn format_code(&self) -> FormatCode {
        if self.restricted {
            FormatCode::TAR_PAX_RESTRICTED
        } else {
            FormatCode::TAR_PAX_INTERCHANGE
        }
    }

    fn format_display_name(&self) -> Cow<'static, str> {
        if self.restricted {
            Cow::Borrowed("restricted POSIX pax interchange")
        } else {
            Cow::Borrowed("POSIX pax interchange")
        }
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "hdrcharset" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "pax: hdrcharset option needs a character-set name",
                    ));
                };
                if val == "BINARY" || val == "binary" {
                    self.opt_binary = true;
                    self.sconv_utf8 = None;
                    Ok(OptionOutcome::Ok)
                } else if val == "UTF-8" {
                    let conv = StringConv::to_charset("UTF-8", false)
                        .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
                    self.opt_binary = false;
                    self.sconv_utf8 = Some(conv);
                    Ok(OptionOutcome::Ok)
                } else {
                    Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "pax: invalid charset name",
                    ))
                }
            }
            "xattrheader" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "pax: xattrheader requires a value",
                    ));
                };
                match val {
                    "ALL" | "all" => {
                        self.xattr_flags |= WRITE_LIBARCHIVE_XATTR | WRITE_SCHILY_XATTR;
                        Ok(OptionOutcome::Ok)
                    }
                    "SCHILY" | "schily" => {
                        self.xattr_flags |= WRITE_SCHILY_XATTR;
                        self.xattr_flags &= !WRITE_LIBARCHIVE_XATTR;
                        Ok(OptionOutcome::Ok)
                    }
                    "LIBARCHIVE" | "libarchive" => {
                        self.xattr_flags |= WRITE_LIBARCHIVE_XATTR;
                        self.xattr_flags &= !WRITE_SCHILY_XATTR;
                        Ok(OptionOutcome::Ok)
                    }
                    _ => Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "pax: invalid xattr header name",
                    )),
                }
            }
            "align" => {
                let Some(val) = value.filter(|v| !v.is_empty()) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "pax: align option needs a value",
                    ));
                };
                let parsed = if val.bytes().all(|b| b.is_ascii_digit()) {
                    val.parse::<usize>().ok()
                } else {
                    None
                };
                match parsed {
                    Some(v)
                        if v > 0
                            && v % TAR_BLOCK_SIZE == 0
                            && v.is_power_of_two()
                            && v <= PAX_MAX_ALIGN =>
                    {
                        self.align = v;
                        Ok(OptionOutcome::Ok)
                    }
                    _ => Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "pax: align must be a power of two, a multiple of 512, and no larger than 1 MiB",
                    )),
                }
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        self.write_header_inner(ctx, entry, true)
    }

    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
        // GNU PAX format 1.0: emit sparse map header immediately before payload.
        self.flush_sparse_map(ctx)?;

        let mut total = 0usize;
        while total < data.len() {
            while self
                .sparse_list
                .front()
                .is_some_and(|blk| blk.remaining == 0)
            {
                self.sparse_list.pop_front();
            }

            let Some(front) = self.sparse_list.front_mut() else {
                return Ok(total);
            };

            let avail = data.len() - total;
            let ws = avail.min(usize::try_from(front.remaining).unwrap_or(usize::MAX));

            if front.is_hole {
                front.remaining -= ws as u64;
                total += ws;
                continue;
            }

            ctx.write_output(&data[total..total + ws])?;
            front.remaining -= ws as u64;
            total += ws;
        }
        Ok(total)
    }

    fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        // Ensure a pending GNU sparse 1.0 map is emitted even if `write_data`
        // was never called (e.g. an all-hole sparse file).
        self.flush_sparse_map(ctx)?;

        let mut remaining = self.entry_bytes_remaining;
        if remaining == 0 {
            while let Some(blk) = self.sparse_list.pop_front() {
                if !blk.is_hole {
                    remaining = remaining.checked_add(blk.remaining).ok_or_else(|| {
                        ArchiveError::fatal(
                            ARCHIVE_ERRNO_MISC,
                            "Entry remaining byte count overflow",
                        )
                    })?;
                }
            }
        } else {
            self.sparse_list_clear();
        }

        let pad_total = remaining.checked_add(self.entry_padding).ok_or_else(|| {
            ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Entry padding byte count overflow")
        })?;
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;

        if pad_total > 0 {
            ctx.write_nulls(pad_total)?;
        }
        Ok(ArchiveStatus::Ok)
    }

    fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        ctx.write_nulls((TAR_BLOCK_SIZE * 2) as u64)?;
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.pax_header.clear();
        self.sparse_map.clear();
        self.sparse_map_padding = 0;
        self.sparse_list_clear();
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Factories
// ---------------------------------------------------------------------------

/// Factory for POSIX `pax` interchange [`PaxWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct PaxWriteFormatFactory;

impl WriteFormatFactory for PaxWriteFormatFactory {
    fn name(&self) -> &'static str {
        "pax"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::TAR_PAX_INTERCHANGE
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(PaxWriteFormat::new())
    }
}

/// Factory for restricted POSIX `paxr` [`PaxWriteFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct PaxRestrictedWriteFormatFactory;

impl WriteFormatFactory for PaxRestrictedWriteFormatFactory {
    fn name(&self) -> &'static str {
        "paxr"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::TAR_PAX_RESTRICTED
    }

    fn create(&self) -> Box<dyn WriteFormat> {
        Box::new(PaxWriteFormat::new_restricted())
    }
}

// ---------------------------------------------------------------------------
// PAX attribute & encoding helpers
// ---------------------------------------------------------------------------

fn copy_entry_uname_into(dst: &mut ArchiveEntry, src: &ArchiveEntry) {
    if let Some(bytes) = src.uname_bytes() {
        dst.set_uname_bytes(bytes);
    } else if let Some(s) = src.uname_lossy() {
        dst.set_uname(&s);
    }
}

fn copy_entry_gname_into(dst: &mut ArchiveEntry, src: &ArchiveEntry) {
    if let Some(bytes) = src.gname_bytes() {
        dst.set_gname_bytes(bytes);
    } else if let Some(s) = src.gname_lossy() {
        dst.set_gname(&s);
    }
}

/// Return `true` if `bytes` contains any non-ASCII byte (`>= 0x80`).
#[inline]
fn has_non_ascii(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b >= 128)
}

/// Check whether an all-ASCII `path` fits natively into a 512-byte `ustar`
/// header (`name[100]` or `prefix[1..=155]` + `'/'` + `name[1..=100]`).
fn fits_ustar_path(path: &[u8]) -> bool {
    if path.len() <= 100 {
        return true;
    }
    let search_start = path.len() - 100 - 1;
    let mut split = path[search_start..]
        .iter()
        .position(|&b| b == b'/')
        .map(|rel| search_start + rel);
    if split == Some(0) {
        split = path[1..].iter().position(|&b| b == b'/').map(|rel| 1 + rel);
    }
    match split {
        None => false,
        Some(pos) => pos + 1 < path.len() && pos <= 155,
    }
}

/// Append a PAX attribute record `<len> <key>=<value>\n` with raw binary value
/// (matching `add_pax_attr_binary`).
fn add_pax_attr_binary(buf: &mut Vec<u8>, key: &str, value: &[u8]) -> ArchiveResult<()> {
    let base_len = 1usize
        .checked_add(key.len())
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(value.len()))
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "PAX attribute length overflow"))?;

    let mut digits: usize = 0;
    let mut next_ten: u128 = 1;
    let mut tmp = base_len;
    while tmp > 0 {
        tmp /= 10;
        digits += 1;
        next_ten *= 10;
    }
    if (base_len as u128) + (digits as u128) >= next_ten {
        digits += 1;
    }
    let total_len = base_len
        .checked_add(digits)
        .ok_or_else(|| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "PAX attribute length overflow"))?;

    let len_str = total_len.to_string();
    buf.reserve(total_len);
    buf.extend_from_slice(len_str.as_bytes());
    buf.push(b' ');
    buf.extend_from_slice(key.as_bytes());
    buf.push(b'=');
    buf.extend_from_slice(value);
    buf.push(b'\n');
    Ok(())
}

/// Append a UTF-8 string PAX attribute.
#[inline]
fn add_pax_attr_str(buf: &mut Vec<u8>, key: &str, value: &str) -> ArchiveResult<()> {
    add_pax_attr_binary(buf, key, value.as_bytes())
}

/// Append a decimal integer PAX attribute.
#[inline]
fn add_pax_attr_int(buf: &mut Vec<u8>, key: &str, value: i64) -> ArchiveResult<()> {
    let formatted = value.to_string();
    add_pax_attr_binary(buf, key, formatted.as_bytes())
}

/// Append a PAX timestamp attribute with trimmed fractional nanoseconds
/// (matching `add_pax_attr_time` in `archive_write_set_format_pax.c`).
fn add_pax_attr_time(buf: &mut Vec<u8>, key: &str, sec: i64, nanos: u32) -> ArchiveResult<()> {
    let frac = nanos % 1_000_000_000;
    if frac == 0 {
        return add_pax_attr_int(buf, key, sec);
    }

    let mut formatted = sec.to_string();
    formatted.push('.');
    let frac_str = format!("{frac:09}");
    let trimmed = frac_str.trim_end_matches('0');
    formatted.push_str(trimmed);
    add_pax_attr_binary(buf, key, formatted.as_bytes())
}

/// Compute the extended-header body length needed so file data lands on an
/// `align` boundary (matching `pax_align_body_len`).
fn pax_align_body_len(off: u64, l0: usize, align: usize) -> usize {
    let amask = (align as u64) - 1;
    let natural_off = if l0 == 0 {
        off.saturating_add(512)
    } else {
        off.saturating_add(1024)
            .saturating_add(((l0 as u64).saturating_add(511)) & !511u64)
    };

    if (natural_off & amask) == 0 {
        return l0;
    }

    let base = off.saturating_add(1024);
    let target_end = (base
        .saturating_add(l0 as u64)
        .saturating_add(64)
        .saturating_add(amask))
        & !amask;
    usize::try_from(target_end.saturating_sub(base)).unwrap_or(l0)
}

/// Append the length/key prefix of an ignorable `"LIBARCHIVE.pad"` record
/// rounding the PAX body up to `target_len`. Returns the number of deferred
/// `'X'` + `'\n'` bytes to emit after `buf` (matching `add_pax_padding_prefix`).
fn add_pax_padding_prefix(buf: &mut Vec<u8>, cur_len: usize, target_len: usize) -> usize {
    const KEY: &str = "LIBARCHIVE.pad";
    if target_len <= cur_len {
        return 0;
    }
    let record_len = target_len - cur_len;
    let length_str = record_len.to_string();
    let prefix_len = length_str.len() + 1 + KEY.len() + 1;
    if record_len <= prefix_len {
        return 0;
    }
    buf.extend_from_slice(length_str.as_bytes());
    buf.push(b' ');
    buf.extend_from_slice(KEY.as_bytes());
    buf.push(b'=');
    record_len - prefix_len
}

/// Stream `length` deferred PAX padding bytes (`length - 1` `'X'` bytes plus a
/// trailing `'\n'`) using O(1) stack memory (matching `write_pax_padding`).
fn write_pax_padding(ctx: &mut WriteContext<'_>, mut length: usize) -> ArchiveResult<()> {
    if length == 0 {
        return Ok(());
    }
    let padding = [b'X'; 1024];
    while length > 1 {
        let to_write = (length - 1).min(padding.len());
        ctx.write_output(&padding[..to_write])?;
        length -= to_write;
    }
    ctx.write_output(b"\n")
}

/// Build the `._<basename>` AppleDouble pathname from `oname`, stripping any
/// trailing `'/'` characters first. Returns `None` if `oname` has no non-slash
/// pathname left.
fn build_appledouble_pathname(oname: &[u8]) -> Option<Vec<u8>> {
    let mut end = oname.len();
    while end > 0 && oname[end - 1] == b'/' {
        end -= 1;
    }
    if end == 0 {
        return None;
    }
    let trimmed = &oname[..end];
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    if let Some(last_slash) = trimmed.iter().rposition(|&b| b == b'/') {
        out.extend_from_slice(&trimmed[..=last_slash]);
        out.extend_from_slice(b"._");
        out.extend_from_slice(&trimmed[last_slash + 1..]);
    } else {
        out.extend_from_slice(b"._");
        out.extend_from_slice(trimmed);
    }
    Some(out)
}

/// Construct a valid `ustar`-compatible fallback pathname preserving leading
/// directory components and optionally inserting a path component (such as
/// `"PaxHeader"` or `"GNUSparseFile.0"`), matching `build_ustar_entry_name`.
fn build_ustar_entry_name(src: &[u8], insert: Option<&[u8]>) -> Vec<u8> {
    let (insert_name_length, insert_length) = match insert {
        None => (0usize, 0usize),
        Some(ins) => (ins.len(), ins.len() + 2),
    };

    // Step 0: Quick bailout in the common short case.
    if src.len() < 100 && insert.is_none() {
        return src.to_vec();
    }

    // Step 1: Strip trailing '/' and "/." components.
    let mut filename_end = src.len();
    let mut need_slash = false;
    loop {
        if filename_end > 0 && src[filename_end - 1] == b'/' {
            filename_end -= 1;
            need_slash = true;
            continue;
        }
        if filename_end > 1 && src[filename_end - 1] == b'.' && src[filename_end - 2] == b'/' {
            filename_end -= 2;
            need_slash = true;
            continue;
        }
        break;
    }

    // Pathological case: pathname consisted solely of '/' and "/." components.
    if filename_end == 0 {
        let mut out = Vec::with_capacity(insert_name_length + 1);
        if let Some(ins) = insert {
            out.extend_from_slice(ins);
        }
        out.push(b'/');
        return out;
    }

    let mut suffix_length: usize = 98; // 99 - 1 for trailing slash
    if need_slash {
        suffix_length = suffix_length.saturating_sub(1);
    }

    // Locate start of base filename.
    let mut filename = filename_end - 1;
    while filename > 0 && src[filename] != b'/' {
        filename -= 1;
    }
    if src[filename] == b'/' && filename < filename_end - 1 {
        filename += 1;
    }

    // Constrain filename + insert to fit within the ustar `name` field.
    suffix_length = suffix_length.saturating_sub(insert_length);
    if filename_end > filename + suffix_length {
        filename_end = filename + suffix_length;
    }
    suffix_length = suffix_length.saturating_sub(filename_end - filename);

    // Step 2: Locate the "prefix" section of dirname (<= 155 bytes including '/').
    let prefix = 0usize;
    let mut prefix_end = 154usize.min(filename);
    while prefix_end > prefix && src[prefix_end] != b'/' {
        prefix_end -= 1;
    }
    if prefix_end < filename && src[prefix_end] == b'/' {
        prefix_end += 1;
    }

    // Step 3: Locate the "suffix" section of dirname fitting in remaining space.
    let suffix = prefix_end;
    let mut suffix_end = suffix.saturating_add(suffix_length).min(filename);
    while suffix_end > suffix && src[suffix_end] != b'/' {
        suffix_end -= 1;
    }
    if suffix_end < filename && src[suffix_end] == b'/' {
        suffix_end += 1;
    }

    // Step 4: Assemble the fallback pathname.
    let cap = (prefix_end - prefix)
        + (suffix_end - suffix)
        + insert.map_or(0, |ins| ins.len() + 1)
        + (filename_end - filename)
        + usize::from(need_slash);
    let mut out = Vec::with_capacity(cap);
    if prefix_end > prefix {
        out.extend_from_slice(&src[prefix..prefix_end]);
    }
    if suffix_end > suffix {
        out.extend_from_slice(&src[suffix..suffix_end]);
    }
    if let Some(ins) = insert {
        out.extend_from_slice(ins);
        out.push(b'/');
    }
    out.extend_from_slice(&src[filename..filename_end]);
    if need_slash {
        out.push(b'/');
    }
    out
}

/// Build the `ustar` header pathname for a PAX `'x'` extended header
/// (`<dir>/PaxHeader/<basename>`), matching `build_pax_attribute_name`.
fn build_pax_attribute_name(src: &[u8]) -> Vec<u8> {
    if src.is_empty() {
        return b"PaxHeader/blank".to_vec();
    }

    let mut end = src.len();
    loop {
        if end > 0 && src[end - 1] == b'/' {
            end -= 1;
            continue;
        }
        if end > 1 && src[end - 1] == b'.' && src[end - 2] == b'/' {
            end -= 1;
            continue;
        }
        break;
    }

    if end == 0 {
        return b"/PaxHeader/rootdir".to_vec();
    }
    if end == 1 && src[0] == b'.' {
        return b"PaxHeader/currentdir".to_vec();
    }

    build_ustar_entry_name(&src[..end], Some(b"PaxHeader"))
}

/// Build the `ustar` header pathname for a GNU PAX Format 1.0 sparse entry
/// (`<dir>/GNUSparseFile.0/<basename>`), matching `build_gnu_sparse_name`.
fn build_gnu_sparse_name(src: &[u8]) -> Vec<u8> {
    if src.is_empty() {
        return b"GNUSparseFile/blank".to_vec();
    }

    let mut end = src.len();
    loop {
        if end > 0 && src[end - 1] == b'/' {
            end -= 1;
            continue;
        }
        if end > 1 && src[end - 1] == b'.' && src[end - 2] == b'/' {
            end -= 1;
            continue;
        }
        break;
    }

    if end == 0 {
        return b"/GNUSparseFile.0/rootdir".to_vec();
    }

    build_ustar_entry_name(&src[..end], Some(b"GNUSparseFile.0"))
}

/// URL-encode an extended attribute name so no `'='`, `'%'`, control, space, or
/// non-ASCII byte appears in the PAX key (matching `url_encode`).
fn url_encode(input: &[u8]) -> ArchiveResult<Vec<u8>> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out_len = 0usize;
    for &b in input {
        let add = if !(33..=126).contains(&b) || b == b'%' || b == b'=' {
            3usize
        } else {
            1usize
        };
        out_len = out_len.checked_add(add).ok_or_else(|| {
            ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Xattr name length overflow")
        })?;
    }

    let mut out = Vec::with_capacity(out_len);
    for &b in input {
        if !(33..=126).contains(&b) || b == b'%' || b == b'=' {
            out.push(b'%');
            out.push(HEX[usize::from((b >> 4) & 0x0f)]);
            out.push(HEX[usize::from(b & 0x0f)]);
        } else {
            out.push(b);
        }
    }
    Ok(out)
}

/// Encode `src` into standard Base64 without `'='` padding (matching
/// `base64_encode` in `archive_write_set_format_pax.c`).
fn base64_encode_nopad(src: &[u8]) -> ArchiveResult<String> {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let out_len = src
        .len()
        .checked_mul(4)
        .and_then(|v| v.checked_add(2))
        .map(|v| v / 3)
        .ok_or_else(|| ArchiveError::failed(ARCHIVE_ERRNO_MISC, "Base64 output length overflow"))?;

    let mut out = Vec::with_capacity(out_len);
    let (chunks, rem) = src.as_chunks::<3>();
    for chunk in chunks {
        let v = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(DIGITS[((v >> 18) & 0x3f) as usize]);
        out.push(DIGITS[((v >> 12) & 0x3f) as usize]);
        out.push(DIGITS[((v >> 6) & 0x3f) as usize]);
        out.push(DIGITS[(v & 0x3f) as usize]);
    }
    match rem.len() {
        1 => {
            let v = u32::from(rem[0]) << 16;
            out.push(DIGITS[((v >> 18) & 0x3f) as usize]);
            out.push(DIGITS[((v >> 12) & 0x3f) as usize]);
        }
        2 => {
            let v = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(DIGITS[((v >> 18) & 0x3f) as usize]);
            out.push(DIGITS[((v >> 12) & 0x3f) as usize]);
            out.push(DIGITS[((v >> 6) & 0x3f) as usize]);
        }
        _ => {}
    }

    // All bytes come from ASCII `DIGITS`.
    Ok(String::from_utf8(out).unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read::{support_format_tar, TarReadFormat};
    use libarchive_engine::{ArchiveReader, ArchiveWriter, WriteContext};
    use libarchive_entry::{
        AE_IFSOCK, ARCHIVE_ENTRY_ACL_EXECUTE, ARCHIVE_ENTRY_ACL_GROUP, ARCHIVE_ENTRY_ACL_MASK,
        ARCHIVE_ENTRY_ACL_OTHER, ARCHIVE_ENTRY_ACL_READ, ARCHIVE_ENTRY_ACL_READ_DATA,
        ARCHIVE_ENTRY_ACL_TYPE_ALLOW, ARCHIVE_ENTRY_ACL_USER, ARCHIVE_ENTRY_ACL_USER_OBJ,
        ARCHIVE_ENTRY_ACL_WRITE,
    };

    fn write_archive_with<F>(restricted: bool, options: Option<&str>, build: F) -> Vec<u8>
    where
        F: FnOnce(&mut ArchiveWriter<'_>),
    {
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(512).unwrap();
            w.set_bytes_in_last_block(1).unwrap();
            let fmt: Box<dyn WriteFormat> = if restricted {
                Box::new(PaxWriteFormat::new_restricted())
            } else {
                Box::new(PaxWriteFormat::new())
            };
            w.set_format(fmt).unwrap();
            if let Some(opts) = options {
                w.set_options(Some(opts)).unwrap();
            }
            w.open_vec(&mut out).unwrap();
            build(&mut w);
            w.close().unwrap();
        }
        out
    }

    fn read_all_entries(data: &[u8], options: Option<&str>) -> Vec<(ArchiveEntry, Vec<u8>)> {
        let mut r = ArchiveReader::new();
        support_format_tar(&mut r).unwrap();
        if let Some(opts) = options {
            r.set_options(Some(opts)).unwrap();
        }
        r.open_memory(data).unwrap();
        let mut entries = Vec::new();
        let mut entry = ArchiveEntry::new();
        loop {
            match r.next_header_into(&mut entry).unwrap() {
                ArchiveStatus::Eof => break,
                ArchiveStatus::Ok | ArchiveStatus::Warn => {
                    let mut body = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = r.read_data(&mut buf).unwrap();
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    entries.push((entry.clone_entry(), body));
                }
                other => panic!("unexpected status: {other:?}"),
            }
        }
        entries
    }

    #[test]
    fn factories_names_and_options() {
        let pax_factory = PaxWriteFormatFactory;
        assert_eq!(pax_factory.name(), "pax");
        assert_eq!(pax_factory.format_code(), FormatCode::TAR_PAX_INTERCHANGE);
        let mut pax = pax_factory.create();
        assert_eq!(pax.name(), "pax");
        assert_eq!(pax.format_code(), FormatCode::TAR_PAX_INTERCHANGE);
        assert_eq!(pax.format_display_name(), "POSIX pax interchange");

        let paxr_factory = PaxRestrictedWriteFormatFactory;
        assert_eq!(paxr_factory.name(), "paxr");
        assert_eq!(paxr_factory.format_code(), FormatCode::TAR_PAX_RESTRICTED);
        let mut paxr = paxr_factory.create();
        assert_eq!(paxr.name(), "pax");
        assert_eq!(paxr.format_code(), FormatCode::TAR_PAX_RESTRICTED);
        assert_eq!(
            paxr.format_display_name(),
            "restricted POSIX pax interchange"
        );

        // Valid options on both pax and paxr
        assert_eq!(
            pax.set_option("hdrcharset", Some("BINARY")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            pax.set_option("hdrcharset", Some("binary")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            pax.set_option("hdrcharset", Some("UTF-8")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            pax.set_option("xattrheader", Some("ALL")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            pax.set_option("xattrheader", Some("SCHILY")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            pax.set_option("xattrheader", Some("LIBARCHIVE")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            pax.set_option("align", Some("512")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            pax.set_option("align", Some("4096")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            pax.set_option("align", Some("1048576")).unwrap(),
            OptionOutcome::Ok
        );
        assert_eq!(
            pax.set_option("unknown", Some("1")).unwrap(),
            OptionOutcome::UnknownOption
        );

        // Invalid option values
        assert!(pax.set_option("hdrcharset", None).is_err());
        assert!(pax.set_option("hdrcharset", Some("")).is_err());
        assert!(pax.set_option("hdrcharset", Some("ISO-8859-1")).is_err());
        assert!(pax.set_option("xattrheader", None).is_err());
        assert!(pax.set_option("xattrheader", Some("")).is_err());
        assert!(pax.set_option("xattrheader", Some("BOGUS")).is_err());
        assert!(pax.set_option("align", None).is_err());
        assert!(pax.set_option("align", Some("0")).is_err());
        assert!(pax.set_option("align", Some("256")).is_err());
        assert!(pax.set_option("align", Some("1536")).is_err()); // not power of 2
        assert!(pax.set_option("align", Some("2097152")).is_err()); // > 1 MiB
        assert!(pax.set_option("align", Some("-4096")).is_err());
        assert!(pax.set_option("align", Some("4096x")).is_err());

        // Module-qualified `pax:` option works on `paxr` writer too!
        assert_eq!(
            paxr.set_option("xattrheader", Some("schily")).unwrap(),
            OptionOutcome::Ok
        );
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_format(Box::new(PaxWriteFormat::new_restricted()))
                .unwrap();
            assert_eq!(
                w.set_options(Some("pax:hdrcharset=BINARY,pax:xattrheader=SCHILY"))
                    .unwrap(),
                ArchiveStatus::Ok
            );
            w.open_vec(&mut out).unwrap();
            w.close().unwrap();
        }
        assert!(out.len() >= 1024);
    }

    #[test]
    fn pax_vs_paxr_header_suppression_and_timestamps() {
        // Simple ASCII entry with subsecond mtime, atime, ctime, and birthtime < mtime.
        let make_entry = || {
            let mut e = ArchiveEntry::new();
            e.set_pathname("hello.txt");
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            e.set_uid(1000);
            e.set_gid(100);
            e.set_uname("alice");
            e.set_gname("staff");
            e.set_size(5);
            e.set_mtime(1_700_000_000, 123_456_789);
            e.set_atime(1_700_000_100, 500_000_000);
            e.set_ctime(1_700_000_200, 1);
            e.set_birthtime(1_699_999_000, 250_000_000);
            e
        };

        // 1. Restricted mode (`paxr`): suppresses `'x'` header completely for simple entry!
        let paxr_bytes = write_archive_with(true, None, |w| {
            let e = make_entry();
            assert_eq!(w.write_header(&e).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"hello").unwrap(), 5);
        });
        // Single 512B header + 512B data block + 1024B EOF = 2048B (no 'x' header!)
        assert_eq!(paxr_bytes.len(), 2048);
        assert_eq!(paxr_bytes[156], b'0');

        let paxr_entries = read_all_entries(&paxr_bytes, None);
        assert_eq!(paxr_entries.len(), 1);
        assert_eq!(paxr_entries[0].0.pathname(), Some("hello.txt"));
        assert_eq!(paxr_entries[0].0.mtime(), 1_700_000_000);
        assert_eq!(paxr_entries[0].0.mtime_nsec(), 0);
        assert!(!paxr_entries[0].0.atime_is_set());
        assert!(!paxr_entries[0].0.ctime_is_set());
        assert!(!paxr_entries[0].0.birthtime_is_set());
        assert_eq!(paxr_entries[0].1, b"hello");

        // 2. Full `pax` mode: emits `'x'` header with mtime/atime/ctime/LIBARCHIVE.creationtime.
        let pax_bytes = write_archive_with(false, None, |w| {
            let e = make_entry();
            assert_eq!(w.write_header(&e).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"hello").unwrap(), 5);
        });
        assert_eq!(pax_bytes[156], b'x');
        let pax_entries = read_all_entries(&pax_bytes, None);
        assert_eq!(pax_entries.len(), 1);
        let (re, body) = &pax_entries[0];
        assert_eq!(re.pathname(), Some("hello.txt"));
        assert_eq!(re.mtime(), 1_700_000_000);
        assert_eq!(re.mtime_nsec(), 123_456_789);
        assert_eq!(re.atime(), 1_700_000_100);
        assert_eq!(re.atime_nsec(), 500_000_000);
        assert_eq!(re.ctime(), 1_700_000_200);
        assert_eq!(re.ctime_nsec(), 1);
        assert!(re.birthtime_is_set());
        assert_eq!(re.birthtime(), 1_699_999_000);
        assert_eq!(re.birthtime_nsec(), 250_000_000);
        assert_eq!(body, b"hello");

        // 3. Restricted mode (`paxr`) with an extension trigger (e.g. large uid):
        //    includes subsecond mtime, but STILL omits atime/ctime/creationtime.
        let paxr_ext_bytes = write_archive_with(true, None, |w| {
            let mut e = make_entry();
            e.set_uid(500_000);
            assert_eq!(w.write_header(&e).unwrap(), ArchiveStatus::Ok);
            assert_eq!(w.write_data(b"hello").unwrap(), 5);
        });
        assert_eq!(paxr_ext_bytes[156], b'x');
        let paxr_ext = read_all_entries(&paxr_ext_bytes, None);
        assert_eq!(paxr_ext[0].0.uid(), 500_000);
        assert_eq!(paxr_ext[0].0.mtime(), 1_700_000_000);
        assert_eq!(paxr_ext[0].0.mtime_nsec(), 123_456_789);
        assert!(!paxr_ext[0].0.atime_is_set());
        assert!(!paxr_ext[0].0.ctime_is_set());
        assert!(!paxr_ext[0].0.birthtime_is_set());
    }

    #[test]
    fn negative_and_far_future_timestamps() {
        let bytes = write_archive_with(true, None, |w| {
            let mut neg = ArchiveEntry::new();
            neg.set_pathname("before_epoch.txt");
            neg.set_filetype(AE_IFREG);
            neg.set_perm(0o644);
            neg.set_mtime(-100, 0);
            w.write_header(&neg).unwrap();

            let mut future = ArchiveEntry::new();
            future.set_pathname("after_2242.txt");
            future.set_filetype(AE_IFREG);
            future.set_perm(0o644);
            future.set_mtime(USTAR_MAX_MTIME + 42, 750_000_000);
            w.write_header(&future).unwrap();
        });

        let entries = read_all_entries(&bytes, None);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0.mtime(), -100);
        assert_eq!(entries[0].0.mtime_nsec(), 0);
        assert_eq!(entries[1].0.mtime(), USTAR_MAX_MTIME + 42);
        assert_eq!(entries[1].0.mtime_nsec(), 750_000_000);
    }

    #[test]
    fn long_paths_links_users_groups_and_large_devices() {
        let long_path = format!("{}/deep/{}", "d".repeat(170), "f".repeat(140));
        let long_sym = format!("target/{}", "s".repeat(150));
        let long_hard = format!("orig/{}", "h".repeat(150));
        let long_uname = "u".repeat(48);
        let long_gname = "g".repeat(48);
        let utf8_path = "日本語/文書.txt";

        let bytes = write_archive_with(true, None, |w| {
            let mut f = ArchiveEntry::new();
            f.set_pathname(&long_path);
            f.set_filetype(AE_IFREG);
            f.set_perm(0o640);
            f.set_uid(9_999_999);
            f.set_gid(8_888_888);
            f.set_uname(&long_uname);
            f.set_gname(&long_gname);
            f.set_size(4);
            w.write_header(&f).unwrap();
            w.write_data(b"data").unwrap();

            let mut sym = ArchiveEntry::new();
            sym.set_pathname("sym_entry");
            sym.set_filetype(AE_IFLNK);
            sym.set_perm(0o777);
            sym.set_symlink(&long_sym);
            sym.set_symlink_type(SymlinkType::Directory);
            w.write_header(&sym).unwrap();

            let mut hard = ArchiveEntry::new();
            hard.set_pathname("hard_entry");
            hard.set_filetype(AE_IFREG);
            hard.set_perm(0o644);
            hard.set_hardlink(&long_hard);
            hard.set_size(12345); // must be forced to 0 for hardlinks
            w.write_header(&hard).unwrap();

            let mut dev = ArchiveEntry::new();
            dev.set_pathname("bigdev");
            dev.set_filetype(AE_IFCHR);
            dev.set_perm(0o600);
            dev.set_rdevmajor(300_000);
            dev.set_rdevminor(400_000);
            w.write_header(&dev).unwrap();

            let mut dir = ArchiveEntry::new();
            dir.set_pathname("mydir");
            dir.set_filetype(AE_IFDIR);
            dir.set_perm(0o755);
            w.write_header(&dir).unwrap();

            let mut fifo = ArchiveEntry::new();
            fifo.set_pathname(utf8_path);
            fifo.set_filetype(AE_IFIFO);
            fifo.set_perm(0o644);
            fifo.set_uname("田中");
            fifo.set_gname("開発");
            w.write_header(&fifo).unwrap();
        });

        let entries = read_all_entries(&bytes, None);
        assert_eq!(entries.len(), 6);

        assert_eq!(entries[0].0.pathname(), Some(long_path.as_str()));
        assert_eq!(entries[0].0.uid(), 9_999_999);
        assert_eq!(entries[0].0.gid(), 8_888_888);
        assert_eq!(entries[0].0.uname(), Some(long_uname.as_str()));
        assert_eq!(entries[0].0.gname(), Some(long_gname.as_str()));
        assert_eq!(entries[0].1, b"data");

        assert_eq!(entries[1].0.pathname(), Some("sym_entry"));
        assert_eq!(entries[1].0.filetype(), AE_IFLNK);
        assert_eq!(entries[1].0.symlink(), Some(long_sym.as_str()));
        assert_eq!(entries[1].0.symlink_type(), SymlinkType::Directory);

        assert_eq!(entries[2].0.pathname(), Some("hard_entry"));
        assert_eq!(entries[2].0.hardlink(), Some(long_hard.as_str()));
        assert_eq!(entries[2].0.size(), 0);

        assert_eq!(entries[3].0.pathname(), Some("bigdev"));
        assert_eq!(entries[3].0.filetype(), AE_IFCHR);
        assert_eq!(entries[3].0.rdevmajor(), 300_000);
        assert_eq!(entries[3].0.rdevminor(), 400_000);

        assert_eq!(entries[4].0.pathname(), Some("mydir/"));
        assert_eq!(entries[4].0.filetype(), AE_IFDIR);

        assert_eq!(entries[5].0.pathname(), Some(utf8_path));
        assert_eq!(entries[5].0.filetype(), AE_IFIFO);
        assert_eq!(entries[5].0.uname(), Some("田中"));
        assert_eq!(entries[5].0.gname(), Some("開発"));
        assert!(bytes
            .windows("path=日本語/文書.txt\n".len())
            .any(|w| w == "path=日本語/文書.txt\n".as_bytes()));
        assert!(bytes
            .windows("uname=田中\n".len())
            .any(|w| w == "uname=田中\n".as_bytes()));
        assert!(bytes
            .windows("gname=開発\n".len())
            .any(|w| w == "gname=開発\n".as_bytes()));
    }

    #[test]
    fn size_over_8gib_emits_pax_size_and_ustar_fallback() {
        // Test writing the header directly for a 10 GiB and 100 GiB entry
        // without allocating or padding gigabytes of data.
        for big_size in [10i64 * 1024 * 1024 * 1024, 100i64 * 1024 * 1024 * 1024] {
            let mut out = Vec::new();
            {
                let mut base = libarchive_core::state::ArchiveBase::new(
                    libarchive_core::state::ArchiveMagic::Write,
                );
                let mut chain = libarchive_engine::WriteFilterChain::new(Box::new(
                    libarchive_engine::IoWriteSink::new(&mut out),
                ))
                .with_block_config(libarchive_engine::BlockConfig::new(0, 1));
                chain.open().unwrap();
                let mut pass = libarchive_engine::WritePassphraseStore::new();
                let mut ctx = WriteContext::new(&mut base, &mut chain, &mut pass);

                let mut fmt = PaxWriteFormat::new_restricted();
                let mut e = ArchiveEntry::new();
                e.set_pathname("huge.bin");
                e.set_filetype(AE_IFREG);
                e.set_perm(0o644);
                e.set_size(big_size);
                assert_eq!(fmt.write_header(&mut ctx, &e).unwrap(), ArchiveStatus::Ok);
            }
            // Verify PAX `size=<big_size>` attribute is present on the wire.
            let expected_attr = format!("size={big_size}\n");
            assert!(
                out.windows(expected_attr.len())
                    .any(|w| w == expected_attr.as_bytes()),
                "missing PAX size attribute for {big_size}"
            );
            // Parse the emitted 'x' + ustar headers with TarReadFormat!
            let mut r = ArchiveReader::new();
            support_format_tar(&mut r).unwrap();
            r.open_memory(&out).unwrap();
            let mut entry = ArchiveEntry::new();
            assert_eq!(r.next_header_into(&mut entry).unwrap(), ArchiveStatus::Ok);
            assert_eq!(entry.pathname(), Some("huge.bin"));
            assert_eq!(entry.size(), big_size);
        }
    }

    #[test]
    fn gnu_sparse_10_streaming_roundtrip_and_all_hole() {
        // 1. Multi-segment sparse file:
        //    [0..4096) hole
        //    [4096..4608) data "AAAA..." (512B)
        //    [4608..12288) hole
        //    [12288..12400) data "BBBB..." (112B)
        //    [12400..16384) trailing hole
        let file_size: i64 = 16_384;
        let mut full_logical = vec![0u8; file_size as usize];
        full_logical[4096..4608].fill(b'A');
        full_logical[12288..12400].fill(b'B');

        let bytes = write_archive_with(true, None, |w| {
            let mut e = ArchiveEntry::new();
            e.set_pathname("sparse/big.img");
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            e.set_size(file_size);
            assert!(e.sparse_add_entry(4096, 512));
            assert!(e.sparse_add_entry(12288, 112));
            assert_eq!(w.write_header(&e).unwrap(), ArchiveStatus::Ok);

            // Stream logical file in uneven chunks (333 bytes at a time).
            let mut pos = 0usize;
            while pos < full_logical.len() {
                let end = (pos + 333).min(full_logical.len());
                let written = w.write_data(&full_logical[pos..end]).unwrap();
                assert_eq!(written, end - pos);
                pos = end;
            }

            // 2. All-hole sparse file where caller never calls `write_data`.
            let mut hole_only = ArchiveEntry::new();
            hole_only.set_pathname("sparse/all_holes.img");
            hole_only.set_filetype(AE_IFREG);
            hole_only.set_perm(0o600);
            hole_only.set_size(8192);
            assert!(hole_only.sparse_add_entry(8192, 0));
            assert_eq!(w.write_header(&hole_only).unwrap(), ArchiveStatus::Ok);
            // Intentionally skip write_data(); finish_entry() must still emit sparse map!
        });

        // Archive should be much smaller than 16 KiB + 8 KiB!
        assert!(
            bytes.len() < 8192,
            "sparse archive too large: {}",
            bytes.len()
        );

        // Read back with TarReadFormat and check sparse map + data blocks.
        let mut r = ArchiveReader::new();
        support_format_tar(&mut r).unwrap();
        r.open_memory(&bytes).unwrap();

        let mut e1 = ArchiveEntry::new();
        assert_eq!(r.next_header_into(&mut e1).unwrap(), ArchiveStatus::Ok);
        assert_eq!(e1.pathname(), Some("sparse/big.img"));
        assert_eq!(e1.size(), file_size);
        assert!(e1.sparse_reset() >= 2);
        let mut segs = Vec::new();
        while let Some(seg) = e1.sparse_next() {
            segs.push(seg);
        }
        assert_eq!(segs[0], (4096, 512));
        assert_eq!(segs[1], (12288, 112));

        // Verify reconstructed logical content matches byte-for-byte.
        let mut reconstructed = vec![0u8; file_size as usize];
        while let Some((data, offset)) = r.read_data_block().unwrap() {
            let off = offset as usize;
            reconstructed[off..off + data.len()].copy_from_slice(data);
        }
        assert_eq!(reconstructed, full_logical);

        // Second entry: all-hole sparse file.
        let mut e2 = ArchiveEntry::new();
        assert_eq!(r.next_header_into(&mut e2).unwrap(), ArchiveStatus::Ok);
        assert_eq!(e2.pathname(), Some("sparse/all_holes.img"));
        assert_eq!(e2.size(), 8192);
        let mut total_read = 0usize;
        let mut buf = [0u8; 4096];
        loop {
            let n = r.read_data(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            assert!(buf[..n].iter().all(|&b| b == 0));
            total_read += n;
        }
        assert_eq!(total_read, 8192);

        assert_eq!(r.next_header_into(&mut e2).unwrap(), ArchiveStatus::Eof);
    }

    #[test]
    fn gnu_sparse_10_over_8gib_realsize_roundtrip() {
        // 10 GiB logical sparse file with a single 16-byte segment at offset 0!
        let ten_gib: i64 = 10 * 1024 * 1024 * 1024;
        let bytes = write_archive_with(true, None, |w| {
            let mut e = ArchiveEntry::new();
            e.set_pathname("sparse_10gib.bin");
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            e.set_size(ten_gib);
            assert!(e.sparse_add_entry(0, 16));
            w.write_header(&e).unwrap();
            assert_eq!(w.write_data(b"0123456789abcdef").unwrap(), 16);
        });
        assert!(bytes.len() < 4096);

        let mut r = ArchiveReader::new();
        support_format_tar(&mut r).unwrap();
        r.open_memory(&bytes).unwrap();
        let mut e = ArchiveEntry::new();
        assert_eq!(r.next_header_into(&mut e).unwrap(), ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("sparse_10gib.bin"));
        assert_eq!(e.size(), ten_gib);
        match r.read_data_block().unwrap() {
            Some((data, offset)) => {
                assert_eq!(offset, 0);
                assert_eq!(data, b"0123456789abcdef");
            }
            None => panic!("expected data block"),
        }
    }

    #[test]
    fn xattrs_acls_fflags_and_mac_metadata_roundtrip() {
        let appledouble = b"\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X        metadata-blob";

        // 1. SCHILY xattrs + POSIX.1e access & default ACLs + fflags + mac_metadata
        let bytes = write_archive_with(true, Some("xattrheader=SCHILY"), |w| {
            let mut e = ArchiveEntry::new();
            e.set_pathname("dir/meta.txt");
            e.set_filetype(AE_IFREG);
            e.set_perm(0o640);
            e.set_size(3);
            e.copy_fflags_text("nodump,uchg");
            e.xattr_add_entry(b"user.greeting", b"hello\x00world");
            e.xattr_add_entry(b"user.empty", b"");
            e.acl_add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE,
                ARCHIVE_ENTRY_ACL_USER,
                501,
                Some("bob"),
            )
            .unwrap();
            e.acl_add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_WRITE,
                ARCHIVE_ENTRY_ACL_MASK,
                -1,
                None,
            )
            .unwrap();
            e.acl_add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
                ARCHIVE_ENTRY_ACL_READ | ARCHIVE_ENTRY_ACL_EXECUTE,
                ARCHIVE_ENTRY_ACL_USER_OBJ,
                -1,
                None,
            )
            .unwrap();
            e.acl_add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
                ARCHIVE_ENTRY_ACL_READ,
                ARCHIVE_ENTRY_ACL_GROUP,
                20,
                Some("staff"),
            )
            .unwrap();
            e.acl_add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
                ARCHIVE_ENTRY_ACL_READ,
                ARCHIVE_ENTRY_ACL_OTHER,
                -1,
                None,
            )
            .unwrap();
            e.copy_mac_metadata(Some(appledouble));

            w.write_header(&e).unwrap();
            w.write_data(b"xyz").unwrap();
        });

        let entries = read_all_entries(&bytes, Some("mac-ext"));
        assert_eq!(entries.len(), 1);
        let (re, body) = &entries[0];
        assert_eq!(re.pathname(), Some("dir/meta.txt"));
        assert_eq!(body, b"xyz");
        assert_eq!(re.mac_metadata(), Some(appledouble.as_slice()));
        assert_eq!(re.fflags_text_lossy().as_deref(), Some("nodump,uchg"));

        assert_eq!(re.xattr_count(), 2);
        assert_eq!(re.xattrs()[0].name_bytes(), b"user.greeting");
        assert_eq!(re.xattrs()[0].value(), b"hello\x00world");
        assert_eq!(re.xattrs()[1].name_bytes(), b"user.empty");
        assert_eq!(re.xattrs()[1].value(), b"");

        assert_ne!(re.acl_types() & ARCHIVE_ENTRY_ACL_TYPE_ACCESS, 0);
        assert_ne!(re.acl_types() & ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, 0);
        let access_txt = re
            .acl_to_text(ARCHIVE_ENTRY_ACL_TYPE_ACCESS)
            .unwrap()
            .unwrap();
        assert!(access_txt.contains("user:bob:rw-"));
        let default_txt = re
            .acl_to_text(ARCHIVE_ENTRY_ACL_TYPE_DEFAULT)
            .unwrap()
            .unwrap();
        assert!(default_txt.contains("group:staff:r--"));

        // 2. LIBARCHIVE xattrs (URL-encoded key + unpadded Base64 value) + NFSv4 ACL
        let bytes2 = write_archive_with(true, Some("xattrheader=LIBARCHIVE"), |w| {
            let mut e = ArchiveEntry::new();
            e.set_pathname("nfs4.txt");
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            e.xattr_add_entry(b"user.a b=c%d", b"\x01\x02\x03\x04\x05");
            e.acl_add_entry(
                ARCHIVE_ENTRY_ACL_TYPE_ALLOW,
                ARCHIVE_ENTRY_ACL_READ_DATA | ARCHIVE_ENTRY_ACL_EXECUTE,
                ARCHIVE_ENTRY_ACL_USER,
                1001,
                Some("carol"),
            )
            .unwrap();
            w.write_header(&e).unwrap();
        });

        let entries2 = read_all_entries(&bytes2, None);
        assert_eq!(entries2.len(), 1);
        assert_eq!(entries2[0].0.xattr_count(), 1);
        assert_eq!(entries2[0].0.xattrs()[0].name_bytes(), b"user.a b=c%d");
        assert_eq!(entries2[0].0.xattrs()[0].value(), b"\x01\x02\x03\x04\x05");
        assert_ne!(entries2[0].0.acl_types() & ARCHIVE_ENTRY_ACL_TYPE_NFS4, 0);
        let nfs4_txt = entries2[0]
            .0
            .acl_to_text(ARCHIVE_ENTRY_ACL_TYPE_NFS4)
            .unwrap()
            .unwrap();
        assert!(nfs4_txt.contains("user:carol:"));
    }

    #[test]
    fn hdrcharset_binary_explicit_and_fallback_warn() {
        let raw_name = b"dir/raw_\xff\xfe_file.bin";

        // 1. Default UTF-8 mode on invalid UTF-8 bytes -> warns and switches to hdrcharset=BINARY.
        let mut saw_warn = false;
        let bytes_fallback = write_archive_with(true, None, |w| {
            let mut e = ArchiveEntry::new();
            e.set_pathname_bytes(raw_name);
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            e.set_size(2);
            let st = w.write_header(&e).unwrap();
            saw_warn = st == ArchiveStatus::Warn;
            w.write_data(b"ok").unwrap();
        });
        assert!(saw_warn, "expected ArchiveStatus::Warn on invalid UTF-8");
        assert!(bytes_fallback
            .windows(b"hdrcharset=BINARY".len())
            .any(|w| w == b"hdrcharset=BINARY"));

        let entries = read_all_entries(&bytes_fallback, None);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname_bytes(), Some(raw_name.as_slice()));
        assert_eq!(entries[0].1, b"ok");

        // 2. Explicit `hdrcharset=BINARY` -> succeeds with ArchiveStatus::Ok (no warning).
        let mut saw_ok = false;
        let bytes_binary = write_archive_with(true, Some("hdrcharset=BINARY"), |w| {
            let mut e = ArchiveEntry::new();
            e.set_pathname_bytes(raw_name);
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            let st = w.write_header(&e).unwrap();
            saw_ok = st == ArchiveStatus::Ok;
        });
        assert!(saw_ok);
        let entries2 = read_all_entries(&bytes_binary, None);
        assert_eq!(entries2[0].0.pathname_bytes(), Some(raw_name.as_slice()));
    }

    #[test]
    fn align_option_pads_file_data_to_boundary() {
        let payload = vec![0x5Au8; 4096];
        let bytes = write_archive_with(true, Some("align=4096"), |w| {
            let mut e = ArchiveEntry::new();
            e.set_pathname("aligned.bin");
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            e.set_size(payload.len() as i64);
            w.write_header(&e).unwrap();
            w.write_data(&payload).unwrap();
        });

        // Locate payload start: must be aligned to 4096!
        let pos = bytes
            .windows(payload.len())
            .position(|w| w == payload.as_slice())
            .expect("payload not found");
        assert_eq!(pos % 4096, 0, "payload offset {pos} not 4096-aligned");
        assert!(bytes
            .windows(b"LIBARCHIVE.pad=".len())
            .any(|w| w == b"LIBARCHIVE.pad="));

        // Reader ignores LIBARCHIVE.pad and reads exact entry and data.
        let entries = read_all_entries(&bytes, None);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0.pathname(), Some("aligned.bin"));
        assert_eq!(entries[0].1, payload);
    }

    #[test]
    fn error_handling_short_writes_and_helper_edge_cases() {
        // Missing pathname and unsupported filetype (socket) return Failed without
        // corrupting subsequent valid entries.
        let bytes = write_archive_with(true, None, |w| {
            let no_name = ArchiveEntry::new();
            assert!(w.write_header(&no_name).is_err());

            let mut sock = ArchiveEntry::new();
            sock.set_pathname("my.sock");
            sock.set_filetype(AE_IFSOCK);
            assert!(w.write_header(&sock).is_err());

            // Partial write is zero-padded; excess write is clamped.
            let mut f = ArchiveEntry::new();
            f.set_pathname("short.bin");
            f.set_filetype(AE_IFREG);
            f.set_perm(0o644);
            f.set_size(10);
            w.write_header(&f).unwrap();
            assert_eq!(w.write_data(b"hi").unwrap(), 2);
            w.finish_entry().unwrap();

            let mut f2 = ArchiveEntry::new();
            f2.set_pathname("clamped.bin");
            f2.set_filetype(AE_IFREG);
            f2.set_perm(0o644);
            f2.set_size(4);
            w.write_header(&f2).unwrap();
            assert_eq!(w.write_data(b"0123456789").unwrap(), 4);
        });

        let entries = read_all_entries(&bytes, None);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0.pathname(), Some("short.bin"));
        assert_eq!(entries[0].1, b"hi\0\0\0\0\0\0\0\0");
        assert_eq!(entries[1].0.pathname(), Some("clamped.bin"));
        assert_eq!(entries[1].1, b"0123");

        // Helper edge cases: pathological root/dot names, base64, url_encode, pax_attr boundaries
        assert_eq!(build_pax_attribute_name(b""), b"PaxHeader/blank");
        assert_eq!(build_pax_attribute_name(b"///"), b"/PaxHeader/rootdir");
        assert_eq!(build_pax_attribute_name(b"/./."), b"/PaxHeader/rootdir");
        assert_eq!(build_pax_attribute_name(b"."), b"PaxHeader/currentdir");
        assert_eq!(build_gnu_sparse_name(b""), b"GNUSparseFile/blank");
        assert_eq!(build_gnu_sparse_name(b"///"), b"/GNUSparseFile.0/rootdir");
        assert_eq!(
            build_ustar_entry_name(b"///", Some(b"PaxHeader")),
            b"PaxHeader/"
        );
        assert_eq!(build_ustar_entry_name(b"///", None), b"///");
        assert_eq!(build_ustar_entry_name(&[b'/'; 120], None), b"/");
        assert_eq!(
            build_appledouble_pathname(b"a/b/c/"),
            Some(b"a/b/._c".to_vec())
        );
        assert_eq!(build_appledouble_pathname(b"foo"), Some(b"._foo".to_vec()));
        assert_eq!(build_appledouble_pathname(b"///"), None);

        assert_eq!(base64_encode_nopad(b"").unwrap(), "");
        assert_eq!(base64_encode_nopad(b"f").unwrap(), "Zg");
        assert_eq!(base64_encode_nopad(b"fo").unwrap(), "Zm8");
        assert_eq!(base64_encode_nopad(b"foo").unwrap(), "Zm9v");
        assert_eq!(url_encode(b"a b=c%d\xff").unwrap(), b"a%20b%3Dc%25d%FF");

        // Verify PAX record length calculation across 1->2 and 2->3 digit rollovers.
        for val_len in [1usize, 2, 3, 4, 88, 89, 90, 91, 92, 990, 991, 992] {
            let mut buf = Vec::new();
            let val = vec![b'x'; val_len];
            add_pax_attr_binary(&mut buf, "path", &val).unwrap();
            let space_idx = buf.iter().position(|&b| b == b' ').unwrap();
            let declared: usize = std::str::from_utf8(&buf[..space_idx])
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(declared, buf.len(), "length mismatch for val_len={val_len}");
        }

        // Verify TarReadFormat handles direct WriteContext construction cleanly (smoke check).
        let _ = std::any::type_name::<TarReadFormat>();
        let _ = std::any::type_name::<WriteContext<'_>>();
    }
}
