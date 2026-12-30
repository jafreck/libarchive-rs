//! Streaming TAR format reader (`libarchive/archive_read_support_format_tar.c`)
//! in 100% safe Rust (`#![forbid(unsafe_code)]`).
//!
//! Supports:
//! - Legacy V7 / old-style tar (`ARCHIVE_FORMAT_TAR`)
//! - POSIX `ustar` (`ARCHIVE_FORMAT_TAR_USTAR`) including `prefix` joining
//! - GNU tar (`ARCHIVE_FORMAT_TAR_GNUTAR`) including `'L'` longname, `'K'`
//!   longlink, `'V'` volume header, `atime`/`ctime`, base-256 numeric fields,
//!   and old-format GNU sparse headers (`'S'` + `isextended` chains)
//! - POSIX `pax` / `paxr` / Sun `'X'` extended headers and `'g'` global
//!   headers (`ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE`)
//! - GNU sparse formats `0.0`, `0.1`, and `1.0`, plus Solaris `SUN.holesdata`,
//!   strictly bounded against sparse-map DoS (CVE-2026-15028)
//! - `SCHILY.xattr.*`, `LIBARCHIVE.xattr.*`, `RHT.security.selinux`,
//!   `SCHILY.acl.{access,default,ace}`, Solaris `'A'` ACL headers,
//!   `SCHILY.fflags`, `SCHILY.{dev,devmajor,devminor,ino,nlink,realsize}`,
//!   `LIBARCHIVE.{creationtime,symlinktype}`
//! - macOS AppleDouble (`._*`) metadata blobs (`mac-ext` option)
//! - Character set conversion (`hdrcharset`, `compat-2x`, PAX `hdrcharset`)
//! - Concatenated archives (`read_concatenated_archives`)

use std::collections::VecDeque;

use libarchive_core::codes::FormatCode;
use libarchive_core::error::{
    err_combine, ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT,
    ARCHIVE_ERRNO_MISC, ARCHIVE_ERRNO_PROGRAMMER,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::string::{mbs_nbytes, SconvOpt, StringConv};
use libarchive_engine::{
    ArchiveReader, ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory, ReadStream,
};
use libarchive_entry::{
    ArchiveEntry, SymlinkType, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFREG,
    ARCHIVE_ACL_MAX_ENTRIES, ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
    ARCHIVE_ENTRY_ACL_TYPE_NFS4, DEFAULT_MAX_SPARSE_ENTRIES,
};

// ---------------------------------------------------------------------------
// Constants & security limits (matching archive_read_support_format_tar.c)
// ---------------------------------------------------------------------------

/// Standard TAR 512-byte record size.
const BLOCK_SIZE: usize = 512;

/// Maximum streaming payload chunk size per `read_data` call (64 KiB, O(1) memory).
const DATA_CHUNK_SIZE: usize = 64 * 1024;

/// POSIX `EINVAL` raw errno matching `libarchive_core`.
const EINVAL: i32 = ARCHIVE_ERRNO_PROGRAMMER;

/// Longest uname or gname: 64 KiB.
const GUNAME_LIMIT: usize = 65_536;
/// Longest pathname / special header body: 1 MiB.
const PATHNAME_LIMIT: usize = 1_048_576;
/// Longest sparse map attribute: 8 MiB.
const SPARSE_MAP_LIMIT: usize = 8 * 1_048_576;
/// Longest extended attribute / macOS metadata blob: 16 MiB.
const XATTR_LIMIT: usize = 16 * 1_048_576;
/// Longest fflags text attribute.
const FFLAGS_LIMIT: usize = 512;
/// Longest textual ACL: 128 KiB.
const ACL_LIMIT: usize = 131_072;
/// Maximum entry size: 2^60 - 1 (~1 EiB).
const ENTRY_LIMIT: i64 = 0x0fff_ffff_ffff_ffff;
/// Maximum size for a PAX extended header body: 1 GiB.
const PAX_EXT_SIZE_LIMIT: i64 = 1024 * 1024 * 1024;
/// Maximum length of a single PAX attribute line.
const MAX_PARSED_LINE_LENGTH: usize = 99_999_999;
/// Maximum PAX attribute prolog (`size + ' ' + name + '='`) read-ahead.
const MAX_SIZE_NAME: usize = 512;

/// Upper bound on non-hole sparse data segments (CVE-2026-15028).
const MAX_SPARSE_ENTRIES: usize = DEFAULT_MAX_SPARSE_ENTRIES;
/// Upper bound on total internal sparse blocks (including alternating holes in
/// `SUN.holesdata`).
const MAX_SPARSE_BLOCKS: usize = DEFAULT_MAX_SPARSE_ENTRIES * 2;
/// Upper bound on chained old-GNU extended sparse header blocks.
const MAX_GNU_SPARSE_OLD_EXT_BLOCKS: usize = 4096;

// Size-field presence bitmask (matching TAR_SIZE_* in C).
const TAR_SIZE_PAX_SIZE: u8 = 1;
const TAR_SIZE_GNU_SPARSE_REALSIZE: u8 = 2;
const TAR_SIZE_GNU_SPARSE_SIZE: u8 = 4;
const TAR_SIZE_SCHILY_SPARSE_REALSIZE: u8 = 8;

// Header types seen for the current entry.
const SEEN_A_HEADER: u32 = 1;
const SEEN_G_HEADER: u32 = 2;
const SEEN_K_HEADER: u32 = 4;
const SEEN_L_HEADER: u32 = 8;
const SEEN_V_HEADER: u32 = 16;
const SEEN_X_HEADER: u32 = 32;
const SEEN_MAC_METADATA: u32 = 512;

/// PAX global (`'g'`) header attributes that cannot be silently ignored because
/// they alter member interpretation (matching `pax_global_unsupported_attrs`).
const PAX_GLOBAL_UNSUPPORTED_EXACT: &[&[u8]] = &[
    b"atime",
    b"ctime",
    b"gid",
    b"gname",
    b"hdrcharset",
    b"linkpath",
    b"mtime",
    b"path",
    b"size",
    b"uid",
    b"uname",
    b"GNU.sparse",
    b"LIBARCHIVE.creationtime",
    b"LIBARCHIVE.symlinktype",
    b"RHT.security.selinux",
    b"SCHILY.acl.access",
    b"SCHILY.acl.ace",
    b"SCHILY.acl.default",
    b"SCHILY.dev",
    b"SCHILY.devmajor",
    b"SCHILY.devminor",
    b"SCHILY.fflags",
    b"SCHILY.ino",
    b"SCHILY.nlink",
    b"SCHILY.realsize",
    b"SUN.holesdata",
];

const PAX_GLOBAL_UNSUPPORTED_PREFIXES: &[&[u8]] =
    &[b"GNU.sparse.", b"LIBARCHIVE.xattr.", b"SCHILY.xattr."];

// ---------------------------------------------------------------------------
// Internal sparse block state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SparseBlock {
    offset: i64,
    remaining: i64,
    hole: bool,
}

// ---------------------------------------------------------------------------
// TarReadFormat
// ---------------------------------------------------------------------------

/// Streaming TAR family reader implementing [`ReadFormat`].
pub struct TarReadFormat {
    entry_pathname: Vec<u8>,
    /// For `"GNU.sparse.name"` and similar path overrides.
    entry_pathname_override: Vec<u8>,
    entry_uname: Vec<u8>,
    entry_gname: Vec<u8>,
    entry_linkpath: Vec<u8>,
    pax_hdrcharset_utf8: bool,
    entry_bytes_remaining: i64,
    entry_offset: i64,
    entry_padding: i64,
    disk_size: i64,
    gnu_sparse_realsize: i64,
    gnu_sparse_size: i64,
    schily_sparse_realsize: i64,
    pax_size: i64,
    sparse_list: VecDeque<SparseBlock>,
    sparse_offset: i64,
    sparse_numbytes: i64,
    sparse_gnu_major: i32,
    sparse_gnu_minor: i32,
    sparse_gnu_attributes_seen: bool,
    filetype: u8,
    size_fields: u8,

    opt_sconv: Option<StringConv>,
    sconv_utf8: Option<StringConv>,
    sconv_acl: Option<StringConv>,
    compat_2x: bool,
    process_mac_extensions: bool,
    read_concatenated_archives: bool,
    default_inode: u32,
    default_dev: u32,
}

impl Default for TarReadFormat {
    fn default() -> Self {
        Self::new()
    }
}

impl TarReadFormat {
    /// Create a new streaming TAR reader with default libarchive 3.8.12 options.
    pub fn new() -> Self {
        Self {
            entry_pathname: Vec::new(),
            entry_pathname_override: Vec::new(),
            entry_uname: Vec::new(),
            entry_gname: Vec::new(),
            entry_linkpath: Vec::new(),
            pax_hdrcharset_utf8: true,
            entry_bytes_remaining: 0,
            entry_offset: 0,
            entry_padding: 0,
            disk_size: 0,
            gnu_sparse_realsize: 0,
            gnu_sparse_size: 0,
            schily_sparse_realsize: 0,
            pax_size: 0,
            sparse_list: VecDeque::new(),
            sparse_offset: -1,
            sparse_numbytes: -1,
            sparse_gnu_major: 0,
            sparse_gnu_minor: 0,
            sparse_gnu_attributes_seen: false,
            filetype: 0,
            size_fields: 0,
            opt_sconv: None,
            sconv_utf8: None,
            sconv_acl: None,
            compat_2x: false,
            process_mac_extensions: cfg!(target_os = "macos"),
            read_concatenated_archives: false,
            default_inode: 0,
            default_dev: 0,
        }
    }

    fn reset_header_state(&mut self) {
        self.pax_hdrcharset_utf8 = true;
        self.sparse_gnu_attributes_seen = false;
        self.sparse_offset = -1;
        self.sparse_numbytes = -1;
        self.sparse_gnu_major = 0;
        self.sparse_gnu_minor = 0;
        self.size_fields = 0;
        self.entry_gname.clear();
        self.entry_pathname.clear();
        self.entry_pathname_override.clear();
        self.entry_uname.clear();
        self.entry_linkpath.clear();
    }

    fn clear_sparse_list(&mut self) {
        self.sparse_list.clear();
    }

    fn gnu_add_sparse_entry(
        &mut self,
        ctx: &mut ReadContext<'_>,
        offset: i64,
        remaining: i64,
        hole: bool,
    ) -> ArchiveResult<()> {
        if remaining == 0 {
            return Ok(());
        }
        if remaining < 0 || offset < 0 || offset.checked_add(remaining).is_none() {
            ctx.set_error(ARCHIVE_ERRNO_MISC, "Malformed sparse map data");
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed sparse map data",
            ));
        }
        if self.sparse_list.len() >= MAX_SPARSE_BLOCKS {
            ctx.set_error(ARCHIVE_ERRNO_MISC, "Malformed sparse map data");
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Malformed sparse map data",
            ));
        }
        self.sparse_list.push_back(SparseBlock {
            offset,
            remaining,
            hole,
        });
        Ok(())
    }

    fn ensure_sconv_acl(&mut self) -> ArchiveResult<()> {
        if self.sconv_acl.is_none() {
            let conv = StringConv::from_charset("UTF-8", true)
                .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;
            self.sconv_acl = Some(conv);
        }
        Ok(())
    }

    fn ensure_sconv_utf8(&mut self) -> ArchiveResult<()> {
        if self.sconv_utf8.is_none() {
            let mut conv = StringConv::from_charset("UTF-8", true)
                .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;
            if self.compat_2x {
                conv.set_opt(SconvOpt::Utf8Libarchive2x);
            }
            self.sconv_utf8 = Some(conv);
        }
        Ok(())
    }

    /// Core header loop reading special extension headers (`A`, `g`, `K`, `L`,
    /// `V`, `X`, `x`) and the following regular header (ustar / gnutar / old tar).
    fn tar_read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut err = ArchiveStatus::Ok;
        let mut eof_fatal = false;
        let mut seen_headers: u32 = 0;

        self.reset_header_state();

        if ctx.format_name().is_none() {
            ctx.set_format(FormatCode::TAR, "tar");
        }

        loop {
            // Find the next valid 512-byte header record.
            let block: [u8; BLOCK_SIZE] = loop {
                let avail = ctx.peek(BLOCK_SIZE)?;
                if avail.is_empty() {
                    if eof_fatal {
                        let msg =
                            "Damaged tar archive (end-of-archive within a sequence of headers)";
                        ctx.set_error(EINVAL, msg);
                        return Err(ArchiveError::fatal(EINVAL, msg));
                    }
                    return Ok(ArchiveStatus::Eof);
                }
                if avail.len() < BLOCK_SIZE {
                    let msg = "Truncated tar archive detected while reading next header";
                    ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
                    return Err(ArchiveError::file_format(msg));
                }

                let mut hdr = [0u8; BLOCK_SIZE];
                hdr.copy_from_slice(&avail[..BLOCK_SIZE]);
                ctx.consume(BLOCK_SIZE as u64)?;

                if hdr[0] == 0 && archive_block_is_null(&hdr) {
                    if self.read_concatenated_archives {
                        continue;
                    }
                    // Try to consume a second all-null 512-byte end-of-archive record.
                    if let Ok(next) = ctx.peek(BLOCK_SIZE) {
                        if next.len() >= BLOCK_SIZE
                            && next[0] == 0
                            && next[..BLOCK_SIZE].iter().all(|&b| b == 0)
                        {
                            let _ = ctx.consume(BLOCK_SIZE as u64);
                        }
                    }
                    ctx.clear_error();
                    return Ok(ArchiveStatus::Eof);
                }

                if !checksum(&hdr) {
                    let msg = "Damaged tar archive (bad header checksum)";
                    ctx.set_error(EINVAL, msg);
                    if eof_fatal {
                        return Err(ArchiveError::fatal(EINVAL, msg));
                    }
                    return Ok(ArchiveStatus::Retry);
                }
                break hdr;
            };

            let typeflag = block[156];
            let err2 = match typeflag {
                b'A' => {
                    if (seen_headers & SEEN_A_HEADER) != 0 {
                        let msg = "Redundant 'A' header";
                        ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                        return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
                    }
                    seen_headers |= SEEN_A_HEADER;
                    ctx.set_format(FormatCode::TAR_PAX_INTERCHANGE, "Solaris tar");
                    self.header_solaris_acl(ctx, entry, &block)?
                }
                b'g' => {
                    if (seen_headers & SEEN_G_HEADER) != 0 {
                        let msg = "Redundant 'g' header";
                        ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                        return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
                    }
                    seen_headers |= SEEN_G_HEADER;
                    ctx.set_format(
                        FormatCode::TAR_PAX_INTERCHANGE,
                        "POSIX pax interchange format",
                    );
                    self.header_pax_records(ctx, entry, &block, true)?
                }
                b'K' => {
                    if (seen_headers & SEEN_K_HEADER) != 0 {
                        ctx.set_error(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged archive: Redundant 'K' headers may cause linknames to be incorrect",
                        );
                        err = err_combine(err, ArchiveStatus::Warn);
                    }
                    seen_headers |= SEEN_K_HEADER;
                    ctx.set_format(FormatCode::TAR_GNUTAR, "GNU tar format");
                    self.header_gnu_longlink(ctx, entry, &block)?
                }
                b'L' => {
                    if (seen_headers & SEEN_L_HEADER) != 0 {
                        ctx.set_error(
                            ARCHIVE_ERRNO_MISC,
                            "Damaged archive: Redundant 'L' headers may cause filenames to be incorrect",
                        );
                        err = err_combine(err, ArchiveStatus::Warn);
                    }
                    seen_headers |= SEEN_L_HEADER;
                    ctx.set_format(FormatCode::TAR_GNUTAR, "GNU tar format");
                    self.header_gnu_longname(ctx, entry, &block)?
                }
                b'V' => {
                    if (seen_headers & SEEN_V_HEADER) != 0 {
                        ctx.set_error(ARCHIVE_ERRNO_MISC, "Redundant 'V' header");
                        err = err_combine(err, ArchiveStatus::Warn);
                    }
                    seen_headers |= SEEN_V_HEADER;
                    ctx.set_format(FormatCode::TAR_GNUTAR, "GNU tar format");
                    header_volume(ctx, &block)?
                }
                b'X' => {
                    if (seen_headers & SEEN_X_HEADER) != 0 {
                        let msg = "Redundant 'X'/'x' header";
                        ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                        return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
                    }
                    seen_headers |= SEEN_X_HEADER;
                    ctx.set_format(
                        FormatCode::TAR_PAX_INTERCHANGE,
                        "POSIX pax interchange format (Sun variant)",
                    );
                    self.header_pax_records(ctx, entry, &block, false)?
                }
                b'x' => {
                    if (seen_headers & SEEN_X_HEADER) != 0 {
                        let msg = "Redundant 'x' header";
                        ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                        return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
                    }
                    seen_headers |= SEEN_X_HEADER;
                    ctx.set_format(
                        FormatCode::TAR_PAX_INTERCHANGE,
                        "POSIX pax interchange format",
                    );
                    self.header_pax_records(ctx, entry, &block, false)?
                }
                _ => {
                    let regular_status = if &block[257..265] == b"ustar  \0" {
                        ctx.set_format(FormatCode::TAR_GNUTAR, "GNU tar format");
                        self.header_gnutar(ctx, entry, &block)?
                    } else if &block[257..262] == b"ustar" {
                        if ctx.format() != FormatCode::TAR_PAX_INTERCHANGE {
                            ctx.set_format(FormatCode::TAR_USTAR, "POSIX ustar format");
                        }
                        self.header_ustar(ctx, entry, &block)?
                    } else {
                        ctx.set_format(FormatCode::TAR, "tar (non-POSIX)");
                        self.header_old_tar(ctx, entry, &block)?
                    };

                    err = err_combine(err, regular_status);
                    if err < ArchiveStatus::Warn {
                        return Err(ArchiveError::fatal(
                            if ctx.errno() != 0 {
                                ctx.errno()
                            } else {
                                ARCHIVE_ERRNO_MISC
                            },
                            ctx.error_string().unwrap_or("Fatal tar header error"),
                        ));
                    }

                    // Handle macOS AppleDouble (`._*`) extension entry.
                    if self.process_mac_extensions
                        && (seen_headers & SEEN_MAC_METADATA) == 0
                        && is_mac_metadata_entry(entry)
                    {
                        let mac_status = read_mac_metadata_blob(ctx, entry)?;
                        if mac_status < ArchiveStatus::Warn {
                            return Err(ArchiveError::fatal(
                                if ctx.errno() != 0 {
                                    ctx.errno()
                                } else {
                                    ARCHIVE_ERRNO_MISC
                                },
                                ctx.error_string()
                                    .unwrap_or("Fatal error reading macOS metadata"),
                            ));
                        }
                        err = err_combine(err, mac_status);
                        seen_headers = SEEN_MAC_METADATA;
                        eof_fatal = true;
                        self.reset_header_state();
                        self.clear_sparse_list();
                        continue;
                    }

                    // Reconcile GNU sparse attributes.
                    if self.sparse_gnu_attributes_seen {
                        if self.filetype != b'S' && self.filetype != b'0' {
                            ctx.set_error(ARCHIVE_ERRNO_MISC, "Non-regular file cannot be sparse");
                            return Ok(ArchiveStatus::Warn);
                        } else if (self.sparse_gnu_major == 0 && self.sparse_gnu_minor == 0)
                            || (self.sparse_gnu_major == 0 && self.sparse_gnu_minor == 1)
                        {
                            // Sparse map already parsed from PAX 'x' header.
                        } else if self.sparse_gnu_major == 1 && self.sparse_gnu_minor == 0 {
                            let bytes_read = self.gnu_sparse_10_read(ctx)?;
                            self.entry_bytes_remaining = self
                                .entry_bytes_remaining
                                .checked_sub(bytes_read)
                                .ok_or_else(|| {
                                    ctx.set_error(
                                        ARCHIVE_ERRNO_MISC,
                                        "Truncated tar archive detected while reading sparse map",
                                    );
                                    ArchiveError::fatal(
                                        ARCHIVE_ERRNO_MISC,
                                        "Truncated tar archive detected while reading sparse map",
                                    )
                                })?;
                            if self.entry_bytes_remaining < 0 {
                                let msg = "Malformed sparse map data";
                                ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
                            }
                        } else {
                            ctx.set_error(
                                ARCHIVE_ERRNO_MISC,
                                "Unrecognized GNU sparse file format",
                            );
                            return Ok(ArchiveStatus::Warn);
                        }
                    }

                    return Ok(err);
                }
            };

            err = err_combine(err, err2);
            if err < ArchiveStatus::Warn {
                return Err(ArchiveError::fatal(
                    if ctx.errno() != 0 {
                        ctx.errno()
                    } else {
                        ARCHIVE_ERRNO_MISC
                    },
                    ctx.error_string().unwrap_or("Fatal tar extension error"),
                ));
            }

            if (seen_headers & !SEEN_V_HEADER & !SEEN_G_HEADER) != 0 {
                eof_fatal = true;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Special headers: Solaris 'A', GNU 'K'/'L', PAX 'x'/'X'/'g'
    // -----------------------------------------------------------------------

    fn header_solaris_acl(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        header: &[u8; BLOCK_SIZE],
    ) -> ArchiveResult<ArchiveStatus> {
        let (acl_text, status) = read_body_to_bytes(ctx, header)?;
        if status != ArchiveStatus::Ok {
            return Ok(status);
        }

        // Leading NUL-terminated octal number indicates ACL type and entry count.
        let mut p = 0usize;
        let mut type_val: u64 = 0;
        while p < acl_text.len() && acl_text[p] != 0 {
            let b = acl_text[p];
            if !(b'0'..=b'7').contains(&b) {
                ctx.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed Solaris ACL attribute (invalid digit)",
                );
                return Ok(ArchiveStatus::Warn);
            }
            type_val = (type_val << 3) | u64::from(b - b'0');
            if type_val > 0o7777_7777 {
                ctx.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Malformed Solaris ACL attribute (count too large)",
                );
                return Ok(ArchiveStatus::Warn);
            }
            p += 1;
        }

        let acl_type = match type_val & !0o77_7777 {
            0o100_0000 => ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
            0o300_0000 => ARCHIVE_ENTRY_ACL_TYPE_NFS4,
            _ => {
                ctx.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("Malformed Solaris ACL attribute (unsupported type {type_val})"),
                );
                return Ok(ArchiveStatus::Warn);
            }
        };

        // Advance past NUL terminator following the octal header.
        p += 1;
        if p >= acl_text.len() {
            ctx.set_error(
                ARCHIVE_ERRNO_MISC,
                "Malformed Solaris ACL attribute (body overflow)",
            );
            return Ok(ArchiveStatus::Warn);
        }

        let body = &acl_text[p..];
        let body_len = mbs_nbytes(body);
        let acl_slice = &body[..body_len];

        self.ensure_sconv_acl()?;
        let parse_res =
            entry
                .acl_mut()
                .from_text_bytes_l(acl_slice, acl_type, self.sconv_acl.as_ref());
        // Workaround matching libarchive: mark perm_is_set() after ACL parse.
        entry.set_perm(entry.perm());

        match parse_res {
            Ok(()) => Ok(ArchiveStatus::Ok),
            Err(e) if e.is_fatal() => {
                ctx.set_error(e.errno(), e.message().to_owned());
                Err(e)
            }
            Err(_) => {
                if entry.acl().entries().len() >= ARCHIVE_ACL_MAX_ENTRIES {
                    ctx.set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "Solaris ACL attribute has more than {ARCHIVE_ACL_MAX_ENTRIES} entries; extra entries ignored"
                        ),
                    );
                } else {
                    ctx.set_error(
                        ARCHIVE_ERRNO_MISC,
                        "Malformed Solaris ACL attribute (unparsable)",
                    );
                }
                Ok(ArchiveStatus::Warn)
            }
        }
    }

    fn header_gnu_longlink(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        header: &[u8; BLOCK_SIZE],
    ) -> ArchiveResult<ArchiveStatus> {
        let (linkpath, status) = read_body_to_bytes(ctx, header)?;
        if status == ArchiveStatus::Ok {
            entry.copy_link(Some(&linkpath));
        }
        Ok(status)
    }

    fn header_gnu_longname(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        header: &[u8; BLOCK_SIZE],
    ) -> ArchiveResult<ArchiveStatus> {
        let (longname, status) = read_body_to_bytes(ctx, header)?;
        if status == ArchiveStatus::Ok {
            let sconv = self.opt_sconv.as_ref();
            if !entry.copy_pathname_l(&longname, sconv)? {
                return Ok(set_conversion_failed_error(ctx, sconv, "Pathname"));
            }
        }
        Ok(status)
    }

    fn header_pax_records(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        header: &[u8; BLOCK_SIZE],
        global: bool,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut ext_size = tar_atol(&header[124..136]);
        if ext_size > ENTRY_LIMIT {
            return Err(ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "pax extension header size overflow",
            ));
        }
        if ext_size < 0 {
            let msg = format!("pax extension header has invalid size: {ext_size}");
            ctx.set_error(EINVAL, msg.clone());
            return Err(ArchiveError::fatal(EINVAL, msg));
        }
        if ext_size == 0 {
            let msg = if global {
                "Invalid empty pax global extended header"
            } else {
                "Invalid empty pax extended header"
            };
            ctx.set_error(EINVAL, msg);
            return Err(ArchiveError::fatal(EINVAL, msg));
        }

        let ext_padding = tar_padding(ext_size);
        if ext_size > PAX_EXT_SIZE_LIMIT {
            let to_consume = ext_size
                .checked_add(ext_padding)
                .ok_or_else(|| ArchiveError::fatal(EINVAL, "pax extension size overflow"))?;
            ctx.consume(to_consume as u64)?;
            ctx.set_error(
                EINVAL,
                format!("Ignoring oversized pax extensions: {ext_size} > {PAX_EXT_SIZE_LIMIT}"),
            );
            return Ok(ArchiveStatus::Warn);
        }

        let mut err = ArchiveStatus::Ok;

        while ext_size > 0 {
            let to_read = (ext_size as usize).min(MAX_SIZE_NAME);
            let avail = ctx.peek(to_read)?;
            if avail.len() < to_read {
                let msg = "Truncated tar archive detected while reading pax attribute name";
                ctx.set_error(EINVAL, msg);
                return Err(ArchiveError::fatal(EINVAL, msg));
            }
            let did_read = avail.len().min(ext_size as usize);
            let slice = &avail[..did_read];

            // Parse decimal length up to ' '.
            let mut idx = 0usize;
            let mut line_length: usize = 0;
            let mut saw_space = false;
            while idx < slice.len() {
                let b = slice[idx];
                if b == b' ' {
                    idx += 1;
                    saw_space = true;
                    break;
                }
                if !b.is_ascii_digit() {
                    skip_remaining_pax(ctx, ext_size, ext_padding)?;
                    ctx.set_error(
                        ARCHIVE_ERRNO_MISC,
                        "Ignoring malformed pax attributes: malformed attribute size field",
                    );
                    return Ok(ArchiveStatus::Warn);
                }
                line_length = line_length
                    .saturating_mul(10)
                    .saturating_add(usize::from(b - b'0'));
                if line_length > MAX_PARSED_LINE_LENGTH {
                    skip_remaining_pax(ctx, ext_size, ext_padding)?;
                    ctx.set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "Ignoring malformed pax attribute: size > {MAX_PARSED_LINE_LENGTH}"
                        ),
                    );
                    return Ok(ArchiveStatus::Warn);
                }
                idx += 1;
            }

            if !saw_space {
                skip_remaining_pax(ctx, ext_size, ext_padding)?;
                ctx.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Ignoring malformed pax attributes: overlarge attribute size field",
                );
                return Ok(ArchiveStatus::Warn);
            }

            if (line_length as i64) > ext_size {
                skip_remaining_pax(ctx, ext_size, ext_padding)?;
                ctx.set_error(
                    ARCHIVE_ERRNO_MISC,
                    format!("Ignoring malformed pax attribute:  {line_length} > {ext_size}"),
                );
                return Ok(ArchiveStatus::Warn);
            }

            // Parse attribute name up to '='.
            let name_limit = slice.len().min(line_length);
            if idx >= name_limit || slice[idx] == b'=' {
                skip_remaining_pax(ctx, ext_size, ext_padding)?;
                ctx.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Ignoring malformed pax attributes: empty name found",
                );
                return Ok(ArchiveStatus::Warn);
            }
            let name_start = idx;
            while idx < name_limit && slice[idx] != b'=' {
                idx += 1;
            }
            if idx >= name_limit || slice[idx] != b'=' {
                skip_remaining_pax(ctx, ext_size, ext_padding)?;
                ctx.set_error(
                    ARCHIVE_ERRNO_MISC,
                    "Ignoring malformed pax attributes: overlarge attribute name",
                );
                return Ok(ArchiveStatus::Warn);
            }
            let attr_name = slice[name_start..idx].to_vec();
            idx += 1; // Skip '='.

            let prolog_len = idx;
            let value_length = line_length - prolog_len;

            ctx.consume(prolog_len as u64)?;
            ext_size -= prolog_len as i64;

            if value_length == 0 {
                skip_remaining_pax(ctx, ext_size, ext_padding)?;
                ctx.set_error(EINVAL, "Malformed pax attributes");
                return Ok(ArchiveStatus::Warn);
            }

            let val_data_len = value_length - 1;
            let attr_status = if global {
                if pax_global_attribute_unsupported(&attr_name) {
                    let key_disp = String::from_utf8_lossy(&attr_name);
                    let msg =
                        format!("Unsupported pax global extended header attribute '{key_disp}'");
                    ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg.clone());
                    return Err(ArchiveError::file_format(msg));
                }
                if val_data_len > 0 {
                    ctx.consume(val_data_len as u64)?;
                }
                Ok(ArchiveStatus::Ok)
            } else {
                self.pax_attribute(ctx, entry, &attr_name, val_data_len)
            };
            ext_size -= val_data_len as i64;

            match attr_status {
                Ok(st) => {
                    if st < ArchiveStatus::Warn {
                        skip_remaining_pax(ctx, ext_size, ext_padding)?;
                        return Ok(st);
                    }
                    err = err_combine(err, st);
                }
                Err(e) => {
                    if e.status() == ArchiveStatus::Failed {
                        let _ = skip_remaining_pax(ctx, ext_size, ext_padding);
                        return Err(e.with_status(ArchiveStatus::Fatal));
                    }
                    return Err(e);
                }
            }

            // Consume trailing '\n' terminating this PAX attribute record.
            let nl_buf = ctx.peek(1)?;
            if nl_buf.is_empty() {
                let msg = "Truncated tar archive detected while completing pax attribute";
                ctx.set_error(EINVAL, msg);
                return Err(ArchiveError::fatal(EINVAL, msg));
            }
            if nl_buf[0] != b'\n' {
                skip_remaining_pax(ctx, ext_size, ext_padding)?;
                ctx.set_error(EINVAL, "Malformed pax attributes");
                return Ok(ArchiveStatus::Warn);
            }
            ctx.consume(1)?;
            ext_size -= 1;
        }

        // Consume remaining 512-byte padding after PAX body.
        if ext_padding > 0 {
            ctx.consume(ext_padding as u64)?;
        }

        if global {
            return Ok(err);
        }

        // Apply deferred PAX strings (pathname, uname, gname, linkpath) with
        // the resolved PAX header charset.
        if self.pax_hdrcharset_utf8 {
            self.ensure_sconv_utf8()?;
        }
        let sconv = if self.pax_hdrcharset_utf8 {
            self.sconv_utf8.as_ref()
        } else {
            self.opt_sconv.as_ref()
        };

        // Pathname: prefer GNU.sparse.name over standard PAX path.
        let path_bytes: Option<&[u8]> = if !self.entry_pathname_override.is_empty() {
            Some(&self.entry_pathname_override)
        } else if !self.entry_pathname.is_empty() {
            Some(&self.entry_pathname)
        } else {
            None
        };
        if let Some(bytes) = path_bytes {
            if !entry.copy_pathname_l(bytes, sconv)? {
                err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Pathname"));
                entry.copy_pathname(Some(bytes));
            }
        }

        if !self.entry_uname.is_empty() && !entry.copy_uname_l(&self.entry_uname, sconv)? {
            err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Uname"));
            entry.copy_uname(Some(&self.entry_uname));
        }

        if !self.entry_gname.is_empty() && !entry.copy_gname_l(&self.entry_gname, sconv)? {
            err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Gname"));
            entry.copy_gname(Some(&self.entry_gname));
        }

        if !self.entry_linkpath.is_empty() && !entry.copy_link_l(&self.entry_linkpath, sconv)? {
            err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Linkpath"));
            entry.copy_link(Some(&self.entry_linkpath));
        }

        self.entry_padding = tar_padding(self.entry_bytes_remaining);
        Ok(err)
    }

    fn pax_attribute(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        key: &[u8],
        value_length: usize,
    ) -> ArchiveResult<ArchiveStatus> {
        if key.is_empty() {
            if value_length > 0 {
                ctx.consume(value_length as u64)?;
            }
            return Ok(ArchiveStatus::Ok);
        }

        match key[0] {
            b'G' => {
                if let Some(rest) = key.strip_prefix(b"GNU.") {
                    if rest == b"sparse" {
                        self.sparse_gnu_attributes_seen = true;
                    } else if let Some(sp) = rest.strip_prefix(b"sparse.") {
                        self.sparse_gnu_attributes_seen = true;
                        match sp {
                            b"numblocks" => {
                                self.sparse_offset = -1;
                                self.sparse_numbytes = -1;
                                self.sparse_gnu_major = 0;
                                self.sparse_gnu_minor = 0;
                            }
                            b"offset" => {
                                let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                                if st == ArchiveStatus::Ok {
                                    self.sparse_offset = t;
                                    if self.sparse_numbytes != -1 {
                                        self.gnu_add_sparse_entry(
                                            ctx,
                                            self.sparse_offset,
                                            self.sparse_numbytes,
                                            false,
                                        )?;
                                        self.sparse_offset = -1;
                                        self.sparse_numbytes = -1;
                                    }
                                }
                                return Ok(st);
                            }
                            b"numbytes" => {
                                let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                                if st == ArchiveStatus::Ok {
                                    self.sparse_numbytes = t;
                                    if self.sparse_offset != -1 {
                                        self.gnu_add_sparse_entry(
                                            ctx,
                                            self.sparse_offset,
                                            self.sparse_numbytes,
                                            false,
                                        )?;
                                        self.sparse_offset = -1;
                                        self.sparse_numbytes = -1;
                                    }
                                }
                                return Ok(st);
                            }
                            b"size" => {
                                let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                                if st == ArchiveStatus::Ok {
                                    self.gnu_sparse_size = t;
                                    self.size_fields |= TAR_SIZE_GNU_SPARSE_SIZE;
                                }
                                return Ok(st);
                            }
                            b"map" => {
                                self.sparse_gnu_major = 0;
                                self.sparse_gnu_minor = 1;
                                if value_length > SPARSE_MAP_LIMIT {
                                    ctx.consume(value_length as u64)?;
                                    let msg = format!(
                                        "Unreasonably large sparse map: {value_length} > {SPARSE_MAP_LIMIT}"
                                    );
                                    ctx.set_error(ARCHIVE_ERRNO_MISC, msg.clone());
                                    return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
                                }
                                let data = read_exact_vec(
                                    ctx,
                                    value_length,
                                    "Truncated archive detected while reading GNU sparse data",
                                )?;
                                return match self.gnu_sparse_01_parse(ctx, &data) {
                                    Ok(ArchiveStatus::Ok) => Ok(ArchiveStatus::Ok),
                                    Ok(_) | Err(_) => Ok(ArchiveStatus::Warn),
                                };
                            }
                            b"major" => {
                                let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                                if st == ArchiveStatus::Ok && (0..=10).contains(&t) {
                                    self.sparse_gnu_major = t as i32;
                                }
                                return Ok(st);
                            }
                            b"minor" => {
                                let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                                if st == ArchiveStatus::Ok && (0..=10).contains(&t) {
                                    self.sparse_gnu_minor = t as i32;
                                }
                                return Ok(st);
                            }
                            b"name" => {
                                if value_length > PATHNAME_LIMIT {
                                    ctx.consume(value_length as u64)?;
                                    return Ok(ArchiveStatus::Warn);
                                }
                                self.entry_pathname_override = read_exact_vec(
                                    ctx,
                                    value_length,
                                    "Truncated archive detected while reading metadata",
                                )?;
                                return Ok(ArchiveStatus::Ok);
                            }
                            b"realsize" => {
                                let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                                if st == ArchiveStatus::Ok {
                                    self.gnu_sparse_realsize = t;
                                    self.size_fields |= TAR_SIZE_GNU_SPARSE_REALSIZE;
                                }
                                return Ok(st);
                            }
                            _ => {}
                        }
                    }
                }
            }
            b'L' => {
                if let Some(rest) = key.strip_prefix(b"LIBARCHIVE.") {
                    if rest == b"creationtime" {
                        let ((sec, nsec), st) = pax_attribute_read_time(ctx, value_length)?;
                        if st == ArchiveStatus::Ok {
                            entry.set_birthtime(sec, nsec);
                        } else {
                            ctx.set_error(
                                ARCHIVE_ERRNO_MISC,
                                "Ignoring malformed pax creationtime",
                            );
                        }
                        return Ok(st);
                    } else if rest == b"symlinktype" {
                        if value_length < 16 {
                            let data = read_exact_vec(
                                ctx,
                                value_length,
                                "Truncated tar archive detected while reading `symlinktype` attribute",
                            )?;
                            if data == b"file" {
                                entry.set_symlink_type(SymlinkType::File);
                                return Ok(ArchiveStatus::Ok);
                            } else if data == b"dir" {
                                entry.set_symlink_type(SymlinkType::Directory);
                                return Ok(ArchiveStatus::Ok);
                            } else {
                                ctx.set_error(ARCHIVE_ERRNO_MISC, "Unrecognized symlink type");
                                return Ok(ArchiveStatus::Warn);
                            }
                        } else {
                            ctx.consume(value_length as u64)?;
                            ctx.set_error(
                                ARCHIVE_ERRNO_MISC,
                                format!(
                                    "symlink type is very long(longest recognized value is 4 bytes, this is {value_length})"
                                ),
                            );
                            return Ok(ArchiveStatus::Warn);
                        }
                    } else if let Some(xattr_key) = rest.strip_prefix(b"xattr.") {
                        if value_length > XATTR_LIMIT {
                            ctx.consume(value_length as u64)?;
                            return Ok(ArchiveStatus::Warn);
                        }
                        let data = read_exact_vec(
                            ctx,
                            value_length,
                            "Truncated archive detected while reading xattr information",
                        )?;
                        return Ok(pax_attribute_libarchive_xattr(entry, xattr_key, &data));
                    }
                }
            }
            b'R' => {
                if key == b"RHT.security.selinux" {
                    if value_length > XATTR_LIMIT {
                        ctx.consume(value_length as u64)?;
                        ctx.set_error(
                            ARCHIVE_ERRNO_MISC,
                            format!(
                                "Ignoring unreasonably large security.selinux attribute: {value_length} > {XATTR_LIMIT}"
                            ),
                        );
                        return Ok(ArchiveStatus::Warn);
                    }
                    let data = read_exact_vec(
                        ctx,
                        value_length,
                        "Truncated archive detected while reading selinux data",
                    )?;
                    entry.xattr_add_entry(b"security.selinux", &data);
                    return Ok(ArchiveStatus::Ok);
                }
            }
            b'S' => {
                if let Some(rest) = key.strip_prefix(b"SCHILY.") {
                    match rest {
                        b"acl.access" => {
                            return self.pax_attribute_schily_acl(
                                ctx,
                                entry,
                                value_length,
                                ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
                            );
                        }
                        b"acl.default" => {
                            return self.pax_attribute_schily_acl(
                                ctx,
                                entry,
                                value_length,
                                ARCHIVE_ENTRY_ACL_TYPE_DEFAULT,
                            );
                        }
                        b"acl.ace" => {
                            return self.pax_attribute_schily_acl(
                                ctx,
                                entry,
                                value_length,
                                ARCHIVE_ENTRY_ACL_TYPE_NFS4,
                            );
                        }
                        b"devmajor" => {
                            let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                            if st == ArchiveStatus::Ok {
                                entry.set_rdevmajor(t as u32);
                            }
                            return Ok(st);
                        }
                        b"devminor" => {
                            let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                            if st == ArchiveStatus::Ok {
                                entry.set_rdevminor(t as u32);
                            }
                            return Ok(st);
                        }
                        b"fflags" => {
                            if value_length < FFLAGS_LIMIT {
                                let data = read_exact_vec(
                                    ctx,
                                    value_length,
                                    "Truncated archive detected while reading SCHILY.fflags",
                                )?;
                                let trimmed = &data[..mbs_nbytes(&data)];
                                let text = String::from_utf8_lossy(trimmed);
                                entry.copy_fflags_text(&text);
                                return Ok(ArchiveStatus::Ok);
                            } else {
                                ctx.consume(value_length as u64)?;
                                return Ok(ArchiveStatus::Warn);
                            }
                        }
                        b"dev" => {
                            let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                            if st == ArchiveStatus::Ok {
                                entry.set_dev(t as u64);
                            }
                            return Ok(st);
                        }
                        b"ino" => {
                            let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                            if st == ArchiveStatus::Ok {
                                entry.set_ino(t);
                            }
                            return Ok(st);
                        }
                        b"nlink" => {
                            let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                            if st == ArchiveStatus::Ok {
                                entry.set_nlink(t as u32);
                            }
                            return Ok(st);
                        }
                        b"realsize" => {
                            let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                            if st == ArchiveStatus::Ok {
                                self.schily_sparse_realsize = t;
                                self.size_fields |= TAR_SIZE_SCHILY_SPARSE_REALSIZE;
                            }
                            return Ok(st);
                        }
                        _ => {
                            if let Some(xattr_key) = rest.strip_prefix(b"xattr.") {
                                if value_length < XATTR_LIMIT {
                                    let data = read_exact_vec(
                                        ctx,
                                        value_length,
                                        "Truncated archive detected while reading SCHILY.xattr",
                                    )?;
                                    if xattr_key.is_empty() || xattr_key.len() > 128 {
                                        return Ok(ArchiveStatus::Warn);
                                    }
                                    entry.xattr_add_entry(xattr_key, &data);
                                    return Ok(ArchiveStatus::Ok);
                                } else {
                                    ctx.consume(value_length as u64)?;
                                    ctx.set_error(
                                        ARCHIVE_ERRNO_MISC,
                                        format!(
                                            "Unreasonably large xattr: {value_length} > {XATTR_LIMIT}"
                                        ),
                                    );
                                    return Ok(ArchiveStatus::Warn);
                                }
                            }
                        }
                    }
                } else if key == b"SUN.holesdata" {
                    if value_length < SPARSE_MAP_LIMIT {
                        let data = read_exact_vec(
                            ctx,
                            value_length,
                            "Truncated archive detected while reading SUN.holesdata",
                        )?;
                        let st = self.pax_attribute_sun_holesdata(ctx, &data)?;
                        if st < ArchiveStatus::Ok {
                            ctx.set_error(ARCHIVE_ERRNO_MISC, "Parse error: SUN.holesdata");
                        }
                        return Ok(st);
                    } else {
                        ctx.consume(value_length as u64)?;
                        let msg = format!(
                            "Unreasonably large sparse map: {value_length} > {SPARSE_MAP_LIMIT}"
                        );
                        ctx.set_error(ARCHIVE_ERRNO_MISC, msg.clone());
                        return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
                    }
                }
            }
            b'a' => {
                if key == b"atime" {
                    let ((sec, nsec), st) = pax_attribute_read_time(ctx, value_length)?;
                    if st == ArchiveStatus::Ok {
                        entry.set_atime(sec, nsec);
                    } else {
                        ctx.set_error(ARCHIVE_ERRNO_MISC, "Ignoring malformed pax atime");
                    }
                    return Ok(st);
                }
            }
            b'c' => {
                if key == b"ctime" {
                    let ((sec, nsec), st) = pax_attribute_read_time(ctx, value_length)?;
                    if st == ArchiveStatus::Ok {
                        entry.set_ctime(sec, nsec);
                    } else {
                        ctx.set_error(ARCHIVE_ERRNO_MISC, "Ignoring malformed pax ctime");
                    }
                    return Ok(st);
                }
            }
            b'g' => {
                if key == b"gid" {
                    let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                    if st == ArchiveStatus::Ok {
                        entry.set_gid(t);
                    }
                    return Ok(st);
                } else if key == b"gname" {
                    if value_length > GUNAME_LIMIT {
                        ctx.consume(value_length as u64)?;
                        return Ok(ArchiveStatus::Warn);
                    }
                    self.entry_gname = read_exact_vec(
                        ctx,
                        value_length,
                        "Truncated archive detected while reading metadata",
                    )?;
                    return Ok(ArchiveStatus::Ok);
                }
            }
            b'h' => {
                if key == b"hdrcharset" {
                    if value_length < 64 {
                        let data = read_exact_vec(
                            ctx,
                            value_length,
                            "Truncated tar archive detected while reading hdrcharset attribute",
                        )?;
                        if data == b"BINARY" {
                            self.pax_hdrcharset_utf8 = false;
                            return Ok(ArchiveStatus::Ok);
                        } else if data == b"ISO-IR 10646 2000 UTF-8" {
                            self.pax_hdrcharset_utf8 = true;
                            return Ok(ArchiveStatus::Ok);
                        } else {
                            return Ok(ArchiveStatus::Warn);
                        }
                    } else {
                        ctx.consume(value_length as u64)?;
                        ctx.set_error(
                            ARCHIVE_ERRNO_FILE_FORMAT,
                            format!(
                                "hdrcharset attribute is unreasonably large ({value_length} bytes)"
                            ),
                        );
                        return Ok(ArchiveStatus::Warn);
                    }
                }
            }
            b'l' => {
                if key == b"linkpath" {
                    if value_length > PATHNAME_LIMIT {
                        ctx.consume(value_length as u64)?;
                        return Ok(ArchiveStatus::Warn);
                    }
                    self.entry_linkpath = read_exact_vec(
                        ctx,
                        value_length,
                        "Truncated archive detected while reading metadata",
                    )?;
                    return Ok(ArchiveStatus::Ok);
                }
            }
            b'm' => {
                if key == b"mtime" {
                    let ((sec, nsec), st) = pax_attribute_read_time(ctx, value_length)?;
                    if st == ArchiveStatus::Ok {
                        entry.set_mtime(sec, nsec);
                    } else {
                        ctx.set_error(ARCHIVE_ERRNO_MISC, "Ignoring malformed pax mtime");
                    }
                    return Ok(st);
                }
            }
            b'p' => {
                if key == b"path" {
                    if value_length > PATHNAME_LIMIT {
                        ctx.consume(value_length as u64)?;
                        return Ok(ArchiveStatus::Warn);
                    }
                    self.entry_pathname = read_exact_vec(
                        ctx,
                        value_length,
                        "Truncated archive detected while reading metadata",
                    )?;
                    return Ok(ArchiveStatus::Ok);
                }
            }
            b's' => {
                if key == b"size" {
                    let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                    if st == ArchiveStatus::Ok {
                        self.pax_size = t;
                        self.size_fields |= TAR_SIZE_PAX_SIZE;
                        return Ok(ArchiveStatus::Ok);
                    } else if t == i64::MAX {
                        self.entry_bytes_remaining = 0;
                        let msg = "Tar size attribute overflow";
                        ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                        return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
                    }
                    return Ok(st);
                }
            }
            b'u' => {
                if key == b"uid" {
                    let (t, st) = pax_attribute_read_number(ctx, value_length)?;
                    if st == ArchiveStatus::Ok {
                        entry.set_uid(t);
                    }
                    return Ok(st);
                } else if key == b"uname" {
                    if value_length > GUNAME_LIMIT {
                        ctx.consume(value_length as u64)?;
                        return Ok(ArchiveStatus::Warn);
                    }
                    self.entry_uname = read_exact_vec(
                        ctx,
                        value_length,
                        "Truncated archive detected while reading metadata",
                    )?;
                    return Ok(ArchiveStatus::Ok);
                }
            }
            _ => {}
        }

        // Unrecognized attribute: skip its value cleanly.
        if value_length > 0 {
            ctx.consume(value_length as u64)?;
        }
        Ok(ArchiveStatus::Ok)
    }

    fn pax_attribute_schily_acl(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        value_length: usize,
        acl_type: i32,
    ) -> ArchiveResult<ArchiveStatus> {
        let errstr = match acl_type {
            ARCHIVE_ENTRY_ACL_TYPE_ACCESS => "SCHILY.acl.access",
            ARCHIVE_ENTRY_ACL_TYPE_DEFAULT => "SCHILY.acl.default",
            ARCHIVE_ENTRY_ACL_TYPE_NFS4 => "SCHILY.acl.ace",
            _ => {
                let msg = format!("Unknown ACL type: {acl_type}");
                ctx.set_error(ARCHIVE_ERRNO_MISC, msg.clone());
                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
            }
        };

        self.ensure_sconv_acl()?;

        if value_length > ACL_LIMIT {
            ctx.consume(value_length as u64)?;
            ctx.set_error(
                ARCHIVE_ERRNO_MISC,
                format!("Unreasonably large ACL: {value_length} > {ACL_LIMIT}"),
            );
            return Ok(ArchiveStatus::Warn);
        }

        let data = read_exact_vec(
            ctx,
            value_length,
            "Truncated tar archive detected while reading ACL data",
        )?;

        let parse_res = entry
            .acl_mut()
            .from_text_bytes_l(&data, acl_type, self.sconv_acl.as_ref());
        // Workaround matching libarchive: mark perm_is_set() after ACL parse.
        entry.set_perm(entry.perm());

        match parse_res {
            Ok(()) => Ok(ArchiveStatus::Ok),
            Err(e) if e.is_fatal() => {
                ctx.set_error(e.errno(), e.message().to_owned());
                Err(e)
            }
            Err(_) => {
                if entry.acl().entries().len() >= ARCHIVE_ACL_MAX_ENTRIES {
                    ctx.set_error(
                        ARCHIVE_ERRNO_MISC,
                        format!(
                            "{errstr} has more than {ARCHIVE_ACL_MAX_ENTRIES} entries; extra entries ignored"
                        ),
                    );
                } else {
                    ctx.set_error(ARCHIVE_ERRNO_MISC, format!("Parse error: {errstr}"));
                }
                Ok(ArchiveStatus::Warn)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Regular headers: old tar, POSIX ustar, GNU tar, and common reconciliation
    // -----------------------------------------------------------------------

    fn header_common(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        header: &[u8; BLOCK_SIZE],
    ) -> ArchiveResult<ArchiveStatus> {
        let mut err = ArchiveStatus::Ok;

        // Split mode handling: set filetype always, perm only if not already set.
        let header_mode = tar_atol(&header[100..108]) as u32;
        entry.set_filetype(header_mode);
        if !entry.perm_is_set() {
            entry.set_perm(header_mode);
        }

        if !entry.uid_is_set() {
            entry.set_uid(tar_atol(&header[108..116]));
        }
        if !entry.gid_is_set() {
            entry.set_gid(tar_atol(&header[116..124]));
        }
        if !entry.mtime_is_set() {
            entry.set_mtime(tar_atol(&header[136..148]), 0);
        }

        // Reconcile disk size (expanded logical file size).
        if (self.size_fields & TAR_SIZE_GNU_SPARSE_REALSIZE) != 0 {
            self.disk_size = self.gnu_sparse_realsize;
        } else if (self.size_fields & TAR_SIZE_GNU_SPARSE_SIZE) != 0 && self.sparse_gnu_major == 0 {
            self.disk_size = self.gnu_sparse_size;
        } else if (self.size_fields & TAR_SIZE_SCHILY_SPARSE_REALSIZE) != 0 {
            self.disk_size = self.schily_sparse_realsize;
        } else if (self.size_fields & TAR_SIZE_PAX_SIZE) != 0 {
            self.disk_size = self.pax_size;
        } else {
            self.disk_size = tar_atol(&header[124..136]);
        }

        if self.disk_size < 0 {
            let msg = "Tar entry has negative file size";
            ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
        } else if self.disk_size > ENTRY_LIMIT {
            let msg = "Tar entry size overflow";
            ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
        } else {
            entry.set_size(self.disk_size);
        }

        // Reconcile stored archive payload size.
        if (self.size_fields & TAR_SIZE_GNU_SPARSE_SIZE) != 0 && self.sparse_gnu_major == 1 {
            self.entry_bytes_remaining = self.gnu_sparse_size;
        } else if (self.size_fields & TAR_SIZE_PAX_SIZE) != 0 {
            self.entry_bytes_remaining = self.pax_size;
        } else {
            self.entry_bytes_remaining = tar_atol(&header[124..136]);
        }

        if self.entry_bytes_remaining < 0 {
            self.entry_bytes_remaining = 0;
            let msg = "Tar entry has negative size";
            ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
        } else if self.entry_bytes_remaining > ENTRY_LIMIT {
            self.entry_bytes_remaining = 0;
            let msg = "Tar entry size overflow";
            ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
        }

        let sconv = self.opt_sconv.as_ref();
        self.filetype = header[156];

        match self.filetype {
            b'1' => {
                // Hard link.
                entry.set_link_to_hardlink();
                if entry.hardlink_bytes().is_none_or(<[u8]>::is_empty) {
                    let linkname = cstr_slice(&header[157..257]);
                    if !entry.copy_hardlink_l(Some(linkname), sconv)? {
                        err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Linkname"));
                    }
                }
                if entry.size() > 0 {
                    entry.set_filetype(AE_IFREG);
                }

                if entry.size() == 0 {
                    // Already zero.
                } else if ctx.format() == FormatCode::TAR_PAX_INTERCHANGE {
                    // Definitely pax extended: obey hardlink payload size.
                } else if ctx.format() == FormatCode::TAR || ctx.format() == FormatCode::TAR_GNUTAR
                {
                    // Old-style or GNU tar: ignore hardlink size.
                    entry.set_size(0);
                    self.entry_bytes_remaining = 0;
                    self.disk_size = 0;
                } else if let Ok(next) = ctx.peek(BLOCK_SIZE) {
                    // USTAR heuristic: if the next 512 bytes bid strongly as a
                    // tar header, ignore the hardlink size.
                    if next.len() >= BLOCK_SIZE {
                        let mut next_block = [0u8; BLOCK_SIZE];
                        next_block.copy_from_slice(&next[..BLOCK_SIZE]);
                        if bid_block(&next_block) > 50 {
                            entry.set_size(0);
                            self.entry_bytes_remaining = 0;
                            self.disk_size = 0;
                        }
                    }
                }
            }
            b'2' => {
                // Symlink.
                entry.set_link_to_symlink();
                if entry.symlink_bytes().is_none_or(<[u8]>::is_empty) {
                    let linkname = cstr_slice(&header[157..257]);
                    if !entry.copy_symlink_l(Some(linkname), sconv)? {
                        err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Linkname"));
                    }
                }
                entry.set_filetype(AE_IFLNK);
                entry.set_size(0);
                self.entry_bytes_remaining = 0;
                self.disk_size = 0;
            }
            b'3' => {
                entry.set_filetype(AE_IFCHR);
                entry.set_size(0);
                self.entry_bytes_remaining = 0;
                self.disk_size = 0;
            }
            b'4' => {
                entry.set_filetype(AE_IFBLK);
                entry.set_size(0);
                self.entry_bytes_remaining = 0;
                self.disk_size = 0;
            }
            b'5' => {
                entry.set_filetype(AE_IFDIR);
                entry.set_size(0);
                self.entry_bytes_remaining = 0;
                self.disk_size = 0;
            }
            b'6' => {
                entry.set_filetype(AE_IFIFO);
                entry.set_size(0);
                self.entry_bytes_remaining = 0;
                self.disk_size = 0;
            }
            b'D' => {
                // GNU incremental directory type.
                entry.set_filetype(AE_IFDIR);
            }
            b'M' => {
                // GNU multi-volume continuation.
            }
            _ => {
                // Regular file ('0', 'S', 'N', and non-standard typeflags per POSIX).
                entry.set_filetype(AE_IFREG);
            }
        }

        // Discard stray link target on non-link entries and warn.
        if self.filetype != b'1' && self.filetype != b'2' {
            if entry.hardlink_is_set() || entry.symlink_is_set() {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    "Ignoring link target on non-link entry",
                );
                err = err_combine(err, ArchiveStatus::Warn);
            }
            entry.unset_hardlink();
            entry.unset_symlink();
        }

        Ok(err)
    }

    fn header_old_tar(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        header: &[u8; BLOCK_SIZE],
    ) -> ArchiveResult<ArchiveStatus> {
        let mut err = ArchiveStatus::Ok;
        let sconv = self.opt_sconv.as_ref();

        if entry.pathname_bytes().is_none_or(<[u8]>::is_empty) {
            let name = cstr_slice(&header[0..100]);
            if !entry.copy_pathname_l(name, sconv)? {
                err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Pathname"));
            }
        }

        let err2 = self.header_common(ctx, entry, header)?;
        err = err_combine(err, err2);
        self.entry_padding = tar_padding(self.entry_bytes_remaining);
        Ok(err)
    }

    fn header_ustar(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        header: &[u8; BLOCK_SIZE],
    ) -> ArchiveResult<ArchiveStatus> {
        let mut err = ArchiveStatus::Ok;
        let sconv = self.opt_sconv.as_ref();

        if entry.pathname_bytes().is_none_or(<[u8]>::is_empty) {
            let copied = if header[345] != 0 {
                let prefix = cstr_slice(&header[345..500]);
                let name = cstr_slice(&header[0..100]);
                let mut combined = Vec::with_capacity(prefix.len() + 1 + name.len());
                combined.extend_from_slice(prefix);
                if !combined.ends_with(b"/") {
                    combined.push(b'/');
                }
                combined.extend_from_slice(name);
                entry.copy_pathname_l(&combined, sconv)?
            } else {
                let name = cstr_slice(&header[0..100]);
                entry.copy_pathname_l(name, sconv)?
            };
            if !copied {
                err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Pathname"));
            }
        }

        let r = self.header_common(ctx, entry, header)?;
        err = err_combine(err, r);

        let sconv = self.opt_sconv.as_ref();
        if entry.uname_bytes().is_none_or(<[u8]>::is_empty) {
            let uname = cstr_slice(&header[265..297]);
            if !entry.copy_uname_l(uname, sconv)? {
                err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Uname"));
            }
        }

        if entry.gname_bytes().is_none_or(<[u8]>::is_empty) {
            let gname = cstr_slice(&header[297..329]);
            if !entry.copy_gname_l(gname, sconv)? {
                err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Gname"));
            }
        }

        if header[156] == b'3' || header[156] == b'4' {
            if !entry.rdev_is_set() {
                entry.set_rdevmajor(tar_atol(&header[329..337]) as u32);
                entry.set_rdevminor(tar_atol(&header[337..345]) as u32);
            }
        } else {
            entry.set_rdev(0);
        }

        self.entry_padding = tar_padding(self.entry_bytes_remaining);
        Ok(err)
    }

    fn header_gnutar(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        header: &[u8; BLOCK_SIZE],
    ) -> ArchiveResult<ArchiveStatus> {
        let mut err = ArchiveStatus::Ok;
        let sconv = self.opt_sconv.as_ref();

        if entry.pathname_bytes().is_none_or(<[u8]>::is_empty) {
            let name = cstr_slice(&header[0..100]);
            if !entry.copy_pathname_l(name, sconv)? {
                err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Pathname"));
            }
        }

        if entry.uname_bytes().is_none_or(<[u8]>::is_empty) {
            let uname = cstr_slice(&header[265..297]);
            if !entry.copy_uname_l(uname, sconv)? {
                err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Uname"));
            }
        }

        if entry.gname_bytes().is_none_or(<[u8]>::is_empty) {
            let gname = cstr_slice(&header[297..329]);
            if !entry.copy_gname_l(gname, sconv)? {
                err = err_combine(err, set_conversion_failed_error(ctx, sconv, "Gname"));
            }
        }

        if header[156] == b'3' || header[156] == b'4' {
            if !entry.rdev_is_set() {
                entry.set_rdevmajor(tar_atol(&header[329..337]) as u32);
                entry.set_rdevminor(tar_atol(&header[337..345]) as u32);
            }
        } else {
            entry.set_rdev(0);
        }

        // GNU-specific timestamps.
        if !entry.atime_is_set() {
            let t = tar_atol(&header[345..357]);
            if t > 0 {
                entry.set_atime(t, 0);
            }
        }
        if !entry.ctime_is_set() {
            let t = tar_atol(&header[357..369]);
            if t > 0 {
                entry.set_ctime(t, 0);
            }
        }

        if header[483] != 0 {
            self.gnu_sparse_realsize = tar_atol(&header[483..495]);
            self.size_fields |= TAR_SIZE_GNU_SPARSE_REALSIZE;
        }

        if header[386] != 0 {
            self.gnu_sparse_old_read(ctx, header)?;
        }

        let err2 = self.header_common(ctx, entry, header)?;
        err = err_combine(err, err2);
        self.entry_padding = tar_padding(self.entry_bytes_remaining);
        Ok(err)
    }

    // -----------------------------------------------------------------------
    // Sparse format parsers: old-GNU, GNU 0.1, GNU 1.0, Solaris SUN.holesdata
    // -----------------------------------------------------------------------

    fn gnu_sparse_old_read(
        &mut self,
        ctx: &mut ReadContext<'_>,
        header: &[u8; BLOCK_SIZE],
    ) -> ArchiveResult<()> {
        self.gnu_sparse_old_parse(ctx, &header[386..482], 4)?;
        if header[482] == 0 {
            return Ok(());
        }

        let mut ext_blocks = 0usize;
        loop {
            ext_blocks += 1;
            if ext_blocks > MAX_GNU_SPARSE_OLD_EXT_BLOCKS {
                let msg = "Malformed sparse map data";
                ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
            }
            let avail = ctx.peek(BLOCK_SIZE)?;
            if avail.len() < BLOCK_SIZE {
                let msg = "Truncated tar archive detected while reading sparse file data";
                ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
                return Err(ArchiveError::file_format(msg));
            }
            let mut ext = [0u8; BLOCK_SIZE];
            ext.copy_from_slice(&avail[..BLOCK_SIZE]);
            ctx.consume(BLOCK_SIZE as u64)?;

            self.gnu_sparse_old_parse(ctx, &ext[0..504], 21)?;
            if ext[504] == 0 {
                break;
            }
        }

        if let Some(first) = self.sparse_list.front() {
            self.entry_offset = first.offset;
        }
        Ok(())
    }

    fn gnu_sparse_old_parse(
        &mut self,
        ctx: &mut ReadContext<'_>,
        table: &[u8],
        count: usize,
    ) -> ArchiveResult<()> {
        for i in 0..count {
            let slot = &table[i * 24..(i + 1) * 24];
            if slot[0] == 0 {
                break;
            }
            let offset = tar_atol(&slot[0..12]);
            let numbytes = tar_atol(&slot[12..24]);
            self.gnu_add_sparse_entry(ctx, offset, numbytes, false)?;
        }
        Ok(())
    }

    fn gnu_sparse_01_parse(
        &mut self,
        ctx: &mut ReadContext<'_>,
        data: &[u8],
    ) -> ArchiveResult<ArchiveStatus> {
        let mut pos = 0usize;
        let mut offset: i64 = -1;

        loop {
            let start = pos;
            while pos < data.len() && data[pos] != b',' {
                if !data[pos].is_ascii_digit() {
                    ctx.set_error(ARCHIVE_ERRNO_MISC, "Malformed sparse map data");
                    return Ok(ArchiveStatus::Warn);
                }
                pos += 1;
            }
            let token = &data[start..pos];
            if offset < 0 {
                offset = tar_atol10(token);
                if offset < 0 {
                    ctx.set_error(ARCHIVE_ERRNO_MISC, "Malformed sparse map data");
                    return Ok(ArchiveStatus::Warn);
                }
            } else {
                let size = tar_atol10(token);
                if size < 0 {
                    ctx.set_error(ARCHIVE_ERRNO_MISC, "Malformed sparse map data");
                    return Ok(ArchiveStatus::Warn);
                }
                self.gnu_add_sparse_entry(ctx, offset, size, false)?;
                offset = -1;
            }
            if pos >= data.len() {
                return Ok(ArchiveStatus::Ok);
            }
            pos += 1; // Skip ','
        }
    }

    fn gnu_sparse_10_read(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<i64> {
        self.clear_sparse_list();
        let mut remaining = self.entry_bytes_remaining;

        let entries = gnu_sparse_10_atol(ctx, &mut remaining)?;
        if entries < 0 || entries > MAX_SPARSE_ENTRIES as i64 {
            let msg = "Malformed sparse map data";
            ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
        }

        for _ in 0..entries {
            let offset = gnu_sparse_10_atol(ctx, &mut remaining)?;
            let size = gnu_sparse_10_atol(ctx, &mut remaining)?;
            if offset < 0 || size < 0 {
                let msg = "Malformed sparse map data";
                ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
            }
            self.gnu_add_sparse_entry(ctx, offset, size, false)?;
        }

        let bytes_read = self.entry_bytes_remaining - remaining;
        let to_skip = tar_padding(bytes_read);
        if to_skip > remaining {
            let msg = "Truncated tar archive detected while reading sparse file data";
            ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
            return Err(ArchiveError::file_format(msg));
        }
        if to_skip > 0 {
            ctx.consume(to_skip as u64)?;
        }
        Ok(bytes_read + to_skip)
    }

    fn pax_attribute_sun_holesdata(
        &mut self,
        ctx: &mut ReadContext<'_>,
        data: &[u8],
    ) -> ArchiveResult<ArchiveStatus> {
        if data.is_empty() || data[0] != b' ' {
            return Ok(ArchiveStatus::Warn);
        }
        let mut pos = 1usize;
        let mut end: i64 = 0;
        let mut hole = true;

        loop {
            let start_pos = pos;
            while pos < data.len() && data[pos] != b' ' {
                if !data[pos].is_ascii_digit() {
                    return Ok(ArchiveStatus::Warn);
                }
                pos += 1;
            }
            let start = end;
            end = tar_atol10(&data[start_pos..pos]);
            if end < 0 {
                return Ok(ArchiveStatus::Warn);
            }
            if start < end {
                let len = end.checked_sub(start).ok_or_else(|| {
                    ctx.set_error(ARCHIVE_ERRNO_MISC, "Malformed sparse map data");
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Malformed sparse map data")
                })?;
                self.gnu_add_sparse_entry(ctx, start, len, hole)?;
            }
            if pos >= data.len() {
                return Ok(ArchiveStatus::Ok);
            }
            if data[pos] == b'\n' {
                return Ok(ArchiveStatus::Warn);
            }
            pos += 1; // Skip ' '
            hole = !hole;
        }
    }
}

// ---------------------------------------------------------------------------
// ReadFormat implementation
// ---------------------------------------------------------------------------

impl ReadFormat for TarReadFormat {
    fn name(&self) -> &str {
        "tar"
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
        let avail = ctx.peek(BLOCK_SIZE)?;
        if avail.len() < BLOCK_SIZE {
            return Ok(-1);
        }
        let mut block = [0u8; BLOCK_SIZE];
        block.copy_from_slice(&avail[..BLOCK_SIZE]);
        Ok(bid_block(&block))
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        match key {
            "compat-2x" => {
                self.compat_2x = value.is_some_and(|v| !v.is_empty());
                self.sconv_utf8 = None;
                Ok(OptionOutcome::Ok)
            }
            "hdrcharset" => {
                let Some(charset) = value.filter(|v| !v.is_empty()) else {
                    return Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "tar: hdrcharset option needs a character-set name",
                    ));
                };
                let conv = StringConv::from_charset(charset, false)
                    .map_err(|e| e.with_status(ArchiveStatus::Fatal))?;
                self.opt_sconv = Some(conv);
                Ok(OptionOutcome::Ok)
            }
            "mac-ext" => {
                self.process_mac_extensions = value.is_some_and(|v| !v.is_empty());
                Ok(OptionOutcome::Ok)
            }
            "read_concatenated_archives" => {
                self.read_concatenated_archives = value.is_some_and(|v| !v.is_empty());
                Ok(OptionOutcome::Ok)
            }
            _ => Ok(OptionOutcome::UnknownOption),
        }
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        // Assign default synthetic dev/inode values (never zero; 16-bit inode wrap).
        self.default_inode = self.default_inode.wrapping_add(1);
        entry.set_dev(u64::from(self.default_dev.wrapping_add(1)));
        entry.set_ino(i64::from(self.default_inode));
        if self.default_inode >= 0xffff {
            self.default_dev = self.default_dev.wrapping_add(1);
            self.default_inode = 0;
        }

        self.entry_offset = 0;
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        self.disk_size = 0;
        self.clear_sparse_list();
        self.size_fields = 0;

        let status = match self.tar_read_header(ctx, entry) {
            Ok(st) if st < ArchiveStatus::Warn => {
                return Err(ArchiveError::fatal(
                    if ctx.errno() != 0 {
                        ctx.errno()
                    } else {
                        ARCHIVE_ERRNO_MISC
                    },
                    ctx.error_string().unwrap_or("Fatal tar header error"),
                ));
            }
            Ok(st) => st,
            Err(err) if err.status() < ArchiveStatus::Warn => {
                return Err(err.with_status(ArchiveStatus::Fatal));
            }
            Err(err) => return Err(err),
        };
        if !matches!(status, ArchiveStatus::Ok | ArchiveStatus::Warn) {
            return Ok(status);
        }

        // Non-sparse files are represented internally as a single data block.
        if self.sparse_list.is_empty() {
            self.gnu_add_sparse_entry(ctx, 0, self.entry_bytes_remaining, false)?;
        } else {
            let mut added = 0usize;
            for sb in &self.sparse_list {
                if !sb.hole {
                    if !entry.sparse_add_entry(sb.offset, sb.remaining) {
                        let msg = "Malformed sparse map data";
                        ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                        return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
                    }
                    added += 1;
                }
            }
            let count = entry.sparse_count();
            if count != added {
                let msg = "Malformed sparse map data";
                ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
            }
        }

        // Legacy regular entry with trailing '/' is actually a directory.
        if status == ArchiveStatus::Ok && entry.filetype() == AE_IFREG {
            let is_legacy_dir = entry
                .pathname_bytes()
                .is_some_and(|p| !p.is_empty() && p.ends_with(b"/"));
            if is_legacy_dir {
                let request = self
                    .entry_bytes_remaining
                    .checked_add(self.entry_padding)
                    .ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Tar entry size overflow")
                    })?;
                entry.set_filetype(AE_IFDIR);
                if request > 0 {
                    ctx.consume(request as u64).map_err(|_| {
                        let msg = "Truncated tar archive";
                        ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg)
                    })?;
                }
                self.entry_bytes_remaining = 0;
                self.entry_padding = 0;
                self.disk_size = 0;
                self.clear_sparse_list();
                entry.sparse_clear();
                entry.set_size(0);
            }
        }

        Ok(status)
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        loop {
            while self.sparse_list.front().is_some_and(|sb| sb.remaining == 0) {
                self.sparse_list.pop_front();
            }

            if self.sparse_list.is_empty() || self.entry_bytes_remaining == 0 {
                let request = self
                    .entry_bytes_remaining
                    .checked_add(self.entry_padding)
                    .ok_or_else(|| {
                        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Tar entry size overflow")
                    })?;
                if request > 0 {
                    ctx.consume(request as u64)?;
                }
                self.entry_bytes_remaining = 0;
                self.entry_padding = 0;
                self.clear_sparse_list();
                buf.clear();
                return Ok(ReadDataStatus::Eof {
                    offset: self.disk_size,
                });
            }

            let (block_offset, block_remaining, is_hole) = {
                let front = self.sparse_list.front().unwrap();
                (front.offset, front.remaining, front.hole)
            };

            let max_want = block_remaining
                .min(self.entry_bytes_remaining)
                .min(DATA_CHUNK_SIZE as i64) as usize;

            if is_hole {
                ctx.consume(max_want as u64).map_err(|_| {
                    let msg = "Truncated tar archive detected while reading data";
                    ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                    ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg)
                })?;
                let front = self.sparse_list.front_mut().unwrap();
                front.remaining -= max_want as i64;
                front.offset += max_want as i64;
                self.entry_bytes_remaining -= max_want as i64;
                continue;
            }

            buf.resize(max_want, 0);
            let n = ctx.read_into(&mut buf[..max_want])?;
            if n == 0 {
                buf.clear();
                let msg = "Truncated tar archive detected while reading data";
                ctx.set_error(ARCHIVE_ERRNO_MISC, msg);
                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
            }
            buf.truncate(n);
            let front = self.sparse_list.front_mut().unwrap();
            front.remaining -= n as i64;
            front.offset += n as i64;
            self.entry_bytes_remaining -= n as i64;
            return Ok(ReadDataStatus::Data {
                offset: block_offset,
                len: n,
            });
        }
    }

    fn read_data_skip(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        let request = self
            .entry_bytes_remaining
            .checked_add(self.entry_padding)
            .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "Tar entry size overflow"))?;
        if request > 0 {
            ctx.consume(request as u64)?;
        }
        self.entry_bytes_remaining = 0;
        self.entry_padding = 0;
        self.clear_sparse_list();
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.clear_sparse_list();
        self.entry_pathname.clear();
        self.entry_pathname_override.clear();
        self.entry_uname.clear();
        self.entry_gname.clear();
        self.entry_linkpath.clear();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Factory & registration helpers
// ---------------------------------------------------------------------------

/// Stateless [`ReadFormatFactory`] for [`TarReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct TarReadFormatFactory;

/// Static singleton factory for TAR read support.
pub static TAR_READ_FORMAT_FACTORY: TarReadFormatFactory = TarReadFormatFactory;

impl ReadFormatFactory for TarReadFormatFactory {
    fn name(&self) -> &'static str {
        "tar"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::TAR
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(TarReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<TarReadFormat>(), "tar"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        _best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        let avail = ctx.peek(BLOCK_SIZE)?;
        if avail.len() < BLOCK_SIZE {
            return Ok(Some(-1));
        }
        let mut block = [0u8; BLOCK_SIZE];
        block.copy_from_slice(&avail[..BLOCK_SIZE]);
        Ok(Some(bid_block(&block)))
    }
}

/// Register streaming TAR read support on `reader` (`archive_read_support_format_tar`).
pub fn support_format_tar(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    reader.register_format(Box::new(TarReadFormat::new()))
}

/// Register streaming GNU TAR read support on `reader` (`archive_read_support_format_gnutar`).
pub fn support_format_gnutar(reader: &mut ArchiveReader<'_>) -> ArchiveResult<ArchiveStatus> {
    support_format_tar(reader)
}

// ---------------------------------------------------------------------------
// Pure helper functions
// ---------------------------------------------------------------------------

/// Compute 512-byte record padding for `size` (`0x1ff & (-size)`).
#[inline]
const fn tar_padding(size: i64) -> i64 {
    size.wrapping_neg() & 0x1ff
}

/// Slice up to the first NUL byte in a fixed-width TAR header field.
#[inline]
fn cstr_slice(field: &[u8]) -> &[u8] {
    &field[..mbs_nbytes(field)]
}

/// Return `true` if a 512-byte TAR block consists entirely of NUL bytes.
#[inline]
fn archive_block_is_null(block: &[u8; BLOCK_SIZE]) -> bool {
    block.iter().all(|&b| b == 0)
}

/// Validate a TAR numeric field (base-256 marker or octal with space/NUL padding).
fn validate_number_field(field: &[u8]) -> bool {
    if field.is_empty() {
        return true;
    }
    let marker = field[0];
    if marker == 128 || marker == 255 || marker == 0 {
        return true;
    }
    let mut i = 0usize;
    while i < field.len() && field[i] == b' ' {
        i += 1;
    }
    while i < field.len() && (b'0'..=b'7').contains(&field[i]) {
        i += 1;
    }
    while i < field.len() {
        if field[i] != b' ' && field[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// Verify a 512-byte TAR header checksum (unsigned POSIX sum or legacy signed sum).
fn checksum(block: &[u8; BLOCK_SIZE]) -> bool {
    for &c in &block[148..156] {
        if c != b' ' && c != 0 && !(b'0'..=b'7').contains(&c) {
            return false;
        }
    }

    let sum = tar_atol(&block[148..156]);

    // Standard unsigned byte checksum.
    let mut check: i64 = 0;
    for &b in &block[0..148] {
        check += i64::from(b);
    }
    check += 8 * 32;
    for &b in &block[156..512] {
        check += i64::from(b);
    }
    if sum == check {
        return true;
    }

    // Legacy signed byte checksum (old BSD/Solaris/HP-UX tar).
    let mut signed_check: i64 = 0;
    for &b in &block[0..148] {
        signed_check += i64::from(b as i8);
    }
    signed_check += 8 * 32;
    for &b in &block[156..512] {
        signed_check += i64::from(b as i8);
    }
    sum == signed_check
}

/// Bid a single 512-byte block for TAR format recognition.
fn bid_block(block: &[u8; BLOCK_SIZE]) -> i32 {
    if block[0] == 0 && archive_block_is_null(block) {
        return 10;
    }

    if !checksum(block) {
        return 0;
    }

    let mut bid = 48;

    // POSIX ustar magic + version.
    if &block[257..263] == b"ustar\0" && &block[263..265] == b"00" {
        bid += 56;
    }

    // GNU tar magic + version.
    if &block[257..263] == b"ustar " && &block[263..265] == b" \0" {
        bid += 56;
    }

    let tf = block[156];
    if tf != 0 && !tf.is_ascii_digit() && !tf.is_ascii_uppercase() && !tf.is_ascii_lowercase() {
        return 0;
    }
    bid += 2;

    if !validate_number_field(&block[100..108]) // mode
        || !validate_number_field(&block[108..116]) // uid
        || !validate_number_field(&block[116..124]) // gid
        || !validate_number_field(&block[136..148]) // mtime
        || !validate_number_field(&block[124..136]) // size
        || !validate_number_field(&block[329..337]) // rdevmajor
        || !validate_number_field(&block[337..345])
    // rdevminor
    {
        return 0;
    }

    bid
}

/// Parse octal or GNU/star base-256 integer field.
fn tar_atol(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    if (bytes[0] & 0x80) != 0 {
        tar_atol256(bytes)
    } else {
        tar_atol8(bytes)
    }
}

fn tar_atol_base_n(bytes: &[u8], base: i64) -> i64 {
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }

    let mut sign: i64 = 1;
    if i < bytes.len() && bytes[i] == b'-' {
        sign = -1;
        i += 1;
    }

    let mut val: i64 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < b'0' {
            break;
        }
        let digit = i64::from(b - b'0');
        if digit >= base {
            break;
        }
        match val
            .checked_mul(base)
            .and_then(|v| v.checked_add(sign * digit))
        {
            Some(next) => val = next,
            None => return if sign < 0 { i64::MIN } else { i64::MAX },
        }
        i += 1;
    }
    val
}

#[inline]
fn tar_atol8(bytes: &[u8]) -> i64 {
    tar_atol_base_n(bytes, 8)
}

#[inline]
fn tar_atol10(bytes: &[u8]) -> i64 {
    tar_atol_base_n(bytes, 10)
}

/// Parse a GNU/star base-256 signed big-endian integer field with checked
/// overflow clamping to `i64::MIN` / `i64::MAX`.
fn tar_atol256(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let mut idx = 0usize;
    let mut c = bytes[0];
    let (neg, mut l): (u8, u64) = if (c & 0x40) != 0 {
        c |= 0x80;
        (0xff, u64::MAX)
    } else {
        c &= 0x7f;
        (0x00, 0)
    };

    let mut rem = bytes.len();
    while rem > 8 {
        rem -= 1;
        if c != neg {
            return if neg != 0 { i64::MIN } else { i64::MAX };
        }
        idx += 1;
        c = bytes[idx];
    }

    if ((c ^ neg) & 0x80) != 0 {
        return if neg != 0 { i64::MIN } else { i64::MAX };
    }

    while rem > 1 {
        rem -= 1;
        l = (l << 8) | u64::from(c);
        idx += 1;
        c = bytes[idx];
    }
    l = (l << 8) | u64::from(c);
    l as i64
}

/// Parse a PAX decimal timestamp with optional fractional nanoseconds.
fn pax_time(bytes: &[u8]) -> Option<(i64, i64)> {
    if bytes.is_empty() {
        return Some((0, 0));
    }

    let mut idx = 0usize;
    let mut sign: i64 = 1;
    if bytes[idx] == b'-' {
        sign = -1;
        idx += 1;
    }

    let mut s: i64 = 0;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        let digit = i64::from(bytes[idx] - b'0');
        s = s.checked_mul(10)?.checked_add(digit)?;
        idx += 1;
    }

    let sec = s.checked_mul(sign)?;
    if sec == i64::MIN {
        return None;
    }

    if idx >= bytes.len() {
        return Some((sec, 0));
    }

    if bytes[idx] != b'.' {
        return None;
    }
    idx += 1;

    let mut nanos: i64 = 0;
    let mut scale: i64 = 100_000_000;
    while scale > 0 {
        if idx >= bytes.len() {
            return Some((sec, nanos));
        }
        if !bytes[idx].is_ascii_digit() {
            return None;
        }
        nanos += i64::from(bytes[idx] - b'0') * scale;
        idx += 1;
        scale /= 10;
    }

    // Verify any sub-nanosecond digits are decimal digits.
    while idx < bytes.len() {
        if !bytes[idx].is_ascii_digit() {
            return None;
        }
        idx += 1;
    }

    Some((sec, nanos))
}

fn pax_global_attribute_unsupported(key: &[u8]) -> bool {
    if PAX_GLOBAL_UNSUPPORTED_EXACT.contains(&key) {
        return true;
    }
    for prefix in PAX_GLOBAL_UNSUPPORTED_PREFIXES {
        if key.len() > prefix.len() && key.starts_with(prefix) {
            return true;
        }
    }
    false
}

fn set_conversion_failed_error(
    ctx: &mut ReadContext<'_>,
    sconv: Option<&StringConv>,
    name: &str,
) -> ArchiveStatus {
    let charset = sconv.map_or("current locale", StringConv::charset_name);
    ctx.set_error(
        ARCHIVE_ERRNO_FILE_FORMAT,
        format!("{name} can't be converted from {charset} to current locale"),
    );
    ArchiveStatus::Warn
}

fn read_exact_vec(
    ctx: &mut ReadContext<'_>,
    len: usize,
    truncated_msg: &str,
) -> ArchiveResult<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| {
        ctx.set_error(ARCHIVE_ERRNO_MISC, "No memory");
        ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "No memory")
    })?;
    buf.resize(len, 0);
    let mut filled = 0usize;
    while filled < len {
        let n = ctx.read_into(&mut buf[filled..])?;
        if n == 0 {
            ctx.set_error(EINVAL, truncated_msg);
            return Err(ArchiveError::fatal(EINVAL, truncated_msg));
        }
        filled += n;
    }
    Ok(buf)
}

fn read_body_to_bytes(
    ctx: &mut ReadContext<'_>,
    header: &[u8; BLOCK_SIZE],
) -> ArchiveResult<(Vec<u8>, ArchiveStatus)> {
    let size = tar_atol(&header[124..136]);
    if !(0..=ENTRY_LIMIT).contains(&size) {
        let msg = format!("Special header has invalid size: {size}");
        ctx.set_error(EINVAL, msg.clone());
        return Err(ArchiveError::fatal(EINVAL, msg));
    }
    let padding = tar_padding(size);
    if size > PATHNAME_LIMIT as i64 {
        let to_consume = size
            .checked_add(padding)
            .ok_or_else(|| ArchiveError::fatal(EINVAL, "Special header size overflow"))?;
        ctx.consume(to_consume as u64)?;
        ctx.set_error(EINVAL, format!("Special header too large: {size} > 1MiB"));
        return Ok((Vec::new(), ArchiveStatus::Warn));
    }
    let data = read_exact_vec(
        ctx,
        size as usize,
        "Truncated archive detected while reading metadata",
    )?;
    if padding > 0 {
        ctx.consume(padding as u64)?;
    }
    Ok((data, ArchiveStatus::Ok))
}

fn header_volume(
    ctx: &mut ReadContext<'_>,
    header: &[u8; BLOCK_SIZE],
) -> ArchiveResult<ArchiveStatus> {
    let size = tar_atol(&header[124..136]);
    if size < 0 || size > PATHNAME_LIMIT as i64 {
        let msg = "Invalid size in volume header";
        ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
        return Err(ArchiveError::file_format(msg));
    }
    let to_consume = size + tar_padding(size);
    if to_consume > 0 {
        ctx.consume(to_consume as u64)?;
    }
    Ok(ArchiveStatus::Ok)
}

fn skip_remaining_pax(
    ctx: &mut ReadContext<'_>,
    ext_size: i64,
    ext_padding: i64,
) -> ArchiveResult<()> {
    let total = ext_size
        .checked_add(ext_padding)
        .ok_or_else(|| ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "PAX skip size overflow"))?;
    if total > 0 {
        ctx.consume(total as u64)?;
    }
    Ok(())
}

fn pax_attribute_read_number(
    ctx: &mut ReadContext<'_>,
    value_length: usize,
) -> ArchiveResult<(i64, ArchiveStatus)> {
    if value_length > 64 {
        ctx.consume(value_length as u64)?;
        return Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "PAX numeric attribute too long",
        ));
    }
    let data = read_exact_vec(
        ctx,
        value_length,
        "Truncated archive detected while reading metadata",
    )?;
    let val = tar_atol10(&data);
    if val < 0 || val == i64::MAX {
        return Ok((i64::MAX, ArchiveStatus::Warn));
    }
    Ok((val, ArchiveStatus::Ok))
}

fn pax_attribute_read_time(
    ctx: &mut ReadContext<'_>,
    value_length: usize,
) -> ArchiveResult<((i64, i64), ArchiveStatus)> {
    if value_length > 128 {
        ctx.consume(value_length as u64)?;
        return Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "PAX timestamp attribute too long",
        ));
    }
    let data = read_exact_vec(
        ctx,
        value_length,
        "Truncated archive detected while reading metadata",
    )?;
    match pax_time(&data) {
        Some((sec, nsec)) => Ok(((sec, nsec), ArchiveStatus::Ok)),
        None => Ok(((0, 0), ArchiveStatus::Warn)),
    }
}

fn is_mac_metadata_entry(entry: &ArchiveEntry) -> bool {
    let Some(path) = entry.pathname_bytes() else {
        return false;
    };
    if path.is_empty() {
        return false;
    }
    let mut name_start = 0usize;
    for i in 0..path.len() {
        if path[i] == b'/' && i + 1 < path.len() {
            name_start = i + 1;
        }
    }
    let last = &path[name_start..];
    last.len() >= 3 && last[0] == b'.' && last[1] == b'_'
}

fn read_mac_metadata_blob(
    ctx: &mut ReadContext<'_>,
    entry: &mut ArchiveEntry,
) -> ArchiveResult<ArchiveStatus> {
    let size = entry.size();
    if size < 0 {
        return Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "Negative AppleDouble extension size",
        ));
    }
    if size > XATTR_LIMIT as i64 {
        let msg = format!("Oversized AppleDouble extension has size {size} > {XATTR_LIMIT}");
        ctx.set_error(ARCHIVE_ERRNO_MISC, msg.clone());
        return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
    }
    let msize = size as usize;
    let blob = read_exact_vec(
        ctx,
        msize,
        "Truncated archive detected while reading macOS metadata",
    )?;
    let padding = tar_padding(size);
    if padding > 0 {
        ctx.consume(padding as u64)?;
    }
    entry.clear();
    entry.copy_mac_metadata(Some(&blob));
    Ok(ArchiveStatus::Ok)
}

/// Read a single `'\n'`-terminated line up to `limit` bytes for GNU sparse 1.0.
fn readline(ctx: &mut ReadContext<'_>, limit: usize) -> ArchiveResult<Vec<u8>> {
    if limit == 0 {
        let msg = "Line too long";
        ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
        return Err(ArchiveError::file_format(msg));
    }
    let mut line = Vec::new();
    loop {
        let avail = ctx.peek(1)?;
        if avail.is_empty() {
            let msg = "Truncated tar archive detected while reading metadata";
            ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
            return Err(ArchiveError::file_format(msg));
        }
        let max_take = limit - line.len();
        let search_len = avail.len().min(max_take);
        if let Some(nl_pos) = avail[..search_len].iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            line.extend_from_slice(&avail[..take]);
            ctx.consume(take as u64)?;
            return Ok(line);
        }
        if avail.len() >= max_take {
            let msg = "Line too long";
            ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
            return Err(ArchiveError::file_format(msg));
        }
        let take = avail.len();
        line.extend_from_slice(&avail[..take]);
        ctx.consume(take as u64)?;
    }
}

fn gnu_sparse_10_atol(ctx: &mut ReadContext<'_>, remaining: &mut i64) -> ArchiveResult<i64> {
    let line = loop {
        if *remaining <= 0 {
            let msg = "Truncated tar archive detected while reading sparse file data";
            ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
            return Err(ArchiveError::file_format(msg));
        }
        let limit = (*remaining).min(100) as usize;
        let line = readline(ctx, limit)?;
        *remaining -= line.len() as i64;
        if line.first() != Some(&b'#') {
            break line;
        }
    };

    let mut val: i64 = 0;
    for &b in &line {
        if b == b'\n' {
            return Ok(val);
        }
        if !b.is_ascii_digit() {
            let msg = "Invalid number in sparse map";
            ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, msg));
        }
        let digit = i64::from(b - b'0');
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .unwrap_or(i64::MAX);
    }

    let msg = "Missing end of line in sparse map";
    ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
    Err(ArchiveError::fatal(ARCHIVE_ERRNO_FILE_FORMAT, msg))
}

fn pax_attribute_libarchive_xattr(
    entry: &mut ArchiveEntry,
    name: &[u8],
    value: &[u8],
) -> ArchiveStatus {
    if name.is_empty() {
        return ArchiveStatus::Warn;
    }
    let decoded_name = url_decode(name);
    let decoded_value = base64_decode_permissive(value);
    entry.xattr_add_entry(&decoded_name, &decoded_value);
    ArchiveStatus::Ok
}

/// Permissive Base64 decoder matching `base64_decode` in
/// `archive_read_support_format_tar.c` (tolerates line breaks, unpadded final
/// group, and `'='` or `'_'` padding).
fn base64_decode_permissive(src: &[u8]) -> Vec<u8> {
    const DECODE_TABLE: [u8; 128] = [
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 62, 255, 255, 255, 63, 52, 53, 54, 55, 56, 57, 58, 59,
        60, 61, 255, 255, 255, 255, 255, 255, 255, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
        14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 255, 255, 255, 255, 255, 255, 26, 27, 28,
        29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51,
        255, 255, 255, 255, 255,
    ];

    let mut out = Vec::with_capacity(src.len() - src.len() / 4);
    let mut i = 0usize;
    let mut remaining = src.len();

    while remaining > 0 {
        let mut v: u32 = 0;
        let mut group_size: usize = 0;
        while group_size < 4 && remaining > 0 {
            let b = src[i];
            if b == b'=' || b == b'_' {
                remaining = 0;
                break;
            }
            if !(32..=127).contains(&b) || DECODE_TABLE[usize::from(b)] == 0xff {
                i += 1;
                remaining -= 1;
                continue;
            }
            v = (v << 6) | u32::from(DECODE_TABLE[usize::from(b)]);
            i += 1;
            remaining -= 1;
            group_size += 1;
        }
        v <<= 6 * (4 - group_size);
        match group_size {
            4 => {
                out.push(((v >> 16) & 0xff) as u8);
                out.push(((v >> 8) & 0xff) as u8);
                out.push((v & 0xff) as u8);
            }
            3 => {
                out.push(((v >> 16) & 0xff) as u8);
                out.push(((v >> 8) & 0xff) as u8);
            }
            2 => {
                out.push(((v >> 16) & 0xff) as u8);
            }
            _ => {}
        }
    }
    out
}

fn to_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn url_decode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0usize;
    while i < src.len() && src[i] != 0 {
        if src[i] == b'%' && i + 2 < src.len() {
            if let (Some(d1), Some(d2)) = (to_hex(src[i + 1]), to_hex(src[i + 2])) {
                out.push((d1 << 4) | d2);
                i += 3;
                continue;
            }
        }
        out.push(src[i]);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_core::codes::FormatCode;
    use libarchive_entry::{
        ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA, ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
        ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, ARCHIVE_ENTRY_ACL_TYPE_NFS4,
    };

    // -----------------------------------------------------------------------
    // Synthetic TAR builder helpers (pure Rust, zero external tar crate)
    // -----------------------------------------------------------------------

    fn write_octal(dst: &mut [u8], val: u64) {
        let width = dst.len() - 1;
        let s = format!("{val:0width$o}");
        let bytes = s.as_bytes();
        let copy_len = bytes.len().min(width);
        dst[..copy_len].copy_from_slice(&bytes[bytes.len() - copy_len..]);
        dst[copy_len] = 0;
    }

    fn finalize_checksum(hdr: &mut [u8; 512]) {
        hdr[148..156].fill(b' ');
        let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        let s = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(s.as_bytes());
    }

    fn finalize_signed_checksum(hdr: &mut [u8; 512]) {
        hdr[148..156].fill(b' ');
        let sum: i64 = hdr.iter().map(|&b| i64::from(b as i8)).sum();
        let s = format!("{:06o}\0 ", sum as u64);
        hdr[148..156].copy_from_slice(s.as_bytes());
    }

    #[allow(clippy::too_many_arguments)]
    fn make_ustar_header(
        name: &[u8],
        mode: u32,
        uid: u64,
        gid: u64,
        size: u64,
        mtime: u64,
        typeflag: u8,
        linkname: &[u8],
    ) -> [u8; 512] {
        let mut h = [0u8; 512];
        let nlen = name.len().min(100);
        h[..nlen].copy_from_slice(&name[..nlen]);
        write_octal(&mut h[100..108], u64::from(mode));
        write_octal(&mut h[108..116], uid);
        write_octal(&mut h[116..124], gid);
        write_octal(&mut h[124..136], size);
        write_octal(&mut h[136..148], mtime);
        h[156] = typeflag;
        let llen = linkname.len().min(100);
        h[157..157 + llen].copy_from_slice(&linkname[..llen]);
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        finalize_checksum(&mut h);
        h
    }

    fn make_v7_header(name: &[u8], mode: u32, size: u64, typeflag: u8) -> [u8; 512] {
        let mut h = [0u8; 512];
        let nlen = name.len().min(100);
        h[..nlen].copy_from_slice(&name[..nlen]);
        write_octal(&mut h[100..108], u64::from(mode));
        write_octal(&mut h[108..116], 1000);
        write_octal(&mut h[116..124], 1000);
        write_octal(&mut h[124..136], size);
        write_octal(&mut h[136..148], 1_700_000_000);
        h[156] = typeflag;
        finalize_checksum(&mut h);
        h
    }

    fn make_gnutar_header(name: &[u8], mode: u32, size: u64, typeflag: u8) -> [u8; 512] {
        let mut h = [0u8; 512];
        let nlen = name.len().min(100);
        h[..nlen].copy_from_slice(&name[..nlen]);
        write_octal(&mut h[100..108], u64::from(mode));
        write_octal(&mut h[108..116], 500);
        write_octal(&mut h[116..124], 500);
        write_octal(&mut h[124..136], size);
        write_octal(&mut h[136..148], 1_700_000_000);
        h[156] = typeflag;
        h[257..265].copy_from_slice(b"ustar  \0");
        finalize_checksum(&mut h);
        h
    }

    fn append_padded(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }

    fn append_eoa(out: &mut Vec<u8>) {
        out.resize(out.len() + 1024, 0);
    }

    fn pax_record(key: &[u8], value: &[u8]) -> Vec<u8> {
        let body_len = key.len() + 1 + value.len() + 1; // key=value\n
        let mut len = body_len + 2; // guess 1-digit length + space
        loop {
            let digits = len.to_string().len();
            let total = digits + 1 + body_len;
            if total == len {
                let mut rec = Vec::with_capacity(total);
                rec.extend_from_slice(total.to_string().as_bytes());
                rec.push(b' ');
                rec.extend_from_slice(key);
                rec.push(b'=');
                rec.extend_from_slice(value);
                rec.push(b'\n');
                return rec;
            }
            len = total;
        }
    }

    fn append_pax_header(out: &mut Vec<u8>, typeflag: u8, records: &[(&[u8], &[u8])]) {
        let mut body = Vec::new();
        for &(k, v) in records {
            body.extend_from_slice(&pax_record(k, v));
        }
        let hdr = make_ustar_header(
            b"PaxHeaders.0/entry",
            0o644,
            0,
            0,
            body.len() as u64,
            0,
            typeflag,
            b"",
        );
        out.extend_from_slice(&hdr);
        append_padded(out, &body);
    }

    fn open_tar_reader<'a>(data: &'a [u8], options: Option<&str>) -> ArchiveReader<'a> {
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        support_format_tar(&mut reader).unwrap();
        if let Some(opts) = options {
            reader.set_options(Some(opts)).unwrap();
        }
        reader.open_memory(data).unwrap();
        reader
    }

    fn read_all_data(reader: &mut ArchiveReader<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = reader.read_data(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        out
    }

    // -----------------------------------------------------------------------
    // Helper unit tests: base-256, pax_time, base64, url_decode
    // -----------------------------------------------------------------------

    #[test]
    fn base256_parsing_positive_negative_and_overflow() {
        // Positive 256 in 12-byte base-256
        let b256 = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00];
        assert_eq!(tar_atol(&b256), 256);

        // Large positive (> 8 GiB): 10_000_000_000
        let val: u64 = 10_000_000_000;
        let mut large = [0u8; 12];
        large[0] = 0x80;
        large[4..12].copy_from_slice(&val.to_be_bytes());
        assert_eq!(tar_atol(&large), 10_000_000_000);

        // Negative -1
        let neg1 = [0xff; 12];
        assert_eq!(tar_atol(&neg1), -1);

        // Negative -42
        let mut neg42 = [0xff; 12];
        neg42[4..12].copy_from_slice(&(-42i64).to_be_bytes());
        assert_eq!(tar_atol(&neg42), -42);

        // Positive overflow -> i64::MAX
        let mut pos_ovf = [0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(tar_atol(&pos_ovf), i64::MAX);
        pos_ovf = [0x80, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(tar_atol(&pos_ovf), i64::MAX);

        // Exact i64::MIN
        let min_b = [0xff, 0xff, 0xff, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(tar_atol(&min_b), i64::MIN);

        // Negative overflow -> i64::MIN
        let neg_ovf = [
            0xff, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert_eq!(tar_atol(&neg_ovf), i64::MIN);
    }

    #[test]
    fn pax_time_nanoseconds_and_invalid_inputs() {
        assert_eq!(pax_time(b""), Some((0, 0)));
        assert_eq!(pax_time(b"1700000000"), Some((1_700_000_000, 0)));
        assert_eq!(
            pax_time(b"1700000000.123456789"),
            Some((1_700_000_000, 123_456_789))
        );
        assert_eq!(
            pax_time(b"1700000000.5"),
            Some((1_700_000_000, 500_000_000))
        );
        assert_eq!(
            pax_time(b"1700000000.123456789999"),
            Some((1_700_000_000, 123_456_789))
        );
        assert_eq!(pax_time(b"-10.25"), Some((-10, 250_000_000)));
        assert_eq!(pax_time(b"123abc"), None);
        assert_eq!(pax_time(b"123.45x"), None);
        assert_eq!(pax_time(b"99999999999999999999999999"), None);
    }

    #[test]
    fn permissive_base64_and_url_decode() {
        assert_eq!(base64_decode_permissive(b"aGVsbG8="), b"hello");
        assert_eq!(base64_decode_permissive(b"aGVsbG8_"), b"hello");
        assert_eq!(base64_decode_permissive(b"aGVs\nbG8"), b"hello");
        assert_eq!(url_decode(b"user.my%20attr%3D1"), b"user.my attr=1");
        assert_eq!(url_decode(b"bad%ZZescape%2"), b"bad%ZZescape%2");
    }

    // -----------------------------------------------------------------------
    // Core TAR formats: empty, v7, ustar (with prefix), gnutar, signed sum
    // -----------------------------------------------------------------------

    #[test]
    fn empty_tar_archive_bids_and_reads_eof() {
        let data = vec![0u8; 1024];
        let mut reader = open_tar_reader(&data, None);
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn v7_old_tar_and_legacy_dir_and_signed_checksum() {
        let mut archive = Vec::new();

        // Regular V7 file (typeflag = 0) with high-bit char in name and signed checksum.
        let mut h1 = make_v7_header(b"hello.txt", 0o644, 5, 0);
        h1[10] = 0x80; // after NUL, forces signed vs unsigned checksum difference
        finalize_signed_checksum(&mut h1);
        archive.extend_from_slice(&h1);
        append_padded(&mut archive, b"world");

        // Legacy directory: typeflag '0', trailing '/', non-zero body that must be skipped.
        let h2 = make_v7_header(b"olddir/", 0o755, 16, b'0');
        archive.extend_from_slice(&h2);
        append_padded(&mut archive, b"0123456789abcdef");

        // Regular file after legacy dir to confirm body+padding was skipped.
        let h3 = make_v7_header(b"after.txt", 0o600, 3, b'0');
        archive.extend_from_slice(&h3);
        append_padded(&mut archive, b"yes");
        append_eoa(&mut archive);

        let mut reader = open_tar_reader(&archive, None);

        let (e1, st1) = reader.next_header().unwrap().unwrap();
        assert_eq!(st1, ArchiveStatus::Ok);
        assert_eq!(reader.format(), FormatCode::TAR);
        assert_eq!(e1.pathname(), Some("hello.txt"));
        assert_eq!(e1.filetype(), AE_IFREG);
        assert_eq!(e1.perm(), 0o644);
        assert_eq!(e1.size(), 5);
        assert_eq!(read_all_data(&mut reader), b"world");

        let (e2, st2) = reader.next_header().unwrap().unwrap();
        assert_eq!(st2, ArchiveStatus::Ok);
        assert_eq!(e2.pathname(), Some("olddir/"));
        assert_eq!(e2.filetype(), AE_IFDIR);
        assert_eq!(e2.size(), 0);

        let (e3, st3) = reader.next_header().unwrap().unwrap();
        assert_eq!(st3, ArchiveStatus::Ok);
        assert_eq!(e3.pathname(), Some("after.txt"));
        assert_eq!(read_all_data(&mut reader), b"yes");

        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn ustar_prefix_devices_links_and_skip() {
        let mut archive = Vec::new();

        // File with prefix without trailing '/' + uname/gname + payload to be skipped.
        let mut h1 = make_ustar_header(
            b"file.bin",
            0o640,
            1001,
            2002,
            100_000,
            1_700_000_123,
            b'0',
            b"",
        );
        h1[265..270].copy_from_slice(b"alice");
        h1[297..302].copy_from_slice(b"staff");
        h1[345..352].copy_from_slice(b"dir/sub");
        finalize_checksum(&mut h1);
        archive.extend_from_slice(&h1);
        let big_payload: Vec<u8> = (0..100_000usize).map(|i| (i % 251) as u8).collect();
        append_padded(&mut archive, &big_payload);

        // Symlink
        let h2 = make_ustar_header(b"sym", 0o777, 0, 0, 0, 10, b'2', b"dir/sub/file.bin");
        archive.extend_from_slice(&h2);

        // Hardlink in ustar with bogus non-zero size followed by a valid ustar header
        let h3 = make_ustar_header(b"hard", 0o644, 0, 0, 999, 10, b'1', b"dir/sub/file.bin");
        archive.extend_from_slice(&h3);

        // Character device with rdev major=1, minor=3
        let mut h4 = make_ustar_header(b"dev/null", 0o666, 0, 0, 0, 10, b'3', b"");
        write_octal(&mut h4[329..337], 1);
        write_octal(&mut h4[337..345], 3);
        finalize_checksum(&mut h4);
        archive.extend_from_slice(&h4);

        // Block device + FIFO + dir
        let mut h5 = make_ustar_header(b"dev/sda", 0o660, 0, 0, 0, 10, b'4', b"");
        write_octal(&mut h5[329..337], 8);
        write_octal(&mut h5[337..345], 0);
        finalize_checksum(&mut h5);
        archive.extend_from_slice(&h5);

        let h6 = make_ustar_header(b"pipe", 0o644, 0, 0, 0, 10, b'6', b"");
        archive.extend_from_slice(&h6);

        let h7 = make_ustar_header(b"adir", 0o755, 0, 0, 0, 10, b'5', b"");
        archive.extend_from_slice(&h7);
        append_eoa(&mut archive);

        // First pass: verify streaming read of 100 KiB payload (> 64 KiB chunk size)
        let mut reader = open_tar_reader(&archive, None);
        let (e1, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(reader.format(), FormatCode::TAR_USTAR);
        assert_eq!(e1.pathname(), Some("dir/sub/file.bin"));
        assert_eq!(e1.uname(), Some("alice"));
        assert_eq!(e1.gname(), Some("staff"));
        assert_eq!(e1.uid(), 1001);
        assert_eq!(e1.gid(), 2002);
        assert_eq!(e1.size(), 100_000);
        assert_eq!(read_all_data(&mut reader), big_payload);

        let (e2, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e2.filetype(), AE_IFLNK);
        assert_eq!(e2.symlink(), Some("dir/sub/file.bin"));

        let (e3, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e3.hardlink(), Some("dir/sub/file.bin"));
        assert_eq!(e3.size(), 0); // ustar heuristic ignored bogus size because h4 follows!

        let (e4, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e4.filetype(), AE_IFCHR);
        assert_eq!(e4.rdevmajor(), 1);
        assert_eq!(e4.rdevminor(), 3);

        let (e5, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e5.filetype(), AE_IFBLK);
        assert_eq!(e5.rdevmajor(), 8);
        assert_eq!(e5.rdevminor(), 0);

        let (e6, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e6.filetype(), AE_IFIFO);

        let (e7, _) = reader.next_header().unwrap().unwrap();
        assert_eq!(e7.filetype(), AE_IFDIR);
        assert!(reader.next_header().unwrap().is_none());

        // Second pass: skip e1 without reading its payload and verify e2 aligns cleanly.
        let mut reader2 = open_tar_reader(&archive, None);
        let _ = reader2.next_header().unwrap().unwrap();
        let (e2_again, _) = reader2.next_header().unwrap().unwrap();
        assert_eq!(e2_again.pathname(), Some("sym"));
    }

    // -----------------------------------------------------------------------
    // GNU tar: longname 'L', longlink 'K', volume 'V', atime/ctime, old sparse
    // -----------------------------------------------------------------------

    #[test]
    fn gnutar_longname_longlink_volume_and_timestamps() {
        let mut archive = Vec::new();

        // Volume header 'V'
        let hv = make_gnutar_header(b"VOL_LABEL", 0, 0, b'V');
        archive.extend_from_slice(&hv);

        // Longname 'L' + Longlink 'K' (> 100 bytes)
        let long_name = format!("{}/target_link", "a".repeat(120));
        let long_link = format!("{}/real_dest", "b".repeat(130));

        let mut name_body = long_name.as_bytes().to_vec();
        name_body.push(0);
        let hl = make_gnutar_header(b"././@LongLink", 0, name_body.len() as u64, b'L');
        archive.extend_from_slice(&hl);
        append_padded(&mut archive, &name_body);

        let mut link_body = long_link.as_bytes().to_vec();
        link_body.push(0);
        let hk = make_gnutar_header(b"././@LongLink", 0, link_body.len() as u64, b'K');
        archive.extend_from_slice(&hk);
        append_padded(&mut archive, &link_body);

        let mut h_sym = make_gnutar_header(b"truncated", 0o777, 0, b'2');
        write_octal(&mut h_sym[345..357], 1_700_000_111); // atime
        write_octal(&mut h_sym[357..369], 1_700_000_222); // ctime
        finalize_checksum(&mut h_sym);
        archive.extend_from_slice(&h_sym);
        append_eoa(&mut archive);

        let mut reader = open_tar_reader(&archive, None);
        let (entry, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(reader.format(), FormatCode::TAR_GNUTAR);
        assert_eq!(entry.pathname(), Some(long_name.as_str()));
        assert_eq!(entry.symlink(), Some(long_link.as_str()));
        assert_eq!(entry.filetype(), AE_IFLNK);
        assert_eq!(entry.atime(), 1_700_000_111);
        assert_eq!(entry.ctime(), 1_700_000_222);
        assert!(reader.next_header().unwrap().is_none());
    }

    #[test]
    fn gnutar_old_sparse_with_extended_block() {
        // 5 sparse segments (4 in main GNU header + 1 in extended sparse block),
        // each 4 bytes long at offsets 0, 1024, 2048, 3072, 4096; realsize = 5120.
        let mut archive = Vec::new();
        let mut h = make_gnutar_header(b"old_sparse.bin", 0o644, 20, b'S');
        for i in 0..4usize {
            let base = 386 + i * 24;
            write_octal(&mut h[base..base + 12], (i * 1024) as u64);
            write_octal(&mut h[base + 12..base + 24], 4);
        }
        h[482] = 1; // isextended
        write_octal(&mut h[483..495], 5120); // realsize
        finalize_checksum(&mut h);
        archive.extend_from_slice(&h);

        let mut ext = [0u8; 512];
        write_octal(&mut ext[0..12], 4096);
        write_octal(&mut ext[12..24], 4);
        ext[504] = 0; // no further extended blocks
        archive.extend_from_slice(&ext);

        append_padded(&mut archive, b"AAAAbbbbCCCCddddEEEE");
        append_eoa(&mut archive);

        let mut reader = open_tar_reader(&archive, None);
        let (mut entry, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(entry.size(), 5120);
        assert_eq!(entry.sparse_count(), 5);

        let expanded = read_all_data(&mut reader);
        assert_eq!(expanded.len(), 5120);
        assert_eq!(&expanded[0..4], b"AAAA");
        assert!(expanded[4..1024].iter().all(|&b| b == 0));
        assert_eq!(&expanded[1024..1028], b"bbbb");
        assert_eq!(&expanded[2048..2052], b"CCCC");
        assert_eq!(&expanded[3072..3076], b"dddd");
        assert_eq!(&expanded[4096..4100], b"EEEE");
        assert!(expanded[4100..5120].iter().all(|&b| b == 0));
    }

    // -----------------------------------------------------------------------
    // PAX extended headers: timestamps, xattrs, ACLs, fflags, global 'g'
    // -----------------------------------------------------------------------

    #[test]
    fn pax_full_metadata_xattrs_acls_fflags_and_birthtime() {
        let mut archive = Vec::new();
        let long_path = "unicode/日本語/file_with_full_pax_metadata.txt";
        append_pax_header(
            &mut archive,
            b'x',
            &[
                (b"path", long_path.as_bytes()),
                (b"uname", b"longusername_exceeding_32_characters_here"),
                (b"gname", b"longgroupname_exceeding_32_characters_here"),
                (b"uid", b"12345678"),
                (b"gid", b"87654321"),
                (b"mtime", b"1700000001.123456789"),
                (b"atime", b"1700000002.987654321"),
                (b"ctime", b"1700000003.000000042"),
                (b"LIBARCHIVE.creationtime", b"1699999999.5"),
                (b"SCHILY.ino", b"99887766"),
                (b"SCHILY.dev", b"42"),
                (b"SCHILY.nlink", b"3"),
                (b"SCHILY.fflags", b"nodump,uchg"),
                (b"SCHILY.xattr.user.greeting", b"hello\x00world"),
                (b"LIBARCHIVE.xattr.user.space%20key", b"dmFsdWU_"), // "value" with '_' pad
                (b"RHT.security.selinux", b"system_u:object_r:tmp_t:s0"),
                (
                    b"SCHILY.acl.access",
                    b"user::rw-,user:bob:r--:1001,group::r--,mask::r--,other::r--",
                ),
                (b"size", b"11"),
            ],
        );

        let h = make_ustar_header(b"fallback", 0o644, 0, 0, 0, 0, b'0', b"");
        archive.extend_from_slice(&h);
        append_padded(&mut archive, b"pax payload");
        append_eoa(&mut archive);

        let mut reader = open_tar_reader(&archive, None);
        let (mut entry, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(reader.format(), FormatCode::TAR_PAX_INTERCHANGE);
        assert_eq!(entry.pathname(), Some(long_path));
        assert_eq!(
            entry.uname(),
            Some("longusername_exceeding_32_characters_here")
        );
        assert_eq!(
            entry.gname(),
            Some("longgroupname_exceeding_32_characters_here")
        );
        assert_eq!(entry.uid(), 12_345_678);
        assert_eq!(entry.gid(), 87_654_321);
        assert_eq!(entry.mtime(), 1_700_000_001);
        assert_eq!(entry.mtime_nsec(), 123_456_789);
        assert_eq!(entry.atime(), 1_700_000_002);
        assert_eq!(entry.atime_nsec(), 987_654_321);
        assert_eq!(entry.ctime(), 1_700_000_003);
        assert_eq!(entry.ctime_nsec(), 42);
        assert_eq!(entry.birthtime(), 1_699_999_999);
        assert_eq!(entry.birthtime_nsec(), 500_000_000);
        assert_eq!(entry.ino(), 99_887_766);
        assert_eq!(entry.dev(), 42);
        assert_eq!(entry.nlink(), 3);
        assert_eq!(entry.fflags_text(), Some("nodump,uchg"));

        // Xattrs
        assert_eq!(entry.xattr_count(), 3);
        let xattrs: Vec<(&[u8], &[u8])> = entry
            .xattrs()
            .iter()
            .map(|x| (x.name.as_bytes(), x.value.as_slice()))
            .collect();
        assert!(xattrs.contains(&(b"user.greeting".as_slice(), b"hello\x00world".as_slice())));
        assert!(xattrs.contains(&(b"user.space key".as_slice(), b"value".as_slice())));
        assert!(xattrs.contains(&(
            b"security.selinux".as_slice(),
            b"system_u:object_r:tmp_t:s0".as_slice()
        )));

        // ACLs
        let acl_text = entry
            .acl_to_text(ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA)
            .unwrap()
            .unwrap();
        assert!(acl_text.contains("user:bob:r--"));
        assert_eq!(entry.perm(), 0o644);

        assert_eq!(read_all_data(&mut reader), b"pax payload");
    }

    #[test]
    fn pax_global_header_accepts_ignored_and_rejects_unsupported() {
        // Case 1: 'g' header with only ignored attributes (git archive comment + star archtype)
        let mut ok_archive = Vec::new();
        append_pax_header(
            &mut ok_archive,
            b'g',
            &[
                (b"comment", b"deadbeef0123456789"),
                (b"SCHILY.archtype", b"exustar"),
            ],
        );
        let h = make_ustar_header(b"file.txt", 0o644, 0, 0, 2, 100, b'0', b"");
        ok_archive.extend_from_slice(&h);
        append_padded(&mut ok_archive, b"ok");
        append_eoa(&mut ok_archive);

        let mut reader = open_tar_reader(&ok_archive, None);
        let (entry, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(reader.format(), FormatCode::TAR_PAX_INTERCHANGE);
        assert_eq!(entry.pathname(), Some("file.txt"));
        assert_eq!(read_all_data(&mut reader), b"ok");

        // Case 2: standalone 'g' header followed by EOF is allowed
        let mut standalone_g = Vec::new();
        append_pax_header(&mut standalone_g, b'g', &[(b"comment", b"only global")]);
        append_eoa(&mut standalone_g);
        let mut r_g = open_tar_reader(&standalone_g, None);
        assert!(r_g.next_header().unwrap().is_none());

        // Case 3: 'g' header with member-affecting attribute (`mtime` or `SCHILY.xattr.foo`) -> Fatal
        for bad_key in [b"mtime".as_slice(), b"SCHILY.xattr.user.k".as_slice()] {
            let mut bad_archive = Vec::new();
            append_pax_header(&mut bad_archive, b'g', &[(bad_key, b"12345")]);
            let h = make_ustar_header(b"file.txt", 0o644, 0, 0, 0, 0, b'0', b"");
            bad_archive.extend_from_slice(&h);
            append_eoa(&mut bad_archive);

            let mut r_bad = open_tar_reader(&bad_archive, None);
            let err = r_bad.next_header().unwrap_err();
            assert!(err.is_fatal());
            assert!(err
                .message()
                .contains("Unsupported pax global extended header attribute"));
        }
    }

    #[test]
    fn pax_hardlink_with_payload_and_stray_link_warn() {
        let mut archive = Vec::new();
        // PAX hardlink with real data payload
        append_pax_header(&mut archive, b'x', &[(b"linkpath", b"orig.txt")]);
        let h1 = make_ustar_header(b"link.txt", 0o644, 0, 0, 5, 100, b'1', b"");
        archive.extend_from_slice(&h1);
        append_padded(&mut archive, b"12345");

        // Regular file with stray pax linkpath -> Warn & link cleared
        append_pax_header(&mut archive, b'x', &[(b"linkpath", b"stray")]);
        let h2 = make_ustar_header(b"plain.txt", 0o644, 0, 0, 0, 100, b'0', b"");
        archive.extend_from_slice(&h2);
        append_eoa(&mut archive);

        let mut reader = open_tar_reader(&archive, None);
        let (e1, st1) = reader.next_header().unwrap().unwrap();
        assert_eq!(st1, ArchiveStatus::Ok);
        assert_eq!(e1.hardlink(), Some("orig.txt"));
        assert_eq!(e1.size(), 5);
        assert_eq!(read_all_data(&mut reader), b"12345");

        let (e2, st2) = reader.next_header().unwrap().unwrap();
        assert_eq!(st2, ArchiveStatus::Warn);
        assert!(!e2.hardlink_is_set());
        assert!(!e2.symlink_is_set());
    }

    // -----------------------------------------------------------------------
    // GNU sparse 0.0, 0.1, 1.0, Solaris SUN.holesdata, and CVE-2026-15028
    // -----------------------------------------------------------------------

    #[test]
    fn gnu_sparse_00_01_10_and_all_hole() {
        // GNU sparse 0.0
        let mut arc00 = Vec::new();
        append_pax_header(
            &mut arc00,
            b'x',
            &[
                (b"GNU.sparse.size", b"4096"),
                (b"GNU.sparse.numblocks", b"2"),
                (b"GNU.sparse.offset", b"0"),
                (b"GNU.sparse.numbytes", b"4"),
                (b"GNU.sparse.offset", b"2048"),
                (b"GNU.sparse.numbytes", b"4"),
            ],
        );
        let h00 = make_ustar_header(b"sp00.bin", 0o644, 0, 0, 8, 100, b'0', b"");
        arc00.extend_from_slice(&h00);
        append_padded(&mut arc00, b"HEADTAIL");
        append_eoa(&mut arc00);

        let mut r00 = open_tar_reader(&arc00, None);
        let (mut e00, _) = r00.next_header().unwrap().unwrap();
        assert_eq!(e00.size(), 4096);
        assert_eq!(e00.sparse_count(), 2);
        let d00 = read_all_data(&mut r00);
        assert_eq!(d00.len(), 4096);
        assert_eq!(&d00[0..4], b"HEAD");
        assert!(d00[4..2048].iter().all(|&b| b == 0));
        assert_eq!(&d00[2048..2052], b"TAIL");
        assert!(d00[2052..4096].iter().all(|&b| b == 0));

        // GNU sparse 0.1 with GNU.sparse.name override
        let mut arc01 = Vec::new();
        append_pax_header(
            &mut arc01,
            b'x',
            &[
                (b"path", b"GNUSparseFile.0/sp01.bin"),
                (b"GNU.sparse.name", b"real_sp01.bin"),
                (b"GNU.sparse.size", b"4096"),
                (b"GNU.sparse.map", b"512,3,3000,4"),
            ],
        );
        let h01 = make_ustar_header(b"fake", 0o644, 0, 0, 7, 100, b'0', b"");
        arc01.extend_from_slice(&h01);
        append_padded(&mut arc01, b"abcWXYZ");
        append_eoa(&mut arc01);

        let mut r01 = open_tar_reader(&arc01, None);
        let (mut e01, _) = r01.next_header().unwrap().unwrap();
        assert_eq!(e01.pathname(), Some("real_sp01.bin"));
        assert_eq!(e01.size(), 4096);
        assert_eq!(e01.sparse_count(), 2);
        let d01 = read_all_data(&mut r01);
        assert_eq!(d01.len(), 4096);
        assert!(d01[..512].iter().all(|&b| b == 0));
        assert_eq!(&d01[512..515], b"abc");
        assert_eq!(&d01[3000..3004], b"WXYZ");

        // GNU sparse 1.0 (prepended newline-delimited map + comment line)
        let mut arc10 = Vec::new();
        let mut sparse_header_10 = b"# comment line\n2\n0\n5\n4096\n3\n".to_vec();
        let map_pad = (512 - (sparse_header_10.len() % 512)) % 512;
        sparse_header_10.resize(sparse_header_10.len() + map_pad, 0);
        let stored_payload = b"12345end";
        let total_stored = sparse_header_10.len() + stored_payload.len();

        append_pax_header(
            &mut arc10,
            b'x',
            &[
                (b"GNU.sparse.major", b"1"),
                (b"GNU.sparse.minor", b"0"),
                (b"GNU.sparse.name", b"sp10.bin"),
                (b"GNU.sparse.realsize", b"8192"),
            ],
        );
        let h10 = make_ustar_header(
            b"GNUSparseFile.0/sp10.bin",
            0o644,
            0,
            0,
            total_stored as u64,
            100,
            b'0',
            b"",
        );
        arc10.extend_from_slice(&h10);
        arc10.extend_from_slice(&sparse_header_10);
        append_padded(&mut arc10, stored_payload);
        append_eoa(&mut arc10);

        let mut r10 = open_tar_reader(&arc10, None);
        let (mut e10, _) = r10.next_header().unwrap().unwrap();
        assert_eq!(e10.pathname(), Some("sp10.bin"));
        assert_eq!(e10.size(), 8192);
        assert_eq!(e10.sparse_count(), 2);
        let d10 = read_all_data(&mut r10);
        assert_eq!(d10.len(), 8192);
        assert_eq!(&d10[0..5], b"12345");
        assert!(d10[5..4096].iter().all(|&b| b == 0));
        assert_eq!(&d10[4096..4099], b"end");
        assert!(d10[4099..8192].iter().all(|&b| b == 0));

        // All-hole GNU sparse 1.0 (0 segments, realsize = 4096)
        let mut arc_hole = Vec::new();
        let mut map_zero = b"0\n".to_vec();
        map_zero.resize(512, 0);
        append_pax_header(
            &mut arc_hole,
            b'x',
            &[
                (b"GNU.sparse.major", b"1"),
                (b"GNU.sparse.minor", b"0"),
                (b"GNU.sparse.name", b"all_hole.bin"),
                (b"GNU.sparse.realsize", b"4096"),
            ],
        );
        let hh = make_ustar_header(b"h", 0o644, 0, 0, 512, 100, b'0', b"");
        arc_hole.extend_from_slice(&hh);
        arc_hole.extend_from_slice(&map_zero);
        append_eoa(&mut arc_hole);

        let mut rh = open_tar_reader(&arc_hole, None);
        let (eh, _) = rh.next_header().unwrap().unwrap();
        assert_eq!(eh.size(), 4096);
        let dh = read_all_data(&mut rh);
        assert_eq!(dh.len(), 4096);
        assert!(dh.iter().all(|&b| b == 0));
    }

    #[test]
    fn solaris_sun_holesdata_skips_stored_holes() {
        let mut archive = Vec::new();
        // [0..512) hole, [512..516) data, [516..1024) hole, [1024..1028) data
        append_pax_header(
            &mut archive,
            b'x',
            &[(b"SUN.holesdata", b" 512 516 1024 1028")],
        );
        let h = make_ustar_header(b"sun_sparse.bin", 0o644, 0, 0, 1028, 100, b'0', b"");
        archive.extend_from_slice(&h);
        let mut payload = vec![0xAAu8; 1028]; // holes contain non-zero junk in stream, skipped!
        payload[512..516].copy_from_slice(b"DATA");
        payload[1024..1028].copy_from_slice(b"END!");
        append_padded(&mut archive, &payload);
        append_eoa(&mut archive);

        let mut reader = open_tar_reader(&archive, None);
        let (mut entry, status) = reader.next_header().unwrap().unwrap();
        assert_eq!(status, ArchiveStatus::Ok);
        assert_eq!(entry.size(), 1028);
        assert_eq!(entry.sparse_count(), 2);

        let out = read_all_data(&mut reader);
        assert_eq!(out.len(), 1028);
        assert!(out[..512].iter().all(|&b| b == 0));
        assert_eq!(&out[512..516], b"DATA");
        assert!(out[516..1024].iter().all(|&b| b == 0));
        assert_eq!(&out[1024..1028], b"END!");
    }

    #[test]
    fn cve_2026_15028_rejects_malformed_and_oversized_sparse_maps() {
        // 1. Overlapping sparse segments in GNU 0.1
        let mut overlap = Vec::new();
        append_pax_header(
            &mut overlap,
            b'x',
            &[
                (b"GNU.sparse.size", b"4096"),
                (b"GNU.sparse.map", b"0,1000,500,1000"),
            ],
        );
        overlap.extend_from_slice(&make_ustar_header(b"ov", 0o644, 0, 0, 2000, 0, b'0', b""));
        append_eoa(&mut overlap);
        let mut r = open_tar_reader(&overlap, None);
        let err = r.next_header().unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("Malformed sparse map data"));

        // 2. Out-of-order sparse segments
        let mut ooo = Vec::new();
        append_pax_header(
            &mut ooo,
            b'x',
            &[
                (b"GNU.sparse.size", b"4096"),
                (b"GNU.sparse.map", b"2000,100,1000,100"),
            ],
        );
        ooo.extend_from_slice(&make_ustar_header(b"ooo", 0o644, 0, 0, 200, 0, b'0', b""));
        append_eoa(&mut ooo);
        let mut r2 = open_tar_reader(&ooo, None);
        assert!(r2.next_header().unwrap_err().is_fatal());

        // 3. Segment extending past logical file size
        let mut past_eof = Vec::new();
        append_pax_header(
            &mut past_eof,
            b'x',
            &[
                (b"GNU.sparse.size", b"1024"),
                (b"GNU.sparse.map", b"512,1024"),
            ],
        );
        past_eof.extend_from_slice(&make_ustar_header(b"pe", 0o644, 0, 0, 1024, 0, b'0', b""));
        append_eoa(&mut past_eof);
        let mut r3 = open_tar_reader(&past_eof, None);
        assert!(r3.next_header().unwrap_err().is_fatal());

        // 4. GNU sparse 1.0 declaring > MAX_SPARSE_ENTRIES rejected immediately
        let mut bomb = Vec::new();
        let mut map_bomb = format!("{}\n", MAX_SPARSE_ENTRIES + 1).into_bytes();
        map_bomb.resize(512, 0);
        append_pax_header(
            &mut bomb,
            b'x',
            &[
                (b"GNU.sparse.major", b"1"),
                (b"GNU.sparse.minor", b"0"),
                (b"GNU.sparse.realsize", b"1000000"),
            ],
        );
        bomb.extend_from_slice(&make_ustar_header(b"b", 0o644, 0, 0, 512, 0, b'0', b""));
        bomb.extend_from_slice(&map_bomb);
        append_eoa(&mut bomb);
        let mut r4 = open_tar_reader(&bomb, None);
        let err4 = r4.next_header().unwrap_err();
        assert!(err4.is_fatal());
        assert!(err4.message().contains("Malformed sparse map data"));
    }

    #[test]
    fn oversized_pax_sparse_map_is_fatal_and_does_not_desync_orphaned_header() {
        // 1. GNU.sparse.map > SPARSE_MAP_LIMIT followed by an orphaned regular header
        let mut gnu_arc = Vec::new();
        let oversized_gnu = vec![b'0'; SPARSE_MAP_LIMIT + 1];
        append_pax_header(
            &mut gnu_arc,
            b'x',
            &[
                (b"GNU.sparse.size", b"4096"),
                (b"GNU.sparse.map", &oversized_gnu),
            ],
        );
        gnu_arc.extend_from_slice(&make_ustar_header(
            b"orphaned.bin",
            0o644,
            0,
            0,
            8,
            0,
            b'0',
            b"",
        ));
        append_padded(&mut gnu_arc, b"raw_data");
        append_eoa(&mut gnu_arc);

        let mut r_gnu = open_tar_reader(&gnu_arc, None);
        let err = r_gnu.next_header().unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Fatal);
        assert!(err.message().contains("Unreasonably large sparse map"));
        // Subsequent next_header() must stay fatal and never expose orphaned.bin
        let err_after = r_gnu.next_header().unwrap_err();
        assert!(err_after.is_fatal());

        // 2. SUN.holesdata == SPARSE_MAP_LIMIT followed by an orphaned regular header
        let mut sun_arc = Vec::new();
        let mut oversized_sun = vec![b'0'; SPARSE_MAP_LIMIT];
        oversized_sun[0] = b' ';
        append_pax_header(&mut sun_arc, b'x', &[(b"SUN.holesdata", &oversized_sun)]);
        sun_arc.extend_from_slice(&make_ustar_header(
            b"orphaned_sun.bin",
            0o644,
            0,
            0,
            8,
            0,
            b'0',
            b"",
        ));
        append_padded(&mut sun_arc, b"raw_data");
        append_eoa(&mut sun_arc);

        let mut r_sun = open_tar_reader(&sun_arc, None);
        let err_sun = r_sun.next_header().unwrap_err();
        assert_eq!(err_sun.status(), ArchiveStatus::Fatal);
        assert!(err_sun.message().contains("Unreasonably large sparse map"));
        // Subsequent next_header() must stay fatal and never expose orphaned_sun.bin
        let err_sun_after = r_sun.next_header().unwrap_err();
        assert!(err_sun_after.is_fatal());
    }

    // -----------------------------------------------------------------------
    // Solaris 'A' ACL, macOS AppleDouble, hdrcharset, concatenated archives
    // -----------------------------------------------------------------------

    #[test]
    fn solaris_acl_header_posix1e_and_nfs4() {
        let mut archive = Vec::new();

        // POSIX.1e Solaris ACL ('A' header): leading octal 01000004 + NUL + acl text + NUL
        let acl_body = b"1000004\0user::rw-,user:alice:r--,group::r--,mask::r--,other::r--\0";
        let ha = make_ustar_header(b"acl", 0o644, 0, 0, acl_body.len() as u64, 0, b'A', b"");
        archive.extend_from_slice(&ha);
        append_padded(&mut archive, acl_body);
        archive.extend_from_slice(&make_ustar_header(b"f1", 0o644, 0, 0, 0, 0, b'0', b""));

        // NFSv4 Solaris ACL ('A' header): leading octal 03000001 + NUL + ace + NUL
        let ace_body = b"3000001\0owner@:rwxp::allow\0";
        let ha2 = make_ustar_header(b"ace", 0o644, 0, 0, ace_body.len() as u64, 0, b'A', b"");
        archive.extend_from_slice(&ha2);
        append_padded(&mut archive, ace_body);
        archive.extend_from_slice(&make_ustar_header(b"f2", 0o644, 0, 0, 0, 0, b'0', b""));
        append_eoa(&mut archive);

        let mut reader = open_tar_reader(&archive, None);
        let (e1, st1) = reader.next_header().unwrap().unwrap();
        assert_eq!(st1, ArchiveStatus::Ok);
        assert_eq!(e1.pathname(), Some("f1"));
        assert_ne!(e1.acl_types() & ARCHIVE_ENTRY_ACL_TYPE_ACCESS, 0);

        let (e2, st2) = reader.next_header().unwrap().unwrap();
        assert_eq!(st2, ArchiveStatus::Ok);
        assert_eq!(e2.pathname(), Some("f2"));
        assert_ne!(e2.acl_types() & ARCHIVE_ENTRY_ACL_TYPE_NFS4, 0);
    }

    #[test]
    fn mac_appledouble_metadata_enabled_and_disabled() {
        let mut archive = Vec::new();
        let meta_blob = b"\x00\x05\x16\x07appledouble_blob";
        archive.extend_from_slice(&make_ustar_header(
            b"dir/._doc.txt",
            0o644,
            0,
            0,
            meta_blob.len() as u64,
            100,
            b'0',
            b"",
        ));
        append_padded(&mut archive, meta_blob);
        archive.extend_from_slice(&make_ustar_header(
            b"dir/doc.txt",
            0o644,
            0,
            0,
            4,
            100,
            b'0',
            b"",
        ));
        append_padded(&mut archive, b"body");
        append_eoa(&mut archive);

        // With mac-ext enabled: merged into single entry
        let mut r_on = open_tar_reader(&archive, Some("mac-ext"));
        let (e, st) = r_on.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(e.pathname(), Some("dir/doc.txt"));
        assert_eq!(e.mac_metadata(), Some(meta_blob.as_slice()));
        assert_eq!(read_all_data(&mut r_on), b"body");
        assert!(r_on.next_header().unwrap().is_none());

        // With !mac-ext: two distinct entries
        let mut r_off = open_tar_reader(&archive, Some("!mac-ext"));
        let (e_meta, _) = r_off.next_header().unwrap().unwrap();
        assert_eq!(e_meta.pathname(), Some("dir/._doc.txt"));
        assert_eq!(e_meta.mac_metadata(), None);
        assert_eq!(read_all_data(&mut r_off), meta_blob);
        let (e_doc, _) = r_off.next_header().unwrap().unwrap();
        assert_eq!(e_doc.pathname(), Some("dir/doc.txt"));
        assert_eq!(read_all_data(&mut r_off), b"body");
    }

    #[test]
    fn hdrcharset_option_and_pax_binary_charset() {
        // CP437 byte 0x82 = 'é' (U+00E9)
        let mut archive = Vec::new();
        let h1 = make_ustar_header(b"caf\x82.txt", 0o644, 0, 0, 2, 100, b'0', b"");
        archive.extend_from_slice(&h1);
        append_padded(&mut archive, b"hi");

        // PAX with hdrcharset=BINARY uses tar's hdrcharset option (CP437)
        append_pax_header(
            &mut archive,
            b'x',
            &[(b"hdrcharset", b"BINARY"), (b"path", b"r\x82sum\x82.txt")],
        );
        let h2 = make_ustar_header(b"fallback", 0o644, 0, 0, 2, 100, b'0', b"");
        archive.extend_from_slice(&h2);
        append_padded(&mut archive, b"ok");
        append_eoa(&mut archive);

        let mut reader = open_tar_reader(&archive, Some("hdrcharset=CP437"));
        let (e1, st1) = reader.next_header().unwrap().unwrap();
        assert_eq!(st1, ArchiveStatus::Ok);
        // On macOS, from_charset normalizes UTF-8 to NFD; on Linux, NFC.
        let p1 = e1.pathname().unwrap();
        assert!(p1 == "caf\u{00E9}.txt" || p1 == "cafe\u{0301}.txt");

        let (e2, st2) = reader.next_header().unwrap().unwrap();
        assert_eq!(st2, ArchiveStatus::Ok);
        let p2 = e2.pathname().unwrap();
        assert!(p2 == "r\u{00E9}sum\u{00E9}.txt" || p2 == "re\u{0301}sume\u{0301}.txt");
    }

    #[test]
    fn concatenated_archives_option() {
        let mut archive = Vec::new();
        archive.extend_from_slice(&make_ustar_header(
            b"first.txt",
            0o644,
            0,
            0,
            1,
            0,
            b'0',
            b"",
        ));
        append_padded(&mut archive, b"1");
        append_eoa(&mut archive);
        archive.extend_from_slice(&make_ustar_header(
            b"second.txt",
            0o644,
            0,
            0,
            1,
            0,
            b'0',
            b"",
        ));
        append_padded(&mut archive, b"2");
        append_eoa(&mut archive);

        // Default stops at first EOA
        let mut r_def = open_tar_reader(&archive, None);
        assert_eq!(
            r_def.next_header().unwrap().unwrap().0.pathname(),
            Some("first.txt")
        );
        assert!(r_def.next_header().unwrap().is_none());

        // read_concatenated_archives reads both
        let mut r_cat = open_tar_reader(&archive, Some("read_concatenated_archives"));
        let (e1, _) = r_cat.next_header().unwrap().unwrap();
        assert_eq!(e1.pathname(), Some("first.txt"));
        assert_eq!(read_all_data(&mut r_cat), b"1");
        let (e2, _) = r_cat.next_header().unwrap().unwrap();
        assert_eq!(e2.pathname(), Some("second.txt"));
        assert_eq!(read_all_data(&mut r_cat), b"2");
        assert!(r_cat.next_header().unwrap().is_none());
    }

    #[test]
    fn error_handling_truncation_bad_checksum_and_empty_pax() {
        // Truncated header mid-archive
        let mut trunc = Vec::new();
        trunc.extend_from_slice(&make_ustar_header(b"a.txt", 0o644, 0, 0, 0, 0, b'0', b""));
        trunc.extend_from_slice(&[b'x'; 100]); // short trailing block
        let mut r_t = open_tar_reader(&trunc, None);
        assert!(r_t.next_header().unwrap().is_some());
        assert!(r_t.next_header().unwrap_err().is_fatal());

        // Bad checksum on second entry returns Retry
        let mut bad_ck = Vec::new();
        bad_ck.extend_from_slice(&make_ustar_header(b"a.txt", 0o644, 0, 0, 0, 0, b'0', b""));
        let mut corrupt = make_ustar_header(b"b.txt", 0o644, 0, 0, 0, 0, b'0', b"");
        corrupt[0] = b'Z'; // breaks checksum
        bad_ck.extend_from_slice(&corrupt);
        append_eoa(&mut bad_ck);
        let mut r_c = open_tar_reader(&bad_ck, None);
        assert!(r_c.next_header().unwrap().is_some());
        let (_, st) = r_c.next_header().unwrap().unwrap();
        assert_eq!(st, ArchiveStatus::Retry);

        // Empty PAX 'x' header is Fatal
        let mut empty_pax = Vec::new();
        empty_pax.extend_from_slice(&make_ustar_header(b"pax", 0o644, 0, 0, 0, 0, b'x', b""));
        empty_pax.extend_from_slice(&make_ustar_header(b"a.txt", 0o644, 0, 0, 0, 0, b'0', b""));
        append_eoa(&mut empty_pax);
        let mut r_ep = open_tar_reader(&empty_pax, None);
        assert!(r_ep.next_header().unwrap_err().is_fatal());

        // SCHILY.acl.default parsed on directory
        let mut def_acl = Vec::new();
        append_pax_header(
            &mut def_acl,
            b'x',
            &[
                (b"SCHILY.acl.access", b"user::rwx,group::r-x,other::r-x"),
                (
                    b"SCHILY.acl.default",
                    b"user::rwx,user:alice:r-x:501,group::r-x,mask::r-x,other::r-x",
                ),
            ],
        );
        def_acl.extend_from_slice(&make_ustar_header(b"dir/", 0o755, 0, 0, 0, 0, b'5', b""));
        append_eoa(&mut def_acl);
        let mut r_da = open_tar_reader(&def_acl, None);
        let (e_da, st_da) = r_da.next_header().unwrap().unwrap();
        assert_eq!(st_da, ArchiveStatus::Ok);
        assert_ne!(e_da.acl_types() & ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, 0);
        assert_eq!(e_da.perm(), 0o755);
    }

    #[test]
    fn system_tar_interoperability_if_available() {
        // Verify our factory & helper registration API works cleanly alongside
        // ArchiveReader's deduplication semantics.
        let mut reader = ArchiveReader::new();
        assert_eq!(
            reader
                .register_format_factory(&TAR_READ_FORMAT_FACTORY)
                .unwrap(),
            ArchiveStatus::Ok
        );
        // Second registration deduplicates with Warn.
        assert_eq!(
            support_format_gnutar(&mut reader).unwrap(),
            ArchiveStatus::Warn
        );
        assert_eq!(TAR_READ_FORMAT_FACTORY.name(), "tar");
        assert_eq!(TAR_READ_FORMAT_FACTORY.format_code(), FormatCode::TAR);
    }
}
