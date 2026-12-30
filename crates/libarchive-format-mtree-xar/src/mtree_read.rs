//! Mtree v1 (classic/relative) and v2 (full-path & NetBSD form-D) streaming
//! archive reader matching `libarchive/archive_read_support_format_mtree.c`.
//!
//! 100% safe Rust (`#![forbid(unsafe_code)]`).

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;

use libarchive_core::codes::FormatCode;
use libarchive_core::error::{
    err_combine, ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT,
    ARCHIVE_ERRNO_MISC,
};
use libarchive_core::options::OptionOutcome;
use libarchive_core::pack_dev::pack_find;
use libarchive_engine::read::{ReadContext, ReadDataStatus, ReadFormat, ReadFormatFactory};
use libarchive_engine::ReadStream;
use libarchive_entry::entry::{
    ArchiveEntry, DigestType, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG,
};
use libarchive_entry::link_resolver::LinkResolver;
use libarchive_entry::stat::EntryStat;

// ---------------------------------------------------------------------------
// Parsed keyword bitflags (matching MTREE_HAS_* in C)
// ---------------------------------------------------------------------------

const MTREE_HAS_DEVICE: u32 = 0x0001;
const MTREE_HAS_FFLAGS: u32 = 0x0002;
const MTREE_HAS_GID: u32 = 0x0004;
const MTREE_HAS_GNAME: u32 = 0x0008;
const MTREE_HAS_MTIME: u32 = 0x0010;
const MTREE_HAS_NLINK: u32 = 0x0020;
const MTREE_HAS_PERM: u32 = 0x0040;
const MTREE_HAS_SIZE: u32 = 0x0080;
const MTREE_HAS_TYPE: u32 = 0x0100;
const MTREE_HAS_UID: u32 = 0x0200;
const MTREE_HAS_UNAME: u32 = 0x0400;
const MTREE_HAS_OPTIONAL: u32 = 0x0800;
const MTREE_HAS_NOCHANGE: u32 = 0x1000;

/// Maximum line length scanned during format bidding (`MAX_LINE_LEN` in C).
const MAX_LINE_LEN: usize = 1024 * 1024;
/// Maximum line length accepted while parsing an mtree archive (`readline` limit in C).
const READLINE_LIMIT: usize = 65_536;
/// Number of valid entries needed during bidding before accepting without EOF.
const MAX_BID_ENTRY: usize = 3;
/// Data read chunk size when reading backing files under `checkfs`.
const DATA_CHUNK_SIZE: usize = 64 * 1024;
/// Maximum number of parsed entries to guard against unbounded memory growth.
const MAX_MTREE_ENTRIES: usize = 4_000_000;

/// Safe unquoted pathname bytes during bidding (exact table from C `bid_entry`).
const BID_SAFE_CHAR: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 00 - 0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 10 - 1F
    // !"$%&'()*+,-./  EXCLUSION: ' ' (0x20), '#' (0x23)
    0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 20 - 2F
    // 0123456789:;<>?  EXCLUSION: '=' (0x3D)
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, // 30 - 3F
    // @ABCDEFGHIJKLMNO
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 40 - 4F
    // PQRSTUVWXYZ[\]^_
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 50 - 5F
    // `abcdefghijklmno
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 60 - 6F
    // pqrstuvwxyz{|}~  EXCLUSION: DEL (0x7F)
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, // 70 - 7F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 80 - 8F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 90 - 9F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // A0 - AF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // B0 - BF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // C0 - CF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // D0 - DF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // E0 - EF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // F0 - FF
];

/// Parsed entry line held in memory while iterating an mtree specification.
#[derive(Debug, Clone)]
struct MtreeReadEntry {
    name: Vec<u8>,
    options: Vec<String>,
    full: bool,
    used: bool,
}

/// Streaming Mtree v1/v2 [`ReadFormat`] implementation.
#[derive(Debug)]
pub struct MtreeReadFormat {
    entries: Vec<MtreeReadEntry>,
    /// Maps full entry pathnames to ordered indices into `entries` for merging
    /// duplicate full-path specifications.
    full_dups: HashMap<Vec<u8>, Vec<usize>>,
    parsed: bool,
    this_entry: usize,
    current_dir: Vec<u8>,
    contents_name: Vec<u8>,
    resolver: LinkResolver,
    file: Option<File>,
    offset: i64,
    cur_size: i64,
    checkfs: bool,
    line_buf: Vec<u8>,
}

impl Default for MtreeReadFormat {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MtreeReadFormat {
    /// Create a fresh [`MtreeReadFormat`] with `checkfs` disabled (libarchive default).
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            full_dups: HashMap::new(),
            parsed: false,
            this_entry: 0,
            current_dir: Vec::new(),
            contents_name: Vec::new(),
            resolver: LinkResolver::with_strategy(FormatCode::MTREE),
            file: None,
            offset: 0,
            cur_size: 0,
            checkfs: false,
            line_buf: Vec::new(),
        }
    }

    /// Read and parse the entire mtree specification from `ctx` into `self.entries`.
    fn read_mtree(&mut self, ctx: &mut ReadContext<'_>) -> ArchiveResult<()> {
        ctx.set_format(FormatCode::MTREE, "mtree");

        let mut is_form_d = false;
        let _ = detect_form(ctx, Some(&mut is_form_d))?;

        let mut global: Vec<String> = Vec::new();
        let mut counter: u64 = 0;

        loop {
            counter = counter.saturating_add(1);
            let Some(()) = self.readline(ctx, READLINE_LIMIT)? else {
                self.this_entry = 0;
                self.parsed = true;
                return Ok(());
            };

            let line_buf = std::mem::take(&mut self.line_buf);
            let res = (|| -> ArchiveResult<()> {
                let mut slice = line_buf.as_slice();
                while let Some(&b) = slice.first() {
                    if b == b' ' || b == b'\t' {
                        slice = &slice[1..];
                    } else {
                        break;
                    }
                }

                // Skip comment lines and blank lines.
                match slice.first() {
                    None | Some(b'#' | b'\r' | b'\n' | 0) => return Ok(()),
                    _ => {}
                }

                // Non-printable characters are not allowed (everything before the trailing '\n').
                let check_slice = if !slice.is_empty() {
                    &slice[..slice.len() - 1]
                } else {
                    slice
                };
                for &b in check_slice {
                    if !(0x20..=0x7e).contains(&b) && b != b'\t' {
                        return Err(ArchiveError::file_format(format!(
                            "Can't parse line {counter}: Non-printable character 0x{b:02X}"
                        )));
                    }
                }

                // Validated ASCII printable + tab + trailing '\n', so UTF-8 conversion is infallible.
                let line = std::str::from_utf8(slice).map_err(|_| {
                    ArchiveError::file_format(format!("Can't parse line {counter}"))
                })?;

                if !line.starts_with('/') {
                    if self.entries.len() >= MAX_MTREE_ENTRIES {
                        return Err(ArchiveError::file_format("Too many mtree entries"));
                    }
                    self.process_add_entry(&global, line, is_form_d)?;
                } else if let Some(rest) = line.strip_prefix("/set") {
                    if !rest.starts_with([' ', '\t']) {
                        return Err(ArchiveError::file_format(format!(
                            "Can't parse line {counter}"
                        )));
                    }
                    process_global_set(&mut global, rest);
                } else if let Some(rest) = line.strip_prefix("/unset") {
                    if !rest.starts_with([' ', '\t']) {
                        return Err(ArchiveError::file_format(format!(
                            "Can't parse line {counter}"
                        )));
                    }
                    process_global_unset(&mut global, rest)?;
                } else {
                    return Err(ArchiveError::file_format(format!(
                        "Can't parse line {counter}"
                    )));
                }
                Ok(())
            })();
            self.line_buf = line_buf;
            res?;
        }
    }

    /// Accumulate a logical line (handling `\r\n` normalization and backslash
    /// line continuations) into `self.line_buf`. Returns `Ok(None)` at EOF.
    fn readline(&mut self, ctx: &mut ReadContext<'_>, limit: usize) -> ArchiveResult<Option<()>> {
        self.line_buf.clear();
        let mut find_off = 0usize;

        loop {
            let peeked = ctx.peek(1)?;
            if peeked.is_empty() {
                if self.line_buf.is_empty() {
                    return Ok(None);
                }
                // Last line lacks a trailing newline; append one.
                if self.line_buf.len().saturating_add(2) > limit {
                    return Err(ArchiveError::file_format("Line too long"));
                }
                self.line_buf.push(b'\n');
                return Ok(Some(()));
            }

            let nl_pos = peeked.iter().position(|&b| b == b'\n');
            let to_take = match nl_pos {
                Some(idx) => idx + 1,
                None => peeked.len(),
            };

            if self
                .line_buf
                .len()
                .saturating_add(to_take)
                .saturating_add(1)
                > limit
            {
                return Err(ArchiveError::file_format("Line too long"));
            }

            self.line_buf.extend_from_slice(&peeked[..to_take]);
            ctx.consume(to_take as u64)?;

            let mut i = find_off;
            while i < self.line_buf.len() {
                match self.line_buf[i] {
                    b'\n' => {
                        if i > 0 && self.line_buf[i - 1] == b'\r' {
                            self.line_buf.remove(i - 1);
                        }
                        return Ok(Some(()));
                    }
                    b'#' => {
                        if nl_pos.is_none() {
                            break;
                        }
                        i += 1;
                    }
                    b'\\' => {
                        if self.line_buf.get(i + 1) == Some(&b'\n') {
                            // Trim escaped LF and read continuation line.
                            self.line_buf.truncate(i);
                            break;
                        } else if self.line_buf.get(i + 1) == Some(&b'\r')
                            && self.line_buf.get(i + 2) == Some(&b'\n')
                        {
                            // Trim escaped CRLF and read continuation line.
                            self.line_buf.truncate(i);
                            break;
                        } else if i + 1 < self.line_buf.len() {
                            // Skip two-character escape sequence.
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    _ => {
                        i += 1;
                    }
                }
            }
            find_off = i.min(self.line_buf.len());
        }
    }

    fn process_add_entry(
        &mut self,
        global: &[String],
        line: &str,
        is_form_d: bool,
    ) -> ArchiveResult<()> {
        let (raw_name, opts_str) = if is_form_d {
            // Filename is last whitespace-separated token on the line.
            let trimmed = line.trim_end_matches([' ', '\t', '\r', '\n']);
            match trimmed.rfind([' ', '\t', '\r', '\n']) {
                Some(idx) => (&trimmed[idx + 1..], &trimmed[..idx + 1]),
                None => (trimmed, ""),
            }
        } else {
            // Filename is first whitespace-separated token on the line.
            match line.find([' ', '\t', '\r', '\n']) {
                Some(idx) => (&line[..idx], &line[idx..]),
                None => (line, ""),
            }
        };

        let mut full = false;
        let name = parse_escapes(raw_name.as_bytes(), Some(&mut full));

        let mut options: Vec<String> = global.to_vec();
        for tok in split_ws_tokens(opts_str) {
            set_option_token(&mut options, tok);
        }

        let idx = self.entries.len();
        self.entries.push(MtreeReadEntry {
            name: name.clone(),
            options,
            full,
            used: false,
        });

        if full {
            self.full_dups.entry(name).or_default().push(idx);
        }

        Ok(())
    }

    fn parse_file(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        idx: usize,
        use_next: &mut bool,
    ) -> ArchiveResult<ArchiveStatus> {
        self.entries[idx].used = true;

        // Initialize reasonable defaults.
        entry.set_filetype(AE_IFREG);
        entry.set_size(0);
        self.contents_name.clear();

        let mut parsed_kws: u32 = 0;
        let mut r = self.parse_line(ctx, entry, idx, &mut parsed_kws)?;

        let is_full = self.entries[idx].full;
        if is_full {
            let name = self.entries[idx].name.clone();
            entry.set_pathname_bytes(&name);

            // Merge all subsequent unused full entries with the exact same name.
            if let Some(dup_indices) = self.full_dups.get(&name).cloned() {
                for dup_idx in dup_indices {
                    if self.entries[dup_idx].full && !self.entries[dup_idx].used {
                        self.entries[dup_idx].used = true;
                        let r1 = self.parse_line(ctx, entry, dup_idx, &mut parsed_kws)?;
                        r = err_combine(r, r1);
                    }
                }
            }
        } else {
            let prev_len = self.current_dir.len();
            if prev_len > 0 {
                self.current_dir.push(b'/');
            }
            self.current_dir.extend_from_slice(&self.entries[idx].name);
            entry.set_pathname_bytes(&self.current_dir);
            if entry.filetype() != AE_IFDIR {
                self.current_dir.truncate(prev_len);
            }
        }

        if self.checkfs {
            self.file = None;
            let fs_path = if !self.contents_name.is_empty() {
                bytes_to_pathbuf(&self.contents_name)
            } else {
                entry.pathname_path().unwrap_or_default()
            };
            let display_path = fs_path.to_string_lossy().into_owned();

            let ft = entry.filetype();
            if ft == AE_IFREG || ft == AE_IFDIR {
                match File::open(&fs_path) {
                    Ok(f) => {
                        self.file = Some(f);
                    }
                    Err(e) => {
                        if e.kind() != io::ErrorKind::NotFound || !self.contents_name.is_empty() {
                            ctx.set_error(
                                e.raw_os_error().unwrap_or(ARCHIVE_ERRNO_MISC),
                                format!("Can't open {display_path}"),
                            );
                            r = ArchiveStatus::Warn;
                        }
                    }
                }
            }

            let stat_opt: Option<EntryStat> = if let Some(ref f) = self.file {
                match f.metadata() {
                    Ok(meta) => Some(EntryStat::from_metadata(&meta)),
                    Err(e) => {
                        ctx.set_error(
                            e.raw_os_error().unwrap_or(ARCHIVE_ERRNO_MISC),
                            format!("Could not fstat {display_path}"),
                        );
                        r = ArchiveStatus::Warn;
                        self.file = None;
                        None
                    }
                }
            } else {
                std::fs::symlink_metadata(&fs_path)
                    .ok()
                    .map(|meta| EntryStat::from_metadata(&meta))
            };

            if let Some(st) = stat_opt {
                if (st.mode & AE_IFMT) != entry.filetype() {
                    self.file = None;
                    if (parsed_kws & MTREE_HAS_OPTIONAL) != 0 {
                        *use_next = true;
                    } else if r == ArchiveStatus::Ok {
                        let name_str = entry
                            .pathname_lossy()
                            .map(|c| c.into_owned())
                            .unwrap_or_default();
                        ctx.set_error(
                            ARCHIVE_ERRNO_MISC,
                            format!("mtree specification has different type for {name_str}"),
                        );
                        r = ArchiveStatus::Warn;
                    }
                    return Ok(r);
                }

                let nochange = (parsed_kws & MTREE_HAS_NOCHANGE) != 0;
                if ((parsed_kws & MTREE_HAS_DEVICE) == 0 || nochange)
                    && matches!(entry.filetype(), AE_IFCHR | AE_IFBLK)
                {
                    entry.set_rdev(st.rdev);
                }
                if (parsed_kws & (MTREE_HAS_GID | MTREE_HAS_GNAME)) == 0 || nochange {
                    entry.set_gid(st.gid);
                }
                if (parsed_kws & (MTREE_HAS_UID | MTREE_HAS_UNAME)) == 0 || nochange {
                    entry.set_uid(st.uid);
                }
                if (parsed_kws & MTREE_HAS_MTIME) == 0 || nochange {
                    entry.set_mtime(st.mtime, i64::from(st.mtime_nsec));
                }
                if (parsed_kws & MTREE_HAS_NLINK) == 0 || nochange {
                    entry.set_nlink(st.nlink);
                }
                if (parsed_kws & MTREE_HAS_PERM) == 0 || nochange {
                    entry.set_perm(st.mode);
                }
                if (parsed_kws & MTREE_HAS_SIZE) == 0 || nochange {
                    entry.set_size(st.size);
                }
                entry.set_ino(st.ino);
                entry.set_dev(st.dev);

                let taken = std::mem::take(entry);
                let (linked, _) = self.resolver.linkify(Some(taken));
                if let Some(updated) = linked {
                    *entry = updated;
                }
            } else if (parsed_kws & MTREE_HAS_OPTIONAL) != 0 {
                *use_next = true;
                return Ok(ArchiveStatus::Ok);
            }
        }

        self.cur_size = entry.size();
        self.offset = 0;

        Ok(r)
    }

    fn parse_line(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        idx: usize,
        parsed_kws: &mut u32,
    ) -> ArchiveResult<ArchiveStatus> {
        let mut r = ArchiveStatus::Ok;
        let opt_count = self.entries[idx].options.len();
        for opt_idx in 0..opt_count {
            let opt = self.entries[idx].options[opt_idx].clone();
            let r1 = self.parse_keyword(ctx, entry, &opt, parsed_kws)?;
            r = err_combine(r, r1);
        }
        if r == ArchiveStatus::Ok && (*parsed_kws & MTREE_HAS_TYPE) == 0 {
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                "Missing type keyword in mtree specification",
            );
            return Ok(ArchiveStatus::Warn);
        }
        Ok(r)
    }

    fn parse_keyword(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
        opt: &str,
        parsed_kws: &mut u32,
    ) -> ArchiveResult<ArchiveStatus> {
        if opt.is_empty() {
            return Ok(ArchiveStatus::Ok);
        }
        if opt == "nochange" {
            *parsed_kws |= MTREE_HAS_NOCHANGE;
            return Ok(ArchiveStatus::Ok);
        }
        if opt == "optional" {
            *parsed_kws |= MTREE_HAS_OPTIONAL;
            return Ok(ArchiveStatus::Ok);
        }
        if opt == "ignore" {
            return Ok(ArchiveStatus::Ok);
        }

        let Some((key, val)) = opt.split_once('=') else {
            let first_byte = opt.as_bytes().first().copied().unwrap_or(0);
            ctx.set_error(
                ARCHIVE_ERRNO_FILE_FORMAT,
                format!("Malformed attribute \"{opt}\" ({first_byte})"),
            );
            return Ok(ArchiveStatus::Warn);
        };

        match key {
            "content" | "contents" => {
                self.contents_name = parse_escapes(val.as_bytes(), None);
                Ok(ArchiveStatus::Ok)
            }
            "cksum" | "tags" => Ok(ArchiveStatus::Ok),
            "device" => {
                *parsed_kws |= MTREE_HAS_DEVICE;
                match parse_device(val) {
                    Ok(dev) => {
                        entry.set_rdev(dev);
                        Ok(ArchiveStatus::Ok)
                    }
                    Err(msg) => {
                        ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
                        Ok(ArchiveStatus::Warn)
                    }
                }
            }
            "resdevice" => match parse_device(val) {
                Ok(dev) => {
                    entry.set_dev(dev);
                    Ok(ArchiveStatus::Ok)
                }
                Err(msg) => {
                    ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, msg);
                    Ok(ArchiveStatus::Warn)
                }
            },
            "flags" => {
                *parsed_kws |= MTREE_HAS_FFLAGS;
                entry.copy_fflags_text(val);
                Ok(ArchiveStatus::Ok)
            }
            "gid" => {
                *parsed_kws |= MTREE_HAS_GID;
                let mut s = val;
                entry.set_gid(mtree_atol(&mut s, 10));
                Ok(ArchiveStatus::Ok)
            }
            "gname" => {
                *parsed_kws |= MTREE_HAS_GNAME;
                entry.set_gname(val);
                Ok(ArchiveStatus::Ok)
            }
            "inode" => {
                let mut s = val;
                entry.set_ino(mtree_atol(&mut s, 10));
                Ok(ArchiveStatus::Ok)
            }
            "link" => {
                let target = parse_escapes(val.as_bytes(), None);
                entry.set_symlink_bytes(&target);
                Ok(ArchiveStatus::Ok)
            }
            "md5" | "md5digest" => parse_digest(ctx, entry, val, DigestType::Md5),
            "rmd160" | "rmd160digest" => parse_digest(ctx, entry, val, DigestType::Rmd160),
            "sha1" | "sha1digest" => parse_digest(ctx, entry, val, DigestType::Sha1),
            "sha256" | "sha256digest" => parse_digest(ctx, entry, val, DigestType::Sha256),
            "sha384" | "sha384digest" => parse_digest(ctx, entry, val, DigestType::Sha384),
            "sha512" | "sha512digest" => parse_digest(ctx, entry, val, DigestType::Sha512),
            "mode" => {
                let first = val.as_bytes().first().copied();
                if !matches!(first, Some(b'0'..=b'7')) {
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!("Symbolic or non-octal mode \"{val}\" unsupported"),
                    );
                    return Ok(ArchiveStatus::Warn);
                }
                *parsed_kws |= MTREE_HAS_PERM;
                let mut s = val;
                entry.set_perm(mtree_atol(&mut s, 8) as u32);
                Ok(ArchiveStatus::Ok)
            }
            "nlink" => {
                *parsed_kws |= MTREE_HAS_NLINK;
                let mut s = val;
                entry.set_nlink(mtree_atol(&mut s, 10) as u32);
                Ok(ArchiveStatus::Ok)
            }
            "size" => {
                *parsed_kws |= MTREE_HAS_SIZE;
                let mut s = val;
                entry.set_size(mtree_atol(&mut s, 10));
                Ok(ArchiveStatus::Ok)
            }
            "time" => {
                *parsed_kws |= MTREE_HAS_MTIME;
                let mut s = val;
                let sec = mtree_atol(&mut s, 10);
                let mut ns: i64 = 0;
                // Replicate the historical mtree behavior: 123456789.1 means
                // 123456789 seconds and 1 nanosecond.
                if let Some(after_dot) = s.strip_prefix('.') {
                    let mut ns_str = after_dot;
                    let v = mtree_atol(&mut ns_str, 10);
                    ns = v.clamp(0, 999_999_999);
                }
                entry.set_mtime(sec, ns);
                Ok(ArchiveStatus::Ok)
            }
            "type" => match val {
                "block" => {
                    *parsed_kws |= MTREE_HAS_TYPE;
                    entry.set_filetype(AE_IFBLK);
                    Ok(ArchiveStatus::Ok)
                }
                "char" => {
                    *parsed_kws |= MTREE_HAS_TYPE;
                    entry.set_filetype(AE_IFCHR);
                    Ok(ArchiveStatus::Ok)
                }
                "dir" => {
                    *parsed_kws |= MTREE_HAS_TYPE;
                    entry.set_filetype(AE_IFDIR);
                    Ok(ArchiveStatus::Ok)
                }
                "fifo" => {
                    *parsed_kws |= MTREE_HAS_TYPE;
                    entry.set_filetype(AE_IFIFO);
                    Ok(ArchiveStatus::Ok)
                }
                "file" => {
                    *parsed_kws |= MTREE_HAS_TYPE;
                    entry.set_filetype(AE_IFREG);
                    Ok(ArchiveStatus::Ok)
                }
                "link" => {
                    *parsed_kws |= MTREE_HAS_TYPE;
                    entry.set_filetype(AE_IFLNK);
                    Ok(ArchiveStatus::Ok)
                }
                _ => {
                    ctx.set_error(
                        ARCHIVE_ERRNO_FILE_FORMAT,
                        format!("Unrecognized file type \"{val}\"; assuming \"file\""),
                    );
                    entry.set_filetype(AE_IFREG);
                    Ok(ArchiveStatus::Warn)
                }
            },
            "uid" => {
                *parsed_kws |= MTREE_HAS_UID;
                let mut s = val;
                entry.set_uid(mtree_atol(&mut s, 10));
                Ok(ArchiveStatus::Ok)
            }
            "uname" => {
                *parsed_kws |= MTREE_HAS_UNAME;
                entry.set_uname(val);
                Ok(ArchiveStatus::Ok)
            }
            _ => {
                ctx.set_error(
                    ARCHIVE_ERRNO_FILE_FORMAT,
                    format!("Unrecognized key {key}={val}"),
                );
                Ok(ArchiveStatus::Warn)
            }
        }
    }
}

impl ReadFormat for MtreeReadFormat {
    fn name(&self) -> &str {
        "mtree"
    }

    fn bid(&mut self, ctx: &mut ReadContext<'_>, _best_bid: i32) -> ArchiveResult<i32> {
        const SIGNATURE: &[u8] = b"#mtree";

        let header = ctx.peek(SIGNATURE.len())?;
        if header.len() < SIGNATURE.len() {
            return Ok(-1);
        }
        if header.starts_with(SIGNATURE) {
            return Ok((8 * SIGNATURE.len()) as i32);
        }

        detect_form(ctx, None)
    }

    fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        if key == "checkfs" {
            self.checkfs = matches!(value, Some(v) if !v.is_empty());
            return Ok(OptionOutcome::Ok);
        }
        Ok(OptionOutcome::UnknownOption)
    }

    fn read_header(
        &mut self,
        ctx: &mut ReadContext<'_>,
        entry: &mut ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus> {
        self.file = None;

        if !self.parsed {
            self.resolver = LinkResolver::with_strategy(FormatCode::MTREE);
            self.read_mtree(ctx)?;
        }

        ctx.set_format(FormatCode::MTREE, "mtree");

        loop {
            if self.this_entry >= self.entries.len() {
                return Ok(ArchiveStatus::Eof);
            }
            let idx = self.this_entry;
            if self.entries[idx].name == b".." {
                self.entries[idx].used = true;
                if !self.current_dir.is_empty() {
                    dirname_in_place(&mut self.current_dir);
                    if self.current_dir == b"." {
                        self.current_dir.clear();
                    }
                }
            }
            if !self.entries[idx].used {
                let mut use_next = false;
                let r = self.parse_file(ctx, entry, idx, &mut use_next)?;
                if !use_next {
                    self.this_entry = idx + 1;
                    return Ok(r);
                }
            }
            self.this_entry = idx + 1;
        }
    }

    fn read_data(
        &mut self,
        ctx: &mut ReadContext<'_>,
        buf: &mut Vec<u8>,
    ) -> ArchiveResult<ReadDataStatus> {
        let Some(ref mut file) = self.file else {
            return Ok(ReadDataStatus::Eof { offset: 0 });
        };

        let remaining = self.cur_size.saturating_sub(self.offset);
        if remaining <= 0 {
            return Ok(ReadDataStatus::Eof {
                offset: self.offset,
            });
        }

        let to_read = (remaining as u64).min(DATA_CHUNK_SIZE as u64) as usize;
        buf.resize(to_read, 0);
        match file.read(&mut buf[..to_read]) {
            Ok(0) => Ok(ReadDataStatus::Eof {
                offset: self.offset,
            }),
            Ok(n) => {
                let off = self.offset;
                self.offset = self.offset.saturating_add(n as i64);
                Ok(ReadDataStatus::Data {
                    offset: off,
                    len: n,
                })
            }
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(ARCHIVE_ERRNO_MISC);
                ctx.set_error(errno, "Can't read");
                Err(ArchiveError::warn(errno, "Can't read"))
            }
        }
    }

    fn read_data_skip(&mut self, _ctx: &mut ReadContext<'_>) -> ArchiveResult<ArchiveStatus> {
        self.file = None;
        Ok(ArchiveStatus::Ok)
    }

    fn cleanup(&mut self) -> ArchiveResult<()> {
        self.file = None;
        self.entries.clear();
        self.full_dups.clear();
        self.current_dir.clear();
        self.contents_name.clear();
        self.line_buf.clear();
        self.resolver.clear();
        Ok(())
    }
}

/// Stateless factory for [`MtreeReadFormat`].
#[derive(Debug, Default, Clone, Copy)]
pub struct MtreeReadFormatFactory;

impl ReadFormatFactory for MtreeReadFormatFactory {
    fn name(&self) -> &'static str {
        "mtree"
    }

    fn format_code(&self) -> FormatCode {
        FormatCode::MTREE
    }

    fn create(&self) -> Box<dyn ReadFormat> {
        Box::new(MtreeReadFormat::new())
    }

    fn handler_key(&self) -> Option<(std::any::TypeId, &'static str)> {
        Some((std::any::TypeId::of::<MtreeReadFormat>(), "mtree"))
    }

    fn stateless_bid(
        &self,
        ctx: &mut ReadContext<'_>,
        _best_bid: i32,
    ) -> ArchiveResult<Option<i32>> {
        const SIGNATURE: &[u8] = b"#mtree";
        let header = ctx.peek(SIGNATURE.len())?;
        if header.len() < SIGNATURE.len() {
            return Ok(Some(-1));
        }
        if header.starts_with(SIGNATURE) {
            return Ok(Some((8 * SIGNATURE.len()) as i32));
        }
        Ok(Some(detect_form(ctx, None)?))
    }
}

// ---------------------------------------------------------------------------
// Bidding helpers (exact match to C `get_line_size`, `next_line`, `bid_*`,
// `detect_form`)
// ---------------------------------------------------------------------------

/// Scan `slice` for end-of-line (`\r\n`, `\r`, or `\n`).
/// Returns `None` if a NUL byte (`0x00`) is encountered.
fn get_line_size(slice: &[u8]) -> Option<(usize, usize)> {
    let mut len = 0usize;
    while len < slice.len() {
        match slice[len] {
            0 => return None,
            b'\r' => {
                if slice.get(len + 1) == Some(&b'\n') {
                    return Some((len + 2, 2));
                }
                return Some((len + 1, 1));
            }
            b'\n' => return Some((len + 1, 1)),
            _ => len += 1,
        }
    }
    Some((slice.len(), 0))
}

/// Locate the next line starting at byte offset `pos` in the peeked lookahead
/// buffer without consuming bytes from `ctx`.
///
/// Returns `Ok(None)` if a NUL byte or overly long line is found, or
/// `Ok(Some((len, nl)))` where `len == 0` indicates EOF.
fn next_line(ctx: &mut ReadContext<'_>, pos: usize) -> ArchiveResult<Option<(usize, usize)>> {
    let mut tested = 0usize;
    loop {
        let offset = pos.saturating_add(tested);
        let req = offset.saturating_add(1);
        let buf = ctx.peek(req)?;
        if offset >= buf.len() {
            return Ok(Some((tested, 0)));
        }
        let Some((add_len, nl)) = get_line_size(&buf[offset..]) else {
            return Ok(None);
        };
        let len = tested + add_len;
        if nl > 0 {
            return Ok(Some((len, nl)));
        }
        if len >= MAX_LINE_LEN {
            return Ok(None);
        }

        let prev_buf_len = buf.len();
        let mut next_req = (prev_buf_len.saturating_add(1023)) & !1023usize;
        if next_req < prev_buf_len.saturating_add(160) {
            next_req = next_req.saturating_mul(2).max(prev_buf_len + 160);
        }
        let max_req = pos.saturating_add(MAX_LINE_LEN).saturating_add(2);
        next_req = next_req.min(max_req);

        tested = len;
        let grown = ctx.peek(next_req)?;
        if grown.len() <= prev_buf_len {
            // Reached EOF without finding a newline.
            return Ok(Some((len, 0)));
        }
    }
}

fn bid_keycmp(slice: &[u8], key: &[u8]) -> usize {
    if !slice.starts_with(key) {
        return 0;
    }
    let rest = &slice[key.len()..];
    match rest.first() {
        Some(b'=' | b' ' | b'\t' | b'\n' | b'\r') => key.len(),
        Some(b'\\') if matches!(rest.get(1), Some(b'\n' | b'\r')) => key.len(),
        _ => 0,
    }
}

fn bid_keyword(slice: &[u8]) -> usize {
    const KEYS_C: &[&[u8]] = &[b"content", b"contents", b"cksum"];
    const KEYS_DF: &[&[u8]] = &[b"device", b"flags"];
    const KEYS_G: &[&[u8]] = &[b"gid", b"gname"];
    const KEYS_IL: &[&[u8]] = &[b"ignore", b"inode", b"link"];
    const KEYS_M: &[&[u8]] = &[b"md5", b"md5digest", b"mode"];
    const KEYS_NO: &[&[u8]] = &[b"nlink", b"nochange", b"optional"];
    const KEYS_R: &[&[u8]] = &[b"resdevice", b"rmd160", b"rmd160digest"];
    const KEYS_S: &[&[u8]] = &[
        b"sha1",
        b"sha1digest",
        b"sha256",
        b"sha256digest",
        b"sha384",
        b"sha384digest",
        b"sha512",
        b"sha512digest",
        b"size",
    ];
    const KEYS_T: &[&[u8]] = &[b"tags", b"time", b"type"];
    const KEYS_U: &[&[u8]] = &[b"uid", b"uname"];

    let Some(&first) = slice.first() else {
        return 0;
    };
    let keys: &[&[u8]] = match first {
        b'c' => KEYS_C,
        b'd' | b'f' => KEYS_DF,
        b'g' => KEYS_G,
        b'i' | b'l' => KEYS_IL,
        b'm' => KEYS_M,
        b'n' | b'o' => KEYS_NO,
        b'r' => KEYS_R,
        b's' => KEYS_S,
        b't' => KEYS_T,
        b'u' => KEYS_U,
        _ => return 0,
    };

    for &k in keys {
        let matched = bid_keycmp(slice, k);
        if matched > 0 {
            return matched;
        }
    }
    0
}

fn bid_keyword_list(mut slice: &[u8], unset: bool, last_is_path: bool) -> i32 {
    let mut keycnt: i32 = 0;

    while !slice.is_empty() {
        let mut blank = false;
        while let Some(&b) = slice.first() {
            if b == b' ' || b == b'\t' {
                slice = &slice[1..];
                blank = true;
            } else {
                break;
            }
        }
        if matches!(slice.first(), Some(b'\n' | b'\r')) {
            break;
        }
        if slice.first() == Some(&b'\\') && matches!(slice.get(1), Some(b'\n' | b'\r')) {
            break;
        }
        if !blank && !last_is_path {
            return -1;
        }
        if last_is_path && slice.is_empty() {
            return keycnt;
        }
        if slice.is_empty() {
            break;
        }

        if unset && bid_keycmp(slice, b"all") > 0 {
            return 1;
        }

        let klen = bid_keyword(slice);
        if klen == 0 {
            return -1;
        }
        slice = &slice[klen..];
        keycnt += 1;

        if slice.first() == Some(&b'=') {
            slice = &slice[1..];
            let mut has_value = false;
            while let Some(&b) = slice.first() {
                if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
                    break;
                }
                slice = &slice[1..];
                has_value = true;
            }
            if !unset && !has_value {
                return -1;
            }
        }
    }
    keycnt
}

fn bid_entry(line: &[u8], nl: usize) -> (i32, bool) {
    let mut has_name = false;
    let mut pos = 0usize;
    while pos < line.len() {
        let b = line[pos];
        if BID_SAFE_CHAR[usize::from(b)] == 0 {
            if !matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                has_name = false;
            }
            break;
        }
        has_name = true;
        pos += 1;
    }

    if has_name {
        return (bid_keyword_list(&line[pos..], false, false), false);
    }

    // Try NetBSD `mtree -D` (form D), where the pathname is placed last.
    let body_len = line.len().saturating_sub(nl);
    let body = &line[..body_len];
    if body_len >= 2 && body[body_len - 1] == b'\\' && matches!(body[body_len - 2], b' ' | b'\t') {
        return (-1, false);
    }
    if body_len >= 1 && body[body_len - 1] == b'\\' {
        return (-1, false);
    }

    let mut idx = body_len;
    let mut name_len = 0usize;
    let mut has_slash = false;
    while idx > 0 {
        idx -= 1;
        let b = body[idx];
        if b == b' ' || b == b'\t' {
            idx += 1;
            break;
        }
        if BID_SAFE_CHAR[usize::from(b)] == 0 {
            return (-1, false);
        }
        name_len += 1;
        if b == b'/' {
            has_slash = true;
        }
    }

    if name_len == 0 || !has_slash {
        return (-1, false);
    }
    if body.get(idx) == Some(&b'/') {
        return (-1, false);
    }

    let kw_slice = &body[..body_len - name_len];
    (bid_keyword_list(kw_slice, false, true), true)
}

fn detect_form(ctx: &mut ReadContext<'_>, is_form_d: Option<&mut bool>) -> ArchiveResult<i32> {
    let mut is_form_d = is_form_d;
    if let Some(flag) = is_form_d.as_deref_mut() {
        *flag = false;
    }

    let first_peek = ctx.peek(1)?;
    if first_peek.is_empty() {
        return Ok(-1);
    }

    let mut pos = 0usize;
    let mut entry_cnt = 0usize;
    let mut multiline = 0u8; // 0 = none, 1 = entry continuation, 2 = /set or /unset continuation
    let mut form_d: i8 = 0; // 0 = unknown, 1 = form D, -1 = not form D
    let mut last_len: Option<usize>;

    loop {
        let Some((len, nl)) = next_line(ctx, pos)? else {
            last_len = None;
            break;
        };
        last_len = Some(len);
        if len == 0 || nl == 0 {
            break;
        }

        let buf = ctx.peek(pos + len)?;
        let full_line = &buf[pos..pos + len];
        let mut line = full_line;

        if multiline == 0 {
            while let Some(&b) = line.first() {
                if b == b' ' || b == b'\t' {
                    line = &line[1..];
                } else {
                    break;
                }
            }
            if matches!(line.first(), None | Some(b'#' | b'\n' | b'\r')) {
                pos += len;
                continue;
            }
        } else {
            if bid_keyword_list(line, false, false) <= 0 {
                break;
            }
            let ends_with_bs = line.len() > nl && line[line.len() - nl - 1] == b'\\';
            if !ends_with_bs {
                if multiline == 1 {
                    entry_cnt += 1;
                    if entry_cnt >= MAX_BID_ENTRY {
                        break;
                    }
                }
                multiline = 0;
            }
            pos += len;
            continue;
        }

        let ends_with_bs = line.len() > nl && line[line.len() - nl - 1] == b'\\';

        if !line.starts_with(b"/") {
            let (keywords, last_is_path) = bid_entry(line, nl);
            if keywords >= 0 {
                if form_d == 0 {
                    if last_is_path {
                        form_d = 1;
                    } else if keywords > 0 {
                        form_d = -1;
                    }
                } else if form_d == 1 && !last_is_path && keywords > 0 {
                    // Mixed form D and non-form D is rejected.
                    break;
                }

                if !last_is_path && ends_with_bs {
                    multiline = 1;
                } else {
                    entry_cnt += 1;
                    if entry_cnt >= MAX_BID_ENTRY {
                        break;
                    }
                }
            } else {
                break;
            }
        } else if line.len() > 4 && line.starts_with(b"/set") {
            if bid_keyword_list(&line[4..], false, false) <= 0 {
                break;
            }
            if ends_with_bs {
                multiline = 2;
            }
        } else if line.len() > 6 && line.starts_with(b"/unset") {
            if bid_keyword_list(&line[6..], true, false) <= 0 {
                break;
            }
            if ends_with_bs {
                multiline = 2;
            }
        } else {
            break;
        }

        pos += len;
    }

    if entry_cnt >= MAX_BID_ENTRY || (entry_cnt > 0 && last_len == Some(0)) {
        if let Some(flag) = is_form_d {
            if form_d == 1 {
                *flag = true;
            }
        }
        return Ok(32);
    }

    Ok(0)
}

// ---------------------------------------------------------------------------
// Parsing helpers: options, escapes, devices, digests, integers, paths
// ---------------------------------------------------------------------------

fn split_ws_tokens(s: &str) -> impl Iterator<Item = &str> {
    s.split([' ', '\t', '\r', '\n']).filter(|t| !t.is_empty())
}

fn option_key(token: &str) -> &str {
    match token.split_once('=') {
        Some((k, _)) => k,
        None => token,
    }
}

fn remove_option_key(opts: &mut Vec<String>, key: &str) {
    opts.retain(|existing| option_key(existing) != key);
}

fn set_option_token(opts: &mut Vec<String>, token: &str) {
    let key = option_key(token);
    remove_option_key(opts, key);
    opts.push(token.to_owned());
}

fn process_global_set(global: &mut Vec<String>, rest: &str) {
    for tok in split_ws_tokens(rest) {
        set_option_token(global, tok);
    }
}

fn process_global_unset(global: &mut Vec<String>, rest: &str) -> ArchiveResult<()> {
    if rest.contains('=') {
        return Err(ArchiveError::fatal(
            ARCHIVE_ERRNO_MISC,
            "/unset shall not contain `='",
        ));
    }
    for tok in split_ws_tokens(rest) {
        if tok == "all" {
            global.clear();
        } else {
            remove_option_key(global, tok);
        }
    }
    Ok(())
}

/// Unescape mtree backslash escapes (`\000`..`\377`, `\0`, `\a`, `\b`, `\f`,
/// `\n`, `\r`, `\s`, `\t`, `\v`, `\\`).
///
/// If `is_full` is provided, sets `*is_full = true` when `src` equals `"."` or
/// contains a literal `'/'` byte (matching `parse_escapes` in C).
pub(crate) fn parse_escapes(src: &[u8], is_full: Option<&mut bool>) -> Vec<u8> {
    let mut is_full = is_full;
    if let Some(full) = is_full.as_deref_mut() {
        if src == b"." {
            *full = true;
        }
    }

    let mut out = Vec::with_capacity(src.len());
    let mut i = 0usize;
    while i < src.len() {
        let mut c = src[i];
        i += 1;
        if c == b'/' {
            if let Some(full) = is_full.as_deref_mut() {
                *full = true;
            }
        }
        if c == b'\\' && i < src.len() {
            match src[i] {
                b'0' => {
                    let next = src.get(i + 1).copied();
                    if !matches!(next, Some(b'0'..=b'7')) {
                        c = 0;
                        i += 1;
                    } else if let (Some(d1 @ b'0'..=b'7'), Some(d2 @ b'0'..=b'7')) =
                        (src.get(i + 1).copied(), src.get(i + 2).copied())
                    {
                        c = ((src[i] - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                        i += 3;
                    }
                }
                b'1'..=b'3' => {
                    if let (Some(d1 @ b'0'..=b'7'), Some(d2 @ b'0'..=b'7')) =
                        (src.get(i + 1).copied(), src.get(i + 2).copied())
                    {
                        c = ((src[i] - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                        i += 3;
                    }
                }
                b'a' => {
                    c = 0x07;
                    i += 1;
                }
                b'b' => {
                    c = 0x08;
                    i += 1;
                }
                b'f' => {
                    c = 0x0c;
                    i += 1;
                }
                b'n' => {
                    c = b'\n';
                    i += 1;
                }
                b'r' => {
                    c = b'\r';
                    i += 1;
                }
                b's' => {
                    c = b' ';
                    i += 1;
                }
                b't' => {
                    c = b'\t';
                    i += 1;
                }
                b'v' => {
                    c = 0x0b;
                    i += 1;
                }
                b'\\' => {
                    c = b'\\';
                    i += 1;
                }
                _ => {}
            }
        }
        out.push(c);
    }
    out
}

fn parse_device(val: &str) -> Result<u64, String> {
    if let Some((fmt_name, rest)) = val.split_once(',') {
        let Some(pack) = pack_find(fmt_name) else {
            return Err(format!("Unknown format `{fmt_name}'"));
        };
        let mut numbers = [0u64; 3];
        let mut argc = 0usize;
        for part in rest.split(',') {
            if part.is_empty() {
                return Err("Missing number".to_owned());
            }
            if argc >= 3 {
                return Err("Too many arguments".to_owned());
            }
            let mut s = part;
            numbers[argc] = mtree_atol(&mut s, 0) as u64;
            argc += 1;
        }
        if argc < 2 {
            return Err("Not enough arguments".to_owned());
        }
        pack.pack(&numbers[..argc])
            .map_err(|e| e.as_str().to_owned())
    } else {
        let mut s = val;
        Ok(mtree_atol(&mut s, 0) as u64)
    }
}

fn parse_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + (b - b'a')),
        _ => None,
    }
}

fn parse_digest(
    ctx: &mut ReadContext<'_>,
    entry: &mut ArchiveEntry,
    hex: &str,
    kind: DigestType,
) -> ArchiveResult<ArchiveStatus> {
    let expected_hex_len = kind.len() * 2;
    let bytes = hex.as_bytes();
    if bytes.len() != expected_hex_len {
        ctx.set_error(
            ARCHIVE_ERRNO_FILE_FORMAT,
            "incorrect digest length, ignoring",
        );
        return Ok(ArchiveStatus::Warn);
    }

    let mut digest_buf = [0u8; 64];
    for i in 0..kind.len() {
        let Some(hi) = parse_hex_nibble(bytes[i * 2]) else {
            ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "invalid digest data, ignoring");
            return Ok(ArchiveStatus::Warn);
        };
        let Some(lo) = parse_hex_nibble(bytes[i * 2 + 1]) else {
            ctx.set_error(ARCHIVE_ERRNO_FILE_FORMAT, "invalid digest data, ignoring");
            return Ok(ArchiveStatus::Warn);
        };
        digest_buf[i] = (hi << 4) | lo;
    }

    entry.set_digest(kind, &digest_buf[..kind.len()])?;
    Ok(ArchiveStatus::Ok)
}

fn parse_digit(b: u8) -> Option<i64> {
    match b {
        b'0'..=b'9' => Some(i64::from(b - b'0')),
        b'a'..=b'f' => Some(10 + i64::from(b - b'a')),
        b'A'..=b'F' => Some(10 + i64::from(b - b'A')),
        _ => None,
    }
}

/// Locale-independent integer parser matching `mtree_atol` in C.
///
/// Advances `*input` past the consumed digits and saturates to `i64::MIN` /
/// `i64::MAX` on overflow.
fn mtree_atol(input: &mut &str, mut base: i64) -> i64 {
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    if base == 0 {
        if bytes.first() != Some(&b'0') {
            base = 10;
        } else if matches!(bytes.get(1), Some(b'x' | b'X')) {
            pos += 2;
            base = 16;
        } else {
            base = 8;
        }
    }

    let negative = if bytes.get(pos) == Some(&b'-') {
        pos += 1;
        true
    } else {
        false
    };

    let mut acc: i64 = 0;
    while pos < bytes.len() {
        let Some(d) = parse_digit(bytes[pos]) else {
            break;
        };
        if d >= base {
            break;
        }
        if negative {
            acc = match acc.checked_mul(base).and_then(|v| v.checked_sub(d)) {
                Some(v) => v,
                None => {
                    *input = &input[pos..];
                    return i64::MIN;
                }
            };
        } else {
            acc = match acc.checked_mul(base).and_then(|v| v.checked_add(d)) {
                Some(v) => v,
                None => {
                    *input = &input[pos..];
                    return i64::MAX;
                }
            };
        }
        pos += 1;
    }

    *input = &input[pos..];
    acc
}

/// Roll back `path` by one directory component (mirroring `archive_string_dirname`).
fn dirname_in_place(path: &mut Vec<u8>) {
    match path.iter().rposition(|&b| b == b'/') {
        Some(0) => path.truncate(1),
        Some(idx) => path.truncate(idx),
        None => {
            path.clear();
            path.push(b'.');
        }
    }
}

fn bytes_to_pathbuf(bytes: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(OsStr::from_bytes(bytes))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libarchive_core::pack_dev::{major_netbsd, minor_netbsd};
    use libarchive_engine::read::ArchiveReader;
    use libarchive_engine::read_open::MemoryReadSource;
    use std::io::Write as _;

    fn open_mtree<'a>(data: &'a [u8], opts: Option<&str>) -> ArchiveReader<'a> {
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        reader
            .register_format(Box::new(MtreeReadFormat::new()))
            .unwrap();
        if let Some(o) = opts {
            reader.set_options(Some(o)).unwrap();
        }
        reader.open_memory(data).unwrap();
        reader
    }

    fn read_all(data: &[u8], opts: Option<&str>) -> Vec<(ArchiveStatus, ArchiveEntry)> {
        let mut reader = open_mtree(data, opts);
        let mut out = Vec::new();
        loop {
            let mut entry = ArchiveEntry::new();
            let st = reader.next_header_into(&mut entry).unwrap();
            if st == ArchiveStatus::Eof {
                break;
            }
            out.push((st, entry));
        }
        out
    }

    #[test]
    fn bid_signature_and_headerless_and_form_d_and_rejections() {
        // 1. #mtree signature
        let sig = b"#mtree\n./a type=file mode=644\n";
        let entries = read_all(sig, None);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1.pathname(), Some("./a"));

        // 2. Headerless single entry + EOF
        let single = b"foo type=file mode=644\n";
        let entries = read_all(single, None);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1.pathname(), Some("foo"));

        // 3. Headerless NetBSD mtree -D (form D)
        let form_d = b"type=dir mode=755 ./dir\ntype=file mode=644 size=12 ./dir/hello\n";
        let entries = read_all(form_d, None);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].1.pathname(), Some("./dir"));
        assert_eq!(entries[0].1.filetype(), AE_IFDIR);
        assert_eq!(entries[1].1.pathname(), Some("./dir/hello"));
        assert_eq!(entries[1].1.size(), 12);

        // 4. Reject binary data containing NUL
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        reader
            .register_format(Box::new(MtreeReadFormat::new()))
            .unwrap();
        assert!(reader.open_memory(b"not\0an\0mtree\n").is_err());

        // 5. Reject mixed form D and normal format without #mtree
        let mixed = b"type=file ./a/b\n./c/d type=file\n";
        let mut reader2 = ArchiveReader::new();
        reader2.support_filter_none().unwrap();
        reader2
            .register_format(Box::new(MtreeReadFormat::new()))
            .unwrap();
        assert!(reader2.open_memory(mixed).is_err());
    }

    #[test]
    fn parse_classic_relative_set_unset_and_continuations() {
        let spec = b"#mtree\r\n\
            /set type=file uid=10 gid=20 \\\r\n\
                 mode=644 uname=root gname=wheel\r\n\
            . type=dir mode=755\r\n\
            sub type=dir\r\n\
                a.txt size=42\r\n\
                /unset uname gname\r\n\
                b.txt mode=600 size=7\r\n\
            ..\r\n\
            /unset all\r\n\
            top.txt type=file mode=444 size=0\r\n";

        // Feed with tiny 3-byte chunks and no seeking to exercise streaming readline + bidding
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        reader
            .register_format(Box::new(MtreeReadFormat::new()))
            .unwrap();
        let src = MemoryReadSource::with_read_size(spec, 3).allow_seek(false);
        reader.open_source(Box::new(src)).unwrap();

        let mut entries = Vec::new();
        loop {
            let mut e = ArchiveEntry::new();
            let st = reader.next_header_into(&mut e).unwrap();
            if st == ArchiveStatus::Eof {
                break;
            }
            assert_eq!(st, ArchiveStatus::Ok);
            entries.push(e);
        }

        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].pathname(), Some("."));
        assert_eq!(entries[0].filetype(), AE_IFDIR);
        assert_eq!(entries[0].perm(), 0o755);

        assert_eq!(entries[1].pathname(), Some("sub"));
        assert_eq!(entries[1].filetype(), AE_IFDIR);

        assert_eq!(entries[2].pathname(), Some("sub/a.txt"));
        assert_eq!(entries[2].filetype(), AE_IFREG);
        assert_eq!(entries[2].uid(), 10);
        assert_eq!(entries[2].gid(), 20);
        assert_eq!(entries[2].uname(), Some("root"));
        assert_eq!(entries[2].gname(), Some("wheel"));
        assert_eq!(entries[2].perm(), 0o644);
        assert_eq!(entries[2].size(), 42);

        assert_eq!(entries[3].pathname(), Some("sub/b.txt"));
        assert_eq!(entries[3].perm(), 0o600);
        assert_eq!(entries[3].uname(), None);
        assert_eq!(entries[3].gname(), None);
        assert_eq!(entries[3].uid(), 10);

        assert_eq!(entries[4].pathname(), Some("top.txt"));
        assert_eq!(entries[4].perm(), 0o444);
        assert!(!entries[4].uid_is_set());
    }

    #[test]
    fn duplicate_full_entries_merge_later_overrides_earlier() {
        let spec = b"#mtree\n\
            ./file1 type=file mode=644 uid=1 size=10\n\
            ./file2 type=file mode=600\n\
            ./file1 mode=755 size=99 gid=5\n";

        let entries = read_all(spec, None);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, ArchiveStatus::Ok);
        assert_eq!(entries[0].1.pathname(), Some("./file1"));
        assert_eq!(entries[0].1.perm(), 0o755);
        assert_eq!(entries[0].1.size(), 99);
        assert_eq!(entries[0].1.uid(), 1);
        assert_eq!(entries[0].1.gid(), 5);
        assert_eq!(entries[1].1.pathname(), Some("./file2"));
    }

    #[test]
    fn parse_escapes_and_devices_and_digests_and_time_quirk() {
        let mut full = false;
        assert_eq!(
            parse_escapes(br"\s\t\n\r\a\b\f\v\\\040\377\0x\z", Some(&mut full)),
            vec![
                b' ', b'\t', b'\n', b'\r', 0x07, 0x08, 0x0c, 0x0b, b'\\', b' ', 0xff, 0, b'x',
                b'\\', b'z'
            ]
        );
        assert!(!full);

        let mut dot_full = false;
        assert_eq!(parse_escapes(b".", Some(&mut dot_full)), b".");
        assert!(dot_full);

        let spec = b"#mtree\n\
            ./dev1 type=char device=netbsd,12,345 resdevice=linux,1,3 time=123456789.1\n\
            ./dev2 type=block device=bsdos,2,3,4\n\
            ./rawdev type=char device=0x0103\n\
            ./dig type=file md5=0123456789abcdef0123456789abcdef\n";

        let entries = read_all(spec, None);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].0, ArchiveStatus::Ok);
        assert_eq!(major_netbsd(entries[0].1.rdev()), 12);
        assert_eq!(minor_netbsd(entries[0].1.rdev()), 345);
        assert_eq!(entries[0].1.dev(), 0x0103);
        assert_eq!(entries[0].1.mtime(), 123_456_789);
        assert_eq!(entries[0].1.mtime_nsec(), 1);

        assert_eq!(entries[1].0, ArchiveStatus::Ok);
        assert_eq!(entries[1].1.rdev(), (2 << 20) | (3 << 8) | 4);

        assert_eq!(entries[2].0, ArchiveStatus::Ok);
        assert_eq!(entries[2].1.rdev(), 0x0103);

        assert_eq!(entries[3].0, ArchiveStatus::Ok);
        assert_eq!(
            entries[3].1.digest(DigestType::Md5),
            Some(
                [
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89,
                    0xab, 0xcd, 0xef
                ]
                .as_slice()
            )
        );
    }

    #[test]
    fn warnings_and_fatal_errors() {
        // Missing type keyword -> Warn
        let missing_type = read_all(b"#mtree\n./a mode=644\n", None);
        assert_eq!(missing_type[0].0, ArchiveStatus::Warn);

        // Symbolic mode -> Warn
        let sym_mode = read_all(b"#mtree\n./a type=file mode=u+rwx\n", None);
        assert_eq!(sym_mode[0].0, ArchiveStatus::Warn);

        // Invalid digest length -> Warn
        let bad_dig = read_all(b"#mtree\n./a type=file sha256=deadbeef\n", None);
        assert_eq!(bad_dig[0].0, ArchiveStatus::Warn);

        // Unknown file type -> Warn, defaults to AE_IFREG
        let bad_type = read_all(b"#mtree\n./a type=bogus\n", None);
        assert_eq!(bad_type[0].0, ArchiveStatus::Warn);
        assert_eq!(bad_type[0].1.filetype(), AE_IFREG);

        // /unset with '=' -> Fatal
        let mut reader = open_mtree(b"#mtree\n/unset mode=644\n./a type=file\n", None);
        let mut entry = ArchiveEntry::new();
        assert!(reader.next_header_into(&mut entry).is_err());

        // Non-printable character -> Fatal
        let mut reader2 = open_mtree(b"#mtree\n./a\x01 type=file\n", None);
        assert!(reader2.next_header_into(&mut entry).is_err());
    }

    #[test]
    fn checkfs_reads_disk_metadata_and_file_contents_and_optional() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "libarchive_mtree_checkfs_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let file_path = dir.join("payload.bin");
        let content = b"checkfs-streaming-data-0123456789";
        {
            let mut f = File::create(&file_path).unwrap();
            f.write_all(content).unwrap();
        }
        let missing_path = dir.join("does_not_exist.bin");

        let spec = format!(
            "#mtree\n\
             ./missing type=file optional contents={}\n\
             ./wrongtype_opt type=dir optional contents={}\n\
             ./wrongtype_warn type=dir contents={}\n\
             ./aliased type=file contents={}\n\
             ./nochange_file type=file mode=400 size=1 nochange contents={}\n",
            missing_path.display(),
            file_path.display(),
            file_path.display(),
            file_path.display(),
            file_path.display()
        );

        let mut reader = open_mtree(spec.as_bytes(), Some("checkfs"));
        let mut entry = ArchiveEntry::new();

        // 1. ./missing (optional) and ./wrongtype_opt (optional type mismatch) are skipped;
        //    ./wrongtype_warn triggers ArchiveStatus::Warn due to type mismatch.
        let st_warn = reader.next_header_into(&mut entry).unwrap();
        assert_eq!(st_warn, ArchiveStatus::Warn);
        assert_eq!(entry.pathname(), Some("./wrongtype_warn"));

        // 2. ./aliased reads real size and content from disk via contents=
        let st = reader.next_header_into(&mut entry).unwrap();
        assert_eq!(st, ArchiveStatus::Ok);
        assert_eq!(entry.pathname(), Some("./aliased"));
        assert_eq!(entry.size(), content.len() as i64);

        let mut data = Vec::new();
        let mut buf = [0u8; 8];
        loop {
            let n = reader.read_data(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            data.extend_from_slice(&buf[..n]);
        }
        assert_eq!(data, content);

        // 3. ./nochange_file overrides spec size=1 with disk size
        let st2 = reader.next_header_into(&mut entry).unwrap();
        assert_eq!(st2, ArchiveStatus::Ok);
        assert_eq!(entry.pathname(), Some("./nochange_file"));
        assert_eq!(entry.size(), content.len() as i64);

        assert_eq!(
            reader.next_header_into(&mut entry).unwrap(),
            ArchiveStatus::Eof
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn line_too_long_rejected_without_panic() {
        let mut spec = Vec::with_capacity(READLINE_LIMIT + 32);
        spec.extend_from_slice(b"#mtree\n./");
        spec.resize(READLINE_LIMIT + 16, b'a');
        spec.extend_from_slice(b" type=file\n");

        let mut reader = open_mtree(&spec, None);
        let mut entry = ArchiveEntry::new();
        let err = reader.next_header_into(&mut entry).unwrap_err();
        assert!(err.is_fatal());
    }

    #[test]
    fn mtree_atol_handles_bases_and_overflow() {
        let mut s = "0x1frest";
        assert_eq!(mtree_atol(&mut s, 0), 31);
        assert_eq!(s, "rest");

        let mut s2 = "0755";
        assert_eq!(mtree_atol(&mut s2, 0), 0o755);

        let mut s3 = "-42.9";
        assert_eq!(mtree_atol(&mut s3, 10), -42);
        assert_eq!(s3, ".9");

        let mut big = "99999999999999999999999999999";
        assert_eq!(mtree_atol(&mut big, 10), i64::MAX);

        let mut neg = "-99999999999999999999999999999";
        assert_eq!(mtree_atol(&mut neg, 10), i64::MIN);
    }

    #[test]
    fn detect_form_and_bidding_across_exact_line_chunk_boundaries() {
        // 1. `#mtree\n` (7 bytes) ending right on a 7-byte chunk boundary on a
        //    NetBSD form-D archive must still detect `is_form_d = true`.
        let form_d_sig =
            b"#mtree\ntype=dir mode=755 ./dir\ntype=file mode=644 size=12 ./dir/hello\n";
        let mut reader = ArchiveReader::new();
        reader.support_filter_none().unwrap();
        reader
            .register_format(Box::new(MtreeReadFormat::new()))
            .unwrap();
        let src = MemoryReadSource::with_read_size(form_d_sig, 7).allow_seek(false);
        reader.open_source(Box::new(src)).unwrap();

        let mut e1 = ArchiveEntry::new();
        assert_eq!(reader.next_header_into(&mut e1).unwrap(), ArchiveStatus::Ok);
        assert_eq!(e1.pathname(), Some("./dir"));
        assert_eq!(e1.filetype(), AE_IFDIR);

        let mut e2 = ArchiveEntry::new();
        assert_eq!(reader.next_header_into(&mut e2).unwrap(), ArchiveStatus::Ok);
        assert_eq!(e2.pathname(), Some("./dir/hello"));
        assert_eq!(e2.size(), 12);

        let mut e3 = ArchiveEntry::new();
        assert_eq!(
            reader.next_header_into(&mut e3).unwrap(),
            ArchiveStatus::Eof
        );

        // 2. Headerless archive whose leading comment or `/set` line ends right
        //    on a chunk boundary must still be recognized by `mtree_bid`.
        let headerless_comment = b"# header comment\n./a type=file mode=644\n";
        let first_line_len = headerless_comment.iter().position(|&b| b == b'\n').unwrap() + 1;
        let mut reader2 = ArchiveReader::new();
        reader2.support_filter_none().unwrap();
        reader2
            .register_format(Box::new(MtreeReadFormat::new()))
            .unwrap();
        let src2 =
            MemoryReadSource::with_read_size(headerless_comment, first_line_len).allow_seek(false);
        reader2.open_source(Box::new(src2)).unwrap();
        let mut entry = ArchiveEntry::new();
        assert_eq!(
            reader2.next_header_into(&mut entry).unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(entry.pathname(), Some("./a"));

        let headerless_set = b"/set type=file mode=644\n./b size=5\n";
        let set_line_len = headerless_set.iter().position(|&b| b == b'\n').unwrap() + 1;
        let mut reader3 = ArchiveReader::new();
        reader3.support_filter_none().unwrap();
        reader3
            .register_format(Box::new(MtreeReadFormat::new()))
            .unwrap();
        let src3 = MemoryReadSource::with_read_size(headerless_set, set_line_len).allow_seek(false);
        reader3.open_source(Box::new(src3)).unwrap();
        let mut entry2 = ArchiveEntry::new();
        assert_eq!(
            reader3.next_header_into(&mut entry2).unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(entry2.pathname(), Some("./b"));
        assert_eq!(entry2.size(), 5);

        // 3. Non-mtree stream with a single bare-word line ending right on a
        //    chunk boundary followed by non-mtree/binary data must NOT bid 32.
        let non_mtree = b"hello\n\x00not_mtree_binary\n";
        let mut reader4 = ArchiveReader::new();
        reader4.support_filter_none().unwrap();
        reader4
            .register_format(Box::new(MtreeReadFormat::new()))
            .unwrap();
        let src4 = MemoryReadSource::with_read_size(non_mtree, 6).allow_seek(false);
        assert!(reader4.open_source(Box::new(src4)).is_err());
    }
}
