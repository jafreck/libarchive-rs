//! `libarchive-probe create` subcommand.
//!
//! Syntax:
//! `create --spec <tsv> --output <path>`
//!
//! TSV format (`key\tval` per line):
//! - Archive headers: `format`, `filter`, `option`, `passphrase`,
//!   `bytes_per_block`, `bytes_in_last_block`.
//! - Entry fields: `entry`, `filetype`, `mode` (octal), `uid`, `gid`, `uname`,
//!   `gname`, `ino`, `nlink`, `dev`, `mtime`/`atime`/`ctime` (`sec:nsec`),
//!   `symlink`, `hardlink`, `rdev` (`maj:min`), `size`, `fflags`, `acl`,
//!   `acl_default`, `xattr` (`name=hex`), `sparse` (`offset:length`),
//!   `data_b64`, finalized by `commit\t1`.

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

use base64::Engine as _;
use libarchive_pure::compat::{
    write_add_filter_by_name, write_set_format_by_name, ArchiveEntry, ArchiveWriter, AE_IFBLK,
    AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFMT, AE_IFREG, AE_IFSOCK,
    ARCHIVE_ENTRY_ACL_TYPE_ACCESS, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, ARCHIVE_ENTRY_ACL_TYPE_NFS4,
};

use crate::json::JsonWriter;
use crate::{decode_hex, parse_sec_nsec, read_spec_bytes, split_flag_value, ProbeError};

/// Zero buffer for streaming sparse holes when packed segment payloads are given.
static ZERO_BUF: [u8; 65_536] = [0u8; 65_536];

/// Parsed CLI options for `create`.
#[derive(Debug, Clone)]
pub struct CreateArgs {
    pub spec: OsString,
    pub output: OsString,
}

#[derive(Default)]
struct ArchiveConfig {
    format: Option<String>,
    filters: Vec<String>,
    options: Vec<String>,
    passphrase: Option<String>,
    bytes_per_block: Option<i32>,
    bytes_in_last_block: Option<i32>,
}

struct PendingEntry {
    entry: ArchiveEntry,
    explicit_size: bool,
    sparse: Vec<(i64, i64)>,
    data: Vec<u8>,
}

impl PendingEntry {
    fn new(pathname: &[u8]) -> Self {
        let mut entry = ArchiveEntry::new();
        entry.set_pathname_bytes(pathname);
        Self {
            entry,
            explicit_size: false,
            sparse: Vec::new(),
            data: Vec::new(),
        }
    }
}

/// Parse CLI arguments for the `create` subcommand.
pub fn parse_args(args: &[OsString]) -> Result<CreateArgs, ProbeError> {
    let mut spec: Option<OsString> = None;
    let mut output: Option<OsString> = None;

    let mut i = 0;
    while i < args.len() {
        if let Some(val) = split_flag_value(args, &mut i, "--spec")? {
            spec = Some(val);
            continue;
        }
        if let Some(val) = split_flag_value(args, &mut i, "--output")? {
            output = Some(val);
            continue;
        }
        return Err(ProbeError::Cli(format!(
            "unknown create argument: '{}'",
            args[i].to_string_lossy()
        )));
    }

    let spec = spec.ok_or_else(|| ProbeError::Cli("create requires --spec <tsv>".into()))?;
    let output = output.ok_or_else(|| ProbeError::Cli("create requires --output <path>".into()))?;
    Ok(CreateArgs { spec, output })
}

/// Execute the `create` subcommand and write `{"status":"ok"}` to `out`.
pub fn run(args: &[OsString], out: &mut dyn Write) -> Result<(), ProbeError> {
    let parsed = parse_args(args)?;
    let spec_bytes = read_spec_bytes(&parsed.spec)?;
    let output_path = if parsed.output == "-" {
        None
    } else {
        Some(Path::new(&parsed.output))
    };

    create_from_spec_bytes(&spec_bytes, output_path)?;

    let mut w = JsonWriter::new();
    w.begin_object();
    w.field_str("status", "ok");
    w.end_object();
    writeln!(out, "{}", w.into_string())
        .map_err(|e| ProbeError::Cli(format!("failed to write output: {e}")))?;
    Ok(())
}

/// Parse a `create` TSV specification and build the target archive.
pub fn create_from_spec_bytes(spec_bytes: &[u8], output: Option<&Path>) -> Result<(), ProbeError> {
    let mut config = ArchiveConfig::default();
    let mut writer = ArchiveWriter::new();
    let mut writer_opened = false;
    let mut pending: Option<PendingEntry> = None;

    for (line_idx, raw_line) in spec_bytes.split(|&b| b == b'\n').enumerate() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let Some(tab_pos) = line.iter().position(|&b| b == b'\t') else {
            if line.starts_with(b"#") {
                continue;
            }
            return Err(ProbeError::Cli(format!(
                "create spec line {} missing tab separator",
                line_idx + 1
            )));
        };

        let key = std::str::from_utf8(&line[..tab_pos]).map_err(|_| {
            ProbeError::Cli(format!(
                "create spec line {} has non-UTF-8 key",
                line_idx + 1
            ))
        })?;
        let val_bytes = &line[tab_pos + 1..];

        match key {
            // Archive-level headers
            "format" => {
                if writer_opened {
                    return Err(ProbeError::Cli(
                        "archive header 'format' cannot appear after entries".into(),
                    ));
                }
                config.format = Some(val_str(val_bytes, key, line_idx + 1)?.to_owned());
            }
            "filter" => {
                if writer_opened {
                    return Err(ProbeError::Cli(
                        "archive header 'filter' cannot appear after entries".into(),
                    ));
                }
                config
                    .filters
                    .push(val_str(val_bytes, key, line_idx + 1)?.to_owned());
            }
            "option" => {
                if writer_opened {
                    return Err(ProbeError::Cli(
                        "archive header 'option' cannot appear after entries".into(),
                    ));
                }
                config
                    .options
                    .push(val_str(val_bytes, key, line_idx + 1)?.to_owned());
            }
            "passphrase" => {
                if writer_opened {
                    return Err(ProbeError::Cli(
                        "archive header 'passphrase' cannot appear after entries".into(),
                    ));
                }
                config.passphrase = Some(val_str(val_bytes, key, line_idx + 1)?.to_owned());
            }
            "bytes_per_block" => {
                if writer_opened {
                    return Err(ProbeError::Cli(
                        "archive header 'bytes_per_block' cannot appear after entries".into(),
                    ));
                }
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let n: i32 = s.parse().map_err(|_| {
                    ProbeError::Cli(format!(
                        "invalid bytes_per_block '{s}' on line {}",
                        line_idx + 1
                    ))
                })?;
                config.bytes_per_block = Some(n);
            }
            "bytes_in_last_block" => {
                if writer_opened {
                    return Err(ProbeError::Cli(
                        "archive header 'bytes_in_last_block' cannot appear after entries".into(),
                    ));
                }
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let n: i32 = s.parse().map_err(|_| {
                    ProbeError::Cli(format!(
                        "invalid bytes_in_last_block '{s}' on line {}",
                        line_idx + 1
                    ))
                })?;
                config.bytes_in_last_block = Some(n);
            }

            // Entry fields
            "entry" => {
                if pending.is_some() {
                    return Err(ProbeError::Cli(format!(
                        "line {}: new 'entry' started before previous entry was committed",
                        line_idx + 1
                    )));
                }
                if !writer_opened {
                    open_writer(&mut writer, &config, output)?;
                    writer_opened = true;
                }
                pending = Some(PendingEntry::new(val_bytes));
            }
            "filetype" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let ft = parse_filetype(s).ok_or_else(|| {
                    ProbeError::Cli(format!("unknown filetype '{s}' on line {}", line_idx + 1))
                })?;
                pe.entry.set_filetype(ft);
            }
            "mode" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let raw_mode = u32::from_str_radix(s, 8).map_err(|_| {
                    ProbeError::Cli(format!("invalid octal mode '{s}' on line {}", line_idx + 1))
                })?;
                if (raw_mode & AE_IFMT) != 0 && !pe.entry.filetype_is_set() {
                    pe.entry.set_filetype(raw_mode & AE_IFMT);
                }
                pe.entry.set_perm(raw_mode & 0o7777);
            }
            "uid" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let v: i64 = s.parse().map_err(|_| {
                    ProbeError::Cli(format!("invalid uid '{s}' on line {}", line_idx + 1))
                })?;
                pe.entry.set_uid(v);
            }
            "gid" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let v: i64 = s.parse().map_err(|_| {
                    ProbeError::Cli(format!("invalid gid '{s}' on line {}", line_idx + 1))
                })?;
                pe.entry.set_gid(v);
            }
            "uname" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                pe.entry.set_uname_bytes(val_bytes);
            }
            "gname" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                pe.entry.set_gname_bytes(val_bytes);
            }
            "ino" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let v: i64 = s.parse().map_err(|_| {
                    ProbeError::Cli(format!("invalid ino '{s}' on line {}", line_idx + 1))
                })?;
                pe.entry.set_ino(v);
            }
            "nlink" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let v: u32 = s.parse().map_err(|_| {
                    ProbeError::Cli(format!("invalid nlink '{s}' on line {}", line_idx + 1))
                })?;
                pe.entry.set_nlink(v);
            }
            "dev" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let v: u64 = s.parse().map_err(|_| {
                    ProbeError::Cli(format!("invalid dev '{s}' on line {}", line_idx + 1))
                })?;
                pe.entry.set_dev(v);
            }
            "mtime" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let (sec, nsec) = parse_sec_nsec(s).map_err(|msg| {
                    ProbeError::Cli(format!(
                        "invalid mtime '{s}' on line {}: {msg}",
                        line_idx + 1
                    ))
                })?;
                pe.entry.set_mtime(sec, nsec);
            }
            "atime" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let (sec, nsec) = parse_sec_nsec(s).map_err(|msg| {
                    ProbeError::Cli(format!(
                        "invalid atime '{s}' on line {}: {msg}",
                        line_idx + 1
                    ))
                })?;
                pe.entry.set_atime(sec, nsec);
            }
            "ctime" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let (sec, nsec) = parse_sec_nsec(s).map_err(|msg| {
                    ProbeError::Cli(format!(
                        "invalid ctime '{s}' on line {}: {msg}",
                        line_idx + 1
                    ))
                })?;
                pe.entry.set_ctime(sec, nsec);
            }
            "symlink" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                pe.entry.set_symlink_bytes(val_bytes);
            }
            "hardlink" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                pe.entry.set_hardlink_bytes(val_bytes);
            }
            "rdev" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let (maj_s, min_s) = s.split_once(':').ok_or_else(|| {
                    ProbeError::Cli(format!(
                        "invalid rdev '{s}' on line {} (expected maj:min)",
                        line_idx + 1
                    ))
                })?;
                let maj: u32 = maj_s.parse().map_err(|_| {
                    ProbeError::Cli(format!(
                        "invalid rdev major '{maj_s}' on line {}",
                        line_idx + 1
                    ))
                })?;
                let min: u32 = min_s.parse().map_err(|_| {
                    ProbeError::Cli(format!(
                        "invalid rdev minor '{min_s}' on line {}",
                        line_idx + 1
                    ))
                })?;
                pe.entry.set_rdevmajor(maj);
                pe.entry.set_rdevminor(min);
            }
            "size" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let v: i64 = s.parse().map_err(|_| {
                    ProbeError::Cli(format!("invalid size '{s}' on line {}", line_idx + 1))
                })?;
                pe.entry.set_size(v);
                pe.explicit_size = true;
            }
            "fflags" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let _ = pe.entry.copy_fflags_text(s);
            }
            "acl" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let acl_type = if looks_like_nfs4_acl(s) {
                    ARCHIVE_ENTRY_ACL_TYPE_NFS4
                } else {
                    ARCHIVE_ENTRY_ACL_TYPE_ACCESS
                };
                pe.entry
                    .acl_from_text(s, acl_type)
                    .map_err(|e| ProbeError::Archive(e.to_string()))?;
            }
            "acl_default" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                pe.entry
                    .acl_from_text(s, ARCHIVE_ENTRY_ACL_TYPE_DEFAULT)
                    .map_err(|e| ProbeError::Archive(e.to_string()))?;
            }
            "xattr" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let eq_pos = val_bytes.iter().position(|&b| b == b'=').ok_or_else(|| {
                    ProbeError::Cli(format!(
                        "invalid xattr on line {} (expected name=hex)",
                        line_idx + 1
                    ))
                })?;
                let name = &val_bytes[..eq_pos];
                let hex_str = std::str::from_utf8(&val_bytes[eq_pos + 1..]).map_err(|_| {
                    ProbeError::Cli(format!(
                        "non-UTF-8 hex value in xattr on line {}",
                        line_idx + 1
                    ))
                })?;
                let value = decode_hex(hex_str).map_err(|msg| {
                    ProbeError::Cli(format!("invalid xattr hex on line {}: {msg}", line_idx + 1))
                })?;
                pe.entry.xattr_add_entry(name, &value);
            }
            "sparse" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let (off_s, len_s) = s.split_once(':').ok_or_else(|| {
                    ProbeError::Cli(format!(
                        "invalid sparse '{s}' on line {} (expected offset:length)",
                        line_idx + 1
                    ))
                })?;
                let offset: i64 = off_s.parse().map_err(|_| {
                    ProbeError::Cli(format!(
                        "invalid sparse offset '{off_s}' on line {}",
                        line_idx + 1
                    ))
                })?;
                let length: i64 = len_s.parse().map_err(|_| {
                    ProbeError::Cli(format!(
                        "invalid sparse length '{len_s}' on line {}",
                        line_idx + 1
                    ))
                })?;
                pe.sparse.push((offset, length));
            }
            "data_b64" => {
                let pe = require_pending(&mut pending, key, line_idx + 1)?;
                let s = val_str(val_bytes, key, line_idx + 1)?;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(s.trim())
                    .map_err(|e| {
                        ProbeError::Cli(format!("invalid base64 on line {}: {e}", line_idx + 1))
                    })?;
                pe.data.extend_from_slice(&decoded);
            }
            "commit" => {
                let pe = pending.take().ok_or_else(|| {
                    ProbeError::Cli(format!(
                        "'commit' without active 'entry' on line {}",
                        line_idx + 1
                    ))
                })?;
                commit_entry(&mut writer, pe)?;
            }
            other => {
                return Err(ProbeError::Cli(format!(
                    "unknown create spec key '{other}' on line {}",
                    line_idx + 1
                )));
            }
        }
    }

    if let Some(pe) = pending.take() {
        if !writer_opened {
            open_writer(&mut writer, &config, output)?;
            writer_opened = true;
        }
        commit_entry(&mut writer, pe)?;
    }

    if !writer_opened {
        open_writer(&mut writer, &config, output)?;
    }

    writer
        .close()
        .map_err(|e| ProbeError::Archive(e.to_string()))?;
    Ok(())
}

fn open_writer(
    writer: &mut ArchiveWriter<'_>,
    config: &ArchiveConfig,
    output: Option<&Path>,
) -> Result<(), ProbeError> {
    if let Some(fmt) = config.format.as_deref() {
        write_set_format_by_name(writer, fmt).map_err(|e| ProbeError::Archive(e.to_string()))?;
    } else {
        return Err(ProbeError::Archive("No archive format specified".into()));
    }

    for filter in &config.filters {
        if filter == "none" {
            writer
                .add_filter_none()
                .map_err(|e| ProbeError::Archive(e.to_string()))?;
        } else {
            write_add_filter_by_name(writer, filter)
                .map_err(|e| ProbeError::Archive(e.to_string()))?;
        }
    }

    if let Some(bpb) = config.bytes_per_block {
        writer
            .set_bytes_per_block(bpb)
            .map_err(|e| ProbeError::Archive(e.to_string()))?;
    }
    if let Some(bilb) = config.bytes_in_last_block {
        writer
            .set_bytes_in_last_block(bilb)
            .map_err(|e| ProbeError::Archive(e.to_string()))?;
    }
    if let Some(pass) = config.passphrase.as_deref() {
        writer
            .set_passphrase(pass)
            .map_err(|e| ProbeError::Archive(e.to_string()))?;
    }
    for opt in &config.options {
        writer
            .set_options(Some(opt))
            .map_err(|e| ProbeError::Archive(e.to_string()))?;
    }

    writer
        .open_filename(output)
        .map_err(|e| ProbeError::Archive(e.to_string()))?;
    Ok(())
}

fn commit_entry(writer: &mut ArchiveWriter<'_>, mut pe: PendingEntry) -> Result<(), ProbeError> {
    if !pe.entry.filetype_is_set() {
        pe.entry.set_filetype(AE_IFREG);
    }
    if !pe.explicit_size && !pe.entry.hardlink_is_set() && pe.entry.filetype() == AE_IFREG {
        pe.entry.set_size(pe.data.len() as i64);
    }

    for &(offset, length) in &pe.sparse {
        if !pe.entry.sparse_add_entry(offset, length) {
            return Err(ProbeError::Archive(format!(
                "Invalid sparse segment {offset}:{length} for entry size {}",
                pe.entry.size()
            )));
        }
    }

    writer
        .write_header(&pe.entry)
        .map_err(|e| ProbeError::Archive(e.to_string()))?;

    if !pe.data.is_empty() {
        write_entry_payload(writer, &pe)?;
    }

    writer
        .finish_entry()
        .map_err(|e| ProbeError::Archive(e.to_string()))?;
    Ok(())
}

fn write_entry_payload(
    writer: &mut ArchiveWriter<'_>,
    pe: &PendingEntry,
) -> Result<(), ProbeError> {
    let entry_size = pe.entry.size();
    if !pe.sparse.is_empty() && pe.data.len() as i64 != entry_size {
        let mut sparse_total: i64 = 0;
        let mut valid_packed = true;
        for &(_, len) in &pe.sparse {
            match sparse_total.checked_add(len) {
                Some(v) if len >= 0 => sparse_total = v,
                _ => {
                    valid_packed = false;
                    break;
                }
            }
        }
        if valid_packed && pe.data.len() as i64 == sparse_total {
            // Stream packed segment bytes interleaved with zero holes so
            // libarchive's logical-stream write_data API receives the exact
            // logical content in O(1) extra memory.
            let mut logical_pos: i64 = 0;
            let mut data_pos: usize = 0;
            for &(offset, length) in &pe.sparse {
                if offset > logical_pos {
                    write_zeros(writer, (offset - logical_pos) as u64)?;
                    logical_pos = offset;
                }
                let seg_len = usize::try_from(length).unwrap_or(0);
                if seg_len > 0 {
                    writer
                        .write_data_all(&pe.data[data_pos..data_pos + seg_len])
                        .map_err(|e| ProbeError::Archive(e.to_string()))?;
                    data_pos += seg_len;
                    logical_pos += length;
                }
            }
            if entry_size > logical_pos {
                write_zeros(writer, (entry_size - logical_pos) as u64)?;
            }
            return Ok(());
        }
    }

    writer
        .write_data_all(&pe.data)
        .map_err(|e| ProbeError::Archive(e.to_string()))?;
    Ok(())
}

fn write_zeros(writer: &mut ArchiveWriter<'_>, mut remaining: u64) -> Result<(), ProbeError> {
    while remaining > 0 {
        let chunk = (remaining as usize).min(ZERO_BUF.len());
        writer
            .write_data_all(&ZERO_BUF[..chunk])
            .map_err(|e| ProbeError::Archive(e.to_string()))?;
        remaining -= chunk as u64;
    }
    Ok(())
}

fn require_pending<'a>(
    pending: &'a mut Option<PendingEntry>,
    key: &str,
    line_num: usize,
) -> Result<&'a mut PendingEntry, ProbeError> {
    pending.as_mut().ok_or_else(|| {
        ProbeError::Cli(format!(
            "entry field '{key}' appeared before 'entry' on line {line_num}"
        ))
    })
}

fn val_str<'a>(val: &'a [u8], key: &str, line_num: usize) -> Result<&'a str, ProbeError> {
    std::str::from_utf8(val)
        .map_err(|_| ProbeError::Cli(format!("non-UTF-8 value for '{key}' on line {line_num}")))
}

fn parse_filetype(s: &str) -> Option<u32> {
    match s {
        "file" | "reg" | "regular" => Some(AE_IFREG),
        "dir" | "directory" => Some(AE_IFDIR),
        "symlink" | "link" | "lnk" => Some(AE_IFLNK),
        "char" | "chr" => Some(AE_IFCHR),
        "block" | "blk" => Some(AE_IFBLK),
        "fifo" | "pipe" => Some(AE_IFIFO),
        "socket" | "sock" => Some(AE_IFSOCK),
        _ => None,
    }
}

fn looks_like_nfs4_acl(s: &str) -> bool {
    s.contains("owner@:")
        || s.contains("group@:")
        || s.contains("everyone@:")
        || s.contains(":allow")
        || s.contains(":deny")
        || s.contains(":audit")
        || s.contains(":alarm")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::hash::{sha256, to_hex_lower};
    use crate::inspect::{inspect_to_json, InspectArgs, DEFAULT_MAX_EXPAND_BYTES};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_file(name: &str) -> std::path::PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "libarchive-probe-create-{}-{id}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir.join(name)
    }

    #[test]
    fn create_pax_with_rich_metadata_and_roundtrip_inspect() {
        let out_path = temp_file("rich.tar.gz");
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"hello world");
        let spec = format!(
            "format\tpax\n\
             filter\tgzip\n\
             bytes_per_block\t10240\n\
             bytes_in_last_block\t1\n\
             entry\tdir\n\
             filetype\tdir\n\
             mode\t0755\n\
             uid\t501\n\
             gid\t20\n\
             uname\tbob\n\
             gname\tstaff\n\
             mtime\t1700000000:111222333\n\
             acl\tuser::rwx,user:alice:r-x,group::r-x,mask::r-x,other::r-x\n\
             acl_default\tuser::rwx,group::r-x,other::r-x\n\
             commit\t1\n\
             entry\tdir/file.txt\n\
             filetype\tfile\n\
             mode\t0640\n\
             uid\t501\n\
             gid\t20\n\
             uname\tbob\n\
             gname\tstaff\n\
             mtime\t1700000001:444555666\n\
             atime\t1700000002:0\n\
             ctime\t1700000003:7\n\
             xattr\tuser.note=6869\n\
             data_b64\t{b64}\n\
             commit\t1\n\
             entry\tdir/hard\n\
             filetype\tfile\n\
             mode\t0640\n\
             hardlink\tdir/file.txt\n\
             commit\t1\n\
             entry\tdir/dev\n\
             filetype\tchar\n\
             mode\t0600\n\
             rdev\t3:7\n\
             commit\t1\n"
        );

        create_from_spec_bytes(spec.as_bytes(), Some(&out_path)).unwrap();

        let (ok, json) = inspect_to_json(&InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: out_path.as_os_str().to_os_string(),
        });
        assert!(ok, "inspect failed: {json}");
        assert!(json.contains(r#""filters":["gzip"]"#), "json={json}");
        assert!(json.contains("user:alice:r-x"), "json={json}");
        assert!(
            json.contains(r"user::rwx\ngroup::r-x\nother::r-x"),
            "json={json}"
        );
        assert!(json.contains(r#""name":"user.note","hex":"6869""#));
        assert!(json.contains(r#""hardlink":"dir/file.txt""#));
        assert!(json.contains(r#""rdevmajor":3,"rdevminor":7"#));
        let expected_sha = to_hex_lower(&sha256(b"hello world"));
        assert!(json.contains(&expected_sha));

        let _ = fs::remove_dir_all(out_path.parent().unwrap());
    }

    #[test]
    fn create_sparse_packed_and_encrypted_zip_roundtrip() {
        // 1. Packed sparse segment data
        let sparse_path = temp_file("sparse_packed.tar");
        let seg_b64 = base64::engine::general_purpose::STANDARD.encode(b"ABCDE");
        let spec = format!(
            "format\tpax\n\
             entry\tsparse.dat\n\
             filetype\tfile\n\
             mode\t0644\n\
             sparse\t4096:5\n\
             size\t8192\n\
             data_b64\t{seg_b64}\n\
             commit\t1\n"
        );
        create_from_spec_bytes(spec.as_bytes(), Some(&sparse_path)).unwrap();

        let mut expected_logical = vec![0u8; 8192];
        expected_logical[4096..4101].copy_from_slice(b"ABCDE");
        let expected_sha = to_hex_lower(&sha256(&expected_logical));

        let (ok, json) = inspect_to_json(&InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: sparse_path.as_os_str().to_os_string(),
        });
        assert!(ok, "json={json}");
        assert!(json.contains(&expected_sha), "json={json}");
        assert!(json.contains(r#""offset":4096,"length":5"#), "json={json}");

        // 2. Encrypted ZIP with option + passphrase
        let zip_path = temp_file("secret.zip");
        let secret_b64 = base64::engine::general_purpose::STANDARD.encode(b"top secret");
        let zip_spec = format!(
            "format\tzip\n\
             option\tencryption=aes256\n\
             passphrase\ts3cr3t\n\
             entry\tsecret.txt\n\
             filetype\tfile\n\
             mode\t0600\n\
             data_b64\t{secret_b64}\n\
             commit\t1\n"
        );
        create_from_spec_bytes(zip_spec.as_bytes(), Some(&zip_path)).unwrap();

        // Wrong/missing passphrase -> error
        let (ok_no_pass, _) = inspect_to_json(&InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: zip_path.as_os_str().to_os_string(),
        });
        assert!(!ok_no_pass);

        // Correct passphrase -> succeeds
        let (ok_pass, json_pass) = inspect_to_json(&InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: vec!["s3cr3t".into()],
            options: Vec::new(),
            path: zip_path.as_os_str().to_os_string(),
        });
        assert!(ok_pass, "json={json_pass}");
        assert!(json_pass.contains(r#""is_encrypted":true"#));
        assert!(json_pass.contains(&to_hex_lower(&sha256(b"top secret"))));

        let _ = fs::remove_dir_all(sparse_path.parent().unwrap());
        let _ = fs::remove_dir_all(zip_path.parent().unwrap());
    }

    #[test]
    fn create_multilayer_filter_and_error_classification() {
        let out_path = temp_file("layered.tar.gz.xz");
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"layered");
        let spec = format!(
            "format\tpax\n\
             filter\tgzip\n\
             filter\txz\n\
             entry\titem.txt\n\
             filetype\tfile\n\
             mode\t0644\n\
             data_b64\t{b64}\n\
             commit\t1\n"
        );
        create_from_spec_bytes(spec.as_bytes(), Some(&out_path)).unwrap();

        let (ok, json) = inspect_to_json(&InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: out_path.as_os_str().to_os_string(),
        });
        assert!(ok, "json={json}");
        assert!(json.contains(r#""filters":["gzip","xz"]"#), "json={json}");

        // Unknown format -> Archive error (exit 1)
        let bad_fmt_path = temp_file("bad_fmt.out");
        let err =
            create_from_spec_bytes(b"format\tno_such_format\n", Some(&bad_fmt_path)).unwrap_err();
        assert!(matches!(err, ProbeError::Archive(_)));

        // Malformed TSV -> Cli error (exit 2)
        let err_cli = create_from_spec_bytes(b"not_a_tsv_line\n", Some(&bad_fmt_path)).unwrap_err();
        assert!(matches!(err_cli, ProbeError::Cli(_)));

        let _ = fs::remove_dir_all(out_path.parent().unwrap());
        let _ = fs::remove_dir_all(bad_fmt_path.parent().unwrap());
    }
}
