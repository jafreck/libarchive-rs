//! `libarchive-probe inspect` subcommand.
//!
//! Syntax:
//! `inspect [--raw] [--skip-data] [--no-seek] [--chunk-size N] [--max-expand-bytes N] [--passphrase P]... [--option OPT]... <path>`

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

use libarchive::{
    ArchiveEntry, ArchiveReader, ArchiveReaderExt, ArchiveStatus, DataBlock, OpenOptions, AE_IFREG,
    ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA, ARCHIVE_ENTRY_ACL_TYPE_ACCESS,
    ARCHIVE_ENTRY_ACL_TYPE_DEFAULT, ARCHIVE_ENTRY_ACL_TYPE_NFS4,
};
use libarchive_crypto::{to_hex_lower, Sha256Hasher};

use crate::json::JsonWriter;
use crate::{split_flag_value, ProbeError};

/// Default expansion limit for streaming data & sparse zero-hole hashing (64 MiB).
pub const DEFAULT_MAX_EXPAND_BYTES: u64 = 67_108_864;

/// Static zero buffer for O(1)-memory sparse hole hashing.
static ZERO_BUF: [u8; 65_536] = [0u8; 65_536];

/// Parsed CLI options for `inspect`.
#[derive(Debug, Clone)]
pub struct InspectArgs {
    pub raw: bool,
    pub skip_data: bool,
    pub no_seek: bool,
    pub chunk_size: Option<usize>,
    pub max_expand_bytes: u64,
    pub passphrases: Vec<String>,
    pub options: Vec<String>,
    pub path: OsString,
}

/// Collected metadata for a single inspected archive entry.
struct InspectedEntry {
    pathname: Option<Vec<u8>>,
    filetype: &'static str,
    mode: u32,
    nlink: u32,
    size: Option<i64>,
    uid: i64,
    gid: i64,
    uname: Option<Vec<u8>>,
    gname: Option<Vec<u8>>,
    mtime: Option<i64>,
    mtime_nsec: u32,
    atime: Option<i64>,
    atime_nsec: u32,
    ctime: Option<i64>,
    ctime_nsec: u32,
    symlink: Option<Vec<u8>>,
    hardlink: Option<Vec<u8>>,
    rdevmajor: u32,
    rdevminor: u32,
    is_encrypted: bool,
    is_metadata_encrypted: bool,
    fflags: Option<String>,
    acl: Option<Vec<u8>>,
    acl_default: Option<Vec<u8>>,
    xattrs: Vec<(Vec<u8>, String)>,
    sparse: Vec<(i64, i64)>,
    data_bytes: Option<u64>,
    sha256: Option<String>,
}

/// Collected top-level result of an `inspect` invocation.
struct InspectOutput {
    ok: bool,
    format: Option<String>,
    format_code: u32,
    filters: Vec<String>,
    error: Option<String>,
    entries: Vec<InspectedEntry>,
}

/// Parse CLI arguments for the `inspect` subcommand.
pub fn parse_args(args: &[OsString]) -> Result<InspectArgs, ProbeError> {
    let mut raw = false;
    let mut skip_data = false;
    let mut no_seek = false;
    let mut chunk_size: Option<usize> = None;
    let mut max_expand_bytes: u64 = DEFAULT_MAX_EXPAND_BYTES;
    let mut passphrases = Vec::new();
    let mut options = Vec::new();
    let mut path: Option<OsString> = None;
    let mut end_of_flags = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if !end_of_flags {
            if arg == "--" {
                end_of_flags = true;
                i += 1;
                continue;
            }
            if let Some(s) = arg.to_str() {
                if s == "--raw" {
                    raw = true;
                    i += 1;
                    continue;
                }
                if s == "--skip-data" {
                    skip_data = true;
                    i += 1;
                    continue;
                }
                if s == "--no-seek" {
                    no_seek = true;
                    i += 1;
                    continue;
                }
                if let Some(val) = split_flag_value(args, &mut i, "--chunk-size")? {
                    let s = val
                        .to_str()
                        .ok_or_else(|| ProbeError::Cli("invalid UTF-8 for --chunk-size".into()))?;
                    let n: usize = s.parse().map_err(|_| {
                        ProbeError::Cli(format!("invalid --chunk-size value: '{s}'"))
                    })?;
                    if n == 0 {
                        return Err(ProbeError::Cli(
                            "--chunk-size must be greater than 0".into(),
                        ));
                    }
                    chunk_size = Some(n);
                    continue;
                }
                if let Some(val) = split_flag_value(args, &mut i, "--max-expand-bytes")? {
                    let s = val.to_str().ok_or_else(|| {
                        ProbeError::Cli("invalid UTF-8 for --max-expand-bytes".into())
                    })?;
                    let n: u64 = s.parse().map_err(|_| {
                        ProbeError::Cli(format!("invalid --max-expand-bytes value: '{s}'"))
                    })?;
                    max_expand_bytes = n;
                    continue;
                }
                if let Some(val) = split_flag_value(args, &mut i, "--passphrase")? {
                    let s = val
                        .to_str()
                        .ok_or_else(|| ProbeError::Cli("invalid UTF-8 for --passphrase".into()))?;
                    passphrases.push(s.to_owned());
                    continue;
                }
                if let Some(val) = split_flag_value(args, &mut i, "--option")? {
                    let s = val
                        .to_str()
                        .ok_or_else(|| ProbeError::Cli("invalid UTF-8 for --option".into()))?;
                    options.push(s.to_owned());
                    continue;
                }
                if s.starts_with("--") || (s.starts_with('-') && s.len() > 1) {
                    return Err(ProbeError::Cli(format!("unknown inspect option: '{s}'")));
                }
            }
        }

        if path.is_some() {
            return Err(ProbeError::Cli(
                "inspect accepts only a single archive path".into(),
            ));
        }
        path = Some(arg.clone());
        i += 1;
    }

    let path = path.ok_or_else(|| ProbeError::Cli("inspect requires an archive <path>".into()))?;
    Ok(InspectArgs {
        raw,
        skip_data,
        no_seek,
        chunk_size,
        max_expand_bytes,
        passphrases,
        options,
        path,
    })
}

/// Execute the `inspect` subcommand and write its JSON output to `out`.
pub fn run(args: &[OsString], out: &mut dyn Write) -> Result<(), ProbeError> {
    let parsed = parse_args(args)?;
    let (ok, json) = inspect_to_json(&parsed);
    writeln!(out, "{json}").map_err(|e| ProbeError::Cli(format!("failed to write output: {e}")))?;
    if ok {
        Ok(())
    } else {
        Err(ProbeError::ArchiveReported)
    }
}

/// Run inspection and return `(succeeded, json_line)`.
pub fn inspect_to_json(args: &InspectArgs) -> (bool, String) {
    let output = run_inspect(args);
    let ok = output.ok;
    let json = encode_inspect_output(&output);
    (ok, json)
}

fn snapshot_reader_meta(reader: &ArchiveReader<'_>, out: &mut InspectOutput) {
    let code = reader.format();
    if !code.is_none() || out.format_code == 0 {
        out.format_code = code.code();
        out.format = reader
            .format_name()
            .map(str::to_owned)
            .or_else(|| code.default_name().map(str::to_owned));
    }
    let filters: Vec<String> = reader
        .active_filter_names()
        .into_iter()
        .filter(|&name| name != "none")
        .map(str::to_owned)
        .collect();
    if !filters.is_empty() || out.filters.is_empty() {
        out.filters = filters;
    }
}

fn run_inspect(args: &InspectArgs) -> InspectOutput {
    let mut output = InspectOutput {
        ok: false,
        format: None,
        format_code: 0,
        filters: Vec::new(),
        error: None,
        entries: Vec::new(),
    };

    let mut reader = ArchiveReader::new();
    if let Err(err) = reader.support_filter_all() {
        output.error = Some(err.to_string());
        return output;
    }
    if args.raw {
        if let Err(err) = reader.support_format_empty() {
            output.error = Some(err.to_string());
            return output;
        }
        if let Err(err) = reader.support_format_raw() {
            output.error = Some(err.to_string());
            return output;
        }
    } else if let Err(err) = reader.support_format_all() {
        output.error = Some(err.to_string());
        return output;
    }

    for pass in &args.passphrases {
        if let Err(err) = reader.add_passphrase(pass) {
            output.error = Some(err.to_string());
            return output;
        }
    }
    for opt in &args.options {
        if let Err(err) = reader.set_options(Some(opt)) {
            output.error = Some(err.to_string());
            return output;
        }
    }

    let mut open_opts = OpenOptions::default();
    if args.no_seek {
        open_opts = open_opts.allow_seek(false).allow_skip(false);
    }
    if let Some(chunk) = args.chunk_size {
        open_opts = open_opts.chunk_size(chunk);
    }

    let open_path = if args.path == "-" {
        None
    } else {
        Some(Path::new(&args.path))
    };

    if let Err(err) = reader.open_filename_with_options(open_path, open_opts) {
        snapshot_reader_meta(&reader, &mut output);
        output.error = Some(err.to_string());
        let _ = reader.close();
        return output;
    }

    snapshot_reader_meta(&reader, &mut output);

    let mut total_expanded: u64 = 0;
    let mut entry = ArchiveEntry::new();

    loop {
        match reader.next_header_into(&mut entry) {
            Ok(ArchiveStatus::Eof) => {
                snapshot_reader_meta(&reader, &mut output);
                break;
            }
            Ok(ArchiveStatus::Ok | ArchiveStatus::Warn) => {
                snapshot_reader_meta(&reader, &mut output);
                let mut inspected = extract_entry_metadata(&mut entry);

                let should_read_data = !args.skip_data
                    && entry.filetype() == AE_IFREG
                    && (!entry.hardlink_is_set() || entry.size() > 0);

                if should_read_data {
                    match hash_entry_data(&mut reader, &mut total_expanded, args.max_expand_bytes) {
                        Ok((bytes, sha)) => {
                            inspected.data_bytes = Some(bytes);
                            inspected.sha256 = Some(sha);
                            output.entries.push(inspected);
                        }
                        Err(err_msg) => {
                            output.entries.push(inspected);
                            output.error = Some(err_msg);
                            let _ = reader.close();
                            return output;
                        }
                    }
                } else {
                    if let Err(err) = reader.read_data_skip() {
                        output.entries.push(inspected);
                        output.error = Some(err.to_string());
                        let _ = reader.close();
                        return output;
                    }
                    output.entries.push(inspected);
                }
            }
            Ok(ArchiveStatus::Retry | ArchiveStatus::Failed | ArchiveStatus::Fatal) => {
                snapshot_reader_meta(&reader, &mut output);
                output.error = Some(
                    reader
                        .error_string()
                        .unwrap_or("Failed to read archive header")
                        .to_owned(),
                );
                let _ = reader.close();
                return output;
            }
            Err(err) => {
                snapshot_reader_meta(&reader, &mut output);
                output.error = Some(err.to_string());
                let _ = reader.close();
                return output;
            }
        }
    }

    snapshot_reader_meta(&reader, &mut output);
    if let Err(err) = reader.close() {
        output.error = Some(err.to_string());
        return output;
    }

    output.ok = true;
    output
}

fn extract_entry_metadata(entry: &mut ArchiveEntry) -> InspectedEntry {
    let pathname = entry.pathname_bytes().map(<[u8]>::to_vec);
    let filetype = entry.file_type().as_probe_str();
    let mode = entry.perm();
    let nlink = entry.nlink();
    let size = if entry.size_is_set() {
        Some(entry.size())
    } else {
        None
    };
    let uid = entry.uid();
    let gid = entry.gid();
    let uname = entry.uname_bytes().map(<[u8]>::to_vec);
    let gname = entry.gname_bytes().map(<[u8]>::to_vec);
    let mtime = if entry.mtime_is_set() {
        Some(entry.mtime())
    } else {
        None
    };
    let mtime_nsec = if entry.mtime_is_set() {
        entry.mtime_nsec()
    } else {
        0
    };
    let atime = if entry.atime_is_set() {
        Some(entry.atime())
    } else {
        None
    };
    let atime_nsec = if entry.atime_is_set() {
        entry.atime_nsec()
    } else {
        0
    };
    let ctime = if entry.ctime_is_set() {
        Some(entry.ctime())
    } else {
        None
    };
    let ctime_nsec = if entry.ctime_is_set() {
        entry.ctime_nsec()
    } else {
        0
    };
    let symlink = entry.symlink_bytes().map(<[u8]>::to_vec);
    let hardlink = entry.hardlink_bytes().map(<[u8]>::to_vec);
    let rdevmajor = entry.rdevmajor();
    let rdevminor = entry.rdevminor();
    let is_encrypted = entry.is_encrypted();
    let is_metadata_encrypted = entry.is_metadata_encrypted();
    let fflags = entry.fflags_text().map(str::to_owned);

    let acl_types = entry.acl_types();
    let (acl, acl_default) = if (acl_types & ARCHIVE_ENTRY_ACL_TYPE_NFS4) != 0 {
        let nfs4 = entry
            .acl()
            .to_text_bytes_l(
                ARCHIVE_ENTRY_ACL_TYPE_NFS4 | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
                None,
            )
            .ok()
            .flatten();
        (nfs4, None)
    } else {
        let access = if (acl_types & ARCHIVE_ENTRY_ACL_TYPE_ACCESS) != 0 {
            entry
                .acl()
                .to_text_bytes_l(
                    ARCHIVE_ENTRY_ACL_TYPE_ACCESS | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
                    None,
                )
                .ok()
                .flatten()
        } else {
            None
        };
        let default_acl = if (acl_types & ARCHIVE_ENTRY_ACL_TYPE_DEFAULT) != 0 {
            entry
                .acl()
                .to_text_bytes_l(
                    ARCHIVE_ENTRY_ACL_TYPE_DEFAULT | ARCHIVE_ENTRY_ACL_STYLE_SEPARATOR_COMMA,
                    None,
                )
                .ok()
                .flatten()
        } else {
            None
        };
        (access, default_acl)
    };

    let xattrs = entry
        .xattrs()
        .iter()
        .map(|x| (x.name_bytes().to_vec(), to_hex_lower(x.value())))
        .collect();

    let mut sparse = Vec::new();
    let _ = entry.sparse_reset();
    while let Some((offset, length)) = entry.sparse_next() {
        sparse.push((offset, length));
    }

    InspectedEntry {
        pathname,
        filetype,
        mode,
        nlink,
        size,
        uid,
        gid,
        uname,
        gname,
        mtime,
        mtime_nsec,
        atime,
        atime_nsec,
        ctime,
        ctime_nsec,
        symlink,
        hardlink,
        rdevmajor,
        rdevminor,
        is_encrypted,
        is_metadata_encrypted,
        fflags,
        acl,
        acl_default,
        xattrs,
        sparse,
        data_bytes: None,
        sha256: None,
    }
}

fn checked_expand(total_expanded: &mut u64, add: u64, max_expand_bytes: u64) -> Result<(), String> {
    let next = total_expanded
        .checked_add(add)
        .filter(|&v| v <= max_expand_bytes)
        .ok_or_else(|| {
            format!("Expanded data size exceeds --max-expand-bytes limit ({max_expand_bytes})")
        })?;
    *total_expanded = next;
    Ok(())
}

fn hash_zeros(hasher: &mut Sha256Hasher, mut remaining: u64) {
    while remaining > 0 {
        let chunk = (remaining as usize).min(ZERO_BUF.len());
        hasher.update(&ZERO_BUF[..chunk]);
        remaining -= chunk as u64;
    }
}

fn hash_entry_data(
    reader: &mut ArchiveReader<'_>,
    total_expanded: &mut u64,
    max_expand_bytes: u64,
) -> Result<(u64, String), String> {
    let mut hasher = Sha256Hasher::new();
    let mut cur_offset: i64 = 0;
    let mut entry_bytes: u64 = 0;

    loop {
        match reader.read_data_block_raw() {
            Ok(DataBlock::Data { data, offset, .. }) => {
                if offset < cur_offset {
                    return Err("Encountered out-of-order sparse data block".into());
                }
                if offset > cur_offset {
                    let gap_i64 = offset
                        .checked_sub(cur_offset)
                        .ok_or_else(|| "Sparse hole offset overflow".to_owned())?;
                    let gap = u64::try_from(gap_i64)
                        .map_err(|_| "Negative sparse hole gap".to_owned())?;
                    checked_expand(total_expanded, gap, max_expand_bytes)?;
                    hash_zeros(&mut hasher, gap);
                    cur_offset = offset;
                    entry_bytes = entry_bytes
                        .checked_add(gap)
                        .ok_or_else(|| "Entry byte count overflow".to_owned())?;
                }

                let len_u64 = data.len() as u64;
                checked_expand(total_expanded, len_u64, max_expand_bytes)?;
                if !data.is_empty() {
                    hasher.update(data);
                    let len_i64 = i64::try_from(data.len())
                        .map_err(|_| "Data block length overflow".to_owned())?;
                    cur_offset = cur_offset
                        .checked_add(len_i64)
                        .ok_or_else(|| "Entry offset overflow".to_owned())?;
                    entry_bytes = entry_bytes
                        .checked_add(len_u64)
                        .ok_or_else(|| "Entry byte count overflow".to_owned())?;
                }
            }
            Ok(DataBlock::Eof { offset }) => {
                if offset > cur_offset {
                    let gap_i64 = offset
                        .checked_sub(cur_offset)
                        .ok_or_else(|| "Trailing sparse hole overflow".to_owned())?;
                    let gap = u64::try_from(gap_i64)
                        .map_err(|_| "Negative trailing sparse hole gap".to_owned())?;
                    checked_expand(total_expanded, gap, max_expand_bytes)?;
                    hash_zeros(&mut hasher, gap);
                    entry_bytes = entry_bytes
                        .checked_add(gap)
                        .ok_or_else(|| "Entry byte count overflow".to_owned())?;
                }
                break;
            }
            Err(err) => return Err(err.to_string()),
        }
    }

    let digest = hasher.finalize();
    Ok((entry_bytes, to_hex_lower(&digest)))
}

fn encode_inspect_output(output: &InspectOutput) -> String {
    let mut w = JsonWriter::new();
    w.begin_object();
    w.field_str("status", if output.ok { "ok" } else { "error" });
    w.field_opt_str("format", output.format.as_deref());
    w.field_u32("format_code", output.format_code);

    w.begin_array_field("filters");
    for f in &output.filters {
        w.elem_str(f);
    }
    w.end_array();

    w.field_opt_str("error", output.error.as_deref());

    w.begin_array_field("entries");
    for e in &output.entries {
        w.begin_object();
        w.field_opt_bytes("pathname", e.pathname.as_deref());
        w.field_str("filetype", e.filetype);
        w.field_u32("mode", e.mode);
        w.field_u32("nlink", e.nlink);
        w.field_opt_i64("size", e.size);
        w.field_i64("uid", e.uid);
        w.field_i64("gid", e.gid);
        w.field_opt_bytes("uname", e.uname.as_deref());
        w.field_opt_bytes("gname", e.gname.as_deref());
        w.field_opt_i64("mtime", e.mtime);
        w.field_u32("mtime_nsec", e.mtime_nsec);
        w.field_opt_i64("atime", e.atime);
        w.field_u32("atime_nsec", e.atime_nsec);
        w.field_opt_i64("ctime", e.ctime);
        w.field_u32("ctime_nsec", e.ctime_nsec);
        w.field_opt_bytes("symlink", e.symlink.as_deref());
        w.field_opt_bytes("hardlink", e.hardlink.as_deref());
        w.field_u32("rdevmajor", e.rdevmajor);
        w.field_u32("rdevminor", e.rdevminor);
        w.field_bool("is_encrypted", e.is_encrypted);
        w.field_bool("is_metadata_encrypted", e.is_metadata_encrypted);
        w.field_opt_str("fflags", e.fflags.as_deref());
        w.field_opt_bytes("acl", e.acl.as_deref());
        w.field_opt_bytes("acl_default", e.acl_default.as_deref());

        w.begin_array_field("xattrs");
        for (name, hex) in &e.xattrs {
            w.begin_object();
            w.field_bytes("name", name);
            w.field_str("hex", hex);
            w.end_object();
        }
        w.end_array();

        w.begin_array_field("sparse");
        for &(offset, length) in &e.sparse {
            w.begin_object();
            w.field_i64("offset", offset);
            w.field_i64("length", length);
            w.end_object();
        }
        w.end_array();

        w.field_opt_u64("data_bytes", e.data_bytes);
        w.field_opt_str("sha256", e.sha256.as_deref());
        w.end_object();
    }
    w.end_array();

    w.end_object();
    w.into_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use libarchive::{
        write_add_filter_by_name, write_set_format_by_name, ArchiveWriter, AE_IFDIR, AE_IFLNK,
    };
    use libarchive_crypto::sha256;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_file(name: &str) -> std::path::PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "libarchive-probe-inspect-{}-{id}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir.join(name)
    }

    #[test]
    fn inspect_tar_gz_and_filters_omit_none() {
        let path = temp_file("sample.tar.gz");
        let payload = b"hello probe inspect\n";
        {
            let mut w = ArchiveWriter::new();
            write_set_format_by_name(&mut w, "pax").unwrap();
            write_add_filter_by_name(&mut w, "gzip").unwrap();
            w.open_filename(Some(&path)).unwrap();

            let mut dir = ArchiveEntry::new();
            dir.set_pathname("sub");
            dir.set_filetype(AE_IFDIR);
            dir.set_perm(0o755);
            dir.set_nlink(2);
            dir.set_mtime(1_700_000_000, 123_456_789);
            w.write_header(&dir).unwrap();
            w.finish_entry().unwrap();

            let mut file = ArchiveEntry::new();
            file.set_pathname("sub/hello.txt");
            file.set_filetype(AE_IFREG);
            file.set_perm(0o644);
            file.set_nlink(1);
            file.set_uid(1000);
            file.set_gid(2000);
            file.set_uname("alice");
            file.set_gname("staff");
            file.set_mtime(1_700_000_100, 500);
            file.set_size(payload.len() as i64);
            file.xattr_add_entry(b"user.tag", b"\xde\xad\xbe\xef");
            w.write_header(&file).unwrap();
            w.write_data_all(payload).unwrap();
            w.finish_entry().unwrap();

            let mut sym = ArchiveEntry::new();
            sym.set_pathname("sub/link");
            sym.set_filetype(AE_IFLNK);
            sym.set_perm(0o777);
            sym.set_symlink("hello.txt");
            w.write_header(&sym).unwrap();
            w.finish_entry().unwrap();

            w.close().unwrap();
        }

        let args = InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: true,
            chunk_size: Some(13),
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: path.as_os_str().to_os_string(),
        };
        let (ok, json) = inspect_to_json(&args);
        assert!(ok, "inspect failed: {json}");
        assert!(json.contains(r#""status":"ok""#));
        assert!(json.contains(r#""filters":["gzip"]"#), "json={json}");
        assert!(!json.contains(r#""none""#), "none must be omitted: {json}");
        let expected_sha = to_hex_lower(&sha256(payload));
        assert!(
            json.contains(&format!(
                r#""data_bytes":{},"sha256":"{expected_sha}""#,
                payload.len()
            )),
            "missing hash in {json}"
        );
        assert!(json.contains(r#""name":"user.tag","hex":"deadbeef""#));
        assert!(json.contains(r#""filetype":"dir","mode":493"#));
        assert!(json.contains(r#""filetype":"symlink""#));
        assert!(json.contains(r#""symlink":"hello.txt""#));

        // Verify --skip-data leaves data_bytes and sha256 null.
        let mut skip_args = args.clone();
        skip_args.skip_data = true;
        let (ok_skip, json_skip) = inspect_to_json(&skip_args);
        assert!(ok_skip);
        assert!(!json_skip.contains(&expected_sha));
        assert!(json_skip.contains(r#""data_bytes":null,"sha256":null"#));

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn inspect_sparse_hashing_and_max_expand_limit() {
        let path = temp_file("sparse.tar");
        let file_size: i64 = 16_384;
        let mut logical = vec![0u8; file_size as usize];
        logical[4096..4106].copy_from_slice(b"0123456789");
        logical[12288..12293].copy_from_slice(b"hello");

        {
            let mut w = ArchiveWriter::new();
            write_set_format_by_name(&mut w, "pax").unwrap();
            w.open_filename(Some(&path)).unwrap();

            let mut e = ArchiveEntry::new();
            e.set_pathname("sparse.bin");
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            e.set_size(file_size);
            assert!(e.sparse_add_entry(4096, 10));
            assert!(e.sparse_add_entry(12288, 5));
            w.write_header(&e).unwrap();
            w.write_data_all(&logical).unwrap();
            w.finish_entry().unwrap();
            w.close().unwrap();
        }

        // Within limit -> succeeds and matches logical SHA-256 including zero holes.
        let ok_args = InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: file_size as u64,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: path.as_os_str().to_os_string(),
        };
        let (ok, json) = inspect_to_json(&ok_args);
        assert!(ok, "sparse inspect failed: {json}");
        let expected_sha = to_hex_lower(&sha256(&logical));
        assert!(
            json.contains(&format!(r#""data_bytes":16384,"sha256":"{expected_sha}""#)),
            "json={json}"
        );
        assert!(json.contains(r#""offset":4096,"length":10"#));

        // Below limit -> fails with status:"error".
        let mut fail_args = ok_args;
        fail_args.max_expand_bytes = 8192;
        let (ok_fail, json_fail) = inspect_to_json(&fail_args);
        assert!(!ok_fail);
        assert!(json_fail.contains(r#""status":"error""#));
        assert!(json_fail.contains("max-expand-bytes"));

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn inspect_raw_gzip_stream() {
        let path = temp_file("raw.gz");
        let payload = b"raw compressed stream bytes";
        {
            let mut w = ArchiveWriter::new();
            write_set_format_by_name(&mut w, "raw").unwrap();
            write_add_filter_by_name(&mut w, "gzip").unwrap();
            w.open_filename(Some(&path)).unwrap();

            let mut e = ArchiveEntry::new();
            e.set_pathname("blob");
            e.set_filetype(AE_IFREG);
            e.set_perm(0o644);
            e.set_size(payload.len() as i64);
            w.write_header(&e).unwrap();
            w.write_data_all(payload).unwrap();
            w.finish_entry().unwrap();
            w.close().unwrap();
        }

        let args = InspectArgs {
            raw: true,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: path.as_os_str().to_os_string(),
        };
        let (ok, json) = inspect_to_json(&args);
        assert!(ok, "raw inspect failed: {json}");
        assert!(json.contains(r#""format":"raw""#), "json={json}");
        assert!(json.contains(r#""filters":["gzip"]"#), "json={json}");
        let expected_sha = to_hex_lower(&sha256(payload));
        assert!(json.contains(&expected_sha), "json={json}");

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn inspect_empty_corrupt_and_non_utf8_archives() {
        // Empty file -> format Empty file, filters [], entries []
        let empty_path = temp_file("empty.bin");
        fs::write(&empty_path, b"").unwrap();
        let (ok_empty, json_empty) = inspect_to_json(&InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: empty_path.as_os_str().to_os_string(),
        });
        assert!(ok_empty, "empty inspect failed: {json_empty}");
        assert!(json_empty.contains(r#""status":"ok""#));
        assert!(json_empty.contains(r#""format":"Empty file""#));
        assert!(json_empty.contains(r#""filters":[]"#));
        assert!(json_empty.contains(r#""entries":[]"#));

        // Corrupt bytes -> status:"error", ok == false
        let bad_path = temp_file("corrupt.bin");
        fs::write(&bad_path, b"not a valid archive at all 1234567890").unwrap();
        let (ok_bad, json_bad) = inspect_to_json(&InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: bad_path.as_os_str().to_os_string(),
        });
        assert!(!ok_bad);
        assert!(json_bad.contains(r#""status":"error""#));
        assert!(!json_bad.contains(r#""error":null"#));

        // Valid UTF-8 emitted directly, invalid UTF-8 escaped as \u00xx
        let utf8_path = temp_file("names.tar");
        {
            let mut w = ArchiveWriter::new();
            write_set_format_by_name(&mut w, "ustar").unwrap();
            w.open_filename(Some(&utf8_path)).unwrap();

            let mut e1 = ArchiveEntry::new();
            e1.set_pathname("café.txt");
            e1.set_filetype(AE_IFREG);
            e1.set_perm(0o644);
            e1.set_size(2);
            w.write_header(&e1).unwrap();
            w.write_data_all(b"ok").unwrap();
            w.finish_entry().unwrap();

            let mut e2 = ArchiveEntry::new();
            e2.set_pathname_bytes(b"raw_\xff\xfe.bin");
            e2.set_filetype(AE_IFREG);
            e2.set_perm(0o644);
            e2.set_size(1);
            w.write_header(&e2).unwrap();
            w.write_data_all(b"!").unwrap();
            w.finish_entry().unwrap();

            w.close().unwrap();
        }
        let (ok_names, json_names) = inspect_to_json(&InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: utf8_path.as_os_str().to_os_string(),
        });
        assert!(ok_names, "json={json_names}");
        assert!(
            json_names.contains("\"pathname\":\"café.txt\""),
            "valid UTF-8 must be emitted directly: {json_names}"
        );
        assert!(
            json_names.contains(r#""pathname":"raw_\u00ff\u00fe.bin""#),
            "invalid UTF-8 must be escaped as \\u00xx: {json_names}"
        );

        let _ = fs::remove_dir_all(empty_path.parent().unwrap());
        let _ = fs::remove_dir_all(bad_path.parent().unwrap());
        let _ = fs::remove_dir_all(utf8_path.parent().unwrap());
    }

    #[test]
    fn inspect_hardlink_with_payload_and_zero_size_tar_hardlink() {
        let payload = b"deferred hardlink payload\n";
        let expected_sha = to_hex_lower(&sha256(payload));

        // 1. CPIO newc hardlink group: first entry has size 0, final hardlink carries payload.
        let newc_path = temp_file("hardlinks.newc");
        {
            let mut w = ArchiveWriter::new();
            write_set_format_by_name(&mut w, "newc").unwrap();
            w.open_filename(Some(&newc_path)).unwrap();

            let mut e1 = ArchiveEntry::new();
            e1.set_pathname("link_a");
            e1.set_filetype(AE_IFREG);
            e1.set_perm(0o644);
            e1.set_dev(1);
            e1.set_ino(42);
            e1.set_nlink(2);
            e1.set_size(0);
            w.write_header(&e1).unwrap();
            w.finish_entry().unwrap();

            let mut e2 = ArchiveEntry::new();
            e2.set_pathname("link_b");
            e2.set_filetype(AE_IFREG);
            e2.set_perm(0o644);
            e2.set_dev(1);
            e2.set_ino(42);
            e2.set_nlink(2);
            e2.set_size(payload.len() as i64);
            w.write_header(&e2).unwrap();
            w.write_data_all(payload).unwrap();
            w.finish_entry().unwrap();

            w.close().unwrap();
        }

        let (ok_newc, json_newc) = inspect_to_json(&InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: newc_path.as_os_str().to_os_string(),
        });
        assert!(ok_newc, "newc inspect failed: {json_newc}");
        assert!(
            json_newc.contains(r#""pathname":"link_b""#),
            "json={json_newc}"
        );
        assert!(
            json_newc.contains(r#""hardlink":"link_a""#),
            "json={json_newc}"
        );
        assert!(
            json_newc.contains(&format!(
                r#""data_bytes":{},"sha256":"{expected_sha}""#,
                payload.len()
            )),
            "deferred newc hardlink payload must be hashed: {json_newc}"
        );

        // 2. CPIO odc hardlink with body: hardlink entry also carries payload and must be hashed.
        let odc_path = temp_file("hardlinks.odc");
        {
            let mut w = ArchiveWriter::new();
            write_set_format_by_name(&mut w, "odc").unwrap();
            w.open_filename(Some(&odc_path)).unwrap();

            for name in ["odc_a", "odc_b"] {
                let mut e = ArchiveEntry::new();
                e.set_pathname(name);
                e.set_filetype(AE_IFREG);
                e.set_perm(0o644);
                e.set_dev(1);
                e.set_ino(99);
                e.set_nlink(2);
                e.set_size(payload.len() as i64);
                w.write_header(&e).unwrap();
                w.write_data_all(payload).unwrap();
                w.finish_entry().unwrap();
            }
            w.close().unwrap();
        }

        let (ok_odc, json_odc) = inspect_to_json(&InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: odc_path.as_os_str().to_os_string(),
        });
        assert!(ok_odc, "odc inspect failed: {json_odc}");
        assert!(
            json_odc.contains(r#""hardlink":"odc_a""#),
            "json={json_odc}"
        );
        let expected_pair = format!(
            r#""data_bytes":{},"sha256":"{expected_sha}""#,
            payload.len()
        );
        assert_eq!(
            json_odc.matches(&expected_pair).count(),
            2,
            "both odc entries carrying bodies should be hashed: {json_odc}"
        );

        // 3. Zero-size TAR hardlink still emits null data_bytes and sha256.
        let tar_path = temp_file("hardlink.tar");
        {
            let mut w = ArchiveWriter::new();
            write_set_format_by_name(&mut w, "pax").unwrap();
            w.open_filename(Some(&tar_path)).unwrap();

            let mut orig = ArchiveEntry::new();
            orig.set_pathname("orig.txt");
            orig.set_filetype(AE_IFREG);
            orig.set_perm(0o644);
            orig.set_size(payload.len() as i64);
            w.write_header(&orig).unwrap();
            w.write_data_all(payload).unwrap();
            w.finish_entry().unwrap();

            let mut hl = ArchiveEntry::new();
            hl.set_pathname("hl.txt");
            hl.set_filetype(AE_IFREG);
            hl.set_perm(0o644);
            hl.set_hardlink("orig.txt");
            hl.set_size(0);
            w.write_header(&hl).unwrap();
            w.finish_entry().unwrap();

            w.close().unwrap();
        }

        let (ok_tar, json_tar) = inspect_to_json(&InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: tar_path.as_os_str().to_os_string(),
        });
        assert!(ok_tar, "tar inspect failed: {json_tar}");
        assert!(
            json_tar.contains(r#""hardlink":"orig.txt""#),
            "json={json_tar}"
        );
        assert!(
            json_tar.contains(r#""data_bytes":null,"sha256":null"#),
            "zero-size tar hardlink must still emit nulls: {json_tar}"
        );

        let _ = fs::remove_dir_all(newc_path.parent().unwrap());
        let _ = fs::remove_dir_all(odc_path.parent().unwrap());
        let _ = fs::remove_dir_all(tar_path.parent().unwrap());
    }

    #[test]
    fn inspect_corrupt_tar_header_checksum_reports_archive_error() {
        let path = temp_file("bad_checksum.tar");
        {
            let mut w = ArchiveWriter::new();
            write_set_format_by_name(&mut w, "ustar").unwrap();
            w.open_filename(Some(&path)).unwrap();

            let mut e1 = ArchiveEntry::new();
            e1.set_pathname("good.txt");
            e1.set_filetype(AE_IFREG);
            e1.set_perm(0o644);
            e1.set_size(4);
            w.write_header(&e1).unwrap();
            w.write_data_all(b"good").unwrap();
            w.finish_entry().unwrap();

            let mut e2 = ArchiveEntry::new();
            e2.set_pathname("corrupt.txt");
            e2.set_filetype(AE_IFREG);
            e2.set_perm(0o644);
            e2.set_size(3);
            w.write_header(&e2).unwrap();
            w.write_data_all(b"bad").unwrap();
            w.finish_entry().unwrap();

            w.close().unwrap();
        }

        // Corrupt the second entry's 512-byte header (at offset 1024: 512 hdr + 512 data)
        // so tar returns ArchiveStatus::Retry with "Damaged tar archive (bad header checksum)".
        let mut raw = fs::read(&path).unwrap();
        assert!(raw.len() >= 1536);
        raw[1024] ^= 0x01;
        fs::write(&path, &raw).unwrap();

        let args = InspectArgs {
            raw: false,
            skip_data: false,
            no_seek: false,
            chunk_size: None,
            max_expand_bytes: DEFAULT_MAX_EXPAND_BYTES,
            passphrases: Vec::new(),
            options: Vec::new(),
            path: path.as_os_str().to_os_string(),
        };
        let (ok, json) = inspect_to_json(&args);
        assert!(
            !ok,
            "corrupted tar header must fail inspect, got ok with: {json}"
        );
        assert!(json.contains(r#""status":"error""#), "json={json}");
        assert!(
            json.contains("Damaged tar archive (bad header checksum)"),
            "expected checksum error message in json={json}"
        );

        let mut out = Vec::new();
        let err = run(&[path.as_os_str().to_os_string()], &mut out).unwrap_err();
        assert!(
            matches!(err, ProbeError::ArchiveReported),
            "expected ArchiveReported (exit 1), got {err:?}"
        );

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
