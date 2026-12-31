//! `libarchive-probe match` subcommand.
//!
//! Syntax:
//! `match --spec <tsv> --input <archive>`
//!
//! TSV keys:
//! - `include_pattern`
//! - `exclude_pattern`
//! - `include_mtime_newer` (`sec:nsec`, `sec`, or date string)
//! - `include_mtime_older` (`sec:nsec`, `sec`, or date string)
//! - `include_uid`
//! - `include_gid`
//! - `include_uname`
//! - `include_gname`

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

use libarchive_pure::compat::{
    ArchiveEntry, ArchiveMatch, ArchiveReader, ArchiveReaderExt, ArchiveStatus, MatchFlags,
};

use crate::json::JsonWriter;
use crate::{parse_sec_nsec, read_spec_bytes, split_flag_value, ProbeError};

/// Parsed CLI options for `match`.
#[derive(Debug, Clone)]
pub struct MatchArgs {
    pub spec: OsString,
    pub input: OsString,
}

/// Parse CLI arguments for the `match` subcommand.
pub fn parse_args(args: &[OsString]) -> Result<MatchArgs, ProbeError> {
    let mut spec: Option<OsString> = None;
    let mut input: Option<OsString> = None;

    let mut i = 0;
    while i < args.len() {
        if let Some(val) = split_flag_value(args, &mut i, "--spec")? {
            spec = Some(val);
            continue;
        }
        if let Some(val) = split_flag_value(args, &mut i, "--input")? {
            input = Some(val);
            continue;
        }
        return Err(ProbeError::Cli(format!(
            "unknown match argument: '{}'",
            args[i].to_string_lossy()
        )));
    }

    let spec = spec.ok_or_else(|| ProbeError::Cli("match requires --spec <tsv>".into()))?;
    let input = input.ok_or_else(|| ProbeError::Cli("match requires --input <archive>".into()))?;
    Ok(MatchArgs { spec, input })
}

/// Execute the `match` subcommand and write its JSON result to `out`.
pub fn run(args: &[OsString], out: &mut dyn Write) -> Result<(), ProbeError> {
    let parsed = parse_args(args)?;
    let spec_bytes = read_spec_bytes(&parsed.spec)?;
    let input_path = if parsed.input == "-" {
        None
    } else {
        Some(Path::new(&parsed.input))
    };
    let json = run_match(&spec_bytes, input_path)?;
    writeln!(out, "{json}").map_err(|e| ProbeError::Cli(format!("failed to write output: {e}")))?;
    Ok(())
}

/// Evaluate an `ArchiveMatch` TSV spec against an archive and return JSON.
pub fn run_match(spec_bytes: &[u8], input: Option<&Path>) -> Result<String, ProbeError> {
    let mut matcher = ArchiveMatch::new();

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
                "match spec line {} missing tab separator",
                line_idx + 1
            )));
        };

        let key = std::str::from_utf8(&line[..tab_pos]).map_err(|_| {
            ProbeError::Cli(format!(
                "match spec line {} has non-UTF-8 key",
                line_idx + 1
            ))
        })?;
        let val_bytes = &line[tab_pos + 1..];

        match key {
            "include_pattern" => {
                matcher
                    .include_pattern_bytes(val_bytes)
                    .map_err(|e| ProbeError::Archive(e.to_string()))?;
            }
            "exclude_pattern" => {
                matcher
                    .exclude_pattern_bytes(val_bytes)
                    .map_err(|e| ProbeError::Archive(e.to_string()))?;
            }
            "include_mtime_newer" => {
                let s = std::str::from_utf8(val_bytes).map_err(|_| {
                    ProbeError::Cli(format!(
                        "non-UTF-8 include_mtime_newer on line {}",
                        line_idx + 1
                    ))
                })?;
                apply_mtime_filter(&mut matcher, MatchFlags::MTIME | MatchFlags::NEWER, s)?;
            }
            "include_mtime_older" => {
                let s = std::str::from_utf8(val_bytes).map_err(|_| {
                    ProbeError::Cli(format!(
                        "non-UTF-8 include_mtime_older on line {}",
                        line_idx + 1
                    ))
                })?;
                apply_mtime_filter(&mut matcher, MatchFlags::MTIME | MatchFlags::OLDER, s)?;
            }
            "include_uid" => {
                let s = std::str::from_utf8(val_bytes).map_err(|_| {
                    ProbeError::Cli(format!("non-UTF-8 include_uid on line {}", line_idx + 1))
                })?;
                let uid: i64 = s.parse().map_err(|_| {
                    ProbeError::Cli(format!(
                        "invalid include_uid '{s}' on line {}",
                        line_idx + 1
                    ))
                })?;
                matcher
                    .include_uid(uid)
                    .map_err(|e| ProbeError::Archive(e.to_string()))?;
            }
            "include_gid" => {
                let s = std::str::from_utf8(val_bytes).map_err(|_| {
                    ProbeError::Cli(format!("non-UTF-8 include_gid on line {}", line_idx + 1))
                })?;
                let gid: i64 = s.parse().map_err(|_| {
                    ProbeError::Cli(format!(
                        "invalid include_gid '{s}' on line {}",
                        line_idx + 1
                    ))
                })?;
                matcher
                    .include_gid(gid)
                    .map_err(|e| ProbeError::Archive(e.to_string()))?;
            }
            "include_uname" => {
                matcher
                    .include_uname_bytes(val_bytes)
                    .map_err(|e| ProbeError::Archive(e.to_string()))?;
            }
            "include_gname" => {
                matcher
                    .include_gname_bytes(val_bytes)
                    .map_err(|e| ProbeError::Archive(e.to_string()))?;
            }
            other => {
                return Err(ProbeError::Cli(format!(
                    "unknown match spec key '{other}' on line {}",
                    line_idx + 1
                )));
            }
        }
    }

    let mut reader = ArchiveReader::new();
    reader
        .support_filter_all()
        .map_err(|e| ProbeError::Archive(e.to_string()))?;
    reader
        .support_format_all()
        .map_err(|e| ProbeError::Archive(e.to_string()))?;
    reader
        .open_filename(input, 65_536)
        .map_err(|e| ProbeError::Archive(e.to_string()))?;

    let mut matched: Vec<Vec<u8>> = Vec::new();
    let mut excluded: Vec<Vec<u8>> = Vec::new();
    let mut entry = ArchiveEntry::new();

    loop {
        match reader.next_header_into(&mut entry) {
            Ok(ArchiveStatus::Eof) => break,
            Ok(ArchiveStatus::Ok | ArchiveStatus::Warn) => {
                let is_excluded = matcher
                    .excluded(&entry)
                    .map_err(|e| ProbeError::Archive(e.to_string()))?;
                let path_bytes = entry.pathname_bytes().unwrap_or(b"").to_vec();
                if is_excluded {
                    excluded.push(path_bytes);
                } else {
                    matched.push(path_bytes);
                }
                reader
                    .read_data_skip()
                    .map_err(|e| ProbeError::Archive(e.to_string()))?;
            }
            Ok(ArchiveStatus::Retry | ArchiveStatus::Failed | ArchiveStatus::Fatal) => {
                let msg = reader
                    .error_string()
                    .unwrap_or("Failed to read archive header")
                    .to_owned();
                let _ = reader.close();
                return Err(ProbeError::Archive(msg));
            }
            Err(err) => {
                let _ = reader.close();
                return Err(ProbeError::Archive(err.to_string()));
            }
        }
    }

    reader
        .close()
        .map_err(|e| ProbeError::Archive(e.to_string()))?;

    let mut w = JsonWriter::new();
    w.begin_object();

    w.begin_array_field("matched");
    for p in &matched {
        w.elem_bytes(p);
    }
    w.end_array();

    w.begin_array_field("excluded");
    for p in &excluded {
        w.elem_bytes(p);
    }
    w.end_array();

    w.begin_array_field("unmatched_inclusions");
    for pat in matcher.unmatched_inclusions() {
        w.elem_bytes(pat);
    }
    w.end_array();

    w.end_object();
    Ok(w.into_string())
}

fn apply_mtime_filter(
    matcher: &mut ArchiveMatch,
    flags: MatchFlags,
    val: &str,
) -> Result<(), ProbeError> {
    if let Ok((sec, nsec)) = parse_sec_nsec(val) {
        matcher
            .include_time(flags, sec, nsec)
            .map_err(|e| ProbeError::Archive(e.to_string()))
    } else {
        matcher
            .include_date(flags, val)
            .map_err(|e| ProbeError::Archive(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use libarchive_pure::compat::{write_set_format_by_name, ArchiveWriter, AE_IFREG};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_file(name: &str) -> std::path::PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "libarchive-probe-match-{}-{id}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir.join(name)
    }

    #[test]
    fn match_patterns_time_and_owner_filters() {
        let archive_path = temp_file("items.tar");
        {
            let mut w = ArchiveWriter::new();
            write_set_format_by_name(&mut w, "pax").unwrap();
            w.open_filename(Some(&archive_path)).unwrap();

            for (name, mtime, uid, uname) in [
                ("src/main.rs", 1_700_000_200, 1000, "alice"),
                ("src/test.tmp", 1_700_000_200, 1000, "alice"),
                ("src/old.rs", 1_600_000_000, 1000, "alice"),
                ("src/other.rs", 1_700_000_200, 2000, "bob"),
            ] {
                let mut e = ArchiveEntry::new();
                e.set_pathname(name);
                e.set_filetype(AE_IFREG);
                e.set_perm(0o644);
                e.set_mtime(mtime, 0);
                e.set_uid(uid);
                e.set_gid(100);
                e.set_uname(uname);
                e.set_gname("devs");
                e.set_size(1);
                w.write_header(&e).unwrap();
                w.write_data_all(b"x").unwrap();
                w.finish_entry().unwrap();
            }
            w.close().unwrap();
        }

        let spec = "\
            include_pattern\tsrc/*\n\
            include_pattern\tmissing/*\n\
            exclude_pattern\t*.tmp\n\
            include_mtime_newer\t1650000000:0\n\
            include_uid\t1000\n\
            include_gid\t100\n\
            include_uname\talice\n\
            include_gname\tdevs\n";

        let json = run_match(spec.as_bytes(), Some(&archive_path)).unwrap();
        assert_eq!(
            json,
            r#"{"matched":["src/main.rs"],"excluded":["src/test.tmp","src/old.rs","src/other.rs"],"unmatched_inclusions":["missing/*"]}"#
        );

        let _ = fs::remove_dir_all(archive_path.parent().unwrap());
    }

    #[test]
    fn match_corrupt_tar_header_checksum_returns_archive_error() {
        let archive_path = temp_file("bad_checksum.tar");
        {
            let mut w = ArchiveWriter::new();
            write_set_format_by_name(&mut w, "ustar").unwrap();
            w.open_filename(Some(&archive_path)).unwrap();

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

        // Corrupt the second entry's 512-byte header (offset 1024) so tar returns
        // ArchiveStatus::Retry with "Damaged tar archive (bad header checksum)".
        let mut raw = fs::read(&archive_path).unwrap();
        assert!(raw.len() >= 1536);
        raw[1024] ^= 0x01;
        fs::write(&archive_path, &raw).unwrap();

        let err = run_match(b"include_pattern\t*\n", Some(&archive_path)).unwrap_err();
        match err {
            ProbeError::Archive(msg) => {
                assert!(
                    msg.contains("Damaged tar archive (bad header checksum)"),
                    "unexpected archive error message: {msg}"
                );
            }
            other => panic!("expected ProbeError::Archive (exit 1), got {other:?}"),
        }

        let _ = fs::remove_dir_all(archive_path.parent().unwrap());
    }
}
