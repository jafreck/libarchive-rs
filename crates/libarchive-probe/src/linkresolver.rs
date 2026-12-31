//! `libarchive-probe linkresolver` subcommand.
//!
//! Syntax:
//! `linkresolver --format <tar|pax|newc|cpio_newc|odc> --spec <tsv>`
//!
//! TSV line format:
//! `pathname\tdev\tino\tnlink\tsize`

use std::ffi::OsString;
use std::io::Write;

use libarchive_pure::compat::{ArchiveEntry, FormatCode, LinkResolver, AE_IFREG};

use crate::json::JsonWriter;
use crate::{read_spec_bytes, split_flag_value, ProbeError};

/// Parsed CLI options for `linkresolver`.
#[derive(Debug, Clone)]
pub struct LinkResolverArgs {
    pub format: String,
    pub spec: OsString,
}

/// Parse CLI arguments for the `linkresolver` subcommand.
pub fn parse_args(args: &[OsString]) -> Result<LinkResolverArgs, ProbeError> {
    let mut format: Option<String> = None;
    let mut spec: Option<OsString> = None;

    let mut i = 0;
    while i < args.len() {
        if let Some(val) = split_flag_value(args, &mut i, "--format")? {
            let s = val
                .to_str()
                .ok_or_else(|| ProbeError::Cli("invalid UTF-8 for --format".into()))?;
            format = Some(s.to_owned());
            continue;
        }
        if let Some(val) = split_flag_value(args, &mut i, "--spec")? {
            spec = Some(val);
            continue;
        }
        return Err(ProbeError::Cli(format!(
            "unknown linkresolver argument: '{}'",
            args[i].to_string_lossy()
        )));
    }

    let format = format.ok_or_else(|| {
        ProbeError::Cli("linkresolver requires --format <tar|pax|newc|cpio_newc|odc>".into())
    })?;
    let spec = spec.ok_or_else(|| ProbeError::Cli("linkresolver requires --spec <tsv>".into()))?;
    Ok(LinkResolverArgs { format, spec })
}

/// Execute the `linkresolver` subcommand and write its JSON result to `out`.
pub fn run(args: &[OsString], out: &mut dyn Write) -> Result<(), ProbeError> {
    let parsed = parse_args(args)?;
    let spec_bytes = read_spec_bytes(&parsed.spec)?;
    let json = run_linkresolver(&parsed.format, &spec_bytes)?;
    writeln!(out, "{json}").map_err(|e| ProbeError::Cli(format!("failed to write output: {e}")))?;
    Ok(())
}

fn format_code_for_linkresolver(name: &str) -> Result<FormatCode, ProbeError> {
    match name {
        "tar" | "pax" | "paxr" | "ustar" | "gnutar" | "v7tar" | "iso9660" | "shar" | "xar" => {
            Ok(FormatCode::TAR_PAX_INTERCHANGE)
        }
        "newc" | "cpio_newc" | "crc" => Ok(FormatCode::CPIO_SVR4_NOCRC),
        "odc" | "cpio" | "cpio_odc" | "bin" | "pwb" | "zip" | "7zip" | "ar" => {
            Ok(FormatCode::CPIO_POSIX)
        }
        "mtree" => Ok(FormatCode::MTREE),
        other => Err(ProbeError::Cli(format!(
            "unsupported linkresolver format: '{other}'"
        ))),
    }
}

/// Run [`LinkResolver`] over a `pathname\tdev\tino\tnlink\tsize` TSV spec,
/// flushing deferred EOF entries, and return JSON.
pub fn run_linkresolver(format: &str, spec_bytes: &[u8]) -> Result<String, ProbeError> {
    let code = format_code_for_linkresolver(format)?;
    let mut resolver = LinkResolver::with_strategy(code);
    let mut emitted: Vec<ArchiveEntry> = Vec::new();

    for (line_idx, raw_line) in spec_bytes.split(|&b| b == b'\n').enumerate() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&[u8]> = line.split(|&b| b == b'\t').collect();
        if fields.len() != 5 {
            if fields.len() == 1 && line.starts_with(b"#") {
                continue;
            }
            return Err(ProbeError::Cli(format!(
                "linkresolver spec line {} must have 5 tab-separated fields (got {})",
                line_idx + 1,
                fields.len()
            )));
        }

        let dev_str = std::str::from_utf8(fields[1])
            .map_err(|_| ProbeError::Cli(format!("invalid UTF-8 dev on line {}", line_idx + 1)))?;
        let ino_str = std::str::from_utf8(fields[2])
            .map_err(|_| ProbeError::Cli(format!("invalid UTF-8 ino on line {}", line_idx + 1)))?;
        let nlink_str = std::str::from_utf8(fields[3]).map_err(|_| {
            ProbeError::Cli(format!("invalid UTF-8 nlink on line {}", line_idx + 1))
        })?;
        let size_str = std::str::from_utf8(fields[4])
            .map_err(|_| ProbeError::Cli(format!("invalid UTF-8 size on line {}", line_idx + 1)))?;

        let dev: u64 = dev_str.parse().map_err(|_| {
            ProbeError::Cli(format!("invalid dev '{dev_str}' on line {}", line_idx + 1))
        })?;
        let ino: i64 = ino_str.parse().map_err(|_| {
            ProbeError::Cli(format!("invalid ino '{ino_str}' on line {}", line_idx + 1))
        })?;
        let nlink: u32 = nlink_str.parse().map_err(|_| {
            ProbeError::Cli(format!(
                "invalid nlink '{nlink_str}' on line {}",
                line_idx + 1
            ))
        })?;
        let size: i64 = size_str.parse().map_err(|_| {
            ProbeError::Cli(format!(
                "invalid size '{size_str}' on line {}",
                line_idx + 1
            ))
        })?;

        let mut entry = ArchiveEntry::new();
        entry.set_pathname_bytes(fields[0]);
        entry.set_filetype(AE_IFREG);
        entry.set_dev(dev);
        entry.set_ino(ino);
        entry.set_nlink(nlink);
        entry.set_size(size);

        let (first, second) = resolver.linkify(Some(entry));
        if let Some(e) = first {
            emitted.push(e);
        }
        if let Some(e) = second {
            emitted.push(e);
        }
    }

    // Flush all remaining EOF deferred entries.
    while let (Some(first), second) = resolver.linkify(None) {
        emitted.push(first);
        if let Some(e) = second {
            emitted.push(e);
        }
    }

    let mut w = JsonWriter::new();
    w.begin_object();
    w.begin_array_field("entries");
    for e in &emitted {
        w.begin_object();
        w.field_opt_bytes("pathname", e.pathname_bytes());
        w.field_opt_bytes("hardlink", e.hardlink_bytes());
        w.field_i64("size", e.size());
        w.field_u32("nlink", e.nlink());
        w.end_object();
    }
    w.end_array();
    w.end_object();
    Ok(w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linkresolver_tar_strategy() {
        let spec = "a.txt\t1\t100\t2\t42\nb.txt\t1\t100\t2\t42\nc.txt\t1\t200\t1\t10\n";
        let json = run_linkresolver("tar", spec.as_bytes()).unwrap();
        assert_eq!(
            json,
            r#"{"entries":[{"pathname":"a.txt","hardlink":null,"size":42,"nlink":2},{"pathname":"b.txt","hardlink":"a.txt","size":0,"nlink":2},{"pathname":"c.txt","hardlink":null,"size":10,"nlink":1}]}"#
        );
    }

    #[test]
    fn linkresolver_newc_defers_and_flushes_eof() {
        // Two links of a 2-link file (complete) + one link of a 3-link file (deferred until EOF flush)
        let spec = "first\t1\t10\t2\t99\nsecond\t1\t10\t2\t99\npartial\t1\t20\t3\t55\n";
        let json = run_linkresolver("cpio_newc", spec.as_bytes()).unwrap();
        assert_eq!(
            json,
            r#"{"entries":[{"pathname":"first","hardlink":"first","size":0,"nlink":2},{"pathname":"second","hardlink":null,"size":99,"nlink":2},{"pathname":"partial","hardlink":null,"size":55,"nlink":3}]}"#
        );
    }

    #[test]
    fn linkresolver_odc_preserves_all_payloads() {
        let spec = "a\t1\t10\t2\t50\nb\t1\t10\t2\t50\n";
        let json = run_linkresolver("odc", spec.as_bytes()).unwrap();
        assert_eq!(
            json,
            r#"{"entries":[{"pathname":"a","hardlink":null,"size":50,"nlink":2},{"pathname":"b","hardlink":null,"size":50,"nlink":2}]}"#
        );
    }
}
