#![forbid(unsafe_code)]

//! Verification and inspection CLI (`libarchive-probe`) routed exclusively
//! through the safe-Rust `libarchive` and `libarchive-crypto` production crates.
//!
//! Subcommands:
//! - `inspect`
//! - `create`
//! - `match`
//! - `linkresolver`
//! - `read-disk`
//!
//! Exit codes:
//! - `0`: success
//! - `1`: archive or libarchive operation error
//! - `2`: CLI usage or I/O error

mod create;
mod hash;
mod inspect;
mod json;
mod linkresolver;
mod match_cmd;
mod read_disk;

use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::ExitCode;

/// Structured probe error mapped directly to exit code 1 or 2.
#[derive(Debug)]
pub enum ProbeError {
    /// Archive / libarchive operation failure (exit 1).
    Archive(String),
    /// Archive failure already emitted as JSON on stdout (exit 1).
    ArchiveReported,
    /// CLI usage, spec parsing, or filesystem/IO failure (exit 2).
    Cli(String),
}

/// Extract the value for `--flag VALUE` or `--flag=VALUE`, advancing `index`.
pub fn split_flag_value(
    args: &[OsString],
    index: &mut usize,
    flag: &str,
) -> Result<Option<OsString>, ProbeError> {
    let cur = &args[*index];
    if cur == flag {
        let next = args
            .get(*index + 1)
            .ok_or_else(|| ProbeError::Cli(format!("missing value for {flag}")))?;
        *index += 2;
        return Ok(Some(next.clone()));
    }

    let prefix = format!("{flag}=");
    let raw = cur.as_bytes();
    if let Some(rest) = raw.strip_prefix(prefix.as_bytes()) {
        *index += 1;
        return Ok(Some(OsStr::from_bytes(rest).to_os_string()));
    }

    Ok(None)
}

/// Read a TSV specification file as raw bytes (or stdin when `path == "-"`).
pub fn read_spec_bytes(path: &OsStr) -> Result<Vec<u8>, ProbeError> {
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| ProbeError::Cli(format!("failed to read spec from stdin: {e}")))?;
        return Ok(buf);
    }
    std::fs::read(Path::new(path)).map_err(|e| {
        ProbeError::Cli(format!(
            "failed to read spec '{}': {e}",
            Path::new(path).display()
        ))
    })
}

/// Parse `sec:nsec` (or plain `sec` defaulting `nsec = 0`).
pub fn parse_sec_nsec(s: &str) -> Result<(i64, i64), String> {
    if let Some((sec_s, nsec_s)) = s.split_once(':') {
        let sec: i64 = sec_s
            .parse()
            .map_err(|_| format!("invalid seconds '{sec_s}'"))?;
        let nsec: i64 = nsec_s
            .parse()
            .map_err(|_| format!("invalid nanoseconds '{nsec_s}'"))?;
        Ok((sec, nsec))
    } else {
        let sec: i64 = s.parse().map_err(|_| format!("invalid timestamp '{s}'"))?;
        Ok((sec, 0))
    }
}

/// Decode a hexadecimal byte string into raw bytes.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("hex string must have even length".into());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b).ok_or_else(|| format!("invalid hex byte 0x{hi_b:02x}"))?;
        let lo = hex_nibble(lo_b).ok_or_else(|| format!("invalid hex byte 0x{lo_b:02x}"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn dispatch(args: &[OsString], out: &mut dyn Write) -> Result<(), ProbeError> {
    let Some((cmd_os, rest)) = args.split_first() else {
        return Err(ProbeError::Cli(
            "usage: libarchive-probe <inspect|create|match|linkresolver|read-disk> [options]"
                .into(),
        ));
    };
    let cmd = cmd_os
        .to_str()
        .ok_or_else(|| ProbeError::Cli("subcommand must be valid UTF-8".into()))?;

    match cmd {
        "inspect" => inspect::run(rest, out),
        "create" => create::run(rest, out),
        "match" => match_cmd::run(rest, out),
        "linkresolver" => linkresolver::run(rest, out),
        "read-disk" => read_disk::run(rest, out),
        "--version" | "-V" => {
            writeln!(
                out,
                "libarchive-probe {}",
                libarchive_pure::compat::archive_version_string()
            )
            .map_err(|e| ProbeError::Cli(format!("failed to write output: {e}")))?;
            Ok(())
        }
        "--help" | "-h" => {
            writeln!(
                out,
                "Usage: libarchive-probe <inspect|create|match|linkresolver|read-disk> [options]"
            )
            .map_err(|e| ProbeError::Cli(format!("failed to write output: {e}")))?;
            Ok(())
        }
        other => Err(ProbeError::Cli(format!("unknown subcommand: '{other}'"))),
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    match dispatch(&args, &mut out) {
        Ok(()) => ExitCode::from(0),
        Err(ProbeError::ArchiveReported) => ExitCode::from(1),
        Err(ProbeError::Archive(msg)) => {
            let _ = writeln!(io::stderr(), "error: {msg}");
            ExitCode::from(1)
        }
        Err(ProbeError::Cli(msg)) => {
            let _ = writeln!(io::stderr(), "error: {msg}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_hex_and_sec_nsec_helpers() {
        assert_eq!(decode_hex("").unwrap(), b"");
        assert_eq!(decode_hex("deadBEEF00").unwrap(), b"\xde\xad\xbe\xef\x00");
        assert!(decode_hex("abc").is_err());
        assert!(decode_hex("zz").is_err());

        assert_eq!(
            parse_sec_nsec("1700000000:123456789").unwrap(),
            (1_700_000_000, 123_456_789)
        );
        assert_eq!(parse_sec_nsec("-5:0").unwrap(), (-5, 0));
        assert_eq!(parse_sec_nsec("42").unwrap(), (42, 0));
        assert!(parse_sec_nsec("not-a-time").is_err());
    }

    #[test]
    fn unknown_subcommand_returns_cli_error() {
        let mut out = Vec::new();
        let err = dispatch(&[OsString::from("bogus")], &mut out).unwrap_err();
        assert!(matches!(err, ProbeError::Cli(_)));
    }
}
