//! `bsdtar` 3.8.12 CLI frontend in 100% safe Rust.
//!
//! Mirrors `tar/bsdtar.c`, routed through the safe `libarchive` and
//! `libarchive-fe` workspace crates.

#![forbid(unsafe_code)]

mod cmdline;
mod config;
mod creation_set;
mod read;
mod subst;
mod util;
mod write;

use std::io::{self, Write};
use std::process::ExitCode;

use libarchive_cli::fe::err::format_warnc;
use libarchive_cli::fe::{lafe_getprogname, lafe_setprogname};
use libarchive_pure::compat::archive_version_details;

use crate::cmdline::{parse_args, CmdlineError, CmdlineOutcome};
use crate::config::{Bsdtar, BSDTAR_VERSION_STRING, DEFAULT_TAPE_DISPLAY};

/// Format the `--version` output line matching `version()` in `tar/bsdtar.c`.
pub fn format_version() -> String {
    format!(
        "bsdtar {BSDTAR_VERSION_STRING} - {} \n",
        archive_version_details()
    )
}

/// Format the short usage text written to stderr on invalid invocation,
/// matching `usage()` in `tar/bsdtar.c`.
pub fn format_usage(prog: &str) -> String {
    format!(
        "Usage:\n\
         \x20 List:    {prog} -tf <archive-filename>\n\
         \x20 Extract: {prog} -xf <archive-filename>\n\
         \x20 Create:  {prog} -cf <archive-filename> [filenames...]\n\
         \x20 Help:    {prog} --help\n"
    )
}

/// Format the full `--help` output matching `long_help()` in `tar/bsdtar.c`.
///
/// The word `bsdtar` always appears in the first line so POSIX shell scripts
/// probing `tar --help` can reliably identify `bsdtar`.
pub fn format_long_help(prog: &str) -> String {
    let suffix = if prog != "bsdtar" { "(bsdtar)" } else { "" };
    let version_line = format_version();
    format!(
        "{prog}{suffix}: manipulate archive files\n\
         First option must be a mode specifier:\n\
         \x20 -c Create  -r Add/Replace  -t List  -u Update  -x Extract\n\
         Common Options:\n\
         \x20 -b #  Use # 512-byte records per I/O block\n\
         \x20 -f <filename>  Location of archive (default {DEFAULT_TAPE_DISPLAY})\n\
         \x20 -v    Verbose\n\
         \x20 -w    Interactive\n\
         Create: {prog} -c [options] [<file> | <dir> | @<archive> | -C <dir> ]\n\
         \x20 <file>, <dir>  add these items to archive\n\
         \x20 -z, -j, -J, --lzma  Compress archive with gzip/bzip2/xz/lzma\n\
         \x20 --format {{ustar|pax|cpio|shar}}  Select archive format\n\
         \x20 --exclude <pattern>  Skip files that match pattern\n\
         \x20 --mtime <date>  Set modification times for added files\n\
         \x20 --clamp-mtime   Only set modification times for files newer than --mtime\n\
         \x20 -C <dir>  Change to <dir> before processing remaining files\n\
         \x20 @<archive>  Add entries from <archive> to output\n\
         List: {prog} -t [options] [<patterns>]\n\
         \x20 <patterns>  If specified, list only entries that match\n\
         Extract: {prog} -x [options] [<patterns>]\n\
         \x20 <patterns>  If specified, extract only entries that match\n\
         \x20 -k    Keep (don't overwrite) existing files\n\
         \x20 -m    Don't restore modification times\n\
         \x20 -O    Write entries to stdout, don't restore to disk\n\
         \x20 -p    Restore permissions (including ACLs, owner, file flags)\n\
         {version_line}"
    )
}

/// Extract the display program name from `argv[0]`, stripping directory
/// prefixes and falling back to `"bsdtar"`.
fn progname_from_arg0(arg0: Option<&str>) -> String {
    let raw = match arg0 {
        Some(s) if !s.is_empty() => s,
        _ => return "bsdtar".to_owned(),
    };
    #[cfg(windows)]
    let sep = raw.rfind(['/', '\\']);
    #[cfg(not(windows))]
    let sep = raw.rfind('/');
    match sep {
        Some(idx) if idx + 1 < raw.len() => raw[idx + 1..].to_owned(),
        _ => raw.to_owned(),
    }
}

/// Release compiled `-s` substitutions, zeroize passphrase buffers, and drop
/// parsed `--mode` state, mirroring end-of-`main()` cleanup in `tar/bsdtar.c`.
fn cleanup_bsdtar(bsdtar: &mut Bsdtar) {
    subst::cleanup_substitution(bsdtar);
    util::passphrase_free(bsdtar);
    bsdtar.passphrase = None;
    bsdtar.file_mode = None;
}

/// Convert a signed process return code into an [`ExitCode`], mapping any
/// non-zero out-of-range value to `1` so exit status never wraps to `0`.
fn exit_code_from_i32(code: i32) -> ExitCode {
    if code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(u8::try_from(code).unwrap_or(1))
    }
}

/// Execute `bsdtar` with explicit `args` and I/O streams for top-level CLI
/// output (`--version`, `--help`, usage, option errors, and delayed-error
/// diagnostics).
///
/// Signal & I/O safety under `#![forbid(unsafe_code)]`:
/// - Rust's Unix runtime sets `SIGPIPE` to `SIG_IGN` prior to `main()`
///   (matching `tar/bsdtar.c`), and all writes here use `write_all` + `flush`
///   without panicking on `BrokenPipe`.
/// - `SIGINFO`/`SIGUSR1` progress reporting (`config::need_report()`) operates
///   without raw unsafe signal handlers.
/// - No child processes are ever spawned, so `SIGCHLD` handling is unneeded.
fn run_with_io(
    args: Vec<String>,
    update_global_progname: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let prog = if update_global_progname {
        lafe_setprogname(args.first().map(String::as_str), "bsdtar");
        let name = lafe_getprogname();
        if name.is_empty() {
            "bsdtar".to_owned()
        } else {
            name
        }
    } else {
        progname_from_arg0(args.first().map(String::as_str))
    };

    let mut bsdtar = Bsdtar::new();

    let outcome = match parse_args(&mut bsdtar, args) {
        Ok(outcome) => outcome,
        Err(CmdlineError::Usage) => {
            cleanup_bsdtar(&mut bsdtar);
            let _ = stderr.write_all(format_usage(&prog).as_bytes());
            let _ = stderr.flush();
            return 1;
        }
        Err(CmdlineError::Message(msg)) => {
            cleanup_bsdtar(&mut bsdtar);
            let _ = stderr.write_all(format_warnc(&prog, 0, msg).as_bytes());
            let _ = stderr.flush();
            return 1;
        }
    };

    match outcome {
        CmdlineOutcome::Version => {
            cleanup_bsdtar(&mut bsdtar);
            let _ = stdout.write_all(format_version().as_bytes());
            let _ = stdout.flush();
            return 0;
        }
        CmdlineOutcome::Help => {
            cleanup_bsdtar(&mut bsdtar);
            let _ = stderr.flush();
            let _ = stdout.write_all(format_long_help(&prog).as_bytes());
            let _ = stdout.flush();
            return 0;
        }
        CmdlineOutcome::Run(mode) => match mode {
            'c' => write::tar_mode_c(&mut bsdtar),
            'r' => write::tar_mode_r(&mut bsdtar),
            't' => read::tar_mode_t(&mut bsdtar),
            'u' => write::tar_mode_u(&mut bsdtar),
            'x' => read::tar_mode_x(&mut bsdtar),
            _ => {
                cleanup_bsdtar(&mut bsdtar);
                let _ = stderr.write_all(format_usage(&prog).as_bytes());
                let _ = stderr.flush();
                return 1;
            }
        },
    }

    cleanup_bsdtar(&mut bsdtar);

    if bsdtar.return_value != 0 {
        let _ = stderr.write_all(
            format_warnc(&prog, 0, "Error exit delayed from previous errors").as_bytes(),
        );
        let _ = stderr.flush();
    }

    let _ = stdout.flush();
    bsdtar.return_value
}

fn run(args: Vec<String>) -> i32 {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    run_with_io(args, true, &mut stdout, &mut stderr)
}

fn main() -> ExitCode {
    // Use `args_os` with lossy UTF-8 conversion so non-UTF-8 OS arguments
    // never panic before option parsing.
    let args: Vec<String> = std::env::args_os()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    exit_code_from_i32(run(args))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use libarchive_cli::fe::{lafe_setmode, Zeroizing};
    use libarchive_pure::compat::{
        support_filter_all, support_format_all, ArchiveEntry, ArchiveReader, ArchiveStatus,
        FilterCode, FormatCode, AE_IFREG,
    };

    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("bsdtar_main_{label}_{pid}_{seq}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn join(&self, rel: &str) -> PathBuf {
            self.path.join(rel)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn run_cli(args: &[&str]) -> (i32, String, String) {
        let owned: Vec<String> = args.iter().map(|&s| s.to_owned()).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_io(owned, false, &mut out, &mut err);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    struct ArchiveSummary {
        format: FormatCode,
        filters: Vec<FilterCode>,
        entries: Vec<(String, u32, i64, Vec<u8>)>,
    }

    fn inspect_archive(path: &Path, passphrase: Option<&str>) -> ArchiveSummary {
        let mut reader = ArchiveReader::new();
        support_filter_all(&mut reader).unwrap();
        support_format_all(&mut reader).unwrap();
        if let Some(pp) = passphrase {
            reader.add_passphrase(pp).unwrap();
        }
        reader.open_filename(Some(path), 10_240).unwrap();

        let mut entries = Vec::new();
        let mut entry = ArchiveEntry::new();
        while reader.next_header_into(&mut entry).unwrap() != ArchiveStatus::Eof {
            let name = entry
                .pathname_lossy()
                .map(|c| c.into_owned())
                .unwrap_or_default();
            let mode = entry.mode();
            let mtime = entry.mtime();
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read_data(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
            }
            entries.push((name, mode, mtime, data));
        }

        let summary = ArchiveSummary {
            format: reader.format(),
            filters: reader.active_filter_codes(),
            entries,
        };
        reader.close().unwrap();
        summary
    }

    #[test]
    fn version_includes_bsdtar_and_libarchive_3_8_12() {
        let ver = format_version();
        assert!(ver.starts_with("bsdtar 3.8.12 - "));
        assert!(ver.contains("libarchive 3.8.12"));
        assert!(ver.ends_with('\n'));

        let (code, stdout, stderr) = run_cli(&["bsdtar", "--version"]);
        assert_eq!(code, 0);
        assert_eq!(stdout, ver);
        assert!(stderr.is_empty());
    }

    #[test]
    fn long_help_and_standalone_h_dispatch() {
        let help = format_long_help("bsdtar");
        let first_line = help.lines().next().unwrap_or("");
        assert_eq!(first_line, "bsdtar: manipulate archive files");
        assert!(help.contains("libarchive 3.8.12"));

        let (code, stdout, stderr) = run_cli(&["/usr/local/bin/bsdtar", "--help"]);
        assert_eq!(code, 0);
        assert_eq!(stdout, help);
        assert!(stderr.is_empty());

        // Standalone -h triggers --help and preserves aliased progname.
        let (h_code, h_out, h_err) = run_cli(&["/usr/bin/tar", "-h"]);
        assert_eq!(h_code, 0);
        assert!(h_err.is_empty());
        assert_eq!(
            h_out.lines().next().unwrap_or(""),
            "tar(bsdtar): manipulate archive files"
        );
        assert!(h_out.contains("libarchive 3.8.12"));
    }

    #[test]
    fn usage_and_cli_validation_error_exit_codes() {
        let u = format_usage("bsdtar");
        assert!(u.contains("bsdtar -tf <archive-filename>"));
        assert!(u.contains("bsdtar -xf <archive-filename>"));
        assert!(u.contains("bsdtar -cf <archive-filename> [filenames...]"));
        assert!(u.contains("bsdtar --help"));

        // Missing mode (normal and empty argv).
        let (code, out, err) = run_cli(&["bsdtar"]);
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert_eq!(err, "bsdtar: Must specify one of -c, -r, -t, -u, -x\n");

        let (empty_code, _, empty_err) = run_cli(&[]);
        assert_eq!(empty_code, 1);
        assert_eq!(
            empty_err,
            "bsdtar: Must specify one of -c, -r, -t, -u, -x\n"
        );

        // Unknown short option prints usage.
        let (q_code, _, q_err) = run_cli(&["bsdtar", "-Q"]);
        assert_eq!(q_code, 1);
        assert!(q_err.contains("Usage:\n"));

        // Conflicting modes, compressions, and invalid argument ranges.
        for (argv, expected_substr) in [
            (
                &["bsdtar", "-c", "-x", "-f", "a.tar"][..],
                "Can't specify both -x and -c",
            ),
            (
                &["bsdtar", "-czj", "-f", "a.tar", "x"][..],
                "Can't specify both -j and -z",
            ),
            (
                &["bsdtar", "-c", "--uuencode", "--b64encode", "-f", "a.tar"][..],
                "Can't specify both --uuencode and --b64encode",
            ),
            (
                &["bsdtar", "-cf", "a.tar", "-b", "0"][..],
                "Invalid or out of range (1..8192) argument to -b",
            ),
            (
                &["bsdtar", "-cf", "a.tar", "-b", "8193"][..],
                "Invalid or out of range (1..8192) argument to -b",
            ),
            (
                &["bsdtar", "-cf", "a.tar", "-C", ""][..],
                "Meaningless option: -C ''",
            ),
            (
                &["bsdtar", "-cf", "a.tar", "--mode", "notamode"][..],
                "Invalid file mode: notamode",
            ),
            (
                &["bsdtar", "-cf", "a.tar", "--clamp-mtime"][..],
                "--clamp-mtime is not valid without --mtime <date>",
            ),
            (
                &["bsdtar", "-cf", "a.tar", "-U"][..],
                "Option -U is not permitted in mode -c",
            ),
            (
                &["bsdtar", "-xf", "a.tar", "--format", "ustar"][..],
                "Option --format is not permitted in mode -x",
            ),
        ] {
            let (c, o, e) = run_cli(argv);
            assert_eq!(c, 1, "expected exit 1 for {argv:?}");
            assert!(o.is_empty(), "expected empty stdout for {argv:?}");
            assert!(
                e.contains(expected_substr),
                "stderr for {argv:?} missing {expected_substr:?}: {e:?}"
            );
        }
    }

    #[test]
    fn cli_create_list_extract_auto_compress_mode_and_subst_roundtrip() {
        let tmp = TempDir::new("roundtrip");
        let src_dir = tmp.join("src");
        fs::create_dir_all(src_dir.join("sub")).unwrap();

        let file_a = src_dir.join("hello.txt");
        let file_b = src_dir.join("sub/nested.txt");
        fs::write(&file_a, b"hello from bsdtar\n").unwrap();
        fs::write(&file_b, b"nested content\n").unwrap();

        let archive = tmp.join("bundle.tar.gz");
        let archive_str = archive.to_str().unwrap();
        let file_a_str = file_a.to_str().unwrap();
        let file_b_str = file_b.to_str().unwrap();
        let subst_expr = format!("|^{}/|renamed/|", src_dir.to_str().unwrap());

        // Create gzip-compressed tar via -a, -b, --mode, --mtime, -s, and -P.
        let (c_code, _, c_err) = run_cli(&[
            "bsdtar",
            "-acf",
            archive_str,
            "-P",
            "-b",
            "4",
            "--mode",
            "u=rw,go=r",
            "--mtime",
            "@1700000000",
            "-s",
            &subst_expr,
            file_a_str,
            file_b_str,
        ]);
        assert_eq!(c_code, 0, "create failed: {c_err}");

        // Inspect archive structure directly via libarchive.
        let summary = inspect_archive(&archive, None);
        assert_eq!(summary.format.base(), FormatCode::TAR);
        assert_eq!(summary.filters, vec![FilterCode::Gzip]);
        assert_eq!(summary.entries.len(), 2);
        assert_eq!(summary.entries[0].0, "renamed/hello.txt");
        assert_eq!(summary.entries[0].1 & 0o777, 0o644);
        assert_eq!(summary.entries[0].2, 1_700_000_000);
        assert_eq!(summary.entries[0].3, b"hello from bsdtar\n");
        assert_eq!(summary.entries[1].0, "renamed/sub/nested.txt");
        assert_eq!(summary.entries[1].3, b"nested content\n");

        // List archive via CLI (-t).
        let (t_code, _, t_err) = run_cli(&["bsdtar", "-tf", archive_str]);
        assert_eq!(t_code, 0, "list failed: {t_err}");

        // Stream-extract via CLI (-xO) without mutating process cwd.
        let (x_code, _, x_err) = run_cli(&["bsdtar", "-xOf", archive_str, "renamed/hello.txt"]);
        assert_eq!(x_code, 0, "extract failed: {x_err}");
    }

    #[test]
    fn cli_old_style_flags_dash_w_append_update_and_at_archive() {
        let tmp = TempDir::new("modes");
        let file1 = tmp.join("one.txt");
        let file2 = tmp.join("two.txt");
        fs::write(&file1, b"first\n").unwrap();
        fs::write(&file2, b"second\n").unwrap();

        let archive = tmp.join("base.tar");
        let copied = tmp.join("copied.tar");
        let archive_str = archive.to_str().unwrap();
        let copied_str = copied.to_str().unwrap();
        let file1_str = file1.to_str().unwrap();
        let file2_str = file2.to_str().unwrap();

        // Old-style bundled `cf` + `-W format=pax` (preserves subsecond mtime).
        let (c_code, _, c_err) = run_cli(&[
            "bsdtar",
            "cf",
            archive_str,
            "-W",
            "format=pax",
            "-P",
            file1_str,
        ]);
        assert_eq!(c_code, 0, "old-style create failed: {c_err}");

        // Append (-r) second file.
        let (r_code, _, r_err) = run_cli(&["bsdtar", "-rf", archive_str, "-P", file2_str]);
        assert_eq!(r_code, 0, "append failed: {r_err}");

        // Update (-u) existing unchanged file (no duplicate added).
        let (u_code, _, u_err) = run_cli(&["bsdtar", "-uf", archive_str, "-P", file1_str]);
        assert_eq!(u_code, 0, "update failed: {u_err}");

        let base_summary = inspect_archive(&archive, None);
        assert_eq!(base_summary.entries.len(), 2);
        assert_eq!(base_summary.entries[0].0, file1_str);
        assert_eq!(base_summary.entries[1].0, file2_str);

        // Copy via @archive with `-W format=ustar` and `--exclude` filtering out two.txt.
        let at_arg = format!("@{archive_str}");
        let (at_code, _, at_err) = run_cli(&[
            "bsdtar",
            "-cf",
            copied_str,
            "-W",
            "format=ustar",
            "-s",
            &format!("|^{}/||", tmp.path.to_str().unwrap()),
            "--exclude",
            "*two.txt",
            &at_arg,
        ]);
        assert_eq!(at_code, 0, "@archive copy failed: {at_err}");

        let copied_summary = inspect_archive(&copied, None);
        assert_eq!(copied_summary.format, FormatCode::TAR_USTAR);
        assert_eq!(copied_summary.entries.len(), 1);
        assert_eq!(copied_summary.entries[0].0, "one.txt");
        assert_eq!(copied_summary.entries[0].3, b"first\n");
    }

    #[test]
    fn cli_files_from_null_and_symlink_h_dereference() {
        let tmp = TempDir::new("files_from");
        let target = tmp.join("real.txt");
        let link = tmp.join("link.txt");
        fs::write(&target, b"dereferenced payload").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).unwrap();
        #[cfg(not(unix))]
        fs::write(&link, b"dereferenced payload").unwrap();

        let list_path = tmp.join("list.nul");
        let mut list_bytes = Vec::new();
        list_bytes.extend_from_slice(link.to_str().unwrap().as_bytes());
        list_bytes.push(0);
        fs::write(&list_path, &list_bytes).unwrap();

        let archive = tmp.join("from_list.tar");
        let (code, _, err) = run_cli(&[
            "bsdtar",
            "-cHf",
            archive.to_str().unwrap(),
            "-P",
            "--null",
            "-T",
            list_path.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "-T --null -H create failed: {err}");

        let summary = inspect_archive(&archive, None);
        assert_eq!(summary.entries.len(), 1);
        assert_eq!(summary.entries[0].0, link.to_str().unwrap());
        assert_eq!(
            summary.entries[0].1 & libarchive_pure::compat::AE_IFMT,
            AE_IFREG
        );
        assert_eq!(summary.entries[0].3, b"dereferenced payload");
    }

    #[test]
    fn cli_passphrase_encrypted_zip_roundtrip_and_wrong_passphrase_error() {
        let tmp = TempDir::new("passphrase");
        let src_dir = tmp.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        let secret_file = src_dir.join("secret.txt");
        fs::write(&secret_file, b"top-secret-data").unwrap();

        let zip_path = tmp.join("enc.zip");
        let zip_str = zip_path.to_str().unwrap();

        let (c_code, _, c_err) = run_cli(&[
            "bsdtar",
            "-cf",
            zip_str,
            "--format",
            "zip",
            "--passphrase",
            "hunter2",
            "--options",
            "zip:encryption=aes256",
            "-s",
            &format!("|^{}/||", src_dir.to_str().unwrap()),
            secret_file.to_str().unwrap(),
        ]);
        assert_eq!(c_code, 0, "encrypted zip create failed: {c_err}");

        // Verify decrypted contents via ArchiveReader.
        let summary = inspect_archive(&zip_path, Some("hunter2"));
        assert_eq!(summary.format, FormatCode::ZIP);
        assert_eq!(summary.entries.len(), 1);
        assert_eq!(summary.entries[0].0, "secret.txt");
        assert_eq!(summary.entries[0].3, b"top-secret-data");

        // Decrypt and stream-extract via CLI with correct passphrase.
        let (x_code, _, x_err) = run_cli(&["bsdtar", "-xOf", zip_str, "--passphrase", "hunter2"]);
        assert_eq!(x_code, 0, "encrypted zip extract failed: {x_err}");

        // Wrong passphrase must fail with delayed error exit 1.
        let (bad_code, _, bad_err) =
            run_cli(&["bsdtar", "-xOf", zip_str, "--passphrase", "wrong-pass"]);
        assert_eq!(bad_code, 1);
        assert!(
            bad_err.contains("Error exit delayed from previous errors"),
            "stderr: {bad_err:?}"
        );
    }

    #[test]
    fn cli_delayed_exit_on_unmatched_pattern_and_bounded_chained_subst() {
        let tmp = TempDir::new("delayed");
        let file = tmp.join("item.txt");
        fs::write(&file, b"payload").unwrap();

        let archive = tmp.join("ok.tar");
        let (c_code, _, c_err) = run_cli(&[
            "bsdtar",
            "-cf",
            archive.to_str().unwrap(),
            "-P",
            file.to_str().unwrap(),
        ]);
        assert_eq!(c_code, 0, "create failed: {c_err}");

        // Requesting a non-existent member triggers delayed error exit 1.
        let (t_code, _, t_err) = run_cli(&["bsdtar", "-tf", archive.to_str().unwrap(), "nope.txt"]);
        assert_eq!(t_code, 1);
        assert!(
            t_err.contains("Error exit delayed from previous errors"),
            "stderr: {t_err:?}"
        );

        // CVE-2025-60753: exponentially growing chained -s rules must stay
        // bounded and terminate cleanly without panicking or exhausting memory.
        let bomb_archive = tmp.join("bomb.tar");
        let (b_code, _, _) = run_cli(&[
            "bsdtar",
            "-cf",
            bomb_archive.to_str().unwrap(),
            "-P",
            "-s",
            "/.*/~~~~~~~~/b",
            "-s",
            "/.*/~~~~~~~~/b",
            "-s",
            "/.*/~~~~~~~~/b",
            "-s",
            "/.*/~~~~~~~~/b",
            "-s",
            "/.*/~~~~~~~~/b",
            "-s",
            "/.*/~~~~~~~~/b",
            file.to_str().unwrap(),
        ]);
        assert_eq!(b_code, 0);
        let bomb_summary = inspect_archive(&bomb_archive, None);
        assert!(
            bomb_summary.entries.is_empty(),
            "oversized substituted entry should be skipped cleanly"
        );
    }

    #[test]
    fn cleanup_zeroizes_sensitive_state_and_exit_code_mapping_is_safe() {
        let mut bsdtar = Bsdtar::new();
        bsdtar.passphrase = Some(Zeroizing::new("secret".to_owned()));
        bsdtar.ppbuff = Some(Zeroizing::new("prompted".to_owned()));
        bsdtar.file_mode = Some(lafe_setmode("u+rw").unwrap());
        subst::add_substitution(&mut bsdtar, "/a/b/").unwrap();
        assert!(bsdtar.substitution.is_some());

        cleanup_bsdtar(&mut bsdtar);
        assert!(bsdtar.passphrase.is_none());
        assert!(bsdtar.ppbuff.is_none());
        assert!(bsdtar.file_mode.is_none());
        assert!(bsdtar.substitution.is_none());

        assert_eq!(exit_code_from_i32(0), ExitCode::SUCCESS);
        assert_eq!(exit_code_from_i32(1), ExitCode::from(1));
        assert_eq!(exit_code_from_i32(-1), ExitCode::from(1));
        assert_eq!(exit_code_from_i32(256), ExitCode::from(1));
    }
}
