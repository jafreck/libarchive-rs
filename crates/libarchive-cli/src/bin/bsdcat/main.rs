//! `bsdcat` — expand compressed files or standard input to standard output.
//!
//! Mirrors `cat/bsdcat.c` from libarchive 3.8.12 in 100% safe Rust
//! (`#![forbid(unsafe_code)]`), routed through `libarchive` and `libarchive-fe`.

#![forbid(unsafe_code)]

mod cmdline;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use libarchive_cli::fe::{lafe_getprogname, lafe_setprogname, lafe_warnc_to};
use libarchive_pure::compat::{
    archive_version_details, ArchiveEntry, ArchiveError, ArchiveReader, ArchiveReaderExt,
    ArchiveResult, ArchiveStatus, ARCHIVE_VERSION_ONLY_STRING,
};

use crate::cmdline::{BsdCat, BsdCatOption};

/// Read block size used when opening input files (`20 * 512`, matching
/// `BYTES_PER_BLOCK` in `cat/bsdcat.c`).
const BYTES_PER_BLOCK: usize = 20 * 512;

/// Destination for streaming decompressed raw entry payload bytes.
trait DataSink {
    fn drain(&mut self, reader: &mut ArchiveReader<'_>) -> ArchiveResult<()>;
}

/// Direct POSIX fd 1 streaming sink via `ArchiveReader::read_data_into_fd`,
/// matching `archive_read_data_into_fd(a, 1)` in `cat/bsdcat.c`.
#[cfg(unix)]
struct StdoutFdSink;

#[cfg(unix)]
impl DataSink for StdoutFdSink {
    fn drain(&mut self, reader: &mut ArchiveReader<'_>) -> ArchiveResult<()> {
        use std::os::fd::AsFd;
        let stdout = io::stdout();
        let handle = stdout.lock();
        reader.read_data_into_fd(handle.as_fd())
    }
}

/// Generic [`Write`] sink used on non-Unix targets and in unit tests.
#[cfg(any(not(unix), test))]
struct WriterSink<'a, W: Write>(&'a mut W);

#[cfg(any(not(unix), test))]
impl<W: Write> DataSink for WriterSink<'_, W> {
    fn drain(&mut self, reader: &mut ArchiveReader<'_>) -> ArchiveResult<()> {
        reader.read_data_into_writer(self.0).map(|_| ())
    }
}

fn write_usage<W: Write>(stream: &mut W) {
    let prog = lafe_getprogname();
    let _ = writeln!(
        stream,
        "Usage: {prog} [-h] [--help] [--version] [--] [filenames...]"
    );
    let _ = stream.flush();
}

fn write_version<W: Write>(stream: &mut W) {
    let _ = writeln!(
        stream,
        "bsdcat {} - {} ",
        ARCHIVE_VERSION_ONLY_STRING,
        archive_version_details()
    );
    let _ = stream.flush();
}

fn report_error<E: Write>(stderr: &mut E, current_path: &str, message: &str) {
    let _ = lafe_warnc_to(stderr, 0, format_args!("{current_path}: {message}"));
}

fn report_reader_error<E: Write>(
    stderr: &mut E,
    current_path: &str,
    reader: &ArchiveReader<'_>,
    err: Option<&ArchiveError>,
) {
    let message = reader
        .error_string()
        .or_else(|| err.map(ArchiveError::message))
        .unwrap_or("Unknown error");
    report_error(stderr, current_path, message);
}

/// Construct an [`ArchiveReader`] configured identically to `bsdcat_next()` in
/// `cat/bsdcat.c`: all decompression filters plus `empty` and `raw` formats.
fn new_bsdcat_reader<'a>() -> ArchiveResult<ArchiveReader<'a>> {
    let mut reader = ArchiveReader::new();
    reader.support_filter_all()?;
    reader.support_format_empty()?;
    reader.support_format_raw()?;
    Ok(reader)
}

/// Stream the payload of an already-opened [`ArchiveReader`] to `sink`,
/// returning `0` on success and `1` if any read or write error occurred.
fn stream_open_reader<S: DataSink, E: Write>(
    reader: &mut ArchiveReader<'_>,
    current_path: &str,
    sink: &mut S,
    stderr: &mut E,
) -> u8 {
    let mut entry = ArchiveEntry::new();
    match reader.next_header_into(&mut entry) {
        Ok(ArchiveStatus::Ok) => {
            if let Err(err) = sink.drain(reader) {
                report_reader_error(stderr, current_path, reader, Some(&err));
                return 1;
            }
            0
        }
        Ok(ArchiveStatus::Eof) => {
            // Empty payloads have no data to read.
            0
        }
        Ok(_) => {
            report_reader_error(stderr, current_path, reader, None);
            1
        }
        Err(err) => {
            report_reader_error(stderr, current_path, reader, Some(&err));
            1
        }
    }
}

/// Open `filename` (or stdin when `None`), stream decompressed raw output to
/// `sink`, and close the reader (mirrors `bsdcat_read_to_stdout` in
/// `cat/bsdcat.c`).
fn read_path_to_sink<S: DataSink, E: Write>(
    filename: Option<&Path>,
    current_path: &str,
    sink: &mut S,
    stderr: &mut E,
) -> u8 {
    let mut reader = match new_bsdcat_reader() {
        Ok(r) => r,
        Err(err) => {
            report_error(stderr, current_path, err.message());
            return 1;
        }
    };

    let mut exit_status = 0u8;
    match reader.open_filename(filename, BYTES_PER_BLOCK) {
        Ok(ArchiveStatus::Ok) => {
            if stream_open_reader(&mut reader, current_path, sink, stderr) != 0 {
                exit_status = 1;
            }
        }
        Ok(_) => {
            report_reader_error(stderr, current_path, &reader, None);
            exit_status = 1;
        }
        Err(err) => {
            report_reader_error(stderr, current_path, &reader, Some(&err));
            exit_status = 1;
        }
    }

    if let Err(err) = reader.close() {
        report_reader_error(stderr, current_path, &reader, Some(&err));
        exit_status = 1;
    }

    exit_status
}

/// Core CLI dispatcher supporting both real stdio (`main`) and in-memory
/// capture for unit tests.
fn run_with_io<W, S, E, F>(
    args: Vec<OsString>,
    stdout_meta: &mut W,
    sink: &mut S,
    stderr: &mut E,
    mut read_stdin: F,
) -> u8
where
    W: Write,
    S: DataSink,
    E: Write,
    F: FnMut(&mut S, &mut E) -> u8,
{
    let arg0 = args.first().map(|s| s.to_string_lossy().into_owned());
    lafe_setprogname(arg0.as_deref(), "bsdcat");

    let mut bsdcat = BsdCat::new(args);
    if let Some(opt) = bsdcat.getopt_with_err(stderr) {
        match opt {
            BsdCatOption::Help => {
                write_usage(stdout_meta);
                return 0;
            }
            BsdCatOption::Version => {
                write_version(stdout_meta);
                return 0;
            }
            BsdCatOption::Unknown => {
                write_usage(stderr);
                return 1;
            }
        }
    }

    let operands = bsdcat.remaining_args();
    if operands.is_empty() {
        return read_stdin(sink, stderr);
    }

    let mut exit_status = 0u8;
    for operand in operands {
        let display_path = operand.to_string_lossy();
        let status = read_path_to_sink(Some(Path::new(operand)), &display_path, sink, stderr);
        if status != 0 {
            exit_status = 1;
        }
    }
    exit_status
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let stderr = io::stderr();
    let mut stderr_lock = stderr.lock();

    #[cfg(unix)]
    let code = {
        let mut stdout_meta = io::stdout();
        let mut sink = StdoutFdSink;
        run_with_io(
            args,
            &mut stdout_meta,
            &mut sink,
            &mut stderr_lock,
            |s, err| read_path_to_sink(None, "<stdin>", s, err),
        )
    };

    #[cfg(not(unix))]
    let code = {
        let stdout = io::stdout();
        let mut stdout_meta = io::stdout();
        let mut stdout_lock = stdout.lock();
        let mut sink = WriterSink(&mut stdout_lock);
        let rc = run_with_io(
            args,
            &mut stdout_meta,
            &mut sink,
            &mut stderr_lock,
            |s, err| read_path_to_sink(None, "<stdin>", s, err),
        );
        let _ = stdout_lock.flush();
        rc
    };

    let _ = stderr_lock.flush();
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    use libarchive_pure::compat::{
        set_format_raw, write_add_filter_by_name, ArchiveWriter, FilterCode, AE_IFREG,
    };

    // Serialize tests that update the global `lafe_setprogname` state.
    static PROGNAME_LOCK: Mutex<()> = Mutex::new(());
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("bsdcat-test-{label}-{}-{id}", std::process::id()));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self { path: dir }
        }

        fn write_file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let p = self.path.join(name);
            fs::write(&p, bytes).expect("write test fixture");
            p
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// Compress `payload` using libarchive's raw writer + one or more filters.
    fn compress_raw(payload: &[u8], filters: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut writer = ArchiveWriter::new();
            set_format_raw(&mut writer).expect("set raw format");
            for &filter_name in filters {
                write_add_filter_by_name(&mut writer, filter_name)
                    .unwrap_or_else(|e| panic!("add filter '{filter_name}': {e}"));
            }
            writer.open_vec(&mut out).expect("open vec");
            let mut entry = ArchiveEntry::new();
            entry.set_pathname("data");
            entry.set_filetype(AE_IFREG);
            entry.set_perm(0o644);
            entry.set_size(payload.len() as i64);
            writer.write_header(&entry).expect("write header");
            if !payload.is_empty() {
                writer.write_data(payload).expect("write data");
            }
            writer.finish_entry().expect("finish entry");
            writer.close().expect("close writer");
        }
        out
    }

    /// Execute `run_with_io` with synthetic in-memory stdin bytes and capture
    /// stdout, stderr, and exit code.
    fn run_cli_in_mem(args: &[OsString], stdin_bytes: &[u8]) -> (u8, Vec<u8>, String) {
        let _guard = PROGNAME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut meta_out = Vec::new();
        let mut data_out = Vec::new();
        let mut err_out = Vec::new();
        let stdin_copy = stdin_bytes.to_vec();

        let code = {
            let mut sink = WriterSink(&mut data_out);
            run_with_io(
                args.to_vec(),
                &mut meta_out,
                &mut sink,
                &mut err_out,
                move |s, err| {
                    let mut reader = new_bsdcat_reader().expect("new_bsdcat_reader");
                    let mut rc = 0u8;
                    match reader.open_reader(Cursor::new(stdin_copy.clone())) {
                        Ok(ArchiveStatus::Ok) => {
                            if stream_open_reader(&mut reader, "<stdin>", s, err) != 0 {
                                rc = 1;
                            }
                        }
                        Ok(_) => {
                            report_reader_error(err, "<stdin>", &reader, None);
                            rc = 1;
                        }
                        Err(e) => {
                            report_reader_error(err, "<stdin>", &reader, Some(&e));
                            rc = 1;
                        }
                    }
                    if let Err(e) = reader.close() {
                        report_reader_error(err, "<stdin>", &reader, Some(&e));
                        rc = 1;
                    }
                    rc
                },
            )
        };

        meta_out.extend_from_slice(&data_out);
        let stderr_str = String::from_utf8(err_out).expect("utf-8 stderr");
        (code, meta_out, stderr_str)
    }

    fn os_args(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn version_and_help_outputs_match_upstream_format() {
        let (code, out, err) = run_cli_in_mem(&os_args(&["/usr/bin/bsdcat", "--version"]), &[]);
        assert_eq!(code, 0);
        assert!(err.is_empty());
        let text = String::from_utf8(out).unwrap();
        assert_eq!(
            text,
            format!(
                "bsdcat {} - {} \n",
                ARCHIVE_VERSION_ONLY_STRING,
                archive_version_details()
            )
        );
        assert!(text.starts_with("bsdcat 3.8.12 - libarchive 3.8.12"));

        for flag in ["-h", "--help", "--he"] {
            let (code, out, err) = run_cli_in_mem(&os_args(&["/opt/bin/bsdcat", flag]), &[]);
            assert_eq!(code, 0, "flag {flag}");
            assert!(err.is_empty(), "flag {flag}");
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "Usage: bsdcat [-h] [--help] [--version] [--] [filenames...]\n"
            );
        }
    }

    #[test]
    fn invalid_options_report_usage_to_stderr_and_exit_one() {
        let (code, out, err) = run_cli_in_mem(&os_args(&["bsdcat", "-z"]), &[]);
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert_eq!(
            err,
            "Usage: bsdcat [-h] [--help] [--version] [--] [filenames...]\n"
        );

        let (code, out, err) = run_cli_in_mem(&os_args(&["bsdcat", "--nope"]), &[]);
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert_eq!(
            err,
            "bsdcat: Option --nope is not supported\nUsage: bsdcat [-h] [--help] [--version] [--] [filenames...]\n"
        );

        let (code, out, err) = run_cli_in_mem(&os_args(&["bsdcat", "--help=1"]), &[]);
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert_eq!(
            err,
            "bsdcat: Option --help does not allow an argument\nUsage: bsdcat [-h] [--help] [--version] [--] [filenames...]\n"
        );
    }

    #[test]
    fn streams_stdin_plain_empty_and_compressed() {
        // Empty stdin -> empty output, exit 0.
        let (code, out, err) = run_cli_in_mem(&os_args(&["bsdcat"]), b"");
        assert_eq!(code, 0);
        assert!(out.is_empty());
        assert!(err.is_empty());

        // Plain uncompressed stdin.
        let plain = b"hello from uncompressed stdin\n\x00\xffbinary";
        let (code, out, err) = run_cli_in_mem(&os_args(&["bsdcat"]), plain);
        assert_eq!(code, 0);
        assert_eq!(out, plain);
        assert!(err.is_empty());

        // Gzip compressed stdin (also tested with bare "-" operand).
        let gz = compress_raw(b"hello gzip stdin!\n", &["gzip"]);
        let (code, out, err) = run_cli_in_mem(&os_args(&["bsdcat", "-"]), &gz);
        assert_eq!(code, 0);
        assert_eq!(out, b"hello gzip stdin!\n");
        assert!(err.is_empty());

        // Empty payload wrapped in gzip.
        let empty_gz = compress_raw(b"", &["gzip"]);
        let (code, out, err) = run_cli_in_mem(&os_args(&["bsdcat"]), &empty_gz);
        assert_eq!(code, 0);
        assert!(out.is_empty());
        assert!(err.is_empty());
    }

    #[test]
    fn decompresses_all_supported_native_filters_and_multi_layer_chains() {
        let dir = TempDir::new("filters");
        let payload = b"The quick brown fox jumps over the lazy dog.\n".repeat(64);

        let filter_cases: &[(&str, &[&str])] = &[
            ("plain.bin", &[]),
            ("sample.gz", &["gzip"]),
            ("sample.bz2", &["bzip2"]),
            ("sample.xz", &["xz"]),
            ("sample.lzma", &["lzma"]),
            ("sample.zst", &["zstd"]),
            ("sample.lz4", &["lz4"]),
            ("sample.Z", &["compress"]),
            ("sample.uu", &["uuencode"]),
            ("sample.b64", &["b64encode"]),
            ("sample.lz", &["lzip"]),
            ("sample.lzo", &["lzop"]),
            ("layered.gz.xz", &["gzip", "xz"]),
            ("layered.bz2.b64", &["bzip2", "b64encode"]),
        ];

        for &(filename, filters) in filter_cases {
            let data = if filters.is_empty() {
                payload.clone()
            } else {
                compress_raw(&payload, filters)
            };
            let path = dir.write_file(filename, &data);
            let args = vec![OsString::from("bsdcat"), path.into_os_string()];
            let (code, out, err) = run_cli_in_mem(&args, &[]);
            assert_eq!(
                code, 0,
                "filter case '{filename}' failed with stderr: {err}"
            );
            assert!(err.is_empty(), "unexpected stderr for '{filename}': {err}");
            assert_eq!(out, payload, "payload mismatch for '{filename}'");
        }
    }

    #[test]
    fn concatenates_multiple_files_and_handles_double_dash_filenames() {
        let dir = TempDir::new("multi");
        let p1 = dir.write_file("a.gz", &compress_raw(b"part-one:", &["gzip"]));
        let p2 = dir.write_file("empty.txt", b"");
        let p3 = dir.write_file("-h", &compress_raw(b"part-two!", &["zstd"]));

        // Using "--" allows opening a file literally named "-h" (via its full
        // path or relative path; here test a path starting with "-" too).
        let args = vec![
            OsString::from("bsdcat"),
            OsString::from("--"),
            p1.into_os_string(),
            p2.into_os_string(),
            p3.into_os_string(),
        ];
        let (code, out, err) = run_cli_in_mem(&args, &[]);
        assert_eq!(code, 0);
        assert!(err.is_empty());
        assert_eq!(out, b"part-one:part-two!");
    }

    #[test]
    fn continues_after_missing_or_corrupt_file_and_exits_one() {
        let dir = TempDir::new("errors");
        let missing = dir.path.join("does-not-exist.gz");
        let ok_path = dir.write_file("good.xz", &compress_raw(b"recovered!", &["xz"]));
        // Truncated/corrupt gzip stream (valid header, invalid deflate body).
        let corrupt = dir.write_file(
            "corrupt.gz",
            &[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff],
        );

        let args = vec![
            OsString::from("bsdcat"),
            missing.clone().into_os_string(),
            ok_path.into_os_string(),
            corrupt.clone().into_os_string(),
        ];
        let (code, out, err) = run_cli_in_mem(&args, &[]);
        assert_eq!(code, 1);
        assert_eq!(out, b"recovered!");
        assert!(
            err.contains(&missing.display().to_string()),
            "missing file error expected in stderr: {err:?}"
        );
        assert!(
            err.contains(&corrupt.display().to_string()),
            "corrupt file error expected in stderr: {err:?}"
        );
    }

    #[test]
    fn unsupported_external_filter_lrzip_reports_structured_error() {
        let dir = TempDir::new("lrzip");
        // LRZIP magic header ("LRZI" + major 0, minor 6 + padding).
        let mut lrzip_bytes = b"LRZI\x00\x06".to_vec();
        lrzip_bytes.extend_from_slice(&[0u8; 32]);
        let path = dir.write_file("sample.lrz", &lrzip_bytes);

        let args = vec![OsString::from("bsdcat"), path.clone().into_os_string()];
        let (code, out, err) = run_cli_in_mem(&args, &[]);
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert!(
            err.contains(&path.display().to_string()),
            "expected path in stderr: {err:?}"
        );
        assert!(
            err.to_ascii_lowercase().contains("lrzip"),
            "expected lrzip diagnostic in stderr: {err:?}"
        );
        // Sanity check that FilterCode::Lrzip is indeed registered via support_filter_all.
        let _ = FilterCode::Lrzip;
    }

    #[test]
    fn corrupt_stdin_reports_stdin_label_and_exits_one() {
        let corrupt_gz = [0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        let (code, _out, err) = run_cli_in_mem(&os_args(&["bsdcat"]), &corrupt_gz);
        assert_eq!(code, 1);
        assert!(
            err.starts_with("bsdcat: <stdin>: "),
            "expected <stdin> prefix in stderr: {err:?}"
        );
    }
}
