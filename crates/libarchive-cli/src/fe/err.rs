//! Program-name tracking and diagnostic warning/error formatting.
//!
//! Mirrors `libarchive_fe/lafe_err.c` and `libarchive_fe/lafe_err.h`.

use std::fmt;
use std::io::{self, Write};
use std::sync::RwLock;

static PROGNAME: RwLock<Option<String>> = RwLock::new(None);

/// Extract the basename from a program invocation path, matching
/// `lafe_setprogname` in `lafe_err.c`.
fn extract_basename<'a>(name: Option<&'a str>, default_name: &'a str) -> &'a str {
    let raw = name.unwrap_or(default_name);

    #[cfg(windows)]
    let sep_idx = match (raw.rfind('\\'), raw.rfind('/')) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    #[cfg(not(windows))]
    let sep_idx = raw.rfind('/');

    match sep_idx {
        Some(idx) => &raw[idx + 1..],
        None => raw,
    }
}

/// Set the program name used as the prefix for diagnostic messages.
///
/// If `name` is `None`, `default_name` is used instead. Leading directory
/// components are stripped so only the basename is retained.
pub fn lafe_setprogname(name: Option<&str>, default_name: &str) {
    let basename = extract_basename(name, default_name).to_owned();
    let mut guard = PROGNAME.write().unwrap_or_else(|e| e.into_inner());
    *guard = Some(basename);
}

/// Return the currently configured program name, or an empty string if
/// [`lafe_setprogname`] has not been called yet.
pub fn lafe_getprogname() -> String {
    let guard = PROGNAME.read().unwrap_or_else(|e| e.into_inner());
    guard.clone().unwrap_or_default()
}

/// Format a POSIX `errno` value into its human-readable error message
/// (equivalent to C's `strerror(code)` without Rust's ` (os error N)` suffix).
pub fn errno_message(code: i32) -> String {
    let errno = rustix::io::Errno::from_raw_os_error(code);
    let msg = errno.to_string();
    // On platforms where `Display` falls back to `std::io::Error` style
    // `"<message> (os error <N>)"`, strip the trailing suffix to match C `strerror`.
    if let Some(stripped) = strip_os_error_suffix(&msg) {
        stripped.to_owned()
    } else {
        msg
    }
}

fn strip_os_error_suffix(s: &str) -> Option<&str> {
    let prefix = s.strip_suffix(')')?;
    let (head, tail) = prefix.rsplit_once(" (os error ")?;
    if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        Some(head)
    } else {
        None
    }
}

/// Format a diagnostic line matching `lafe_vwarnc`:
/// - `code == 0`: `"{progname}: {msg}\n"`
/// - `code != 0`: `"{progname}: {msg}: {strerror(code)}\n"`
pub fn format_warnc(progname: &str, code: i32, msg: impl fmt::Display) -> String {
    if code != 0 {
        format!("{progname}: {msg}: {}\n", errno_message(code))
    } else {
        format!("{progname}: {msg}\n")
    }
}

/// Write a formatted diagnostic message to the given writer using the current
/// program name.
pub fn lafe_warnc_to<W: Write>(
    writer: &mut W,
    code: i32,
    msg: impl fmt::Display,
) -> io::Result<()> {
    let progname = lafe_getprogname();
    let line = format_warnc(&progname, code, msg);
    writer.write_all(line.as_bytes())
}

/// Print a warning diagnostic to stderr, matching C `lafe_warnc(code, fmt, ...)`.
pub fn lafe_warnc(code: i32, msg: impl fmt::Display) {
    let mut stderr = io::stderr().lock();
    let _ = lafe_warnc_to(&mut stderr, code, msg);
}

/// Print an error diagnostic to stderr and terminate the process with exit
/// status `eval`, matching C `lafe_errc(eval, code, fmt, ...)`.
pub fn lafe_errc(eval: i32, code: i32, msg: impl fmt::Display) -> ! {
    lafe_warnc(code, msg);
    std::process::exit(eval);
}

/// Write a warning diagnostic for a [`std::io::Error`] to the given writer.
///
/// If the error carries a raw OS error code, it is formatted identically to
/// `lafe_warnc(errno, msg)`. Otherwise, the error's display text is appended.
pub fn lafe_warn_io_to<W: Write>(
    writer: &mut W,
    err: &io::Error,
    msg: impl fmt::Display,
) -> io::Result<()> {
    if let Some(code) = err.raw_os_error() {
        lafe_warnc_to(writer, code, msg)
    } else {
        lafe_warnc_to(writer, 0, format_args!("{msg}: {err}"))
    }
}

/// Print a warning diagnostic for a [`std::io::Error`] to stderr.
pub fn lafe_warn_io(err: &io::Error, msg: impl fmt::Display) {
    let mut stderr = io::stderr().lock();
    let _ = lafe_warn_io_to(&mut stderr, err, msg);
}

/// Print an error diagnostic for a [`std::io::Error`] to stderr and exit with `eval`.
pub fn lafe_err_io(eval: i32, err: &io::Error, msg: impl fmt::Display) -> ! {
    lafe_warn_io(err, msg);
    std::process::exit(eval);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Serialize tests that touch the process-global PROGNAME state.
    static PROGNAME_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn basename_extraction_handles_paths_and_defaults() {
        assert_eq!(extract_basename(None, "bsdtar"), "bsdtar");
        assert_eq!(extract_basename(Some("bsdtar"), "fallback"), "bsdtar");
        assert_eq!(
            extract_basename(Some("/usr/local/bin/bsdtar"), "fallback"),
            "bsdtar"
        );
        assert_eq!(extract_basename(Some("./bsdcpio"), "fallback"), "bsdcpio");
        assert_eq!(extract_basename(Some("/trailing/slash/"), "fallback"), "");
        assert_eq!(extract_basename(None, "/opt/bin/bsdcat"), "bsdcat");
    }

    #[test]
    fn set_and_get_progname_round_trip() {
        let _lock = PROGNAME_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lafe_setprogname(Some("/usr/bin/bsdtar"), "default");
        assert_eq!(lafe_getprogname(), "bsdtar");

        lafe_setprogname(None, "bsdcpio");
        assert_eq!(lafe_getprogname(), "bsdcpio");
    }

    #[test]
    fn format_warnc_without_errno() {
        let formatted = format_warnc("bsdtar", 0, format_args!("Skipping {}", "foo.txt"));
        assert_eq!(formatted, "bsdtar: Skipping foo.txt\n");
    }

    #[test]
    fn format_warnc_with_errno_matches_strerror_style() {
        let code = rustix::io::Errno::NOENT.raw_os_error();
        let formatted = format_warnc("bsdtar", code, "Couldn't open missing.tar");
        assert!(
            formatted.starts_with("bsdtar: Couldn't open missing.tar: "),
            "unexpected prefix: {formatted:?}"
        );
        assert!(formatted.ends_with('\n'));
        assert!(
            !formatted.contains("(os error"),
            "should not contain Rust os error suffix: {formatted:?}"
        );
        let lower = formatted.to_ascii_lowercase();
        assert!(
            lower.contains("no such file"),
            "expected ENOENT description, got: {formatted:?}"
        );
    }

    #[test]
    fn lafe_warnc_to_writes_prefixed_line() {
        let _lock = PROGNAME_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lafe_setprogname(Some("/bin/bsdcat"), "bsdcat");

        let mut out = Vec::new();
        lafe_warnc_to(&mut out, 0, "unexpected EOF").unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "bsdcat: unexpected EOF\n");
    }

    #[test]
    fn lafe_warn_io_to_handles_os_and_custom_errors() {
        let _lock = PROGNAME_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        lafe_setprogname(Some("bsdunzip"), "bsdunzip");

        let os_err = io::Error::from_raw_os_error(rustix::io::Errno::ACCESS.raw_os_error());
        let mut out = Vec::new();
        lafe_warn_io_to(&mut out, &os_err, "Cannot open secret.zip").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("bsdunzip: Cannot open secret.zip: "));
        assert!(!text.contains("(os error"));

        let custom_err = io::Error::new(io::ErrorKind::InvalidData, "corrupt header");
        let mut out2 = Vec::new();
        lafe_warn_io_to(&mut out2, &custom_err, "Failed to read").unwrap();
        assert_eq!(
            String::from_utf8(out2).unwrap(),
            "bsdunzip: Failed to read: corrupt header\n"
        );
    }

    #[test]
    fn strip_os_error_suffix_edge_cases() {
        assert_eq!(
            strip_os_error_suffix("No such file or directory (os error 2)"),
            Some("No such file or directory")
        );
        assert_eq!(strip_os_error_suffix("No such file or directory"), None);
        assert_eq!(strip_os_error_suffix("Error (os error abc)"), None);
    }
}
