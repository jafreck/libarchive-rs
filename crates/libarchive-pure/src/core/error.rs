//! Status codes, errno constants, and structured error types matching libarchive 3.8.12.

use std::fmt;
use std::io;
use std::sync::Arc;

use rustix::io::Errno;

/// Found end of archive (`ARCHIVE_EOF`).
pub const ARCHIVE_EOF: i32 = 1;
/// Operation was successful (`ARCHIVE_OK`).
pub const ARCHIVE_OK: i32 = 0;
/// Retry might succeed (`ARCHIVE_RETRY`).
pub const ARCHIVE_RETRY: i32 = -10;
/// Partial success (`ARCHIVE_WARN`).
pub const ARCHIVE_WARN: i32 = -20;
/// Current operation cannot complete (`ARCHIVE_FAILED`).
pub const ARCHIVE_FAILED: i32 = -25;
/// No more operations are possible (`ARCHIVE_FATAL`).
pub const ARCHIVE_FATAL: i32 = -30;

/// Unknown or unclassified error (`ARCHIVE_ERRNO_MISC`).
pub const ARCHIVE_ERRNO_MISC: i32 = -1;

/// Illegal usage of the library (`ARCHIVE_ERRNO_PROGRAMMER`).
pub const ARCHIVE_ERRNO_PROGRAMMER: i32 = Errno::INVAL.raw_os_error();

/// Unrecognized or invalid file format (`ARCHIVE_ERRNO_FILE_FORMAT`).
///
/// Matches `archive_platform.h`: `EFTYPE` on BSD/macOS where available,
/// otherwise `EILSEQ`.
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    target_os = "ios",
))]
pub const ARCHIVE_ERRNO_FILE_FORMAT: i32 = 79; // EFTYPE on BSD/macOS

/// Unrecognized or invalid file format (`ARCHIVE_ERRNO_FILE_FORMAT`).
#[cfg(not(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    target_os = "ios",
)))]
pub const ARCHIVE_ERRNO_FILE_FORMAT: i32 = Errno::ILSEQ.raw_os_error();

/// Standard libarchive operation return status.
///
/// Numeric discriminants match `archive.h` (`ARCHIVE_EOF`, `ARCHIVE_OK`,
/// `ARCHIVE_RETRY`, `ARCHIVE_WARN`, `ARCHIVE_FAILED`, `ARCHIVE_FATAL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(i32)]
#[non_exhaustive]
pub enum ArchiveStatus {
    /// No more operations are possible (`ARCHIVE_FATAL = -30`).
    Fatal = ARCHIVE_FATAL,
    /// Current operation cannot complete (`ARCHIVE_FAILED = -25`).
    Failed = ARCHIVE_FAILED,
    /// Partial success (`ARCHIVE_WARN = -20`).
    Warn = ARCHIVE_WARN,
    /// Retry might succeed (`ARCHIVE_RETRY = -10`).
    Retry = ARCHIVE_RETRY,
    /// Operation was successful (`ARCHIVE_OK = 0`).
    Ok = ARCHIVE_OK,
    /// Found end of archive (`ARCHIVE_EOF = 1`).
    Eof = ARCHIVE_EOF,
}

impl ArchiveStatus {
    /// Return the exact `archive.h` numeric code.
    #[inline]
    pub const fn code(self) -> i32 {
        self as i32
    }

    /// Convert a raw `archive.h` status code into an [`ArchiveStatus`].
    #[inline]
    pub const fn from_code(code: i32) -> Option<Self> {
        match code {
            ARCHIVE_EOF => Some(Self::Eof),
            ARCHIVE_OK => Some(Self::Ok),
            ARCHIVE_RETRY => Some(Self::Retry),
            ARCHIVE_WARN => Some(Self::Warn),
            ARCHIVE_FAILED => Some(Self::Failed),
            ARCHIVE_FATAL => Some(Self::Fatal),
            _ => None,
        }
    }

    /// Returns `true` if the status is [`ArchiveStatus::Ok`].
    #[inline]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }

    /// Returns `true` if the status is [`ArchiveStatus::Eof`].
    #[inline]
    pub const fn is_eof(self) -> bool {
        matches!(self, Self::Eof)
    }

    /// Returns `true` if the status is [`ArchiveStatus::Warn`].
    #[inline]
    pub const fn is_warn(self) -> bool {
        matches!(self, Self::Warn)
    }

    /// Returns `true` if the status is [`ArchiveStatus::Fatal`].
    #[inline]
    pub const fn is_fatal(self) -> bool {
        matches!(self, Self::Fatal)
    }

    /// Returns `true` if the status represents an error or warning (`code < 0`).
    #[inline]
    pub const fn is_error(self) -> bool {
        self.code() < 0
    }

    /// Combine two statuses, keeping the more severe (numerically smaller) one.
    ///
    /// Mirrors `err_combine(a, b)` from `archive_private.h`: `((a) < (b) ? (a) : (b))`.
    #[inline]
    pub const fn combine(self, other: Self) -> Self {
        if self.code() < other.code() {
            self
        } else {
            other
        }
    }
}

impl Default for ArchiveStatus {
    #[inline]
    fn default() -> Self {
        Self::Ok
    }
}

impl From<ArchiveStatus> for i32 {
    #[inline]
    fn from(status: ArchiveStatus) -> Self {
        status.code()
    }
}

impl TryFrom<i32> for ArchiveStatus {
    type Error = i32;

    #[inline]
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        Self::from_code(value).ok_or(value)
    }
}

impl fmt::Display for ArchiveStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Eof => "ARCHIVE_EOF",
            Self::Ok => "ARCHIVE_OK",
            Self::Retry => "ARCHIVE_RETRY",
            Self::Warn => "ARCHIVE_WARN",
            Self::Failed => "ARCHIVE_FAILED",
            Self::Fatal => "ARCHIVE_FATAL",
        };
        f.write_str(name)
    }
}

/// Combine two [`ArchiveStatus`] values, keeping the more severe one.
///
/// Mirrors `err_combine(a, b)` in `archive_private.h`.
#[inline]
pub const fn err_combine(a: ArchiveStatus, b: ArchiveStatus) -> ArchiveStatus {
    a.combine(b)
}

/// Combine two raw libarchive status codes, keeping the smaller (more severe) one.
#[inline]
pub const fn err_combine_code(a: i32, b: i32) -> i32 {
    if a < b {
        a
    } else {
        b
    }
}

/// High-level error classification for matching on [`ArchiveError`] without
/// inspecting raw POSIX `errno` values or error strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Underlying operating system or I/O error.
    Io,
    /// Malformed, corrupt, truncated, or unrecognized archive format or filter stream.
    InvalidFormat,
    /// An encrypted archive or entry requires a passphrase, or the supplied passphrase failed.
    PassphraseRequired,
    /// Requested format, filter, compression method, or feature is unsupported.
    Unsupported,
    /// Invalid arguments or invalid API state transition.
    InvalidInput,
    /// Permission denied by the operating system or security policy.
    PermissionDenied,
    /// Referenced file or path does not exist.
    NotFound,
    /// Target file or directory already exists.
    AlreadyExists,
    /// Unclassified archive error.
    Other,
}

fn classify_error_kind(errno: i32, message: &str) -> ErrorKind {
    if errno == ARCHIVE_ERRNO_FILE_FORMAT {
        return ErrorKind::InvalidFormat;
    }
    if errno == Errno::NOENT.raw_os_error() {
        return ErrorKind::NotFound;
    }
    if errno == Errno::ACCESS.raw_os_error() || errno == Errno::PERM.raw_os_error() {
        return ErrorKind::PermissionDenied;
    }
    if errno == Errno::EXIST.raw_os_error() {
        return ErrorKind::AlreadyExists;
    }
    if errno == ARCHIVE_ERRNO_PROGRAMMER {
        return ErrorKind::InvalidInput;
    }
    let lower = message.to_ascii_lowercase();
    if lower.contains("passphrase") || lower.contains("password") {
        return ErrorKind::PassphraseRequired;
    }
    if lower.contains("unsupported") {
        return ErrorKind::Unsupported;
    }
    if errno > 0 {
        return ErrorKind::Io;
    }
    ErrorKind::Other
}

/// Structured error returned by all fallible `libarchive-pure` operations.
#[derive(Debug, Clone)]
pub struct ArchiveError {
    status: ArchiveStatus,
    errno: i32,
    kind: ErrorKind,
    message: String,
    source: Option<Arc<io::Error>>,
}

impl PartialEq for ArchiveError {
    fn eq(&self, other: &Self) -> bool {
        self.status == other.status
            && self.errno == other.errno
            && self.kind == other.kind
            && self.message == other.message
    }
}

impl Eq for ArchiveError {}

impl ArchiveError {
    /// Create a new [`ArchiveError`] with explicit status, errno, and message.
    pub fn new(status: ArchiveStatus, errno: i32, message: impl Into<String>) -> Self {
        let message = message.into();
        let kind = classify_error_kind(errno, &message);
        Self {
            status,
            errno,
            kind,
            message,
            source: None,
        }
    }

    /// Create a retryable error (`ARCHIVE_RETRY`).
    pub fn retry(errno: i32, message: impl Into<String>) -> Self {
        Self::new(ArchiveStatus::Retry, errno, message)
    }

    /// Create a warning error (`ARCHIVE_WARN`).
    pub fn warn(errno: i32, message: impl Into<String>) -> Self {
        Self::new(ArchiveStatus::Warn, errno, message)
    }

    /// Create a non-fatal operation failure (`ARCHIVE_FAILED`).
    pub fn failed(errno: i32, message: impl Into<String>) -> Self {
        Self::new(ArchiveStatus::Failed, errno, message)
    }

    /// Create a fatal archive error (`ARCHIVE_FATAL`).
    pub fn fatal(errno: i32, message: impl Into<String>) -> Self {
        Self::new(ArchiveStatus::Fatal, errno, message)
    }

    /// Create a fatal file-format error (`ARCHIVE_FATAL`, `ARCHIVE_ERRNO_FILE_FORMAT`).
    pub fn file_format(message: impl Into<String>) -> Self {
        Self::new(ArchiveStatus::Fatal, ARCHIVE_ERRNO_FILE_FORMAT, message)
            .with_kind(ErrorKind::InvalidFormat)
    }

    /// Create a warning file-format error (`ARCHIVE_WARN`, `ARCHIVE_ERRNO_FILE_FORMAT`).
    pub fn file_format_warn(message: impl Into<String>) -> Self {
        Self::new(ArchiveStatus::Warn, ARCHIVE_ERRNO_FILE_FORMAT, message)
            .with_kind(ErrorKind::InvalidFormat)
    }

    /// Create a failed file-format error (`ARCHIVE_FAILED`, `ARCHIVE_ERRNO_FILE_FORMAT`).
    pub fn file_format_failed(message: impl Into<String>) -> Self {
        Self::new(ArchiveStatus::Failed, ARCHIVE_ERRNO_FILE_FORMAT, message)
            .with_kind(ErrorKind::InvalidFormat)
    }

    /// Create a programmer-error diagnostic (`ARCHIVE_FATAL`, `ARCHIVE_ERRNO_PROGRAMMER`).
    pub fn programmer(message: impl Into<String>) -> Self {
        Self::new(ArchiveStatus::Fatal, ARCHIVE_ERRNO_PROGRAMMER, message)
            .with_kind(ErrorKind::InvalidInput)
    }

    /// Create an unclassified error (`ARCHIVE_ERRNO_MISC`).
    pub fn misc(status: ArchiveStatus, message: impl Into<String>) -> Self {
        Self::new(status, ARCHIVE_ERRNO_MISC, message)
    }

    /// Create a structured unsupported-feature error (`ARCHIVE_FAILED`, `ARCHIVE_ERRNO_MISC`).
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ArchiveStatus::Failed, ARCHIVE_ERRNO_MISC, message)
            .with_kind(ErrorKind::Unsupported)
    }

    /// Create a passphrase-required error (`ARCHIVE_FAILED`, `ARCHIVE_ERRNO_MISC`).
    pub fn passphrase_required(message: impl Into<String>) -> Self {
        Self::new(ArchiveStatus::Failed, ARCHIVE_ERRNO_MISC, message)
            .with_kind(ErrorKind::PassphraseRequired)
    }

    /// Create an error from a [`std::io::Error`] with a chosen severity status.
    pub fn from_io(status: ArchiveStatus, err: &io::Error) -> Self {
        let errno = err.raw_os_error().unwrap_or(ARCHIVE_ERRNO_MISC);
        let kind = match err.kind() {
            io::ErrorKind::NotFound => ErrorKind::NotFound,
            io::ErrorKind::PermissionDenied => ErrorKind::PermissionDenied,
            io::ErrorKind::AlreadyExists => ErrorKind::AlreadyExists,
            io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
            io::ErrorKind::InvalidData => ErrorKind::InvalidFormat,
            _ => ErrorKind::Io,
        };
        Self {
            status,
            errno,
            kind,
            message: err.to_string(),
            source: None,
        }
    }

    /// Create an error from a [`std::io::Error`] with contextual prefix.
    pub fn from_io_with_context(
        status: ArchiveStatus,
        context: impl fmt::Display,
        err: &io::Error,
    ) -> Self {
        let mut out = Self::from_io(status, err);
        out.message = format!("{context}: {err}");
        out
    }

    /// Return the high-level [`ErrorKind`] of this error.
    #[inline]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Return the severity status of this error.
    #[inline]
    pub const fn status(&self) -> ArchiveStatus {
        self.status
    }

    /// Return the errno code associated with this error.
    #[inline]
    pub const fn errno(&self) -> i32 {
        self.errno
    }

    /// Return the human-readable error message.
    #[inline]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns `true` if this error is fatal (`ArchiveStatus::Fatal`).
    #[inline]
    pub const fn is_fatal(&self) -> bool {
        self.status.is_fatal()
    }

    /// Returns `true` if this error is a warning (`ArchiveStatus::Warn`).
    #[inline]
    pub const fn is_warn(&self) -> bool {
        self.status.is_warn()
    }

    /// Return a copy of this error with an updated status.
    #[inline]
    pub fn with_status(mut self, status: ArchiveStatus) -> Self {
        self.status = status;
        self
    }

    /// Return a copy of this error with an explicit [`ErrorKind`].
    #[inline]
    pub fn with_kind(mut self, kind: ErrorKind) -> Self {
        self.kind = kind;
        self
    }
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            write!(f, "{} (errno {})", self.status, self.errno)
        } else {
            f.write_str(&self.message)
        }
    }
}

impl std::error::Error for ArchiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<io::Error> for ArchiveError {
    fn from(err: io::Error) -> Self {
        let mut out = Self::from_io(ArchiveStatus::Fatal, &err);
        out.source = Some(Arc::new(err));
        out
    }
}

impl From<Errno> for ArchiveError {
    fn from(errno: Errno) -> Self {
        let io_err = io::Error::from(errno);
        Self::new(
            ArchiveStatus::Fatal,
            errno.raw_os_error(),
            io_err.to_string(),
        )
    }
}

impl From<ArchiveError> for io::Error {
    fn from(err: ArchiveError) -> Self {
        let kind = match err.errno {
            e if e == Errno::NOENT.raw_os_error() => io::ErrorKind::NotFound,
            e if e == Errno::ACCESS.raw_os_error() || e == Errno::PERM.raw_os_error() => {
                io::ErrorKind::PermissionDenied
            }
            e if e == Errno::EXIST.raw_os_error() => io::ErrorKind::AlreadyExists,
            e if e == Errno::INVAL.raw_os_error() => io::ErrorKind::InvalidInput,
            e if e == Errno::INTR.raw_os_error() => io::ErrorKind::Interrupted,
            e if e == Errno::PIPE.raw_os_error() => io::ErrorKind::BrokenPipe,
            e if e == ARCHIVE_ERRNO_FILE_FORMAT => io::ErrorKind::InvalidData,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, err)
    }
}

/// Convenience result alias for fallible libarchive operations.
pub type ArchiveResult<T> = Result<T, ArchiveError>;

/// Per-archive stored error state matching `archive_errno`, `archive_error_string`,
/// `archive_set_error`, `archive_clear_error`, and `archive_copy_error`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ErrorState {
    errno: i32,
    message: Option<String>,
}

impl ErrorState {
    /// Create a cleared error state.
    #[inline]
    pub const fn new() -> Self {
        Self {
            errno: 0,
            message: None,
        }
    }

    /// Return the stored errno (`archive_errno`).
    #[inline]
    pub const fn errno(&self) -> i32 {
        self.errno
    }

    /// Return the stored error message (`archive_error_string`).
    ///
    /// Matches `archive_util.c`: returns `None` when unset or empty.
    #[inline]
    pub fn error_string(&self) -> Option<&str> {
        match self.message.as_deref() {
            Some(s) if !s.is_empty() => Some(s),
            _ => None,
        }
    }

    /// Set the stored errno and error message (`archive_set_error`).
    pub fn set(&mut self, errno: i32, message: Option<String>) {
        self.errno = errno;
        self.message = message;
    }

    /// Set the stored errno and non-empty message string.
    pub fn set_message(&mut self, errno: i32, message: impl Into<String>) {
        self.errno = errno;
        self.message = Some(message.into());
    }

    /// Populate from an [`ArchiveError`].
    pub fn set_from_error(&mut self, err: &ArchiveError) {
        self.errno = err.errno();
        self.message = if err.message().is_empty() {
            None
        } else {
            Some(err.message().to_owned())
        };
    }

    /// Clear errno and error string (`archive_clear_error`).
    pub fn clear(&mut self) {
        self.errno = 0;
        self.message = None;
    }

    /// Copy error state from another [`ErrorState`] (`archive_copy_error`).
    pub fn copy_from(&mut self, src: &Self) {
        self.errno = src.errno;
        self.message = src.message.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes_match_archive_h() {
        assert_eq!(ArchiveStatus::Eof.code(), 1);
        assert_eq!(ArchiveStatus::Ok.code(), 0);
        assert_eq!(ArchiveStatus::Retry.code(), -10);
        assert_eq!(ArchiveStatus::Warn.code(), -20);
        assert_eq!(ArchiveStatus::Failed.code(), -25);
        assert_eq!(ArchiveStatus::Fatal.code(), -30);

        for status in [
            ArchiveStatus::Eof,
            ArchiveStatus::Ok,
            ArchiveStatus::Retry,
            ArchiveStatus::Warn,
            ArchiveStatus::Failed,
            ArchiveStatus::Fatal,
        ] {
            assert_eq!(ArchiveStatus::from_code(status.code()), Some(status));
            assert_eq!(ArchiveStatus::try_from(status.code()), Ok(status));
            assert_eq!(i32::from(status), status.code());
        }
        assert_eq!(ArchiveStatus::from_code(42), None);
        assert_eq!(ArchiveStatus::try_from(-99), Err(-99));
    }

    #[test]
    fn err_combine_picks_most_severe() {
        assert_eq!(
            err_combine(ArchiveStatus::Eof, ArchiveStatus::Ok),
            ArchiveStatus::Ok
        );
        assert_eq!(
            err_combine(ArchiveStatus::Ok, ArchiveStatus::Warn),
            ArchiveStatus::Warn
        );
        assert_eq!(
            err_combine(ArchiveStatus::Warn, ArchiveStatus::Failed),
            ArchiveStatus::Failed
        );
        assert_eq!(
            err_combine(ArchiveStatus::Failed, ArchiveStatus::Fatal),
            ArchiveStatus::Fatal
        );
        assert_eq!(
            err_combine(ArchiveStatus::Fatal, ArchiveStatus::Ok),
            ArchiveStatus::Fatal
        );
        assert_eq!(err_combine_code(ARCHIVE_WARN, ARCHIVE_FATAL), ARCHIVE_FATAL);
        assert_eq!(err_combine_code(ARCHIVE_OK, ARCHIVE_RETRY), ARCHIVE_RETRY);
    }

    #[test]
    fn error_state_matches_archive_util_semantics() {
        let mut st = ErrorState::new();
        assert_eq!(st.errno(), 0);
        assert_eq!(st.error_string(), None);

        st.set_message(ARCHIVE_ERRNO_FILE_FORMAT, "");
        assert_eq!(st.errno(), ARCHIVE_ERRNO_FILE_FORMAT);
        assert_eq!(st.error_string(), None);

        st.set_message(ARCHIVE_ERRNO_MISC, "corrupted header");
        assert_eq!(st.errno(), ARCHIVE_ERRNO_MISC);
        assert_eq!(st.error_string(), Some("corrupted header"));

        let mut dst = ErrorState::new();
        dst.copy_from(&st);
        assert_eq!(dst.errno(), ARCHIVE_ERRNO_MISC);
        assert_eq!(dst.error_string(), Some("corrupted header"));

        st.clear();
        assert_eq!(st.errno(), 0);
        assert_eq!(st.error_string(), None);
    }

    #[test]
    fn io_error_roundtrip_preserves_kind_and_message() {
        let err = ArchiveError::file_format("invalid tar header");
        assert!(err.is_fatal());
        assert_eq!(err.errno(), ARCHIVE_ERRNO_FILE_FORMAT);
        let io_err: io::Error = err.into();
        assert_eq!(io_err.kind(), io::ErrorKind::InvalidData);
        assert!(io_err.to_string().contains("invalid tar header"));

        let raw_io = io::Error::from_raw_os_error(Errno::NOENT.raw_os_error());
        let converted = ArchiveError::from(raw_io);
        assert_eq!(converted.errno(), Errno::NOENT.raw_os_error());
        assert!(converted.is_fatal());
    }
}
