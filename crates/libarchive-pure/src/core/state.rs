//! Archive handle magic values, state machine bitmasks, base handle metadata,
//! and virtual accessor helpers matching `archive_private.h`,
//! `archive_check_magic.c`, `archive_util.c`, and `archive_virtual.c`.

use std::borrow::Cow;
use std::fmt;
use std::ops::{
    BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Not, Sub, SubAssign,
};

use crate::core::codes::{define_bitflags, FilterCode, FormatCode};
use crate::core::error::{ArchiveError, ArchiveResult, ErrorState, ARCHIVE_ERRNO_MISC};

// ---------------------------------------------------------------------------
// Handle magic numbers (archive_private.h)
// ---------------------------------------------------------------------------

pub const ARCHIVE_WRITE_MAGIC: u32 = 0xb0c5_c0de;
pub const ARCHIVE_READ_MAGIC: u32 = 0x00de_b0c5;
pub const ARCHIVE_WRITE_DISK_MAGIC: u32 = 0xc001_b0c5;
pub const ARCHIVE_READ_DISK_MAGIC: u32 = 0x0bad_b0c5;
pub const ARCHIVE_MATCH_MAGIC: u32 = 0x0cad_11c9;

/// Identifies the concrete kind of archive handle (`archive_private.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ArchiveMagic {
    /// Archive writer handle (`ARCHIVE_WRITE_MAGIC`).
    Write = ARCHIVE_WRITE_MAGIC,
    /// Archive reader handle (`ARCHIVE_READ_MAGIC`).
    Read = ARCHIVE_READ_MAGIC,
    /// Disk extractor handle (`ARCHIVE_WRITE_DISK_MAGIC`).
    WriteDisk = ARCHIVE_WRITE_DISK_MAGIC,
    /// Disk reader/traverser handle (`ARCHIVE_READ_DISK_MAGIC`).
    ReadDisk = ARCHIVE_READ_DISK_MAGIC,
    /// Entry matcher handle (`ARCHIVE_MATCH_MAGIC`).
    Match = ARCHIVE_MATCH_MAGIC,
}

impl ArchiveMagic {
    /// Return the exact `archive_private.h` magic number.
    #[inline]
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Convert a raw magic number into [`ArchiveMagic`].
    #[inline]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            ARCHIVE_WRITE_MAGIC => Some(Self::Write),
            ARCHIVE_READ_MAGIC => Some(Self::Read),
            ARCHIVE_WRITE_DISK_MAGIC => Some(Self::WriteDisk),
            ARCHIVE_READ_DISK_MAGIC => Some(Self::ReadDisk),
            ARCHIVE_MATCH_MAGIC => Some(Self::Match),
            _ => None,
        }
    }

    /// Return the handle name used in `archive_check_magic.c` diagnostics.
    #[inline]
    pub const fn handle_type_name(self) -> &'static str {
        match self {
            Self::Write => "archive_write",
            Self::Read => "archive_read",
            Self::WriteDisk => "archive_write_disk",
            Self::ReadDisk => "archive_read_disk",
            Self::Match => "archive_match",
        }
    }
}

impl fmt::Display for ArchiveMagic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.handle_type_name())
    }
}

// ---------------------------------------------------------------------------
// State bitmask constants (archive_private.h)
// ---------------------------------------------------------------------------

/// Newly created archive object, not yet opened.
pub const ARCHIVE_STATE_NEW: u32 = 0x01;
/// Archive is opened.
pub const ARCHIVE_STATE_OPEN: u32 = 0x02;
/// Archive is ready to read or write a header.
pub const ARCHIVE_STATE_HEADER: u32 = 0x04;
/// A header has been read/written; data operations are permitted.
pub const ARCHIVE_STATE_DATA: u32 = 0x08;
/// Following a failed header; data cannot be read, but next header may recover.
pub const ARCHIVE_STATE_DATA_RECOVERY: u32 = 0x10;
/// End-of-archive has been reached; client may only close or free.
pub const ARCHIVE_STATE_EOF: u32 = 0x20;
/// Archive is closed; client is only allowed to free.
pub const ARCHIVE_STATE_CLOSED: u32 = 0x40;
/// Archive is in a FATAL error state.
pub const ARCHIVE_STATE_FATAL: u32 = 0x8000;
/// Any valid (non-fatal) state (`0xFFFF & ~ARCHIVE_STATE_FATAL`).
pub const ARCHIVE_STATE_ANY: u32 = 0xFFFF & !ARCHIVE_STATE_FATAL;

define_bitflags! {
    /// Archive handle lifecycle state bitmask matching `ARCHIVE_STATE_*`.
    pub struct ArchiveState(u32) {
        const NEW = ARCHIVE_STATE_NEW;
        const OPEN = ARCHIVE_STATE_OPEN;
        const HEADER = ARCHIVE_STATE_HEADER;
        const DATA = ARCHIVE_STATE_DATA;
        const DATA_RECOVERY = ARCHIVE_STATE_DATA_RECOVERY;
        const EOF = ARCHIVE_STATE_EOF;
        const CLOSED = ARCHIVE_STATE_CLOSED;
        const FATAL = ARCHIVE_STATE_FATAL;
    }
}

impl ArchiveState {
    /// Any valid non-fatal state (`ARCHIVE_STATE_ANY = 0x7FFF`).
    pub const ANY: Self = Self::from_bits_retain(ARCHIVE_STATE_ANY);

    /// Return the single-state label matching `state_name()` in `archive_check_magic.c`.
    pub const fn single_name(bit: u32) -> &'static str {
        match bit {
            ARCHIVE_STATE_NEW => "new",
            ARCHIVE_STATE_OPEN => "open",
            ARCHIVE_STATE_HEADER => "header",
            ARCHIVE_STATE_DATA => "data",
            ARCHIVE_STATE_DATA_RECOVERY => "data_recovery",
            ARCHIVE_STATE_EOF => "eof",
            ARCHIVE_STATE_CLOSED => "closed",
            ARCHIVE_STATE_FATAL => "fatal",
            _ => "??",
        }
    }

    /// Format all set state bits separated by `'/'`, matching `write_all_states()`
    /// in `archive_check_magic.c`.
    pub fn format_states(self) -> String {
        let mut states = self.bits();
        let mut out = String::new();
        while states != 0 {
            let lowbit = states & states.wrapping_neg();
            states &= !lowbit;
            if !out.is_empty() {
                out.push('/');
            }
            out.push_str(Self::single_name(lowbit));
        }
        out
    }
}

impl fmt::Display for ArchiveState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_states())
    }
}

// ---------------------------------------------------------------------------
// Base archive object state (`struct archive` in archive_private.h)
// ---------------------------------------------------------------------------

/// Base metadata, lifecycle state machine, and error storage shared by all
/// archive handle implementations (`archive_read`, `archive_write`,
/// `archive_read_disk`, `archive_write_disk`, `archive_match`).
#[derive(Debug, Clone)]
pub struct ArchiveBase {
    magic: u32,
    state: ArchiveState,
    archive_format: FormatCode,
    archive_format_name: Option<Cow<'static, str>>,
    file_count: i32,
    error: ErrorState,
    read_data_offset: i64,
    read_data_output_offset: i64,
    read_data_remaining: usize,
    read_data_is_posix_read: bool,
    read_data_requested: usize,
}

impl ArchiveBase {
    /// Construct a new archive base in [`ArchiveState::NEW`] for `magic`.
    pub fn new(magic: ArchiveMagic) -> Self {
        Self::with_raw_magic(magic.code())
    }

    /// Construct an archive base with a raw magic integer (primarily for testing
    /// invalid-magic error handling safely without aborting).
    pub fn with_raw_magic(magic: u32) -> Self {
        Self {
            magic,
            state: ArchiveState::NEW,
            archive_format: FormatCode::NONE,
            archive_format_name: None,
            file_count: 0,
            error: ErrorState::new(),
            read_data_offset: 0,
            read_data_output_offset: 0,
            read_data_remaining: 0,
            read_data_is_posix_read: false,
            read_data_requested: 0,
        }
    }

    /// Return the raw magic number.
    #[inline]
    pub const fn magic(&self) -> u32 {
        self.magic
    }

    /// Return the recognized [`ArchiveMagic`] kind, or `None` if corrupt/invalid.
    #[inline]
    pub const fn magic_kind(&self) -> Option<ArchiveMagic> {
        ArchiveMagic::from_code(self.magic)
    }

    /// Return the current lifecycle state.
    #[inline]
    pub const fn state(&self) -> ArchiveState {
        self.state
    }

    /// Transition the lifecycle state.
    #[inline]
    pub fn set_state(&mut self, state: ArchiveState) {
        self.state = state;
    }

    /// Returns `true` if the handle is in [`ArchiveState::FATAL`].
    #[inline]
    pub const fn is_fatal(&self) -> bool {
        self.state.bits() == ARCHIVE_STATE_FATAL
    }

    /// Mark the archive handle as fatal (`archive_write_fail`).
    #[inline]
    pub fn mark_fatal(&mut self) -> ArchiveState {
        self.state = ArchiveState::FATAL;
        self.state
    }

    /// Validate that this archive handle has `expected_magic` and is currently in
    /// one of `allowed_states`.
    ///
    /// Mirrors `__archive_check_magic()` in `archive_check_magic.c`, except that
    /// even an unrecognized magic value returns a structured [`ArchiveError`]
    /// instead of aborting the process.
    pub fn check_magic(
        &mut self,
        expected_magic: ArchiveMagic,
        allowed_states: ArchiveState,
        function: &str,
    ) -> ArchiveResult<()> {
        let Some(handle_kind) = ArchiveMagic::from_code(self.magic) else {
            let msg = format!(
                "PROGRAMMER ERROR: Function '{function}' invoked with invalid archive handle"
            );
            self.error.set_message(ARCHIVE_ERRNO_MISC, msg.clone());
            self.state = ArchiveState::FATAL;
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
        };

        if handle_kind != expected_magic {
            let msg = format!(
                "PROGRAMMER ERROR: Function '{function}' invoked on '{}' archive object, which is not supported",
                handle_kind.handle_type_name()
            );
            self.error.set_message(ARCHIVE_ERRNO_MISC, msg.clone());
            self.state = ArchiveState::FATAL;
            return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, msg));
        }

        if !self.state.intersects(allowed_states) {
            if !self.is_fatal() {
                let msg = format!(
                    "INTERNAL ERROR: Function '{function}' invoked with archive structure in state '{}', should be in state '{}'",
                    self.state.format_states(),
                    allowed_states.format_states()
                );
                self.error.set_message(ARCHIVE_ERRNO_MISC, msg);
            }
            self.state = ArchiveState::FATAL;
            let err_msg = self
                .error
                .error_string()
                .unwrap_or("archive is in fatal state")
                .to_owned();
            return Err(ArchiveError::fatal(self.error.errno(), err_msg));
        }

        Ok(())
    }

    /// Return the detected or configured format code (`archive_format`).
    #[inline]
    pub const fn format(&self) -> FormatCode {
        self.archive_format
    }

    /// Return the format name (`archive_format_name`).
    #[inline]
    pub fn format_name(&self) -> Option<&str> {
        self.archive_format_name.as_deref()
    }

    /// Set the active format code and display name.
    pub fn set_format(&mut self, format: FormatCode, name: impl Into<Cow<'static, str>>) {
        self.archive_format = format;
        self.archive_format_name = Some(name.into());
    }

    /// Set only the format code (leaving or updating the name separately).
    #[inline]
    pub fn set_format_code(&mut self, format: FormatCode) {
        self.archive_format = format;
    }

    /// Set only the format name.
    pub fn set_format_name(&mut self, name: Option<Cow<'static, str>>) {
        self.archive_format_name = name;
    }

    /// Clear both format code and format name.
    pub fn clear_format(&mut self) {
        self.archive_format = FormatCode::NONE;
        self.archive_format_name = None;
    }

    /// Return the number of file entries processed (`archive_file_count`).
    #[inline]
    pub const fn file_count(&self) -> i32 {
        self.file_count
    }

    /// Increment the processed entry count with saturation (no overflow panic).
    #[inline]
    pub fn increment_file_count(&mut self) {
        self.file_count = self.file_count.saturating_add(1);
    }

    /// Reset the processed entry count to zero.
    #[inline]
    pub fn reset_file_count(&mut self) {
        self.file_count = 0;
    }

    /// Return the stored errno (`archive_errno`).
    #[inline]
    pub const fn errno(&self) -> i32 {
        self.error.errno()
    }

    /// Return the stored error message (`archive_error_string`).
    #[inline]
    pub fn error_string(&self) -> Option<&str> {
        self.error.error_string()
    }

    /// Access the underlying [`ErrorState`].
    #[inline]
    pub const fn error_state(&self) -> &ErrorState {
        &self.error
    }

    /// Set errno and error message (`archive_set_error`).
    pub fn set_error(&mut self, errno: i32, message: impl Into<String>) {
        self.error.set_message(errno, message);
    }

    /// Record an [`ArchiveError`] into this handle; transitions to
    /// [`ArchiveState::FATAL`] if the error is fatal.
    pub fn record_error(&mut self, err: &ArchiveError) {
        self.error.set_from_error(err);
        if err.is_fatal() {
            self.state = ArchiveState::FATAL;
        }
    }

    /// Clear the stored error (`archive_clear_error`).
    pub fn clear_error(&mut self) {
        self.error.clear();
    }

    /// Copy the error state from another archive base (`archive_copy_error`).
    pub fn copy_error_from(&mut self, src: &Self) {
        self.error.copy_from(&src.error);
    }

    /// Reset entry read-data tracking counters (`__archive_reset_read_data`).
    pub fn reset_read_data(&mut self) {
        self.read_data_offset = 0;
        self.read_data_output_offset = 0;
        self.read_data_remaining = 0;
        self.read_data_is_posix_read = false;
        self.read_data_requested = 0;
    }

    /// Current entry data offset.
    #[inline]
    pub const fn read_data_offset(&self) -> i64 {
        self.read_data_offset
    }

    /// Set current entry data offset.
    #[inline]
    pub fn set_read_data_offset(&mut self, offset: i64) {
        self.read_data_offset = offset;
    }

    /// Current entry output offset (used to zero-fill sparse holes).
    #[inline]
    pub const fn read_data_output_offset(&self) -> i64 {
        self.read_data_output_offset
    }

    /// Set current entry output offset.
    #[inline]
    pub fn set_read_data_output_offset(&mut self, offset: i64) {
        self.read_data_output_offset = offset;
    }

    /// Remaining buffered bytes in the current read block.
    #[inline]
    pub const fn read_data_remaining(&self) -> usize {
        self.read_data_remaining
    }

    /// Set remaining buffered bytes in the current read block.
    #[inline]
    pub fn set_read_data_remaining(&mut self, remaining: usize) {
        self.read_data_remaining = remaining;
    }

    /// Whether the current read originated from POSIX-style `read_data`.
    #[inline]
    pub const fn read_data_is_posix_read(&self) -> bool {
        self.read_data_is_posix_read
    }

    /// Set POSIX-read tracking flag.
    #[inline]
    pub fn set_read_data_is_posix_read(&mut self, is_posix: bool) {
        self.read_data_is_posix_read = is_posix;
    }

    /// Byte count requested by the caller during `read_data`.
    #[inline]
    pub const fn read_data_requested(&self) -> usize {
        self.read_data_requested
    }

    /// Set byte count requested by the caller during `read_data`.
    #[inline]
    pub fn set_read_data_requested(&mut self, requested: usize) {
        self.read_data_requested = requested;
    }
}

// ---------------------------------------------------------------------------
// Virtual metadata & utility helpers (archive_virtual.c / archive_util.c)
// ---------------------------------------------------------------------------

/// Common read-only metadata interface implemented by archive handles
/// (mirrors virtual accessors in `archive_virtual.c` and `archive_util.c`).
pub trait ArchiveMetadata {
    /// Access the embedded [`ArchiveBase`].
    fn archive_base(&self) -> &ArchiveBase;

    /// Number of filters in the filter pipeline (`archive_filter_count`).
    fn filter_count(&self) -> usize {
        0
    }

    /// Bytes processed by filter `n` (`-1` selects the outermost/client filter).
    fn filter_bytes(&self, _n: isize) -> i64 {
        0
    }

    /// Filter code at index `n` (`0` is closest to the format, `-1` is outermost).
    fn filter_code(&self, _n: isize) -> FilterCode {
        FilterCode::None
    }

    /// Filter name at index `n`.
    fn filter_name(&self, n: isize) -> &str {
        self.filter_code(n).read_name()
    }

    /// Active format code (`archive_format`).
    fn format(&self) -> FormatCode {
        self.archive_base().format()
    }

    /// Active format name (`archive_format_name`).
    fn format_name(&self) -> Option<&str> {
        self.archive_base().format_name()
    }

    /// Number of entries processed (`archive_file_count`).
    fn file_count(&self) -> i32 {
        self.archive_base().file_count()
    }

    /// Stored errno (`archive_errno`).
    fn errno(&self) -> i32 {
        self.archive_base().errno()
    }

    /// Stored error message (`archive_error_string`).
    fn error_string(&self) -> Option<&str> {
        self.archive_base().error_string()
    }

    /// Compressed byte position (`archive_position_compressed` -> `filter_bytes(-1)`).
    fn position_compressed(&self) -> i64 {
        self.filter_bytes(-1)
    }

    /// Uncompressed byte position (`archive_position_uncompressed` -> `filter_bytes(0)`).
    fn position_uncompressed(&self) -> i64 {
        self.filter_bytes(0)
    }

    /// Legacy compression code alias (`archive_compression` -> `filter_code(0)`).
    fn compression(&self) -> FilterCode {
        self.filter_code(0)
    }

    /// Legacy compression name alias (`archive_compression_name` -> `filter_name(0)`).
    fn compression_name(&self) -> &str {
        self.filter_name(0)
    }
}

/// Sort a slice of strings lexicographically (`archive_utility_string_sort`).
pub fn utility_string_sort<S: AsRef<str>>(strings: &mut [S]) {
    strings.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_values_match_archive_private_h() {
        assert_eq!(ArchiveMagic::Write.code(), 0xb0c5_c0de);
        assert_eq!(ArchiveMagic::Read.code(), 0x00de_b0c5);
        assert_eq!(ArchiveMagic::WriteDisk.code(), 0xc001_b0c5);
        assert_eq!(ArchiveMagic::ReadDisk.code(), 0x0bad_b0c5);
        assert_eq!(ArchiveMagic::Match.code(), 0x0cad_11c9);

        assert_eq!(ArchiveMagic::Write.handle_type_name(), "archive_write");
        assert_eq!(ArchiveMagic::Read.handle_type_name(), "archive_read");
        assert_eq!(
            ArchiveMagic::WriteDisk.handle_type_name(),
            "archive_write_disk"
        );
        assert_eq!(
            ArchiveMagic::ReadDisk.handle_type_name(),
            "archive_read_disk"
        );
        assert_eq!(ArchiveMagic::Match.handle_type_name(), "archive_match");
    }

    #[test]
    fn state_bitmasks_and_formatting_match_archive_check_magic() {
        assert_eq!(ArchiveState::NEW.bits(), 0x01);
        assert_eq!(ArchiveState::OPEN.bits(), 0x02);
        assert_eq!(ArchiveState::HEADER.bits(), 0x04);
        assert_eq!(ArchiveState::DATA.bits(), 0x08);
        assert_eq!(ArchiveState::DATA_RECOVERY.bits(), 0x10);
        assert_eq!(ArchiveState::EOF.bits(), 0x20);
        assert_eq!(ArchiveState::CLOSED.bits(), 0x40);
        assert_eq!(ArchiveState::FATAL.bits(), 0x8000);
        assert_eq!(ArchiveState::ANY.bits(), 0x7FFF);

        assert_eq!(ArchiveState::NEW.format_states(), "new");
        assert_eq!(
            (ArchiveState::HEADER | ArchiveState::DATA).format_states(),
            "header/data"
        );
        assert_eq!(
            (ArchiveState::NEW | ArchiveState::EOF | ArchiveState::FATAL).format_states(),
            "new/eof/fatal"
        );
        assert_eq!(ArchiveState::from_bits_retain(0x0100).format_states(), "??");
    }

    #[test]
    fn check_magic_enforces_handle_kind_and_state_transitions() {
        let mut base = ArchiveBase::new(ArchiveMagic::Read);
        assert!(base
            .check_magic(ArchiveMagic::Read, ArchiveState::NEW, "archive_read_open")
            .is_ok());

        // Wrong handle type -> FATAL with programmer error message
        let err = base
            .check_magic(ArchiveMagic::Write, ArchiveState::NEW, "archive_write_open")
            .unwrap_err();
        assert!(err.is_fatal());
        assert!(base.is_fatal());
        assert!(err.message().contains("PROGRAMMER ERROR"));
        assert!(err.message().contains("archive_read"));

        // Wrong state -> FATAL with state diagnostic, and subsequent checks preserve original error
        let mut base2 = ArchiveBase::new(ArchiveMagic::Read);
        base2.set_state(ArchiveState::CLOSED);
        let err2 = base2
            .check_magic(
                ArchiveMagic::Read,
                ArchiveState::HEADER | ArchiveState::DATA,
                "archive_read_next_header",
            )
            .unwrap_err();
        assert!(err2.is_fatal());
        assert!(base2.is_fatal());
        assert!(err2.message().contains("state 'closed'"));
        assert!(err2.message().contains("should be in state 'header/data'"));

        // Second check while already FATAL must NOT overwrite the earlier error message
        let err3 = base2
            .check_magic(ArchiveMagic::Read, ArchiveState::OPEN, "archive_read_data")
            .unwrap_err();
        assert_eq!(err3.message(), err2.message());

        // Invalid raw magic returns structured error without aborting/panicking
        let mut corrupt = ArchiveBase::with_raw_magic(0x1234_5678);
        let err4 = corrupt
            .check_magic(ArchiveMagic::Read, ArchiveState::NEW, "archive_read_open")
            .unwrap_err();
        assert!(err4.is_fatal());
        assert!(err4.message().contains("invalid archive handle"));
    }

    #[test]
    fn archive_base_error_and_format_helpers() {
        let mut a = ArchiveBase::new(ArchiveMagic::Write);
        a.set_format(FormatCode::TAR_PAX_INTERCHANGE, "POSIX pax interchange");
        assert_eq!(a.format(), FormatCode::TAR_PAX_INTERCHANGE);
        assert_eq!(a.format_name(), Some("POSIX pax interchange"));

        a.increment_file_count();
        a.increment_file_count();
        assert_eq!(a.file_count(), 2);

        a.set_error(ARCHIVE_ERRNO_MISC, "disk full");
        let mut b = ArchiveBase::new(ArchiveMagic::Write);
        b.copy_error_from(&a);
        assert_eq!(b.errno(), ARCHIVE_ERRNO_MISC);
        assert_eq!(b.error_string(), Some("disk full"));

        a.clear_error();
        assert_eq!(a.errno(), 0);
        assert_eq!(a.error_string(), None);
    }

    #[test]
    fn utility_string_sort_orders_lexicographically() {
        let mut items = vec!["zeta", "alpha", "middle", "beta"];
        utility_string_sort(&mut items);
        assert_eq!(items, vec!["alpha", "beta", "middle", "zeta"]);
    }
}
