//! Generic streaming [`ArchiveWriter`] state machine, [`WriteFormat`] /
//! [`WriteFormatFactory`] traits, [`WriteContext`], output blocking/padding,
//! multi-layer write filter attachment, option dispatch, and passphrase
//! management.
//!
//! Mirrors `libarchive/archive_write.c`, `libarchive/archive_write_private.h`,
//! `libarchive/archive_write_set_format_private.h`,
//! `libarchive/archive_write_set_options.c`, and
//! `libarchive/archive_write_set_passphrase.c` in 100% safe Rust.

use std::borrow::Cow;
use std::fmt;
use std::io::{self, Write};

use crate::core::codes::{FilterCode, FormatCode};
use crate::core::error::{
    err_combine, ArchiveError, ArchiveResult, ArchiveStatus, ARCHIVE_ERRNO_FILE_FORMAT,
    ARCHIVE_ERRNO_MISC, ARCHIVE_ERRNO_PROGRAMMER,
};
use crate::core::options::{
    set_either_option, set_option as core_set_option, set_options as core_set_options,
    HasArchiveBase, OptionOutcome,
};
use crate::core::state::{ArchiveBase, ArchiveMagic, ArchiveMetadata, ArchiveState};
use crate::core::string::StringConv;
use crate::entry::entry::{
    ArchiveEntry, AE_IFBLK, AE_IFCHR, AE_IFDIR, AE_IFIFO, AE_IFLNK, AE_IFSOCK,
};
use crate::filters::chain::WriteFilterChain;
use crate::filters::{b64, bzip2, compress, gzip, lz4, lzop, unsupported, uu, xz, zstd};
use rustix::io::Errno;

pub use crate::filters::none::{BlockingWriteSink, IoWriteSink, NoneWriteFilter, VecWriteSink};
pub use crate::filters::traits::{
    BlockConfig, WriteFilter, WriteFilterState, WriteSink, WriteSinkIo, DEFAULT_BYTES_PER_BLOCK,
};

// ---------------------------------------------------------------------------
// WritePipeline: single-lifetime streaming write + filter-metadata abstraction
// ---------------------------------------------------------------------------

/// Extended streaming write interface combining raw output writes, zero
/// padding, blocking configuration, and filter-pipeline metadata.
///
/// Implemented for [`WriteFilterChain`] so [`WriteContext`] requires only a
/// single lifetime parameter.
pub trait WritePipeline: Send {
    /// Write `data` into the first filter stage (`__archive_write_output`).
    fn write_output(&mut self, data: &[u8]) -> ArchiveResult<()>;

    /// Write `count` zero bytes into the first filter stage
    /// (`__archive_write_nulls`).
    fn write_nulls(&mut self, count: u64) -> ArchiveResult<()>;

    /// Flush buffered output through open filters and sink.
    fn flush_output(&mut self) -> ArchiveResult<()>;

    /// Configured `bytes_per_block` (`0` = unbuffered).
    fn bytes_per_block(&self) -> usize;

    /// Configured `bytes_in_last_block` (`<= 0` pads to full block, `1` disables padding).
    fn bytes_in_last_block(&self) -> i32;

    /// Override `bytes_in_last_block` on the active blocking sink.
    fn set_bytes_in_last_block(&mut self, bytes_in_last_block: i32);

    /// Total number of filter layers (including the final client blocking stage).
    fn filter_count(&self) -> usize;

    /// Filter code at libarchive write-filter index `index` (`0` = innermost, `-1` = client).
    fn filter_code(&self, index: i32) -> Option<FilterCode>;

    /// Filter name at libarchive write-filter index `index`.
    fn filter_name(&self, index: i32) -> Option<&str>;

    /// Bytes submitted to filter layer `index`.
    fn filter_bytes(&self, index: i32) -> Option<u64>;

    /// Active write filter codes omitting [`FilterCode::None`].
    fn active_filter_codes(&self) -> Vec<FilterCode>;

    /// Active write filter names omitting `"none"`.
    fn active_filter_names(&self) -> Vec<&str>;
}

impl WritePipeline for WriteFilterChain<'_> {
    #[inline]
    fn write_output(&mut self, data: &[u8]) -> ArchiveResult<()> {
        WriteFilterChain::write(self, data)
    }

    #[inline]
    fn write_nulls(&mut self, count: u64) -> ArchiveResult<()> {
        WriteFilterChain::write_nulls(self, count)
    }

    #[inline]
    fn flush_output(&mut self) -> ArchiveResult<()> {
        WriteFilterChain::flush(self)
    }

    #[inline]
    fn bytes_per_block(&self) -> usize {
        WriteFilterChain::bytes_per_block(self)
    }

    #[inline]
    fn bytes_in_last_block(&self) -> i32 {
        WriteFilterChain::bytes_in_last_block(self)
    }

    #[inline]
    fn set_bytes_in_last_block(&mut self, bytes_in_last_block: i32) {
        WriteFilterChain::set_bytes_in_last_block(self, bytes_in_last_block);
    }

    #[inline]
    fn filter_count(&self) -> usize {
        WriteFilterChain::filter_count(self)
    }

    #[inline]
    fn filter_code(&self, index: i32) -> Option<FilterCode> {
        WriteFilterChain::filter_code(self, index)
    }

    #[inline]
    fn filter_name(&self, index: i32) -> Option<&str> {
        WriteFilterChain::filter_name(self, index)
    }

    #[inline]
    fn filter_bytes(&self, index: i32) -> Option<u64> {
        WriteFilterChain::filter_bytes(self, index)
    }

    #[inline]
    fn active_filter_codes(&self) -> Vec<FilterCode> {
        WriteFilterChain::active_filter_codes(self)
    }

    #[inline]
    fn active_filter_names(&self) -> Vec<&str> {
        WriteFilterChain::active_filter_names(self)
    }
}

// ---------------------------------------------------------------------------
// Write Passphrase storage & callback (`archive_write_set_passphrase.c`)
// ---------------------------------------------------------------------------

/// Passphrase wrapper that zeroes its underlying byte buffer on drop.
#[derive(Clone)]
struct SecretWritePassphrase {
    bytes: Vec<u8>,
}

impl SecretWritePassphrase {
    fn new(passphrase: &str) -> Self {
        Self {
            bytes: passphrase.as_bytes().to_vec(),
        }
    }

    fn as_str(&self) -> &str {
        // Invariant: always constructed from valid UTF-8 `&str`.
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }
}

impl Drop for SecretWritePassphrase {
    fn drop(&mut self) {
        self.bytes.fill(0);
        std::hint::black_box(&self.bytes);
    }
}

impl fmt::Debug for SecretWritePassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretWritePassphrase([REDACTED])")
    }
}

/// Passphrase callback type matching `archive_passphrase_callback` for writers.
pub type WritePassphraseCallback<'a> = Box<dyn FnMut() -> Option<String> + Send + 'a>;

/// Single-lifetime trait allowing [`WriteContext`] to query the writer's
/// passphrase or one-shot passphrase callback (`__archive_write_get_passphrase`).
pub trait WritePassphraseProvider: Send {
    /// Return the configured passphrase, lazily invoking the registered
    /// callback at most once.
    ///
    /// Returns `Err` if the callback supplied an empty passphrase (matching
    /// `set_passphrase()` in `archive_write_set_passphrase.c`).
    fn get_passphrase(&mut self) -> ArchiveResult<Option<&str>>;
}

/// Passphrase and lazy one-shot callback holder matching
/// `libarchive/archive_write_set_passphrase.c`.
///
/// The stored passphrase is always zeroed when cleared or dropped.
pub struct WritePassphraseStore<'a> {
    passphrase: Option<SecretWritePassphrase>,
    callback: Option<WritePassphraseCallback<'a>>,
}

impl Default for WritePassphraseStore<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> WritePassphraseStore<'a> {
    /// Create an empty passphrase store.
    pub fn new() -> Self {
        Self {
            passphrase: None,
            callback: None,
        }
    }

    /// Store a non-empty encryption passphrase (`set_passphrase`).
    ///
    /// Rejects empty passphrases with `ARCHIVE_FAILED`.
    pub fn set_passphrase(&mut self, passphrase: &str) -> ArchiveResult<()> {
        if passphrase.is_empty() {
            return Err(ArchiveError::failed(
                ARCHIVE_ERRNO_MISC,
                "Empty passphrase is unacceptable",
            ));
        }
        self.passphrase = Some(SecretWritePassphrase::new(passphrase));
        Ok(())
    }

    /// Register a lazy callback invoked the first time a format requests an
    /// encryption passphrase.
    pub fn set_callback<F>(&mut self, callback: F)
    where
        F: FnMut() -> Option<String> + Send + 'a,
    {
        self.callback = Some(Box::new(callback));
    }

    /// Zero and discard any stored passphrase and callback.
    pub fn clear(&mut self) {
        self.passphrase = None;
        self.callback = None;
    }

    /// Returns `true` if a passphrase has already been stored (without invoking
    /// any callback).
    #[inline]
    pub fn has_passphrase(&self) -> bool {
        self.passphrase.is_some()
    }
}

impl WritePassphraseProvider for WritePassphraseStore<'_> {
    fn get_passphrase(&mut self) -> ArchiveResult<Option<&str>> {
        if let Some(ref p) = self.passphrase {
            return Ok(Some(p.as_str()));
        }

        if let Some(mut cb) = self.callback.take() {
            if let Some(pass) = cb() {
                self.set_passphrase(&pass)?;
                return Ok(self.passphrase.as_ref().map(SecretWritePassphrase::as_str));
            }
        }

        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Format helper functions (`archive_write_set_format_private.h`)
// ---------------------------------------------------------------------------

/// Handle the standard `hdrcharset` write format option, matching
/// `__archive_write_option_header_charset` in `libarchive/archive_write.c`.
///
/// - If `key != "hdrcharset"`, returns `Ok(OptionOutcome::UnknownOption)`.
/// - If `value` is `None` or empty, returns `Err(ArchiveError::failed(...))`.
/// - Otherwise initializes `*opt_sconv` with `StringConv::to_charset(val, false)`
///   and returns `Ok(OptionOutcome::Ok)` (or `Err(ArchiveError::fatal(...))` if
///   the charset is unsupported).
pub fn option_header_charset(
    format_name: &str,
    key: &str,
    value: Option<&str>,
    opt_sconv: &mut Option<StringConv>,
) -> ArchiveResult<OptionOutcome> {
    if key != "hdrcharset" {
        return Ok(OptionOutcome::UnknownOption);
    }
    let Some(charset) = value.filter(|v| !v.is_empty()) else {
        return Err(ArchiveError::failed(
            ARCHIVE_ERRNO_MISC,
            format!("{format_name}: hdrcharset option needs a character-set name"),
        ));
    };
    let conv = StringConv::to_charset(charset, false)
        .map_err(|err| err.with_status(ArchiveStatus::Fatal))?;
    *opt_sconv = Some(conv);
    Ok(OptionOutcome::Ok)
}

/// Build the standard diagnostic error for an unsupported entry file type,
/// matching `__archive_write_entry_filetype_unsupported` in
/// `libarchive/archive_write_set_format.c`.
pub fn entry_filetype_unsupported_error(entry: &ArchiveEntry, format_name: &str) -> ArchiveError {
    let type_name = match entry.filetype() {
        AE_IFDIR => Some("directories"),
        AE_IFLNK => Some("symbolic links"),
        AE_IFCHR => Some("character devices"),
        AE_IFBLK => Some("block devices"),
        AE_IFIFO => Some("named pipes"),
        AE_IFSOCK => Some("sockets"),
        _ => None,
    };
    let path = entry.pathname_lossy().unwrap_or(Cow::Borrowed("(null)"));
    let msg = match type_name {
        Some(name) => format!("{path}: {format_name} format cannot archive {name}"),
        None => format!(
            "{path}: {format_name} format cannot archive files with mode 0{:o}",
            entry.mode()
        ),
    };
    ArchiveError::failed(ARCHIVE_ERRNO_FILE_FORMAT, msg)
}

// ---------------------------------------------------------------------------
// WriteContext: passed to WriteFormat methods
// ---------------------------------------------------------------------------

/// Streaming context passed into [`WriteFormat`] callbacks during `init`,
/// `write_header`, `write_data`, `finish_entry`, and `close`.
pub struct WriteContext<'a> {
    base: &'a mut ArchiveBase,
    pipeline: &'a mut dyn WritePipeline,
    passphrases: &'a mut dyn WritePassphraseProvider,
}

impl<'a> WriteContext<'a> {
    /// Construct a new [`WriteContext`]. Primarily used internally by
    /// [`ArchiveWriter`] and in format-crate unit tests.
    pub fn new(
        base: &'a mut ArchiveBase,
        pipeline: &'a mut dyn WritePipeline,
        passphrases: &'a mut dyn WritePassphraseProvider,
    ) -> Self {
        Self {
            base,
            pipeline,
            passphrases,
        }
    }

    // -- Output writing (`__archive_write_output`, `__archive_write_nulls`) --

    /// Write raw formatted bytes into the write filter pipeline
    /// (`__archive_write_output`).
    #[inline]
    pub fn write_output(&mut self, data: &[u8]) -> ArchiveResult<()> {
        self.pipeline.write_output(data)
    }

    /// Write `count` zero bytes into the write filter pipeline
    /// (`__archive_write_nulls`).
    #[inline]
    pub fn write_nulls(&mut self, count: u64) -> ArchiveResult<()> {
        self.pipeline.write_nulls(count)
    }

    /// Flush buffered output through open filters.
    #[inline]
    pub fn flush_output(&mut self) -> ArchiveResult<()> {
        self.pipeline.flush_output()
    }

    // -- Blocking configuration --

    /// Configured output block size in bytes (`0` = unbuffered).
    #[inline]
    pub fn bytes_per_block(&self) -> usize {
        self.pipeline.bytes_per_block()
    }

    /// Configured last-block padding granularity (`-1` = unset/default).
    #[inline]
    pub fn bytes_in_last_block(&self) -> i32 {
        self.pipeline.bytes_in_last_block()
    }

    /// Override last-block padding granularity (`archive_write_set_bytes_in_last_block`).
    ///
    /// Formats such as `zip`, `7zip`, `ar`, `mtree`, and `raw` commonly set
    /// this to `1` in [`WriteFormat::init`] when `bytes_in_last_block() < 0`.
    #[inline]
    pub fn set_bytes_in_last_block(&mut self, bytes_in_last_block: i32) {
        self.pipeline.set_bytes_in_last_block(bytes_in_last_block);
    }

    // -- Format & error metadata --

    /// Set the active format code and display name.
    pub fn set_format(&mut self, code: FormatCode, name: impl Into<Cow<'static, str>>) {
        self.base.set_format(code, name);
    }

    /// Set only the active format code.
    #[inline]
    pub fn set_format_code(&mut self, code: FormatCode) {
        self.base.set_format_code(code);
    }

    /// Set only the active format name.
    pub fn set_format_name(&mut self, name: Option<Cow<'static, str>>) {
        self.base.set_format_name(name);
    }

    /// Current active format code.
    #[inline]
    pub fn format(&self) -> FormatCode {
        self.base.format()
    }

    /// Current active format display name.
    #[inline]
    pub fn format_name(&self) -> Option<&str> {
        self.base.format_name()
    }

    /// Record an errno and diagnostic message on the archive handle
    /// (`archive_set_error`).
    pub fn set_error(&mut self, errno: i32, message: impl Into<String>) {
        self.base.set_error(errno, message);
    }

    /// Clear stored error state (`archive_clear_error`).
    pub fn clear_error(&mut self) {
        self.base.clear_error();
    }

    /// Stored errno value.
    #[inline]
    pub fn errno(&self) -> i32 {
        self.base.errno()
    }

    /// Stored diagnostic error string.
    #[inline]
    pub fn error_string(&self) -> Option<&str> {
        self.base.error_string()
    }

    /// Number of entries written so far (`archive_file_count`).
    #[inline]
    pub fn file_count(&self) -> i32 {
        self.base.file_count()
    }

    /// Record and return the standard unsupported-filetype diagnostic
    /// (`__archive_write_entry_filetype_unsupported`).
    pub fn entry_filetype_unsupported(
        &mut self,
        entry: &ArchiveEntry,
        format_name: &str,
    ) -> ArchiveError {
        let err = entry_filetype_unsupported_error(entry, format_name);
        self.base.record_error(&err);
        err
    }

    // -- Filter pipeline queries --

    /// Number of filters in the write pipeline (including the client blocking stage).
    #[inline]
    pub fn filter_count(&self) -> usize {
        self.pipeline.filter_count()
    }

    /// Filter code at libarchive index `index` (`0` = innermost, `-1` = client).
    #[inline]
    pub fn filter_code(&self, index: i32) -> Option<FilterCode> {
        self.pipeline.filter_code(index)
    }

    /// Filter name at libarchive index `index`.
    #[inline]
    pub fn filter_name(&self, index: i32) -> Option<&str> {
        self.pipeline.filter_name(index)
    }

    /// Bytes submitted to filter layer `index`.
    #[inline]
    pub fn filter_bytes(&self, index: i32) -> Option<u64> {
        self.pipeline.filter_bytes(index)
    }

    // -- Passphrase access (`__archive_write_get_passphrase`) --

    /// Retrieve the configured encryption passphrase, invoking any registered
    /// passphrase callback at most once.
    ///
    /// If the callback returns an empty passphrase, records the standard
    /// `"Empty passphrase is unacceptable"` error on the archive handle and
    /// returns `None` (matching `__archive_write_get_passphrase`).
    pub fn passphrase(&mut self) -> Option<&str> {
        match self.passphrases.get_passphrase() {
            Ok(p) => p,
            Err(err) => {
                self.base.record_error(&err);
                None
            }
        }
    }
}

impl WriteSink for WriteContext<'_> {
    #[inline]
    fn write_all(&mut self, data: &[u8]) -> ArchiveResult<()> {
        self.write_output(data)
    }

    #[inline]
    fn flush(&mut self) -> ArchiveResult<()> {
        self.flush_output()
    }

    #[inline]
    fn set_bytes_in_last_block(&mut self, bytes_in_last_block: i32) {
        self.pipeline.set_bytes_in_last_block(bytes_in_last_block);
    }
}

impl Write for WriteContext<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_output(buf).map_err(io::Error::from)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_output().map_err(io::Error::from)
    }
}

// ---------------------------------------------------------------------------
// WriteFormat & WriteFormatFactory traits (trait inversion for format crates)
// ---------------------------------------------------------------------------

/// Format-specific streaming archive writer trait implemented by independent
/// format crates (`tar`/`pax`/`paxr`/`ustar`/`gnutar`/`v7tar`,
/// `cpio`/`odc`/`newc`/`bin`/`pwb`, `ar`/`arbsd`/`argnu`, `zip`, `7zip`,
/// `iso9660`, `mtree`, `xar`, `shar`/`shardump`, `warc`, `raw`).
pub trait WriteFormat: Send {
    /// Canonical format module name used for option dispatch (e.g., `"pax"`,
    /// `"ustar"`, `"gnutar"`, `"zip"`, `"7zip"`, `"iso9660"`, `"cpio"`,
    /// `"mtree"`, `"xar"`, `"ar"`, `"shar"`, `"warc"`, `"raw"`).
    fn name(&self) -> &str;

    /// Primary [`FormatCode`] advertised on the writer (`ARCHIVE_FORMAT_*`).
    fn format_code(&self) -> FormatCode;

    /// Human-readable format display name (`archive_format_name`), e.g.
    /// `"POSIX pax interchange format"`. Defaults to [`Self::name`].
    fn format_display_name(&self) -> Cow<'static, str> {
        Cow::Owned(self.name().to_owned())
    }

    /// Whether this format accepts format-specific options.
    ///
    /// Formats returning `false` behave like `format_options == NULL` in
    /// `archive_write_set_options.c`.
    fn supports_options(&self) -> bool {
        true
    }

    /// Apply a format-specific option `(key, value)` in [`ArchiveState::NEW`].
    ///
    /// Return `Ok(OptionOutcome::UnknownOption)` for unrecognized keys, or
    /// `Err(ArchiveError::failed(...))` / `Ok(OptionOutcome::Failed)` for
    /// invalid values.
    fn set_option(&mut self, _key: &str, _value: Option<&str>) -> ArchiveResult<OptionOutcome> {
        Ok(OptionOutcome::UnknownOption)
    }

    /// Initialize format output immediately after the sink and write filter
    /// chain are opened (`format_init` in `archive_write_open2`).
    ///
    /// Formats may emit archive-level magic headers or adjust
    /// `ctx.set_bytes_in_last_block()`.
    fn init(&mut self, _ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        Ok(ArchiveStatus::Ok)
    }

    /// Format and write the header for `entry` (`format_write_header`).
    ///
    /// Return `Ok(ArchiveStatus::Ok)` or `Ok(ArchiveStatus::Warn)` on success,
    /// or `Err(ArchiveError)` with `Failed` (skip entry, stay in `HEADER`) or
    /// `Fatal` (abort archive).
    fn write_header(
        &mut self,
        ctx: &mut WriteContext<'_>,
        entry: &ArchiveEntry,
    ) -> ArchiveResult<ArchiveStatus>;

    /// Write payload bytes for the current entry (`format_write_data`).
    ///
    /// Returns the number of bytes accepted from `data`.
    fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize>;

    /// Finish writing the current entry (`format_finish_entry`), e.g. padding
    /// to block boundaries or writing local data descriptors.
    fn finish_entry(&mut self, _ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        Ok(ArchiveStatus::Ok)
    }

    /// Finalize archive-level trailers (e.g. end-of-archive blocks, ZIP central
    /// directory, 7z header) before filters close (`format_close`).
    fn close(&mut self, _ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
        Ok(ArchiveStatus::Ok)
    }

    /// Release format-specific resources (`format_free`).
    fn cleanup(&mut self) -> ArchiveResult<()> {
        Ok(())
    }
}

/// Stateless factory for instantiating a [`WriteFormat`] implementation.
///
/// Enables format registries (`set_format_by_code` / `set_format_by_name`) in
/// higher-level facade crates without circular dependencies.
pub trait WriteFormatFactory: Send + Sync {
    /// Canonical format module name (e.g., `"pax"`, `"zip"`).
    fn name(&self) -> &'static str;

    /// Primary [`FormatCode`] for this format.
    fn format_code(&self) -> FormatCode;

    /// Construct a fresh [`WriteFormat`] instance.
    fn create(&self) -> Box<dyn WriteFormat>;
}

// ---------------------------------------------------------------------------
// ArchiveWriter state machine (`archive_write.c`)
// ---------------------------------------------------------------------------

/// Generic streaming archive writer state machine matching `struct archive_write`
/// in `libarchive/archive_write.c`.
///
/// Supports pluggable [`WriteFormat`] modules, multi-layer [`WriteFilter`]
/// pipelines, `bytes_per_block` / `bytes_in_last_block` blocking & padding,
/// self-archiving skip-file protection, option dispatch, and zeroized
/// passphrase storage/callbacks.
pub struct ArchiveWriter<'a> {
    pub(crate) base: ArchiveBase,
    pub(crate) bytes_per_block: usize,
    pub(crate) bytes_in_last_block: i32,
    pub(crate) skip_file: Option<(u64, i64)>,
    pub(crate) pending_filters: Vec<Box<dyn WriteFilter + 'a>>,
    pub(crate) filter_chain: Option<WriteFilterChain<'a>>,
    pub(crate) format: Option<Box<dyn WriteFormat>>,
    pub(crate) passphrases: WritePassphraseStore<'a>,
    pub(crate) format_cleaned: bool,
}

impl Default for ArchiveWriter<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> ArchiveWriter<'a> {
    /// Allocate and initialize a new [`ArchiveWriter`] in [`ArchiveState::NEW`]
    /// (`archive_write_new`).
    ///
    /// Defaults match `archive_write.c`: `bytes_per_block = 10240`,
    /// `bytes_in_last_block = -1`.
    pub fn new() -> Self {
        Self {
            base: ArchiveBase::new(ArchiveMagic::Write),
            bytes_per_block: DEFAULT_BYTES_PER_BLOCK,
            bytes_in_last_block: -1,
            skip_file: None,
            pending_filters: Vec::new(),
            filter_chain: None,
            format: None,
            passphrases: WritePassphraseStore::new(),
            format_cleaned: false,
        }
    }

    // -----------------------------------------------------------------------
    // Lifecycle & metadata accessors
    // -----------------------------------------------------------------------

    /// Current lifecycle [`ArchiveState`].
    #[inline]
    pub const fn state(&self) -> ArchiveState {
        self.base.state()
    }

    /// Borrow the embedded [`ArchiveBase`].
    #[inline]
    pub const fn base(&self) -> &ArchiveBase {
        &self.base
    }

    /// Stored errno (`archive_errno`).
    #[inline]
    pub const fn errno(&self) -> i32 {
        self.base.errno()
    }

    /// Stored diagnostic error message (`archive_error_string`).
    #[inline]
    pub fn error_string(&self) -> Option<&str> {
        self.base.error_string()
    }

    /// Clear the stored error (`archive_clear_error`).
    #[inline]
    pub fn clear_error(&mut self) {
        self.base.clear_error();
    }

    /// Set the stored errno and diagnostic message (`archive_set_error`).
    #[inline]
    pub fn set_error(&mut self, errno: i32, message: impl Into<String>) {
        self.base.set_error(errno, message);
    }

    /// Active format code (`archive_format`).
    #[inline]
    pub const fn format(&self) -> FormatCode {
        self.base.format()
    }

    /// Active format display name (`archive_format_name`).
    #[inline]
    pub fn format_name(&self) -> Option<&str> {
        self.base.format_name()
    }

    /// Number of entries written so far (`archive_file_count`).
    #[inline]
    pub const fn file_count(&self) -> i32 {
        self.base.file_count()
    }

    /// Mark the writer as failed (`archive_write_fail`).
    ///
    /// Transitions to [`ArchiveState::FATAL`] so dropping the writer will not
    /// attempt to flush or write end-of-archive trailers.
    pub fn fail(&mut self) -> ArchiveStatus {
        self.base.mark_fatal();
        ArchiveStatus::Fatal
    }

    // -----------------------------------------------------------------------
    // Blocking & skip-file configuration
    // -----------------------------------------------------------------------

    /// Set output block size in bytes (`archive_write_set_bytes_per_block`).
    ///
    /// Must be called in [`ArchiveState::NEW`]. Negative values are ignored
    /// (no-op returning `Ok(ArchiveStatus::Ok)`), matching `archive_write.c`.
    /// Passing `0` disables output blocking (pass-through writes).
    pub fn set_bytes_per_block(&mut self, bytes_per_block: i32) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_set_bytes_per_block",
        )?;
        if bytes_per_block < 0 {
            return Ok(ArchiveStatus::Ok);
        }
        self.bytes_per_block = bytes_per_block as usize;
        Ok(ArchiveStatus::Ok)
    }

    /// Return configured output block size (`archive_write_get_bytes_per_block`).
    pub fn get_bytes_per_block(&mut self) -> ArchiveResult<i32> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::ANY,
            "archive_write_get_bytes_per_block",
        )?;
        Ok(i32::try_from(self.bytes_per_block).unwrap_or(i32::MAX))
    }

    /// Infallible accessor for the configured `bytes_per_block`.
    #[inline]
    pub const fn bytes_per_block(&self) -> usize {
        self.bytes_per_block
    }

    /// Set last-block padding granularity (`archive_write_set_bytes_in_last_block`).
    ///
    /// Allowed in any non-fatal state (`ARCHIVE_STATE_ANY`):
    /// - `<= 0` (including `-1` default): zero-pad final partial block to `bytes_per_block`.
    /// - `1`: leave final block unpadded.
    /// - `> 1`: round final partial block up to a multiple of `bytes`, capped at `bytes_per_block`.
    pub fn set_bytes_in_last_block(&mut self, bytes: i32) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::ANY,
            "archive_write_set_bytes_in_last_block",
        )?;
        self.bytes_in_last_block = bytes;
        if let Some(chain) = self.filter_chain.as_mut() {
            chain.set_bytes_in_last_block(bytes);
        }
        Ok(ArchiveStatus::Ok)
    }

    /// Return configured `bytes_in_last_block` (`archive_write_get_bytes_in_last_block`).
    ///
    /// `-1` indicates it has not been explicitly set.
    pub fn get_bytes_in_last_block(&mut self) -> ArchiveResult<i32> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::ANY,
            "archive_write_get_bytes_in_last_block",
        )?;
        Ok(self.bytes_in_last_block)
    }

    /// Infallible accessor for `bytes_in_last_block`.
    #[inline]
    pub const fn bytes_in_last_block(&self) -> i32 {
        self.bytes_in_last_block
    }

    /// Record `(dev, ino)` of the output archive file so it cannot be archived
    /// into itself (`archive_write_set_skip_file`).
    pub fn set_skip_file(&mut self, dev: u64, ino: i64) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::ANY,
            "archive_write_set_skip_file",
        )?;
        self.skip_file = Some((dev, ino));
        Ok(ArchiveStatus::Ok)
    }

    /// Return the configured skip-file `(dev, ino)`, if any.
    #[inline]
    pub const fn skip_file(&self) -> Option<(u64, i64)> {
        self.skip_file
    }

    // -----------------------------------------------------------------------
    // Format selection
    // -----------------------------------------------------------------------

    /// Unregister and clean up the currently attached [`WriteFormat`]
    /// (`__archive_write_unregister_format`).
    fn unregister_format(&mut self) -> ArchiveResult<()> {
        let res = self.cleanup_format();
        self.format = None;
        self.format_cleaned = false;
        self.base.clear_format();
        res
    }

    fn cleanup_format(&mut self) -> ArchiveResult<()> {
        if self.format_cleaned {
            return Ok(());
        }
        self.format_cleaned = true;
        if let Some(fmt) = self.format.as_mut() {
            fmt.cleanup()
        } else {
            Ok(())
        }
    }

    /// Attach a [`WriteFormat`] implementation to this writer.
    ///
    /// Must be called in [`ArchiveState::NEW`]. Replaces and cleans up any
    /// previously attached format.
    pub fn set_format(&mut self, format: Box<dyn WriteFormat>) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_set_format",
        )?;
        if self.format.is_some() {
            let _ = self.unregister_format();
        }
        let code = format.format_code();
        let display_name = format.format_display_name();
        self.base.set_format(code, display_name);
        self.format = Some(format);
        self.format_cleaned = false;
        Ok(ArchiveStatus::Ok)
    }

    /// Instantiate and attach a format from a [`WriteFormatFactory`].
    pub fn set_format_from_factory(
        &mut self,
        factory: &dyn WriteFormatFactory,
    ) -> ArchiveResult<ArchiveStatus> {
        self.set_format(factory.create())
    }

    // -----------------------------------------------------------------------
    // Write filter registration
    // -----------------------------------------------------------------------

    /// Append a custom [`WriteFilter`] stage to the write pipeline.
    pub fn add_filter(
        &mut self,
        filter: Box<dyn WriteFilter + 'a>,
    ) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_add_filter",
        )?;
        self.pending_filters.push(filter);
        Ok(ArchiveStatus::Ok)
    }

    /// No-op matching `archive_write_add_filter_none`.
    pub fn add_filter_none(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_add_filter_none",
        )?;
        Ok(ArchiveStatus::Ok)
    }

    /// Add a built-in write filter by [`FilterCode`] (`archive_write_add_filter`).
    pub fn add_filter_by_code(&mut self, code: FilterCode) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_add_filter",
        )?;
        match code {
            FilterCode::None => Ok(ArchiveStatus::Ok),
            FilterCode::Gzip => {
                self.pending_filters.push(gzip::write_filter());
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Bzip2 => {
                self.pending_filters.push(bzip2::write_filter());
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Compress => {
                self.pending_filters.push(compress::write_filter());
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Grzip => {
                self.pending_filters.push(unsupported::grzip_write_filter());
                Ok(ArchiveStatus::Warn)
            }
            FilterCode::Lrzip => {
                self.pending_filters.push(unsupported::lrzip_write_filter());
                Ok(ArchiveStatus::Warn)
            }
            FilterCode::Lz4 => {
                self.pending_filters.push(lz4::write_filter());
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Lzip => {
                self.pending_filters.push(xz::lzip_write_filter());
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Lzma => {
                self.pending_filters.push(xz::lzma_write_filter());
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Lzop => {
                self.pending_filters.push(lzop::write_filter());
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::B64 => {
                self.pending_filters.push(b64::write_filter());
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Uu => {
                self.pending_filters.push(uu::write_filter());
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Xz => {
                self.pending_filters.push(xz::xz_write_filter());
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Zstd => {
                self.pending_filters.push(zstd::write_filter());
                Ok(ArchiveStatus::Ok)
            }
            FilterCode::Rpm | FilterCode::Program => {
                let err = ArchiveError::programmer("No such filter");
                self.base.record_error(&err);
                Err(err)
            }
        }
    }

    /// Add a built-in write filter by canonical name
    /// (`archive_write_add_filter_by_name`).
    pub fn add_filter_by_name(&mut self, name: &str) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_add_filter_by_name",
        )?;
        let Some(code) = FilterCode::from_write_name(name) else {
            let err =
                ArchiveError::fatal(ARCHIVE_ERRNO_PROGRAMMER, format!("No such filter '{name}'"));
            self.base.record_error(&err);
            return Err(err);
        };
        self.add_filter_by_code(code)
    }

    /// Add the `gzip` write filter.
    #[inline]
    pub fn add_filter_gzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Gzip)
    }

    /// Add the `bzip2` write filter.
    #[inline]
    pub fn add_filter_bzip2(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Bzip2)
    }

    /// Add the Unix `compress` (`.Z`) write filter.
    #[inline]
    pub fn add_filter_compress(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Compress)
    }

    /// Add the `grzip` unsupported-stub write filter (returns `Warn`).
    #[inline]
    pub fn add_filter_grzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Grzip)
    }

    /// Add the `lrzip` unsupported-stub write filter (returns `Warn`).
    #[inline]
    pub fn add_filter_lrzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Lrzip)
    }

    /// Add the `lz4` write filter.
    #[inline]
    pub fn add_filter_lz4(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Lz4)
    }

    /// Add the `lzip` write filter.
    #[inline]
    pub fn add_filter_lzip(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Lzip)
    }

    /// Add the legacy `lzma` write filter.
    #[inline]
    pub fn add_filter_lzma(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Lzma)
    }

    /// Add the `lzop` write filter.
    #[inline]
    pub fn add_filter_lzop(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Lzop)
    }

    /// Add the `b64encode` write filter.
    #[inline]
    pub fn add_filter_b64encode(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::B64)
    }

    /// Add the `uuencode` write filter.
    #[inline]
    pub fn add_filter_uuencode(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Uu)
    }

    /// Add the `xz` write filter.
    #[inline]
    pub fn add_filter_xz(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Xz)
    }

    /// Add the `zstd` write filter.
    #[inline]
    pub fn add_filter_zstd(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.add_filter_by_code(FilterCode::Zstd)
    }

    /// Add an external-program write filter stub (never spawns binaries).
    pub fn add_filter_program(
        &mut self,
        command: impl Into<String>,
    ) -> ArchiveResult<ArchiveStatus> {
        self.add_filter(unsupported::program_write_filter(command))
    }

    // -----------------------------------------------------------------------
    // Filter pipeline inspection
    // -----------------------------------------------------------------------

    /// Number of filters in the write pipeline (including the client blocking
    /// stage once opened).
    pub fn filter_count(&self) -> usize {
        if let Some(ref chain) = self.filter_chain {
            chain.filter_count()
        } else {
            self.pending_filters.len()
        }
    }

    /// Filter code at libarchive index `index` (`0` = first/innermost, `-1` = last/client).
    pub fn filter_code(&self, index: i32) -> Option<FilterCode> {
        if let Some(ref chain) = self.filter_chain {
            return chain.filter_code(index);
        }
        if index == -1 {
            return self.pending_filters.last().map(|f| f.code());
        }
        if index < 0 {
            return None;
        }
        self.pending_filters.get(index as usize).map(|f| f.code())
    }

    /// Filter name at libarchive index `index`.
    pub fn filter_name(&self, index: i32) -> Option<&str> {
        if let Some(ref chain) = self.filter_chain {
            return chain.filter_name(index);
        }
        if index == -1 {
            return self.pending_filters.last().map(|f| f.name());
        }
        if index < 0 {
            return None;
        }
        self.pending_filters.get(index as usize).map(|f| f.name())
    }

    /// Bytes written to filter layer `index`.
    pub fn filter_bytes(&self, index: i32) -> Option<u64> {
        if let Some(ref chain) = self.filter_chain {
            return chain.filter_bytes(index);
        }
        if index == -1 {
            return (!self.pending_filters.is_empty()).then_some(0);
        }
        if index < 0 {
            return None;
        }
        self.pending_filters.get(index as usize).map(|_| 0)
    }

    /// Active write filter codes omitting [`FilterCode::None`].
    pub fn active_filter_codes(&self) -> Vec<FilterCode> {
        if let Some(ref chain) = self.filter_chain {
            return chain.active_filter_codes();
        }
        self.pending_filters
            .iter()
            .filter(|f| f.code() != FilterCode::None)
            .map(|f| f.code())
            .collect()
    }

    /// Active write filter names omitting `"none"`.
    pub fn active_filter_names(&self) -> Vec<&str> {
        if let Some(ref chain) = self.filter_chain {
            return chain.active_filter_names();
        }
        self.pending_filters
            .iter()
            .filter(|f| f.code() != FilterCode::None)
            .map(|f| f.name())
            .collect()
    }

    // -----------------------------------------------------------------------
    // Passphrase configuration (`archive_write_set_passphrase.c`)
    // -----------------------------------------------------------------------

    /// Set the encryption passphrase (`archive_write_set_passphrase`).
    ///
    /// Rejects empty passphrases with `ARCHIVE_FAILED`.
    pub fn set_passphrase(&mut self, passphrase: &str) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_set_passphrase",
        )?;
        if let Err(err) = self.passphrases.set_passphrase(passphrase) {
            self.base.record_error(&err);
            return Err(err);
        }
        Ok(ArchiveStatus::Ok)
    }

    /// Register a lazy callback queried if a format needs an encryption
    /// passphrase (`archive_write_set_passphrase_callback`).
    pub fn set_passphrase_callback<F>(&mut self, callback: F) -> ArchiveResult<ArchiveStatus>
    where
        F: FnMut() -> Option<String> + Send + 'a,
    {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::NEW,
            "archive_write_set_passphrase_callback",
        )?;
        self.passphrases.set_callback(callback);
        Ok(ArchiveStatus::Ok)
    }

    // -----------------------------------------------------------------------
    // Option dispatch (`archive_write_set_options.c`)
    // -----------------------------------------------------------------------

    fn dispatch_format_option(
        &mut self,
        module: Option<&str>,
        option: Option<&str>,
        value: Option<&str>,
    ) -> OptionOutcome {
        let Some(opt_name) = option else {
            return OptionOutcome::Failed;
        };
        let Some(fmt) = self.format.as_mut() else {
            return if module.is_none() {
                OptionOutcome::Failed
            } else {
                OptionOutcome::UnknownModule
            };
        };
        if let Some(m) = module {
            if fmt.name() != m {
                return OptionOutcome::UnknownModule;
            }
        }
        if !fmt.supports_options() {
            return OptionOutcome::UnknownOption;
        }
        match fmt.set_option(opt_name, value) {
            Ok(outcome) => outcome,
            Err(err) => {
                self.base.record_error(&err);
                if err.is_fatal() {
                    OptionOutcome::Fatal
                } else {
                    OptionOutcome::Failed
                }
            }
        }
    }

    fn dispatch_filter_option(
        &mut self,
        module: Option<&str>,
        option: Option<&str>,
        value: Option<&str>,
    ) -> OptionOutcome {
        let Some(opt_name) = option else {
            return OptionOutcome::Failed;
        };
        let mut rv = OptionOutcome::UnknownOption;
        let mut any_failed = false;
        let mut matched_module = module.is_none();

        for filter in &mut self.pending_filters {
            if let Some(m) = module {
                if filter.name() != m {
                    continue;
                }
                matched_module = true;
            }
            match filter.set_option(opt_name, value) {
                Ok(OptionOutcome::Fatal) => return OptionOutcome::Fatal,
                Ok(outcome) => {
                    if module.is_some() {
                        return outcome;
                    }
                    match outcome {
                        OptionOutcome::Ok => rv = OptionOutcome::Ok,
                        OptionOutcome::Failed => any_failed = true,
                        OptionOutcome::UnknownOption | OptionOutcome::UnknownModule => {}
                        OptionOutcome::Fatal => return OptionOutcome::Fatal,
                    }
                }
                Err(err) => {
                    self.base.record_error(&err);
                    if err.is_fatal() {
                        return OptionOutcome::Fatal;
                    }
                    if module.is_some() {
                        return OptionOutcome::Failed;
                    }
                    any_failed = true;
                }
            }
        }

        if !matched_module {
            return OptionOutcome::UnknownModule;
        }
        if rv == OptionOutcome::Ok {
            return OptionOutcome::Ok;
        }
        if any_failed {
            return OptionOutcome::Failed;
        }
        OptionOutcome::UnknownOption
    }

    fn dispatch_either_option(
        &mut self,
        module: Option<&str>,
        option: Option<&str>,
        value: Option<&str>,
    ) -> OptionOutcome {
        set_either_option(
            self,
            module,
            option,
            value,
            Self::dispatch_format_option,
            Self::dispatch_filter_option,
        )
    }

    /// Set a single format-specific option (`archive_write_set_format_option`).
    pub fn set_format_option(
        &mut self,
        module: Option<&str>,
        option: Option<&str>,
        value: Option<&str>,
    ) -> ArchiveResult<ArchiveStatus> {
        core_set_option(
            self,
            module,
            option,
            value,
            ArchiveMagic::Write,
            "archive_write_set_format_option",
            Self::dispatch_format_option,
        )
    }

    /// Set a single filter-specific option (`archive_write_set_filter_option`).
    pub fn set_filter_option(
        &mut self,
        module: Option<&str>,
        option: Option<&str>,
        value: Option<&str>,
    ) -> ArchiveResult<ArchiveStatus> {
        core_set_option(
            self,
            module,
            option,
            value,
            ArchiveMagic::Write,
            "archive_write_set_filter_option",
            Self::dispatch_filter_option,
        )
    }

    /// Set a single format or filter option (`archive_write_set_option`).
    pub fn set_option(
        &mut self,
        module: Option<&str>,
        option: Option<&str>,
        value: Option<&str>,
    ) -> ArchiveResult<ArchiveStatus> {
        core_set_option(
            self,
            module,
            option,
            value,
            ArchiveMagic::Write,
            "archive_write_set_option",
            Self::dispatch_either_option,
        )
    }

    /// Parse and apply a comma-separated option string (`archive_write_set_options`).
    pub fn set_options(&mut self, options: Option<&str>) -> ArchiveResult<ArchiveStatus> {
        core_set_options(
            self,
            options,
            ArchiveMagic::Write,
            "archive_write_set_options",
            Self::dispatch_either_option,
        )
    }

    // -----------------------------------------------------------------------
    // Opening (`archive_write_open2`)
    // -----------------------------------------------------------------------

    /// Open the writer over a raw [`WriteSink`], attaching all configured write
    /// filters and blocking configuration, then invoking [`WriteFormat::init`].
    pub fn open_sink(&mut self, sink: Box<dyn WriteSink + 'a>) -> ArchiveResult<ArchiveStatus> {
        self.base
            .check_magic(ArchiveMagic::Write, ArchiveState::NEW, "archive_write_open")?;
        self.base.clear_error();

        let block_cfg = BlockConfig::new(self.bytes_per_block, self.bytes_in_last_block);
        let mut chain = WriteFilterChain::new(sink).with_block_config(block_cfg);
        for filter in self.pending_filters.drain(..) {
            if let Err(err) = chain.add_filter(filter) {
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            }
        }

        if let Err(err) = chain.open() {
            let _ = chain.close();
            self.base.record_error(&err);
            self.base.set_state(ArchiveState::FATAL);
            return Err(err);
        }

        self.filter_chain = Some(chain);
        self.base.set_state(ArchiveState::HEADER);

        let mut init_status = ArchiveStatus::Ok;
        if let (Some(fmt), Some(chain)) = (self.format.as_mut(), self.filter_chain.as_mut()) {
            let init_res = {
                let mut ctx = WriteContext::new(&mut self.base, chain, &mut self.passphrases);
                fmt.init(&mut ctx)
            };
            self.bytes_in_last_block = chain.bytes_in_last_block();
            match init_res {
                Ok(ArchiveStatus::Fatal) => {
                    self.base.set_state(ArchiveState::FATAL);
                    let err = self.current_error_or(
                        ArchiveStatus::Fatal,
                        ARCHIVE_ERRNO_MISC,
                        "Fatal error initializing archive format",
                    );
                    return Err(err);
                }
                Ok(st) => {
                    init_status = st;
                }
                Err(err) => {
                    self.base.record_error(&err);
                    if err.is_fatal() {
                        self.base.set_state(ArchiveState::FATAL);
                    }
                    return Err(err);
                }
            }
        }

        Ok(init_status)
    }

    // -----------------------------------------------------------------------
    // Entry writing (`write_header`, `write_data`, `finish_entry`)
    // -----------------------------------------------------------------------

    /// Format and write an entry header (`archive_write_header`).
    ///
    /// Automatically finishes any open previous entry, checks `skip_file`
    /// protection against self-archiving, flushes active filters at the entry
    /// boundary, writes the formatted header, and transitions into
    /// [`ArchiveState::DATA`].
    pub fn write_header(&mut self, entry: &ArchiveEntry) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::DATA | ArchiveState::HEADER,
            "archive_write_header",
        )?;
        self.base.clear_error();
        self.base.increment_file_count();

        if self.format.is_none() {
            let err = ArchiveError::fatal(
                ARCHIVE_ERRNO_MISC,
                "Format must be set before you can write to an archive",
            );
            self.base.record_error(&err);
            self.base.set_state(ArchiveState::FATAL);
            return Err(err);
        }

        // Finish previous entry if still in DATA state.
        let mut ret = match self.finish_entry() {
            Ok(st) if st < ArchiveStatus::Ok && st != ArchiveStatus::Warn => {
                return Ok(st);
            }
            Ok(st) => st,
            Err(err) => {
                if err.is_fatal() {
                    self.base.set_state(ArchiveState::FATAL);
                }
                return Err(err);
            }
        };

        // Prevent adding the output archive file to itself.
        if let Some((skip_dev, skip_ino)) = self.skip_file {
            if entry.dev_is_set()
                && entry.ino_is_set()
                && entry.dev() == skip_dev
                && entry.ino64() == skip_ino
            {
                let err =
                    ArchiveError::failed(Errno::IO.raw_os_error(), "Can't add archive to itself");
                self.base.record_error(&err);
                return Err(err);
            }
        }

        // Flush filters at entry boundary (`__archive_write_filters_flush`).
        if let Some(chain) = self.filter_chain.as_mut() {
            if let Err(err) = chain.flush() {
                self.base.record_error(&err);
                if err.is_fatal() {
                    self.base.set_state(ArchiveState::FATAL);
                    return Err(err);
                }
                if err.status() == ArchiveStatus::Failed {
                    return Err(err);
                }
                if err.is_warn() {
                    ret = err_combine(ret, ArchiveStatus::Warn);
                } else {
                    return Err(err);
                }
            }
        }

        // Format and write header.
        let hdr_res = {
            let Some(fmt) = self.format.as_mut() else {
                let err = ArchiveError::fatal(
                    ARCHIVE_ERRNO_MISC,
                    "Format must be set before you can write to an archive",
                );
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let Some(chain) = self.filter_chain.as_mut() else {
                let err = ArchiveError::programmer("Write filter chain not open");
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let res = {
                let mut ctx = WriteContext::new(&mut self.base, chain, &mut self.passphrases);
                fmt.write_header(&mut ctx, entry)
            };
            self.bytes_in_last_block = chain.bytes_in_last_block();
            res
        };

        match hdr_res {
            Ok(ArchiveStatus::Fatal) => {
                self.base.set_state(ArchiveState::FATAL);
                return Err(self.current_error_or(
                    ArchiveStatus::Fatal,
                    ARCHIVE_ERRNO_MISC,
                    "Fatal error writing entry header",
                ));
            }
            Ok(ArchiveStatus::Failed) => {
                return Err(self.current_error_or(
                    ArchiveStatus::Failed,
                    ARCHIVE_ERRNO_MISC,
                    "Failed to write entry header",
                ));
            }
            Ok(status) => {
                ret = err_combine(ret, status);
            }
            Err(err) => {
                self.base.record_error(&err);
                if err.is_fatal() {
                    self.base.set_state(ArchiveState::FATAL);
                }
                return Err(err);
            }
        }

        self.base.set_state(ArchiveState::DATA);
        Ok(ret)
    }

    /// Write payload bytes for the current entry (`archive_write_data`).
    ///
    /// Must be called in [`ArchiveState::DATA`]. Clamps a single write length
    /// to `i32::MAX` (matching `INT_MAX` in `archive_write.c`).
    pub fn write_data(&mut self, data: &[u8]) -> ArchiveResult<usize> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::DATA,
            "archive_write_data",
        )?;
        self.base.clear_error();

        let max_write = i32::MAX as usize;
        let slice = if data.len() > max_write {
            &data[..max_write]
        } else {
            data
        };

        let res = {
            let Some(fmt) = self.format.as_mut() else {
                let err = ArchiveError::programmer("No write format registered");
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let Some(chain) = self.filter_chain.as_mut() else {
                let err = ArchiveError::programmer("Write filter chain not open");
                self.base.record_error(&err);
                self.base.set_state(ArchiveState::FATAL);
                return Err(err);
            };
            let res = {
                let mut ctx = WriteContext::new(&mut self.base, chain, &mut self.passphrases);
                fmt.write_data(&mut ctx, slice)
            };
            self.bytes_in_last_block = chain.bytes_in_last_block();
            res
        };

        if let Err(ref err) = res {
            self.base.record_error(err);
            if err.is_fatal() {
                self.base.set_state(ArchiveState::FATAL);
            }
        }
        res
    }

    /// Write all bytes in `data` into the current entry, looping on partial
    /// writes until `data` is exhausted or the format accepts `0` bytes.
    pub fn write_data_all(&mut self, mut data: &[u8]) -> ArchiveResult<usize> {
        let mut total = 0usize;
        while !data.is_empty() {
            let written = self.write_data(data)?;
            if written == 0 {
                break;
            }
            total = total.saturating_add(written);
            data = &data[written..];
        }
        Ok(total)
    }

    /// Finish writing the current entry (`archive_write_finish_entry`).
    ///
    /// If in [`ArchiveState::DATA`], invokes [`WriteFormat::finish_entry`] and
    /// transitions back to [`ArchiveState::HEADER`] (or [`ArchiveState::FATAL`]
    /// on fatal error). If already in [`ArchiveState::HEADER`], returns
    /// `Ok(ArchiveStatus::Ok)`.
    pub fn finish_entry(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::HEADER | ArchiveState::DATA,
            "archive_write_finish_entry",
        )?;

        if self.base.state() != ArchiveState::DATA {
            self.base.set_state(ArchiveState::HEADER);
            return Ok(ArchiveStatus::Ok);
        }

        let res = {
            if let (Some(fmt), Some(chain)) = (self.format.as_mut(), self.filter_chain.as_mut()) {
                let res = {
                    let mut ctx = WriteContext::new(&mut self.base, chain, &mut self.passphrases);
                    fmt.finish_entry(&mut ctx)
                };
                self.bytes_in_last_block = chain.bytes_in_last_block();
                res
            } else {
                Ok(ArchiveStatus::Ok)
            }
        };

        match res {
            Ok(ArchiveStatus::Fatal) => {
                self.base.set_state(ArchiveState::FATAL);
                Err(self.current_error_or(
                    ArchiveStatus::Fatal,
                    ARCHIVE_ERRNO_MISC,
                    "Fatal error finishing entry",
                ))
            }
            Ok(ArchiveStatus::Failed) => {
                self.base.set_state(ArchiveState::HEADER);
                Err(self.current_error_or(
                    ArchiveStatus::Failed,
                    ARCHIVE_ERRNO_MISC,
                    "Failed to finish entry",
                ))
            }
            Ok(st) => {
                self.base.set_state(ArchiveState::HEADER);
                Ok(st)
            }
            Err(err) => {
                self.base.record_error(&err);
                if err.is_fatal() {
                    self.base.set_state(ArchiveState::FATAL);
                } else {
                    self.base.set_state(ArchiveState::HEADER);
                }
                Err(err)
            }
        }
    }

    // -----------------------------------------------------------------------
    // Closing & cleanup (`archive_write_close`, `archive_write_free`)
    // -----------------------------------------------------------------------

    /// Close the archive, finishing any open entry, writing format trailers,
    /// finalizing all write filters, padding the final output block, and
    /// closing the underlying sink (`archive_write_close`), returning the
    /// combined [`ArchiveStatus`].
    pub fn close_with_status(&mut self) -> ArchiveResult<ArchiveStatus> {
        self.base.check_magic(
            ArchiveMagic::Write,
            ArchiveState::ANY,
            "archive_write_close",
        )?;
        if self.base.state() == ArchiveState::NEW || self.base.state() == ArchiveState::CLOSED {
            return Ok(ArchiveStatus::Ok);
        }

        self.base.clear_error();

        let mut worst_status = ArchiveStatus::Ok;
        let mut worst_err: Option<ArchiveError> = None;

        // 1. Finish the last entry if still in DATA state.
        if self.base.state() == ArchiveState::DATA {
            if let (Some(fmt), Some(chain)) = (self.format.as_mut(), self.filter_chain.as_mut()) {
                let res = {
                    let mut ctx = WriteContext::new(&mut self.base, chain, &mut self.passphrases);
                    fmt.finish_entry(&mut ctx)
                };
                self.bytes_in_last_block = chain.bytes_in_last_block();
                match res {
                    Ok(st) => worst_status = err_combine(worst_status, st),
                    Err(err) => {
                        if err.is_fatal() {
                            self.base.set_state(ArchiveState::FATAL);
                        }
                        worst_status = err_combine(worst_status, err.status());
                        worst_err = Some(err);
                    }
                }
            }
        }

        // 2. Finish off the archive format (trailers, central directories, etc.).
        if let (Some(fmt), Some(chain)) = (self.format.as_mut(), self.filter_chain.as_mut()) {
            let res = {
                let mut ctx = WriteContext::new(&mut self.base, chain, &mut self.passphrases);
                fmt.close(&mut ctx)
            };
            self.bytes_in_last_block = chain.bytes_in_last_block();
            match res {
                Ok(st) => worst_status = err_combine(worst_status, st),
                Err(err) => {
                    if err.is_fatal() {
                        self.base.set_state(ArchiveState::FATAL);
                    }
                    worst_status = err_combine(worst_status, err.status());
                    if worst_err
                        .as_ref()
                        .is_none_or(|prev| err.status() < prev.status())
                    {
                        worst_err = Some(err);
                    }
                }
            }
        }

        // 3. Finish compression filters, pad the final block, and close sink.
        if let Some(chain) = self.filter_chain.as_mut() {
            if let Err(err) = chain.close() {
                if err.is_fatal() {
                    self.base.set_state(ArchiveState::FATAL);
                }
                worst_status = err_combine(worst_status, err.status());
                if worst_err
                    .as_ref()
                    .is_none_or(|prev| err.status() < prev.status())
                {
                    worst_err = Some(err);
                }
            }
        }

        if self.base.state() != ArchiveState::FATAL {
            self.base.set_state(ArchiveState::CLOSED);
        }

        // Clear any stored passphrase once output is closed.
        self.passphrases.clear();

        if let Some(err) = worst_err {
            self.base.record_error(&err);
            return Err(err);
        }
        if worst_status == ArchiveStatus::Fatal {
            self.base.set_state(ArchiveState::FATAL);
            return Err(self.current_error_or(
                ArchiveStatus::Fatal,
                ARCHIVE_ERRNO_MISC,
                "Fatal error closing archive",
            ));
        }
        if worst_status == ArchiveStatus::Failed {
            return Err(self.current_error_or(
                ArchiveStatus::Failed,
                ARCHIVE_ERRNO_MISC,
                "Failed to close archive",
            ));
        }
        Ok(worst_status)
    }

    /// Close the archive, finishing any open entry, writing format trailers,
    /// finalizing all write filters, padding the final output block, and
    /// closing the underlying sink (`archive_write_close`).
    pub fn close(&mut self) -> ArchiveResult<()> {
        self.close_with_status().map(|_| ())
    }

    fn current_error_or(
        &self,
        status: ArchiveStatus,
        default_errno: i32,
        default_msg: &str,
    ) -> ArchiveError {
        let errno = if self.base.errno() != 0 {
            self.base.errno()
        } else {
            default_errno
        };
        let msg = self.base.error_string().unwrap_or(default_msg);
        ArchiveError::new(status, errno, msg)
    }
}

impl Drop for ArchiveWriter<'_> {
    fn drop(&mut self) {
        if !self.base.is_fatal()
            && self.base.state() != ArchiveState::NEW
            && self.base.state() != ArchiveState::CLOSED
        {
            let _ = self.close();
        }
        let _ = self.cleanup_format();
        self.passphrases.clear();
    }
}

impl HasArchiveBase for ArchiveWriter<'_> {
    #[inline]
    fn archive_base(&self) -> &ArchiveBase {
        &self.base
    }

    #[inline]
    fn archive_base_mut(&mut self) -> &mut ArchiveBase {
        &mut self.base
    }
}

impl ArchiveMetadata for ArchiveWriter<'_> {
    #[inline]
    fn archive_base(&self) -> &ArchiveBase {
        &self.base
    }

    fn filter_count(&self) -> usize {
        ArchiveWriter::filter_count(self)
    }

    fn filter_bytes(&self, n: isize) -> i64 {
        let Ok(idx) = i32::try_from(n) else {
            return -1;
        };
        ArchiveWriter::filter_bytes(self, idx)
            .and_then(|v| i64::try_from(v).ok())
            .unwrap_or(-1)
    }

    fn filter_code(&self, n: isize) -> FilterCode {
        let Ok(idx) = i32::try_from(n) else {
            return FilterCode::None;
        };
        ArchiveWriter::filter_code(self, idx).unwrap_or(FilterCode::None)
    }

    fn filter_name(&self, n: isize) -> &str {
        let Ok(idx) = i32::try_from(n) else {
            return "none";
        };
        ArchiveWriter::filter_name(self, idx).unwrap_or("none")
    }
}

impl Write for ArchiveWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_data(buf).map_err(io::Error::from)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(chain) = self.filter_chain.as_mut() {
            chain.flush().map_err(io::Error::from)
        } else {
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    use crate::filters::chain::FilterChainBuilder;
    use crate::filters::traits::ReadStream;

    /// Simple mock archive writer format for testing state transitions,
    /// blocking/padding, options, passphrases, and filter pipelines.
    ///
    /// Wire format:
    /// - Header magic: `"WMCK"` (written in `init`)
    /// - Per entry:
    ///   - 2-byte BE name length + name bytes
    ///   - 4-byte BE declared data length
    ///   - data bytes (padded with `0x00` on `finish_entry` if under-written)
    /// - Trailer: `"END!"` (written in `close`)
    struct MockWriteFormat {
        name: &'static str,
        display_name: &'static str,
        code: FormatCode,
        supports_opts: bool,
        hdrcharset: Option<StringConv>,
        custom_flag: bool,
        custom_val: Option<String>,
        override_last_block: Option<i32>,
        remaining: usize,
        seen_passphrase: std::sync::Arc<std::sync::atomic::AtomicBool>,
        last_passphrase: std::sync::Arc<std::sync::Mutex<Option<String>>>,
        cleaned_up: std::sync::Arc<std::sync::atomic::AtomicBool>,
        warn_on_header: bool,
        fail_on_header: bool,
        fail_on_init: bool,
        warn_on_close: bool,
        entries_finished: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl MockWriteFormat {
        fn new(name: &'static str) -> Self {
            Self {
                name,
                display_name: "Mock Write Format",
                code: FormatCode::TAR_PAX_INTERCHANGE,
                supports_opts: true,
                hdrcharset: None,
                custom_flag: false,
                custom_val: None,
                override_last_block: None,
                remaining: 0,
                seen_passphrase: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                last_passphrase: std::sync::Arc::new(std::sync::Mutex::new(None)),
                cleaned_up: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                warn_on_header: false,
                fail_on_header: false,
                fail_on_init: false,
                warn_on_close: false,
                entries_finished: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }
        }
    }

    impl WriteFormat for MockWriteFormat {
        fn name(&self) -> &str {
            self.name
        }

        fn format_code(&self) -> FormatCode {
            self.code
        }

        fn format_display_name(&self) -> Cow<'static, str> {
            Cow::Borrowed(self.display_name)
        }

        fn supports_options(&self) -> bool {
            self.supports_opts
        }

        fn set_option(&mut self, key: &str, value: Option<&str>) -> ArchiveResult<OptionOutcome> {
            if key == "hdrcharset" {
                return option_header_charset(self.name, key, value, &mut self.hdrcharset);
            }
            match key {
                "flag" => {
                    self.custom_flag = value.is_some();
                    Ok(OptionOutcome::Ok)
                }
                "val" => match value {
                    Some("bad") => Err(ArchiveError::failed(
                        ARCHIVE_ERRNO_MISC,
                        "invalid val option",
                    )),
                    Some("fatal") => {
                        Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "fatal val option"))
                    }
                    Some(v) => {
                        self.custom_val = Some(v.to_owned());
                        Ok(OptionOutcome::Ok)
                    }
                    None => Ok(OptionOutcome::Failed),
                },
                _ => Ok(OptionOutcome::UnknownOption),
            }
        }

        fn init(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
            if self.fail_on_init {
                return Err(ArchiveError::fatal(ARCHIVE_ERRNO_MISC, "init failed"));
            }
            if let Some(bilb) = self.override_last_block {
                if ctx.bytes_in_last_block() < 0 {
                    ctx.set_bytes_in_last_block(bilb);
                }
            }
            ctx.write_output(b"WMCK")?;
            Ok(ArchiveStatus::Ok)
        }

        fn write_header(
            &mut self,
            ctx: &mut WriteContext<'_>,
            entry: &ArchiveEntry,
        ) -> ArchiveResult<ArchiveStatus> {
            if self.fail_on_header {
                return Err(ctx.entry_filetype_unsupported(entry, self.name));
            }
            if let Some(p) = ctx.passphrase() {
                self.seen_passphrase
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                *self.last_passphrase.lock().unwrap() = Some(p.to_owned());
            }
            let name = entry.pathname_bytes().unwrap_or(b"");
            let name_len = u16::try_from(name.len()).unwrap_or(u16::MAX);
            let size = usize::try_from(entry.size().max(0)).unwrap_or(0);
            ctx.write_output(&name_len.to_be_bytes())?;
            ctx.write_output(&name[..name_len as usize])?;
            ctx.write_output(&(size as u32).to_be_bytes())?;
            self.remaining = size;
            if self.warn_on_header {
                ctx.set_error(ARCHIVE_ERRNO_MISC, "minor header warning");
                Ok(ArchiveStatus::Warn)
            } else {
                Ok(ArchiveStatus::Ok)
            }
        }

        fn write_data(&mut self, ctx: &mut WriteContext<'_>, data: &[u8]) -> ArchiveResult<usize> {
            let n = data.len().min(self.remaining);
            if n > 0 {
                ctx.write_output(&data[..n])?;
                self.remaining -= n;
            }
            Ok(n)
        }

        fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
            if self.remaining > 0 {
                ctx.write_nulls(self.remaining as u64)?;
                self.remaining = 0;
            }
            self.entries_finished
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(ArchiveStatus::Ok)
        }

        fn close(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
            ctx.write_output(b"END!")?;
            if self.warn_on_close {
                ctx.set_error(ARCHIVE_ERRNO_MISC, "close warning");
                Ok(ArchiveStatus::Warn)
            } else {
                Ok(ArchiveStatus::Ok)
            }
        }

        fn cleanup(&mut self) -> ArchiveResult<()> {
            self.cleaned_up
                .store(true, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
    }

    #[test]
    fn writer_full_lifecycle_auto_finish_and_drop() {
        let mut out = Vec::new();
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cleaned = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let mut fmt = MockWriteFormat::new("mock");
            fmt.entries_finished = std::sync::Arc::clone(&finished);
            fmt.cleaned_up = std::sync::Arc::clone(&cleaned);

            let mut w = ArchiveWriter::new();
            assert_eq!(w.state(), ArchiveState::NEW);
            assert_eq!(w.bytes_per_block(), DEFAULT_BYTES_PER_BLOCK);
            assert_eq!(w.bytes_in_last_block(), -1);

            w.set_format(Box::new(fmt)).unwrap();
            assert_eq!(w.format(), FormatCode::TAR_PAX_INTERCHANGE);
            assert_eq!(w.format_name(), Some("Mock Write Format"));

            w.set_bytes_in_last_block(1).unwrap();
            w.open_sink(Box::new(IoWriteSink::new(&mut out))).unwrap();
            assert_eq!(w.state(), ArchiveState::HEADER);

            // Entry 1: write partial data; next write_header auto-finishes & zero-pads remaining.
            let mut e1 = ArchiveEntry::new();
            e1.set_pathname("a.txt");
            e1.set_size(6);
            w.write_header(&e1).unwrap();
            assert_eq!(w.state(), ArchiveState::DATA);
            assert_eq!(w.file_count(), 1);
            assert_eq!(w.write_data(b"hi").unwrap(), 2);

            // Entry 2: write via std::io::Write; close auto-finishes.
            let mut e2 = ArchiveEntry::new();
            e2.set_pathname("b");
            e2.set_size(4);
            w.write_header(&e2).unwrap();
            assert_eq!(finished.load(std::sync::atomic::Ordering::Relaxed), 1);
            assert_eq!(w.file_count(), 2);
            w.write_all(b"1234").unwrap();

            w.close().unwrap();
            assert_eq!(w.state(), ArchiveState::CLOSED);
            assert_eq!(finished.load(std::sync::atomic::Ordering::Relaxed), 2);
            // Second close is idempotent.
            w.close().unwrap();
        }
        assert!(cleaned.load(std::sync::atomic::Ordering::Relaxed));

        // Expected stream: "WMCK" + [0,5,"a.txt",0,0,0,6,"hi\0\0\0\0"] + [0,1,"b",0,0,0,4,"1234"] + "END!"
        let mut expected = Vec::new();
        expected.extend_from_slice(b"WMCK");
        expected.extend_from_slice(&5u16.to_be_bytes());
        expected.extend_from_slice(b"a.txt");
        expected.extend_from_slice(&6u32.to_be_bytes());
        expected.extend_from_slice(b"hi\0\0\0\0");
        expected.extend_from_slice(&1u16.to_be_bytes());
        expected.extend_from_slice(b"b");
        expected.extend_from_slice(&4u32.to_be_bytes());
        expected.extend_from_slice(b"1234");
        expected.extend_from_slice(b"END!");
        assert_eq!(out, expected);
    }

    #[test]
    fn blocking_and_last_block_padding_matrix() {
        // Case 1: Default (bytes_per_block=10240, bytes_in_last_block=-1) -> padded to 10240
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_format(Box::new(MockWriteFormat::new("mock")))
                .unwrap();
            w.open_sink(Box::new(IoWriteSink::new(&mut out))).unwrap();
            w.close().unwrap();
        }
        assert_eq!(out.len(), 10_240);
        assert_eq!(&out[..8], b"WMCKEND!");
        assert!(out[8..].iter().all(|&b| b == 0));

        // Case 2: bytes_per_block = 512, bytes_in_last_block = 64 -> rounds 8 bytes up to 64
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(512).unwrap();
            w.set_bytes_in_last_block(64).unwrap();
            w.set_format(Box::new(MockWriteFormat::new("mock")))
                .unwrap();
            w.open_sink(Box::new(IoWriteSink::new(&mut out))).unwrap();
            w.close().unwrap();
        }
        assert_eq!(out.len(), 64);
        assert_eq!(&out[..8], b"WMCKEND!");
        assert!(out[8..].iter().all(|&b| b == 0));

        // Case 3: bytes_in_last_block > bytes_per_block -> capped at bytes_per_block
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(128).unwrap();
            w.set_bytes_in_last_block(512).unwrap();
            w.set_format(Box::new(MockWriteFormat::new("mock")))
                .unwrap();
            w.open_sink(Box::new(IoWriteSink::new(&mut out))).unwrap();
            w.close().unwrap();
        }
        assert_eq!(out.len(), 128);

        // Case 4: bytes_per_block = 0 (unbuffered) -> zero padding, direct writes
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(0).unwrap();
            w.set_format(Box::new(MockWriteFormat::new("mock")))
                .unwrap();
            w.open_sink(Box::new(IoWriteSink::new(&mut out))).unwrap();
            w.close().unwrap();
        }
        assert_eq!(out, b"WMCKEND!");

        // Case 5: negative bytes_per_block is a no-op
        let mut w = ArchiveWriter::new();
        w.set_bytes_per_block(2048).unwrap();
        w.set_bytes_per_block(-5).unwrap();
        assert_eq!(w.get_bytes_per_block().unwrap(), 2048);

        // Case 6: format.init overrides bytes_in_last_block from -1 to 1
        let mut out = Vec::new();
        {
            let mut fmt = MockWriteFormat::new("mock");
            fmt.override_last_block = Some(1);
            let mut w = ArchiveWriter::new();
            w.set_format(Box::new(fmt)).unwrap();
            w.open_sink(Box::new(IoWriteSink::new(&mut out))).unwrap();
            assert_eq!(w.bytes_in_last_block(), 1);
            w.close().unwrap();
        }
        assert_eq!(out, b"WMCKEND!");

        // Case 7: changing bytes_in_last_block AFTER open takes effect on close
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(256).unwrap();
            w.set_format(Box::new(MockWriteFormat::new("mock")))
                .unwrap();
            w.open_sink(Box::new(IoWriteSink::new(&mut out))).unwrap();
            w.set_bytes_in_last_block(32).unwrap();
            w.close().unwrap();
        }
        assert_eq!(out.len(), 32);
    }

    #[test]
    fn multi_layer_filter_chain_roundtrip_and_metadata() {
        let mut compressed = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_format(Box::new(MockWriteFormat::new("mock")))
                .unwrap();
            w.add_filter_gzip().unwrap();
            w.add_filter_b64encode().unwrap();
            assert_eq!(w.filter_count(), 2);
            assert_eq!(w.active_filter_names(), vec!["gzip", "b64encode"]);
            assert_eq!(
                w.active_filter_codes(),
                vec![FilterCode::Gzip, FilterCode::Uu]
            );
            assert_eq!(w.filter_code(0), Some(FilterCode::Gzip));
            assert_eq!(w.filter_code(-1), Some(FilterCode::Uu));

            w.set_options(Some("gzip:compression-level=6")).unwrap();
            w.set_bytes_in_last_block(1).unwrap();
            w.open_sink(Box::new(IoWriteSink::new(&mut compressed)))
                .unwrap();

            // After open, client blocking stage is included in filter_count.
            assert_eq!(w.filter_count(), 3);
            assert_eq!(ArchiveMetadata::filter_name(&w, 0), "gzip");
            assert_eq!(ArchiveMetadata::filter_name(&w, 1), "b64encode");
            assert_eq!(ArchiveMetadata::filter_name(&w, -1), "none");

            let mut e = ArchiveEntry::new();
            e.set_pathname("hello.txt");
            e.set_size(11);
            w.write_header(&e).unwrap();
            w.write_data_all(b"hello world").unwrap();
            w.close().unwrap();

            assert!(ArchiveMetadata::position_uncompressed(&w) > 0);
            assert!(ArchiveMetadata::position_compressed(&w) > 0);
        }

        // Round-trip decode with FilterChainBuilder
        let mut builder = FilterChainBuilder::new();
        builder.support_filter_all().unwrap();
        let mut chain = builder.open_slice(&compressed).unwrap();
        assert_eq!(chain.active_filter_names(), vec!["gzip", "uu"]);

        let mut decoded = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let n = chain.read_into(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            decoded.extend_from_slice(&buf[..n]);
        }
        assert!(decoded.starts_with(b"WMCK"));
        assert!(decoded.ends_with(b"END!"));
        assert!(decoded.windows(11).any(|w| w == b"hello world"));
    }

    #[test]
    fn options_dispatch_matches_archive_write_set_options() {
        let mut w = ArchiveWriter::new();
        w.add_filter_gzip().unwrap();

        // Filter option works even before any format is set.
        assert_eq!(
            w.set_options(Some("gzip:compression-level=9")).unwrap(),
            ArchiveStatus::Ok
        );
        assert_eq!(
            w.set_options(Some("compression-level=5")).unwrap(),
            ArchiveStatus::Ok
        );

        // Format option with no format fails.
        assert!(w.set_format_option(None, Some("flag"), Some("1")).is_err());

        // Invalid filter option value fails.
        assert!(w.set_options(Some("gzip:compression-level=99")).is_err());

        // Attach format and test combined options.
        w.set_format(Box::new(MockWriteFormat::new("mock")))
            .unwrap();
        assert_eq!(
            w.set_options(Some(
                "mock:flag,mock:val=ok,hdrcharset=UTF-8,gzip:compression-level=3"
            ))
            .unwrap(),
            ArchiveStatus::Ok
        );

        // Unknown module fails unless __ignore_wrong_module_name__ is present.
        let err = w.set_options(Some("other:x=1")).unwrap_err();
        assert!(err.message().contains("Unknown module name: `other'"));
        assert_eq!(
            w.set_options(Some("__ignore_wrong_module_name__,other:x=1,mock:!flag"))
                .unwrap(),
            ArchiveStatus::Ok
        );

        // Unqualified format option with invalid value returns Failed via set_format_option.
        let err = w
            .set_format_option(None, Some("val"), Some("bad"))
            .unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert!(err.message().contains("invalid val option"));

        // Qualified option with invalid value fails immediately in set_options.
        let err = w.set_options(Some("flag,mock:val=bad")).unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert!(err.message().contains("invalid val option"));

        // hdrcharset without value fails with format diagnostic.
        let err = w
            .set_format_option(Some("mock"), Some("hdrcharset"), None)
            .unwrap_err();
        assert!(err
            .message()
            .contains("hdrcharset option needs a character-set name"));

        // Fatal option transitions archive to FATAL.
        let err = w.set_options(Some("mock:val=fatal")).unwrap_err();
        assert!(err.is_fatal());
        assert_eq!(w.state(), ArchiveState::FATAL);
    }

    #[test]
    fn passphrase_direct_and_lazy_callback_semantics() {
        // Direct passphrase
        let mut out = Vec::new();
        let mut w = ArchiveWriter::new();
        assert!(w.set_passphrase("").is_err());
        assert_eq!(w.error_string(), Some("Empty passphrase is unacceptable"));

        w.set_passphrase("s3cr3t").unwrap();
        let last_pass = std::sync::Arc::new(std::sync::Mutex::new(None));
        let mut fmt = MockWriteFormat::new("mock");
        fmt.last_passphrase = std::sync::Arc::clone(&last_pass);
        w.set_format(Box::new(fmt)).unwrap();
        w.open_sink(Box::new(IoWriteSink::new(&mut out))).unwrap();

        let mut e = ArchiveEntry::new();
        e.set_pathname("secret.bin");
        e.set_size(0);
        w.write_header(&e).unwrap();
        assert_eq!(last_pass.lock().unwrap().as_deref(), Some("s3cr3t"));
        w.close().unwrap();

        // Lazy callback invoked at most once
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_cb = std::sync::Arc::clone(&calls);
        let last_pass2 = std::sync::Arc::new(std::sync::Mutex::new(None));
        let mut out2 = Vec::new();
        {
            let mut w2 = ArchiveWriter::new();
            w2.set_passphrase_callback(move || {
                calls_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Some("from-cb".to_owned())
            })
            .unwrap();
            let mut fmt2 = MockWriteFormat::new("mock");
            fmt2.last_passphrase = std::sync::Arc::clone(&last_pass2);
            w2.set_format(Box::new(fmt2)).unwrap();
            w2.open_sink(Box::new(IoWriteSink::new(&mut out2))).unwrap();

            let mut e1 = ArchiveEntry::new();
            e1.set_pathname("one");
            w2.write_header(&e1).unwrap();
            let mut e2 = ArchiveEntry::new();
            e2.set_pathname("two");
            w2.write_header(&e2).unwrap();
            w2.close().unwrap();
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(last_pass2.lock().unwrap().as_deref(), Some("from-cb"));

        // Callback returning empty passphrase sets error and yields None
        let mut out3 = Vec::new();
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let mut w3 = ArchiveWriter::new();
            w3.set_passphrase_callback(|| Some(String::new())).unwrap();
            let mut fmt3 = MockWriteFormat::new("mock");
            fmt3.seen_passphrase = std::sync::Arc::clone(&seen);
            w3.set_format(Box::new(fmt3)).unwrap();
            w3.open_sink(Box::new(IoWriteSink::new(&mut out3))).unwrap();
            let mut e = ArchiveEntry::new();
            e.set_pathname("x");
            w3.write_header(&e).unwrap();
            assert!(!seen.load(std::sync::atomic::Ordering::Relaxed));
            assert_eq!(w3.error_string(), Some("Empty passphrase is unacceptable"));
            w3.close().unwrap();
        }
    }

    #[test]
    fn skip_file_prevents_self_archiving_without_aborting() {
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_in_last_block(1).unwrap();
            w.set_skip_file(42, 999).unwrap();
            assert_eq!(w.skip_file(), Some((42, 999)));
            w.set_format(Box::new(MockWriteFormat::new("mock")))
                .unwrap();
            w.open_sink(Box::new(IoWriteSink::new(&mut out))).unwrap();

            // Matching dev/ino is rejected with ArchiveStatus::Failed, staying in HEADER.
            let mut self_entry = ArchiveEntry::new();
            self_entry.set_pathname("archive.tar");
            self_entry.set_dev(42);
            self_entry.set_ino(999);
            let err = w.write_header(&self_entry).unwrap_err();
            assert_eq!(err.status(), ArchiveStatus::Failed);
            assert_eq!(err.message(), "Can't add archive to itself");
            assert_eq!(w.state(), ArchiveState::HEADER);

            // Subsequent distinct entry succeeds cleanly.
            let mut other = ArchiveEntry::new();
            other.set_pathname("ok.txt");
            other.set_dev(42);
            other.set_ino(1000);
            other.set_size(2);
            w.write_header(&other).unwrap();
            w.write_data(b"ok").unwrap();
            w.close().unwrap();
        }
        assert!(out.starts_with(b"WMCK"));
        assert!(out.ends_with(b"END!"));
        assert!(!out.windows(11).any(|s| s == b"archive.tar"));
        assert!(out.windows(6).any(|s| s == b"ok.txt"));
    }

    #[test]
    fn state_machine_guards_fail_and_unsupported_filters() {
        // Writing header without format transitions to FATAL.
        let mut out = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.open_sink(Box::new(IoWriteSink::new(&mut out))).unwrap();
            let e = ArchiveEntry::new();
            let err = w.write_header(&e).unwrap_err();
            assert!(err.is_fatal());
            assert!(err.message().contains("Format must be set"));
            assert_eq!(w.state(), ArchiveState::FATAL);
            // Explicit close in FATAL state fails magic check.
            assert!(w.close().is_err());
        }

        // fail() prevents Drop from writing trailers.
        let mut out2 = Vec::new();
        {
            let mut w = ArchiveWriter::new();
            w.set_bytes_per_block(0).unwrap();
            w.set_format(Box::new(MockWriteFormat::new("mock")))
                .unwrap();
            w.open_sink(Box::new(IoWriteSink::new(&mut out2))).unwrap();
            assert_eq!(w.fail(), ArchiveStatus::Fatal);
        }
        // Only init magic was written; close trailer "END!" was NOT emitted.
        assert_eq!(out2, b"WMCK");

        // Unsupported filters return Warn on registration and structured error on open.
        let mut out3 = Vec::new();
        let mut w_lrzip = ArchiveWriter::new();
        assert_eq!(w_lrzip.add_filter_lrzip().unwrap(), ArchiveStatus::Warn);
        let err = w_lrzip
            .open_sink(Box::new(IoWriteSink::new(&mut out3)))
            .unwrap_err();
        assert!(err.message().contains("lrzip"));
        assert_eq!(w_lrzip.state(), ArchiveState::FATAL);

        // Unknown filter name transitions to FATAL.
        let mut w_bad = ArchiveWriter::new();
        let err = w_bad.add_filter_by_name("nosuchfilter").unwrap_err();
        assert!(err.is_fatal());
        assert!(err.message().contains("No such filter 'nosuchfilter'"));
        assert_eq!(w_bad.state(), ArchiveState::FATAL);

        // Replacing format cleans up previous format.
        let cleaned1 = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut fmt1 = MockWriteFormat::new("one");
        fmt1.cleaned_up = std::sync::Arc::clone(&cleaned1);
        let mut w_rep = ArchiveWriter::new();
        w_rep.set_format(Box::new(fmt1)).unwrap();
        w_rep
            .set_format(Box::new(MockWriteFormat::new("two")))
            .unwrap();
        assert!(cleaned1.load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn filetype_unsupported_messages_and_warnings() {
        for (ft, expected) in [
            (AE_IFDIR, "directories"),
            (AE_IFLNK, "symbolic links"),
            (AE_IFCHR, "character devices"),
            (AE_IFBLK, "block devices"),
            (AE_IFIFO, "named pipes"),
            (AE_IFSOCK, "sockets"),
        ] {
            let mut e = ArchiveEntry::new();
            e.set_pathname("item");
            e.set_filetype(ft);
            let err = entry_filetype_unsupported_error(&e, "ar");
            assert_eq!(err.errno(), ARCHIVE_ERRNO_FILE_FORMAT);
            assert_eq!(
                err.message(),
                format!("item: ar format cannot archive {expected}")
            );
        }

        let mut weird = ArchiveEntry::new();
        weird.set_pathname("odd");
        weird.set_mode(0o000_644);
        let err = entry_filetype_unsupported_error(&weird, "raw");
        assert!(err
            .message()
            .contains("odd: raw format cannot archive files with mode 0644"));

        // Header & close warnings propagate properly.
        let mut out = Vec::new();
        let mut fmt = MockWriteFormat::new("mock");
        fmt.warn_on_header = true;
        fmt.warn_on_close = true;
        let mut w = ArchiveWriter::new();
        w.set_bytes_in_last_block(1).unwrap();
        w.set_format(Box::new(fmt)).unwrap();
        w.open_sink(Box::new(IoWriteSink::new(&mut out))).unwrap();
        let mut e = ArchiveEntry::new();
        e.set_pathname("w");
        assert_eq!(w.write_header(&e).unwrap(), ArchiveStatus::Warn);
        assert_eq!(w.close_with_status().unwrap(), ArchiveStatus::Warn);
    }

    #[test]
    fn finish_entry_status_handling_in_direct_and_write_header_calls() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct FinishStatusFormat {
            finish_status: ArchiveStatus,
            headers_written: Arc<AtomicUsize>,
        }

        impl WriteFormat for FinishStatusFormat {
            fn name(&self) -> &str {
                "finish-status"
            }

            fn format_code(&self) -> FormatCode {
                FormatCode::TAR_PAX_INTERCHANGE
            }

            fn write_header(
                &mut self,
                _ctx: &mut WriteContext<'_>,
                _entry: &ArchiveEntry,
            ) -> ArchiveResult<ArchiveStatus> {
                self.headers_written.fetch_add(1, Ordering::Relaxed);
                Ok(ArchiveStatus::Ok)
            }

            fn write_data(
                &mut self,
                _ctx: &mut WriteContext<'_>,
                data: &[u8],
            ) -> ArchiveResult<usize> {
                Ok(data.len())
            }

            fn finish_entry(&mut self, ctx: &mut WriteContext<'_>) -> ArchiveResult<ArchiveStatus> {
                if self.finish_status == ArchiveStatus::Failed {
                    ctx.set_error(ARCHIVE_ERRNO_MISC, "finish failed");
                }
                Ok(self.finish_status)
            }
        }

        let mut e1 = ArchiveEntry::new();
        e1.set_pathname("first");
        let mut e2 = ArchiveEntry::new();
        e2.set_pathname("second");

        // 1. Direct finish_entry returning Ok(Failed) converts to Err(Failed) in HEADER state.
        let mut out1 = Vec::new();
        let headers1 = Arc::new(AtomicUsize::new(0));
        let mut w1 = ArchiveWriter::new();
        w1.set_format(Box::new(FinishStatusFormat {
            finish_status: ArchiveStatus::Failed,
            headers_written: Arc::clone(&headers1),
        }))
        .unwrap();
        w1.open_sink(Box::new(IoWriteSink::new(&mut out1))).unwrap();
        w1.write_header(&e1).unwrap();
        assert_eq!(headers1.load(Ordering::Relaxed), 1);
        let err = w1.finish_entry().unwrap_err();
        assert_eq!(err.status(), ArchiveStatus::Failed);
        assert_eq!(err.message(), "finish failed");
        assert_eq!(w1.state(), ArchiveState::HEADER);

        // 2. write_header aborts early when finishing previous entry returns Ok(Failed).
        let mut out2 = Vec::new();
        let headers2 = Arc::new(AtomicUsize::new(0));
        let mut w2 = ArchiveWriter::new();
        w2.set_format(Box::new(FinishStatusFormat {
            finish_status: ArchiveStatus::Failed,
            headers_written: Arc::clone(&headers2),
        }))
        .unwrap();
        w2.open_sink(Box::new(IoWriteSink::new(&mut out2))).unwrap();
        w2.write_header(&e1).unwrap();
        assert_eq!(headers2.load(Ordering::Relaxed), 1);
        let err2 = w2.write_header(&e2).unwrap_err();
        assert_eq!(err2.status(), ArchiveStatus::Failed);
        assert_eq!(err2.message(), "finish failed");
        assert_eq!(headers2.load(Ordering::Relaxed), 1);
        assert_eq!(w2.state(), ArchiveState::HEADER);

        // 3. write_header aborts early when finishing previous entry returns Ok(Retry).
        let mut out3 = Vec::new();
        let headers3 = Arc::new(AtomicUsize::new(0));
        let mut w3 = ArchiveWriter::new();
        w3.set_format(Box::new(FinishStatusFormat {
            finish_status: ArchiveStatus::Retry,
            headers_written: Arc::clone(&headers3),
        }))
        .unwrap();
        w3.open_sink(Box::new(IoWriteSink::new(&mut out3))).unwrap();
        w3.write_header(&e1).unwrap();
        assert_eq!(headers3.load(Ordering::Relaxed), 1);
        assert_eq!(w3.write_header(&e2).unwrap(), ArchiveStatus::Retry);
        assert_eq!(headers3.load(Ordering::Relaxed), 1);
        assert_eq!(w3.state(), ArchiveState::HEADER);

        // 4. write_header proceeds and propagates Warn when finish_entry returns Ok(Warn).
        let mut out4 = Vec::new();
        let headers4 = Arc::new(AtomicUsize::new(0));
        let mut w4 = ArchiveWriter::new();
        w4.set_format(Box::new(FinishStatusFormat {
            finish_status: ArchiveStatus::Warn,
            headers_written: Arc::clone(&headers4),
        }))
        .unwrap();
        w4.open_sink(Box::new(IoWriteSink::new(&mut out4))).unwrap();
        w4.write_header(&e1).unwrap();
        assert_eq!(headers4.load(Ordering::Relaxed), 1);
        assert_eq!(w4.write_header(&e2).unwrap(), ArchiveStatus::Warn);
        assert_eq!(headers4.load(Ordering::Relaxed), 2);
        assert_eq!(w4.state(), ArchiveState::DATA);
    }
}
